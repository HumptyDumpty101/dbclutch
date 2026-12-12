"""Run the managed MongoDB app against two disposable TLS standalones."""

import argparse
from contextlib import ExitStack
import gzip
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import socket
import sqlite3
import subprocess
import tempfile
import time
import uuid
import zipfile


REPO = Path(__file__).resolve().parents[2]
PROOF = REPO.parent / "AIDLC/verification/03-6-mongodb-probes/fixture.py"
TARGETS = ("SOURCE_DB", "remap_db", "populated_db", "has_empty_db", "case_conflict", "limited_db", "partial_db", "spare_db")


def require(condition, label):
    if not condition:
        raise RuntimeError(label)


def admin(server, secret, script):
    return server.shell(script, user="fixture_admin", password=secret)


GRANTS = """
const auth = connection.getDB("fixture_auth");
const read = ["find","listCollections","listIndexes"];
const write = ["insert","listCollections","createIndex"];
const common = [
  {resource:{cluster:true},actions:["getParameter"]},
  {resource:{db:"dbclutch_meta",collection:"instance"},actions:["find"]}
];
const scoped = (db, actions, collection="") => [...common,{resource:{db,collection},actions}];
const add = (actor, privileges) => {
  must(admin.runCommand({createRole:actor,privileges,roles:[]}).ok===1);
  must(auth.runCommand({createUser:actor,pwd:operationPassword,roles:[{role:actor,db:"admin"}],
    mechanisms:["SCRAM-SHA-256"]}).ok===1);
};
"""

SOURCE = """
must(admin.runCommand({updateRole:"source",privileges:scoped("source_db",read),roles:[]}).ok===1);
add("scope_reader",scoped("scope_db",read));
add("source_alias",scoped("SOURCE_DB",read));
add("excess_reader",[...scoped("source_db",read),{resource:{db:"scope_db",collection:""},actions:read}]);
must(connection.getDB("source_db").orders.createIndex({count:1,name:-1},{name:"count_name"}).length>0);
"""

TARGET = """
for (const db of targetNames) {
  const grants = db==="limited_db" ? scoped(db,["find"],"absent") : scoped(db,write);
  add("target_"+db,grants);
}
must(connection.getDB("populated_db").orders.insertOne({_id:"original",keep:true}).acknowledged);
must(connection.getDB("has_empty_db").runCommand({create:"empty"}).ok===1);
must(connection.getDB("CASE_CONFLICT").orders.insertOne({_id:"case_variant",keep:true}).acknowledged);
"""

DESCRIBE = """
const database = connection.getDB(selected);
const collectionInfo = database.getCollectionInfos().sort((a,b)=>a.name.localeCompare(b.name));
const metadata = collectionInfo.map(x=>({name:x.name,type:x.type,options:x.options,
  indexes:database.getCollection(x.name).getIndexes().sort((a,b)=>a.name.localeCompare(b.name))}));
const documents = database.orders.find().sort({_id:1}).toArray();
print("PARITY " + EJSON.stringify({metadata,documents},{relaxed:false}));
"""

FAIL_INDEX = """
must(admin.runCommand({configureFailPoint:"failCommand",mode:{times:1},
  data:{failCommands:["createIndexes"],errorCode:2}}).ok===1);
"""

RENEW = """
must(connection.getDB("dbclutch_meta").instance.replaceOne(
  {_id:"server_identity"},{_id:"server_identity",uuid:UUID()},{upsert:true}).acknowledged);
"""


def describe(server, secret, name):
    output = admin(server, secret, "const selected=" + json.dumps(name) + ";\n" + DESCRIBE)
    matches = [line for line in output.splitlines() if line.startswith(b"PARITY ")]
    require(len(matches) == 1, "could not read fixture parity")
    return matches[0]


def set_fcv(server, root, version):
    admin(server, root, "must(admin.runCommand({setFeatureCompatibilityVersion:" + json.dumps(version) + ",confirm:true}).ok===1);")


def check_contents(target, root, expected):
    for database in ("source_db", "remap_db"):
        require(describe(target, root, database) == expected, "MongoDB document, collection, validator or index parity failed")
    admin(target, root, """
    const target = (name) => connection.getDB(name);
    must(target("populated_db").orders.countDocuments({})===1);
    must(target("populated_db").orders.findOne({_id:"original"}).keep===true);
    must(target("has_empty_db").getCollectionNames().join()==="empty");
    must(target("has_empty_db").empty.countDocuments({})===0);
    must(target("CASE_CONFLICT").orders.countDocuments({})===1);
    must(target("CASE_CONFLICT").orders.findOne({_id:"case_variant"}).keep===true);
    for (const name of ["case_conflict","limited_db","spare_db","SOURCE_DB"]) {
      must(target(name).getCollectionNames().length===0);
    }
    must(target("partial_db").orders.countDocuments({})===2);
    must(target("partial_db").orders.getIndexes().length===1);
    """)


def retire_source(source):
    source.__exit__(None, None, None)
    try:
        with socket.create_connection(("127.0.0.1", source.port), timeout=2):
            raise RuntimeError("the disposable source still accepts connections")
    except ConnectionRefusedError:
        pass


def run_service(config, path, source, target, root):
    sync = Path(config["SyncDir"])

    def renew_and_retire():
        admin(target, root, RENEW)
        retire_source(source)

    def remove_marker():
        set_fcv(target, root, "8.0")
        admin(target, root, 'must(connection.getDB("dbclutch_meta").instance.deleteOne({_id:"server_identity"}).deletedCount===1);')

    def clear_late():
        admin(target, root, """
        const spare=connection.getDB("spare_db");
        must(spare.getCollectionNames().join()==="late_collection" && spare.late_collection.countDocuments({})===0);
        must(spare.late_collection.drop());
        """)

    actions = {
        "source-fcv-7": lambda: set_fcv(source, root, "7.0"),
        "source-fcv-8": lambda: set_fcv(source, root, "8.0"),
        "target-fcv-7": lambda: set_fcv(target, root, "7.0"),
        "target-no-marker": remove_marker,
        "source-offline": renew_and_retire,
        "target-late-collection": lambda: admin(target, root, 'must(connection.getDB("spare_db").runCommand({create:"late_collection"}).ok===1);'),
        "target-clear-late-collection": clear_late,
        "fail-native-index": lambda: admin(target, root, FAIL_INDEX),
    }
    env = {**os.environ, "DBCLUTCH_MONGODB_FIXTURE": str(path)}
    cmd = ["go", "test", "-count=1", "-v", "-run", "^TestNativeMongoDBManagedFixture$", "./internal/backups"]
    with subprocess.Popen(cmd, cwd=REPO, env=env) as process:
        try:
            deadline = time.monotonic() + 150
            while process.poll() is None:
                require(time.monotonic() < deadline, "managed MongoDB fixture timed out")
                for name in tuple(actions):
                    if (sync / (name + ".request")).is_file():
                        actions.pop(name)()
                        (sync / (name + ".done")).touch()
                time.sleep(0.1)
            require(process.returncode == 0 and not actions, "managed MongoDB Go fixture failed")
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)


def check_desktop_privacy(home, config):
    data = home / "Library/Application Support/dbclutch"
    catalog_path = data / "profiles.sqlite3"
    marker = uuid.UUID(config["SourceID"])
    digest = hashlib.sha256(b"dbclutch/mongodb/deployment-uuid/v1:" + marker.bytes).hexdigest()
    with sqlite3.connect(catalog_path.as_uri() + "?mode=ro", uri=True) as connection:
        columns = {row[1] for row in connection.execute("PRAGMA table_info(profiles)")}
        require("role" not in columns and "auth_database" in columns, "MongoDB saved profile schema was not role-free")
        row = connection.execute("SELECT server_fingerprint, source_database FROM archives WHERE state='ready'").fetchall()
        require(row == [(digest, "source_db")], "MongoDB archive identity not linked to source")
    secrets = (marker.bytes, str(marker).encode(), config["Password"].encode())
    for catalog in data.glob("profiles.sqlite3*"):
        body = catalog.read_bytes()
        require(not any(secret in body for secret in secrets), "MongoDB catalog included private operation data")
    archives = list((data / "archives").glob("*/*.dbclutch"))
    require(len(archives) == 1, "wrong managed MongoDB archive count")
    with zipfile.ZipFile(archives[0]) as container:
        manifest_bytes = container.read("manifest.json")
        manifest = json.loads(manifest_bytes)
        require(manifest["source"] == {"engine":"mongodb","vendor":"mongodb","database":"source_db",
                                       "serverVersion":"8.0.38","fcv":"8.0"}, "MongoDB manifest source mismatch")
        require(manifest["producer"]["dumpVersion"] == manifest["producer"]["restoreVersion"] == "100.20.1",
                "MongoDB manifest tool version mismatch")
        for content in (manifest_bytes, gzip.decompress(container.read("payload.gz"))):
            require(not any(secret in content for secret in (*secrets, digest.encode(), b"dbclutch_meta")),
                    "MongoDB archive included private operation data")
    require(not list((data / ".postgres-credentials").iterdir()), "temporary MongoDB credential jobs remain")


def run_desktop(executable, config, path, source, target, root, scratch):
    home = scratch / "desktop home"
    empty = scratch / "empty path"
    for directory in (home, empty):
        directory.mkdir(mode=0o700)
    env = {**os.environ, "HOME":str(home), "PATH":str(empty), "DBCLUTCH_MONGODB_FIXTURE":str(path)}
    for stage in ("backup", "restore"):
        with subprocess.Popen([executable], env={**env, "DBCLUTCH_MONGODB_WEBVIEW_STAGE":stage},
                              stdin=subprocess.DEVNULL) as process:
            try:
                deadline = time.monotonic() + 110
                while not (scratch / (stage + "-ready")).is_file():
                    require(process.poll() is None and time.monotonic() < deadline, "MongoDB Wails fixture did not reach its checkpoint")
                    failed = scratch / "driver-failed"
                    if failed.is_file():
                        raise RuntimeError("MongoDB Wails form check failed at " + failed.read_text())
                    partial = scratch / "partial-request"
                    accepted = scratch / "partial-armed"
                    if stage == "restore" and partial.is_file() and not accepted.is_file():
                        admin(target, root, FAIL_INDEX)
                        accepted.touch()
                    time.sleep(0.1)
            finally:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=5)
        if stage == "backup":
            admin(target, root, RENEW)
            retire_source(source)
    check_desktop_privacy(home, config)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tools", type=Path, help="app tools root holding the verified Intel native pair")
    parser.add_argument("--proof", type=Path, default=PROOF, help="fixture.py from the verified MongoDB tool proof")
    parser.add_argument("--desktop", type=Path, help="production Wails app with the test-only WebView driver")
    args = parser.parse_args()
    spec = importlib.util.spec_from_file_location("mongodb_tool_proof", args.proof.resolve(strict=True))
    proof = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(proof)
    tools = args.tools.resolve(strict=True)
    docker = shutil.which("docker")
    openssl = shutil.which("openssl")
    require(docker is not None and openssl is not None, "Docker and OpenSSL are required")
    image = proof.run([docker, "image", "inspect", proof.IMAGE, "--format", "{{.Id}} {{.Os}}/{{.Architecture}}"], "image-pin")
    identity = f"{proof.IMAGE_ID} linux/amd64".encode()
    require(image.returncode == 0 and image.stdout.strip() == identity, "fixture image identity mismatch")

    class Target(proof.Container):
        def command(self, label, *arguments, **kwargs):
            if label == "create":
                arguments += ("--setParameter", "enableTestCommands=1")
            return super().command(label, *arguments, **kwargs)

    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="dbclutch-mongodb-app-", dir="/private/tmp") as directory, ExitStack() as stack:
        scratch = Path(directory)
        certs, mount = proof.certificates(scratch, openssl)
        root, operation, other = (proof.password() for _ in range(3))
        source_id = str(uuid.uuid4())
        source = stack.enter_context(proof.Container(docker, mount))
        target = stack.enter_context(Target(docker, mount, leaf="alternate"))
        proof.seed(source, root, operation, other, other, other, source_id)
        proof.seed(target, root, other, operation, other, other, source_id, alt=True)
        preamble = "const operationPassword=" + json.dumps(operation) + ";\n"
        admin(source, root, preamble + GRANTS + SOURCE)
        admin(target, root, preamble + "const targetNames=" + json.dumps(TARGETS) + ";\n" + GRANTS + TARGET)
        expected = describe(source, root, "source_db")
        config = {
            "SourcePort": source.port, "TargetPort": target.port, "Password": operation,
            "CA": (certs / "ca.pem").read_text(), "SourceID": source_id, "ToolsRoot": str(tools),
            "SyncDir": str(scratch),
        }
        private = scratch / "fixture.json"
        proof.private_write(private, json.dumps(config).encode())
        if args.desktop:
            run_desktop(args.desktop.resolve(strict=True), config, private, source, target, root, scratch)
            print("PASS native Wails forms, cold restart, restore confirmation and credential cleanup", flush=True)
        else:
            run_service(config, private, source, target, root)
        check_contents(target, root, expected)
        print("PASS offline whole-database restore, remap, BSON and catalog parity, untouched targets and native partial-write outcome", flush=True)
    print("PASS disposable MongoDB servers and private files removed", flush=True)


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
        # Only exact RuntimeError instances from fixed fixture checkpoints may be echoed.
        label = str(error) if type(error) is RuntimeError else "fixture setup or cleanup could not complete"
        print("FAIL " + label, flush=True)
        raise SystemExit(1) from None
