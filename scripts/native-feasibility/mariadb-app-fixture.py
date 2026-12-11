"""Run the Intel app fixture with two disposable TLS instances.

Use the verified MariaDB tool proof in the sibling AIDLC workspace. Run the
managed Go checks with --service TOOLS, or --desktop EXECUTABLE to drive a
production app. The desktop fixture accepts `restart`, `source-offline`,
`verify`, and `quit` over stdin. Its config and fixture credentials are private.
"""

import argparse
from contextlib import ExitStack, contextmanager
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import select
import sqlite3
import subprocess
import sys
import tempfile
import time
import uuid
import zipfile
import zlib


REPO = Path(__file__).resolve().parents[2]
PROOF = REPO.parent / 'AIDLC/verification/03-5-mariadb-probes-final/fixture_mariadb.py'
TOOL_CACHE = Path('/private/tmp/dbclutch-profile-tools')


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@contextmanager
def start_instance(proof, network, scratch, name):
    container = proof.decode_response(proof.docker(
        'run', '--detach', '--rm', '--pull=never', '--name', name,
        '--label', 'dbclutch.probe=03.5-mariadb-app', '--network', network,
        '--publish', '127.0.0.1::3306',
        '--mount', f'type=bind,source={scratch},target=/fixture,readonly',
        '--env', 'MARIADB_ROOT_PASSWORD_FILE=/fixture/root-password',
        '--env', 'MARIADB_SKIP_TEST_DB=1', '--entrypoint', '/bin/sh',
        proof.IMAGE, '-ceu', proof.ENTRY, timeout=35).stdout).strip()
    assert re.fullmatch(r'[0-9a-f]{64}', container)
    try:
        proof.wait_ready(container)
        address = proof.decode_response(proof.docker('port', container, '3306/tcp').stdout).strip()
        match = re.fullmatch(r'127\.0\.0\.1:(\d+)', address)
        assert match
        yield container, int(match[1])
    finally:
        proof.docker('rm', '--force', container, check=False, timeout=22)


def seed_target(proof, container, password, marker):
    statements = ["SET SESSION sql_mode='NO_BACKSLASH_ESCAPES';", """
CREATE DATABASE dbclutch_identity;
CREATE TABLE dbclutch_identity.instance (
    row_id INT PRIMARY KEY CHECK (row_id=1),
    instance_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL) ENGINE=InnoDB;
""", f"INSERT INTO dbclutch_identity.instance VALUES (1,'{marker}');"]
    for actor, database in (('dbc_same', 'dbc_source'), ('dbc_other', 'dbc_other'),
                            ('dbc_dirty', 'dbc_dirty'), ('dbc_partial', 'dbc_partial'),
                            ('dbc_spare', 'dbc_spare')):
        account = f"'{actor}'@'%'"
        schema_grant = database.replace('_', r'\_')
        secret = password.replace("'", "''")
        statements.extend((
            f"CREATE DATABASE `{database}` DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;",
            f"CREATE USER {account} IDENTIFIED BY '{secret}' REQUIRE SSL;",
            "GRANT SELECT, CREATE, INSERT, REFERENCES, TRIGGER, EVENT, SHOW VIEW, SHOW CREATE ROUTINE"
            f" ON `{schema_grant}`.* TO {account};",
            f"GRANT SELECT (instance_id) ON dbclutch_identity.instance TO {account};",
            f"GRANT SELECT (Host, Db, User) ON mysql.db TO {account};",
            f"GRANT SELECT (User) ON mysql.global_priv TO {account};",
            f"GRANT SELECT (User) ON mysql.procs_priv TO {account};",
            f"GRANT SELECT (User) ON mysql.proxies_priv TO {account};",
        ))
    statements.extend((
        'CREATE TABLE dbc_dirty.keep_me (id INT PRIMARY KEY) ENGINE=InnoDB;',
        'INSERT INTO dbc_dirty.keep_me VALUES (9001);',
    ))
    proof.admin(container, '\n'.join(statements))


def assert_restored(proof, target, expected, *databases):
    for database in databases:
        if proof.admin(target, proof.DESCRIBE, database) != expected:
            raise RuntimeError('restored rows, FK, index, or AUTO_INCREMENT differ')
    if proof.admin(target, 'SELECT id FROM keep_me', 'dbc_dirty') != '9001':
        raise RuntimeError('dirty destination was changed')
    if proof.admin(target, 'SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE()', 'dbc_spare') != '0':
        raise RuntimeError('untouched destination was changed')


def run_service(proof, config_path, target, expected, retire_source, config):
    environment = {**os.environ, 'GOTOOLCHAIN': 'local', 'GOPROXY': 'off',
                   'DBCLUTCH_MARIADB_FIXTURE': str(config_path)}
    if (TOOL_CACHE / 'gomod').is_dir():
        environment['GOMODCACHE'] = str(TOOL_CACHE / 'gomod')
        environment['GOCACHE'] = str(TOOL_CACHE / 'gocache')
    command = ['go', 'test', '-count=1', '-v', '-run', '^TestNativeMariaDBManagedFixture$', './internal/backups']
    with subprocess.Popen(command, cwd=REPO, env=environment) as process:
        try:
            sync = Path(config['SyncDir'])
            deadline = time.monotonic() + 110
            while process.poll() is None and not (sync / 'checked-duplicate').is_file():
                if time.monotonic() >= deadline:
                    raise RuntimeError('managed fixture did not reach the duplicate identity check')
                time.sleep(0.1)
            if process.poll() is None:
                proof.admin(target, f"UPDATE dbclutch_identity.instance SET instance_id='{uuid.uuid4()}' WHERE row_id=1;")
                retire_source()
                proof.write_private(sync / 'source-offline', '')
            if process.wait(timeout=75):
                raise RuntimeError('managed fixture Go test failed')
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=10)
    assert_restored(proof, target, expected, 'dbc_source', 'dbc_other')
    if proof.admin(target, 'SELECT id FROM fixture_partial', 'dbc_partial') != '77':
        raise RuntimeError('controlled restore did not leave its committed prefix')
    print('Matched both restored schemas, untouched dirty and spare targets, and the committed partial row.', flush=True)


def verify_desktop(root, config, expected_count):
    catalog = root / 'profiles.sqlite3'
    with sqlite3.connect(catalog.as_uri() + '?mode=ro', uri=True) as db:
        assert 'role' not in [row[1] for row in db.execute('PRAGMA table_info(profiles)')]
        assert db.execute("SELECT count(*) FROM archives WHERE state='ready'").fetchone() == (1,)
        archive = db.execute("SELECT server_fingerprint FROM archives WHERE state='ready'").fetchone()
        assert archive == (hashlib.sha256(('dbclutch/mariadb/instance/v1:' + config['SourceID']).encode()).hexdigest(),)
        assert db.execute("SELECT count(*) FROM profiles WHERE engine='mariadb' AND vendor='mariadb'").fetchone()[0] >= expected_count
    for path in root.glob('profiles.sqlite3*'):
        assert config['Password'].encode() not in path.read_bytes()
        assert config['SourceID'].encode() not in path.read_bytes()
    archives = list((root / 'archives').glob('*/*.dbclutch'))
    assert len(archives) == 1
    with zipfile.ZipFile(archives[0]) as archive:
        manifest = json.loads(archive.read('manifest.json'))
        assert manifest['sourceProfileId'] == archives[0].parent.name
        assert manifest['source']['serverVersion'].startswith('11.4.')
        assert manifest['source']['vendor'] == 'mariadb'
        assert manifest['producer']['dumpVersion'] == '11.4.14'
        zipped = archive.read('payload.gz')
        assert hashlib.sha256(zipped).hexdigest() == manifest['payload']['sha256']
        payload = zlib.decompress(zipped, wbits=31)
        assert config['Password'].encode() not in payload and config['SourceID'].encode() not in payload
    assert not any((root / '.postgres-credentials').iterdir())


def run_desktop(proof, executable, config_path, config, target, expected, retire_source, scratch):
    home = scratch / 'desktop-home'
    empty = scratch / 'empty-desktop-path'
    for directory in (home, empty):
        directory.mkdir(mode=0o700)
    environment = {**os.environ, 'HOME': str(home), 'PATH': str(empty)}
    catalog = home / 'Library/Application Support/dbclutch'

    def launch():
        return subprocess.Popen((executable,), env=environment, stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def stop(process):
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)

    process = launch()
    offline = False
    try:
        print(f'Desktop fixture ready. Private configuration {config_path}', flush=True)
        print(f'Fixture source port {config["SourcePort"]}, destination port {config["TargetPort"]}.', flush=True)
        deadline = time.monotonic() + 1200
        while time.monotonic() < deadline:
            if process.poll() is not None:
                raise RuntimeError('fixture app exited')
            if not select.select([sys.stdin], [], [], 1)[0]:
                continue
            action = sys.stdin.readline().strip()
            if action == 'restart':
                stop(process)
                process = launch()
                print('Restarted the production fixture app against its existing catalog.', flush=True)
            elif action == 'source-offline' and not offline:
                retire_source()
                offline = True
                print('Removed the disposable source before restore.', flush=True)
            elif action == 'verify' and offline:
                assert_restored(proof, target, expected, 'dbc_source', 'dbc_other')
                verify_desktop(catalog, config, 4)
                print('Verified the two desktop restores after source shutdown, archive metadata, and private staging cleanup.', flush=True)
                return
            elif action in ('', 'quit'):
                return
        raise RuntimeError('desktop fixture timed out')
    finally:
        stop(process)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--service', type=Path, metavar='TOOLS')
    mode.add_argument('--desktop', type=Path, metavar='EXECUTABLE')
    args = parser.parse_args()
    proof = load_module('mariadb_tool_proof', PROOF)
    tls_helper = load_module('mariadb_fixture_tls', proof.HELPER)
    with tempfile.TemporaryDirectory(prefix='dbclutch-mariadb-app-', dir='/private/tmp') as temporary:
        scratch = Path(temporary)
        tls_helper.generate_certs(scratch)
        administrator = secrets.token_hex(24)
        password = ' ' + secrets.token_hex(16) + ' # " ' + "'" + ' \\ ; '
        if args.desktop:
            password = secrets.token_hex(24)
        proof.write_private(scratch / 'root-password', administrator + '\n')
        proof.write_private(scratch / 'root.cnf', '[client]\nuser=root\npassword=' + proof.quoted_option(administrator) + '\n')
        label = 'dbclutch-mariadb-app-' + secrets.token_hex(6)
        network = proof.decode_response(proof.docker('network', 'create', '--label',
            'dbclutch.probe=03.5-mariadb-app', label).stdout).strip()
        assert re.fullmatch(r'[0-9a-f]{64}', network)
        try:
            with ExitStack() as source_lifecycle, start_instance(proof, network, scratch, label + '-target') as (target, port):
                source, source_port = source_lifecycle.enter_context(start_instance(proof, network, scratch, label + '-source'))
                source_id = str(uuid.uuid4())
                proof.seed(source, password, source_id)
                seed_target(proof, target, password, str(uuid.uuid4()) if args.desktop else source_id)
                expected = proof.admin(source, proof.DESCRIBE, 'dbc_source')
                config = {'SourcePort': source_port, 'TargetPort': port, 'Password': password,
                          'CA': (scratch / 'ca.crt').read_text(), 'SourceID': source_id,
                          'SyncDir': str(scratch), 'ToolsRoot': str(args.service.resolve()) if args.service else ''}
                path = scratch / 'config.json'
                proof.write_private(path, json.dumps(config))
                if args.service:
                    run_service(proof, path, target, expected, source_lifecycle.close, config)
                else:
                    run_desktop(proof, args.desktop.resolve(), path, config, target, expected, source_lifecycle.close, scratch)
        finally:
            proof.docker('network', 'rm', network, timeout=22)


if __name__ == '__main__':
    main()
