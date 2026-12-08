import argparse
import hashlib
import os
import platform
import re
import shutil
import stat
import subprocess
import tarfile
import tempfile
import time
import zipfile
from pathlib import Path, PurePosixPath

MYSQL_VERSION = "8.4.13.1"
# Oracle's package update is separate from the client-facing three-part version.
MYSQL_CLIENT_VERSIONS = (MYSQL_VERSION.rsplit(".", 1)[0], MYSQL_VERSION)
MARIADB_VERSION = "11.4.14"
OPENSSL_VERSION = "3.5.10"
MYSQL_CDN = "https://cdn.mysql.com/Downloads/MySQL-8.4"
MYSQL_FINGERPRINT = "BCA43417C3B485DD128EC6D4B7B3B788A8D3785C"
MYSQL_SOURCE_SHA = "e4b78afe83375e672f674662725049e17db17db2fb18060c64933e54e1ec6502"
MYSQL_WINDOWS_MD5 = "d05e97a33b1bb0f49d88f09447bc3f9c"
MARIADB_SOURCE_SHA = "5295025835da449871518606f50c1134047df978e43939e4553737dd078e1261"
OPENSSL_SOURCE_SHA = "809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03"
SHA256 = re.compile(r"[0-9a-f]{64}")
MIB = 1024 ** 2
GIB = 1024 ** 3
PARALLEL_BUILDS = 3
PLATFORMS = {
    "mac-arm64": ("Darwin", "ARM64", "arm64"),
    "mac-x64": ("Darwin", "X64", "x86_64"),
    "windows-x64": ("Windows", "X64", "amd64"),
}
PACKAGE_CELLS = {
    ("mac-x64", "mysql"),
    ("windows-x64", "mysql"),
    ("mac-arm64", "mariadb"),
    ("mac-x64", "mariadb"),
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def tool(name):
    executable = shutil.which(name)
    require(executable and Path(executable).is_absolute(), f"Missing runner tool: {name}")
    return executable


def run(*argv, capture=False, timeout=60, **kwargs):
    if not capture:
        print(f"Run {list(map(str, argv))}", flush=True)
    return subprocess.run(
        argv, check=True, text=True, encoding="utf-8", errors="replace",
        stdout=subprocess.PIPE if capture else None, timeout=timeout, **kwargs,
    ).stdout


def check_revision(approved, event, head, object_format):
    require(
        all(SHA256.fullmatch(value) for value in (approved, event, head))
        and approved == event == head and object_format == "sha256",
        "Expected a native SHA-256 Git checkout at the approved event commit",
    )


def windows_system():
    import winreg
    from ctypes import POINTER, WinDLL, byref, c_ushort, c_void_p

    kernel = WinDLL("kernel32", use_last_error=True)
    kernel.GetCurrentProcess.restype = c_void_p
    kernel.IsWow64Process2.argtypes = [c_void_p, POINTER(c_ushort), POINTER(c_ushort)]
    process = c_ushort()
    machine = c_ushort()
    require(kernel.IsWow64Process2(kernel.GetCurrentProcess(), byref(process), byref(machine)),
            "Could not determine the Windows native machine")
    require(process.value == 0 and machine.value == 0x8664, "Expected native Windows x64")
    with winreg.OpenKey(
        winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
    ) as key:
        installation = winreg.QueryValueEx(key, "InstallationType")[0]
        build = winreg.QueryValueEx(key, "CurrentBuildNumber")[0]
        product = winreg.QueryValueEx(key, "ProductName")[0]
    require(installation.startswith("Server") and build == "26100",
            "Expected Windows Server 2025 build 26100")
    return f"{product} build {build}"


def check_checkout(expected):
    expected_os, expected_arch, expected_machine = PLATFORMS[expected]
    host = platform.system()
    machine = platform.machine().lower()
    require((host, os.environ.get("RUNNER_ARCH"), machine)
            == (expected_os, expected_arch, expected_machine),
            f"Expected {expected}, got {host} {machine} / {os.environ.get('RUNNER_ARCH')}")
    if host == "Darwin":
        version = run("/usr/bin/sw_vers", "-productVersion", capture=True).strip()
        require(version.split(".")[0] == "15", "Expected macOS major version 15")
        translated = run("/usr/sbin/sysctl", "-in", "sysctl.proc_translated", capture=True).strip()
        require(translated in ("", "0"), "Expected native execution outside Rosetta")
    else:
        version = windows_system()

    git = tool("git")
    object_format = run(git, "rev-parse", "--show-object-format", capture=True).strip()
    head = run(git, "rev-parse", "--verify", "HEAD", capture=True).strip()
    checkout_root = Path(run(git, "rev-parse", "--show-toplevel", capture=True).strip())
    require(checkout_root.samefile(Path.cwd()), "Git root must be the runner workspace")
    check_revision(os.environ["APPROVED_SHA"], os.environ["GITHUB_SHA"], head, object_format)
    run(git, "--version")
    print(f"Checkout verified: {expected} {version}; Git {object_format} {head}", flush=True)


def download(url, destination, cap):
    run(
        tool("curl"), "--disable", "--fail", "--silent", "--show-error", "--location",
        "--proto", "=https", "--proto-redir", "=https", "--max-redirs", "5",
        "--connect-timeout", "15", "--max-time", "240", "--max-filesize", str(cap),
        "--retry", "2", "--retry-max-time", "300", "--output", destination, url, timeout=550,
    )
    require(0 < destination.stat().st_size <= cap, f"Invalid download size for {destination.name}")


def digest(path, algorithm="sha256"):
    with path.open("rb") as contents:
        return hashlib.file_digest(contents, algorithm).hexdigest()


def check_digest(path, expected, algorithm="sha256"):
    actual = digest(path, algorithm)
    require(actual == expected, f"{algorithm} mismatch for {path.name}")
    print(f"{algorithm} {path.name} {actual}", flush=True)


def check_signature_status(status, expected_primary=MYSQL_FINGERPRINT):
    statuses = [line.split() for line in status.splitlines() if line.startswith("[GNUPG:] ")]
    unacceptable = {
        "BADSIG", "ERRSIG", "EXPSIG", "EXPKEYSIG", "REVKEYSIG", "NO_PUBKEY",
        "KEYEXPIRED", "SIGEXPIRED", "KEYREVOKED", "NODATA", "ERROR", "FAILURE",
    }
    require(not any(len(fields) > 1 and fields[1] in unacceptable for fields in statuses),
            "Detached signature has an unacceptable GnuPG status")
    records = [fields for fields in statuses if fields[1:2] == ["VALIDSIG"]]
    require(len(records) == 1 and len(records[0]) == 12
            and records[0][-1] == expected_primary,
            "Detached signature must chain to the pinned Oracle primary fingerprint")
    return records[0][2]


def verify_mysql_signature(gpg, archive, home, expected_primary):
    # Relative paths are resolved from the private cwd by native and MSYS GnuPG.
    common = (gpg, "--no-options", "--homedir", ".", "--batch", "--no-tty", "--no-autostart",
              "--lock-never", "--trust-model", "always")
    keyring = home / "mysql.gpg"
    binary_key = subprocess.run(
        (*common, "--output", "-", "--dearmor"), input=(home / "mysql.asc").read_bytes(),
        stdout=subprocess.PIPE, check=True, timeout=60, cwd=home,
    ).stdout
    require(bool(binary_key), "Missing dearmored Oracle public key")
    with keyring.open("xb") as output:
        output.write(binary_key)
    listing = run(*common, "--no-keyring", "--with-colons", "--show-keys", "./mysql.gpg",
                  capture=True, cwd=home)
    rows = [line.split(":") for line in listing.splitlines()]
    primary = [rows[index + 1][9:10] for index, row in enumerate(rows[:-1])
               if row[0] == "pub" and rows[index + 1][0] == "fpr"]
    require(sum(row[0] in ("pub", "sec") for row in rows) == 1 and primary == [[expected_primary]],
            "Keyring must contain exactly the pinned Oracle public primary fingerprint")

    # The fingerprint is the trust anchor. Full GnuPG still checks key and signature validity.
    status = run(*common, "--no-default-keyring", "--keyring", "./mysql.gpg",
                 "--no-auto-key-retrieve", "--no-auto-key-import",
                 "--status-fd", "1", "--verify", "./package.asc", f"../{archive.name}",
                 capture=True, cwd=home)
    return check_signature_status(status, expected_primary)


def mysql_signature(archive, scratch, *, read_only_keyring=False):
    gpg = tool("gpg")
    home = scratch / "gpg"
    home.mkdir(mode=0o700)
    key = home / "mysql.asc"
    signature = home / "package.asc"
    download("https://repo.mysql.com/RPM-GPG-KEY-mysql-2025", key, 64 * 1024)
    download(f"{MYSQL_CDN}/{archive.name}.asc", signature, 64 * 1024)
    if read_only_keyring:
        signer = verify_mysql_signature(gpg, archive, home, MYSQL_FINGERPRINT)
    else:
        common = (gpg, "--no-options", "--homedir", home, "--batch", "--no-tty",
                  "--no-auto-key-retrieve", "--status-fd", "1")
        run(*common, "--import", key, capture=True)
        status = run(*common, "--verify", signature, archive, capture=True)
        signer = check_signature_status(status)
    print(f"Oracle detached signature verified: signer {signer}; primary {MYSQL_FINGERPRINT}")


def unpack_source(archive, root, source_name, size_cap):
    destination = root / source_name
    with tarfile.open(archive, mode="r:gz") as package:
        members = package.getmembers()
        require(sum(member.size for member in members) <= size_cap, "Source archive exceeds its limit")
        for member in members:
            parts = PurePosixPath(member.name).parts
            require(parts and parts[0] == source_name and ".." not in parts,
                    "Unexpected source archive path")
        package.extractall(root, members=members, filter="data")
    require(destination.is_dir() and not destination.is_symlink(), "Missing source archive root")
    return destination


def version_in_output(output, versions):
    return any(re.search(rf"(?<![\w.]){re.escape(version)}(?![\w.])", output)
               for version in versions)


def verify_version(executable, versions, env):
    output = run(executable, "--no-defaults", "--version", cwd=executable.parent,
                 capture=True, env=env).strip()
    print(output)
    require(version_in_output(output, versions), f"Unexpected version for {executable.name}")
    print(f"sha256 {executable.name} {digest(executable)}")


def windows_file_version(executable):
    from ctypes import (
        POINTER, WinDLL, byref, c_uint, c_uint32, c_void_p, c_wchar_p, cast, create_string_buffer,
    )

    api = WinDLL("version.dll", winmode=0x800)
    api.GetFileVersionInfoSizeW.argtypes = [c_wchar_p, c_void_p]
    api.GetFileVersionInfoSizeW.restype = c_uint32
    api.GetFileVersionInfoW.argtypes = [c_wchar_p, c_uint32, c_uint32, c_void_p]
    api.VerQueryValueW.argtypes = [c_void_p, c_wchar_p, POINTER(c_void_p), POINTER(c_uint)]
    size = api.GetFileVersionInfoSizeW(str(executable), None)
    require(52 <= size <= MIB, f"Missing or oversized PE version resource in {executable.name}")
    resource = create_string_buffer(size)
    require(api.GetFileVersionInfoW(str(executable), 0, size, resource),
            f"Cannot read PE version resource in {executable.name}")
    address, length = c_void_p(), c_uint()
    require(api.VerQueryValueW(resource, "\\", byref(address), byref(length)) and length.value >= 52,
            f"Missing fixed PE version resource in {executable.name}")
    fields = cast(address, POINTER(c_uint32))
    require(fields[0] == 0xFEEF04BD, f"Invalid fixed PE version resource in {executable.name}")
    return ".".join(str(part) for part in
                    (fields[2] >> 16, fields[2] & 0xFFFF, fields[3] >> 16, fields[3] & 0xFFFF))


def probe_windows(scratch):
    archive = scratch / f"mysql-{MYSQL_VERSION}-winx64.zip"
    download(f"{MYSQL_CDN}/{archive.name}", archive, 350 * MIB)
    mysql_signature(archive, scratch, read_only_keyring=True)
    check_digest(archive, MYSQL_WINDOWS_MD5, "md5")
    print(f"sha256 {archive.name} {digest(archive)}")
    inspector = tool("llvm-readobj")
    print(run(inspector, "--version", capture=True).splitlines()[0])
    destination = scratch / "relocated mysql clients"
    destination.mkdir()
    system32 = Path(os.environ["SystemRoot"]) / "System32"
    system_path = str(system32)
    env = {
        "SystemRoot": os.environ["SystemRoot"], "WINDIR": os.environ["SystemRoot"],
        "PATH": system_path, "HOME": str(scratch), "USERPROFILE": str(scratch),
        "APPDATA": str(scratch), "LOCALAPPDATA": str(scratch),
        "TEMP": str(scratch), "TMP": str(scratch),
    }
    tools = ("mysql.exe", "mysqldump.exe")
    root = f"{archive.stem}/bin"
    with zipfile.ZipFile(archive) as package:
        members = {}
        for info in package.infolist():
            member = PurePosixPath(info.filename)
            name = member.name.lower()
            if str(member.parent) == root and (name in tools or name.endswith(".dll")):
                require(name not in members, f"Duplicate ZIP member: {name}")
                members[name] = info
        pending = list(tools)
        staged = set()
        while pending:
            name = pending.pop()
            if name in staged:
                continue
            require(name in members, f"Missing Oracle client package member: {name}")
            member = members[name]
            require(0 < member.file_size <= 64 * MIB
                    and stat.S_IFMT(member.external_attr >> 16) in (0, stat.S_IFREG),
                    f"Unexpected type or size for {name}")
            binary = destination / name
            with package.open(member) as source, binary.open("xb") as output:
                shutil.copyfileobj(source, output)
            staged.add(name)

            inspection = run(inspector, "--file-headers", "--coff-imports", binary, capture=True)
            require("Machine: IMAGE_FILE_MACHINE_AMD64" in inspection, f"Expected x64 PE: {name}")
            imports = re.findall(r"^\s*Name: (\S+\.dll)\s*$", inspection, re.M | re.I)
            require(imports, f"No recognized PE imports for {name}")
            for item in sorted(set(dll.lower() for dll in imports)):
                require(re.fullmatch(r"[a-z0-9_.-]+\.dll", item), f"Unexpected import in {name}")
                if item in members:
                    pending.append(item)
                    origin = "Oracle ZIP"
                elif item.startswith(("api-ms-win-", "ext-ms-win-")):
                    origin = "Windows API set"
                else:
                    require((system32 / item).is_file(), f"Unresolved DLL import: {name} -> {item}")
                    origin = "Windows System32"
                print(f"{name} imports {item} ({origin})")
            print(f"sha256 PE {name} {digest(binary)}")
    for name in tools:
        binary = destination / name
        version = windows_file_version(binary)
        require(version == MYSQL_VERSION, f"Unexpected PE file version for {name}: {version}")
        print(f"PE file version {name} {version}")
        verify_version(binary, MYSQL_CLIENT_VERSIONS, env)
    print("Probe passed: Oracle Windows ZIP signature, x64 PE import closure and relocated versions.")


def patch_mariadb_readline(source):
    client = source / "client/mysql.cc"
    contents = client.read_bytes()
    original = b"#if !defined(_WIN32)\n# ifdef __APPLE__\n#  include <editline/readline.h>\n"
    patched = (b"#if !defined(_WIN32)\n# if defined(__APPLE__) && defined(USE_LIBEDIT_INTERFACE)\n"
               b"#  include <editline/readline.h>\n")
    # CMake selects bundled readline, but this branch assumes all Apple builds use libedit.
    require(contents.count(original) == 1, "Unexpected MariaDB client/mysql.cc readline context")
    client.write_bytes(contents.replace(original, patched, 1))
    print(f"MariaDB readline patch matched {source.name}/client/mysql.cc: "
          f"sha256 {hashlib.sha256(contents).hexdigest()} -> {digest(client)}", flush=True)


def mac_source(scratch, vendor):
    if vendor == "mysql":
        name = f"mysql-{MYSQL_VERSION}"
        archive = scratch / f"{name}.tar.gz"
        download(f"{MYSQL_CDN}/{archive.name}", archive, 550 * MIB)
        check_digest(archive, MYSQL_SOURCE_SHA)
        mysql_signature(archive, scratch)
    else:
        name = f"mariadb-{MARIADB_VERSION}"
        archive = scratch / f"{name}.tar.gz"
        download(f"https://archive.mariadb.org/{name}/source/{archive.name}", archive, 250 * MIB)
        check_digest(archive, MARIADB_SOURCE_SHA)
    source = unpack_source(archive, scratch, name, 4 * GIB)
    if vendor == "mariadb":
        patch_mariadb_readline(source)
    return source


def build_openssl(scratch, architecture, env):
    name = f"openssl-{OPENSSL_VERSION}"
    archive = scratch / f"{name}.tar.gz"
    download(f"https://github.com/openssl/openssl/releases/download/{name}/{archive.name}",
             archive, 60 * MIB)
    check_digest(archive, OPENSSL_SOURCE_SHA)
    source = unpack_source(archive, scratch, name, 400 * MIB)
    install = scratch / "openssl"
    target = "darwin64-arm64-cc" if architecture == "arm64" else "darwin64-x86_64-cc"
    run("/usr/bin/perl", source / "Configure", target, f"--prefix={install}",
        "--libdir=lib", "no-shared", "no-tests", cwd=source, env=env, timeout=180)
    run("/usr/bin/make", f"-j{PARALLEL_BUILDS}", cwd=source, env=env, timeout=900)
    run("/usr/bin/make", "install_sw", cwd=source, env=env, timeout=180)
    openssl_version = run(install / "bin/openssl", "version", capture=True, env=env).strip()
    require(openssl_version.startswith(f"OpenSSL {OPENSSL_VERSION} "), "Unexpected OpenSSL version")
    print(openssl_version, flush=True)
    return install


def mariadb_dependencies(scratch, cmake, common, env):
    pcre_name = "pcre2-10.49"
    pcre = scratch / f"{pcre_name}.tar.gz"
    download(f"https://github.com/PCRE2Project/pcre2/releases/download/{pcre_name}/{pcre.name}",
             pcre, 5 * MIB)
    check_digest(pcre, "929f0b20e62879252a15886b06c89f1edef61a363cbd5826fb041080a5e557ae")
    source = unpack_source(pcre, scratch, pcre_name, 30 * MIB)
    build = scratch / "pcre-build"
    install = scratch / "pcre"
    run(cmake, "-S", source, "-B", build, *common, f"-DCMAKE_INSTALL_PREFIX={install}",
        "-DCMAKE_INSTALL_LIBDIR=lib", "-DBUILD_SHARED_LIBS=OFF",
        "-DPCRE2_BUILD_TESTS=OFF", "-DPCRE2_BUILD_PCRE2GREP=OFF", env=env, timeout=180)
    run(cmake, "--build", build, "--parallel", str(PARALLEL_BUILDS), env=env, timeout=420)
    run(cmake, "--install", build, env=env, timeout=120)
    env["PKG_CONFIG_LIBDIR"] = str(install / "lib/pkgconfig")
    pkg_config = tool("pkg-config")
    require(run(pkg_config, "--modversion", "libpcre2-8", capture=True, env=env).strip() == "10.49",
            "Expected pinned PCRE2")
    fmt = scratch / "fmt-12.2.0.zip"
    download(f"https://github.com/fmtlib/fmt/releases/download/12.2.0/{fmt.name}", fmt, 3 * MIB)
    check_digest(fmt, "a2f4a8d51178f954e4c339007f77edd76ba0cb2e36f87a48e5a5403d9be5878f")
    with zipfile.ZipFile(fmt) as package:
        require(sum(member.file_size for member in package.infolist()) <= 10 * MIB,
                "Unexpected fmt archive size")
        package.extractall(scratch)
    headers = list(scratch.glob("fmt-*/include/fmt/args.h"))
    require(len(headers) == 1, "Missing or ambiguous pinned fmt headers")
    return (
        "-DWITH_PCRE=system", f"-DCMAKE_LIBRARY_PATH={install / 'lib'}",
        f"-DPKG_CONFIG_EXECUTABLE={pkg_config}",
        "-DWITH_LIBFMT=system", f"-DLIBFMT_INCLUDE_DIR={headers[0].parents[1]}",
    )


def probe_macos(scratch, expected, vendor):
    architecture = PLATFORMS[expected][2]
    source = mac_source(scratch, vendor)
    cmake, ninja = tool("cmake"), tool("ninja")
    developer = Path("/Applications/Xcode_16.4.app/Contents/Developer")
    require(developer.is_dir(), "Expected Xcode 16.4 on the runner")
    home = scratch / "home"
    home.mkdir()
    env = {
        "HOME": str(home), "TMPDIR": str(scratch), "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
        "DEVELOPER_DIR": str(developer), "MACOSX_DEPLOYMENT_TARGET": "15.0", "LC_ALL": "C",
    }
    run("/usr/bin/xcodebuild", "-version", env=env)
    run("/usr/bin/xcrun", "--sdk", "macosx", "--show-sdk-version", env=env)
    sdk = run("/usr/bin/xcrun", "--sdk", "macosx", "--show-sdk-path", capture=True, env=env).strip()
    for executable in (cmake, ninja, "/usr/bin/clang"):
        run(executable, "--version", env=env)
    env["SDKROOT"] = sdk
    ssl = build_openssl(scratch, architecture, env)
    common = (
        "-G", "Ninja", f"-DCMAKE_MAKE_PROGRAM={ninja}",
        "-DCMAKE_BUILD_TYPE=Release", f"-DCMAKE_OSX_ARCHITECTURES={architecture}",
        f"-DCMAKE_OSX_SYSROOT={sdk}", "-DCMAKE_OSX_DEPLOYMENT_TARGET=15.0",
        "-DCMAKE_C_COMPILER=/usr/bin/clang", "-DCMAKE_CXX_COMPILER=/usr/bin/clang++",
        "-DCMAKE_IGNORE_PREFIX_PATH=/usr/local;/opt/homebrew",
        "-DCMAKE_FIND_USE_PACKAGE_REGISTRY=OFF", "-DCMAKE_FIND_USE_SYSTEM_PACKAGE_REGISTRY=OFF",
        "-DFETCHCONTENT_FULLY_DISCONNECTED=ON", "-DCMAKE_POLICY_VERSION_MINIMUM=3.5",
    )
    if vendor == "mysql":
        options = (
            "-DWITH_ROUTER=OFF", "-DWITHOUT_NDBCLUSTER_STORAGE_ENGINE=ON",
            "-DWITH_AUTHENTICATION_LDAP=OFF", "-DWITH_AUTHENTICATION_KERBEROS=OFF",
            "-DWITH_AUTHENTICATION_WEBAUTHN=OFF", "-DWITH_AUTHENTICATION_CLIENT_PLUGINS=OFF",
            "-DWITH_FIDO=none", "-DWITH_EDITLINE=bundled",
            "-DWITH_LZ4=bundled", "-DWITH_ZSTD=bundled",
        )
        targets = ("mysql", "mysqldump")
        version = MYSQL_VERSION
        banner_versions = MYSQL_CLIENT_VERSIONS
        output_directory = "runtime_output_directory"
    else:
        options = (
            "-DWITH_READLINE=ON", "-DWITHOUT_ABI_CHECK=ON", "-DWITH_WSREP=OFF",
            "-DCONC_WITH_SSL=OPENSSL", "-DPLUGIN_ROCKSDB=NO",
            *mariadb_dependencies(scratch, cmake, common, env),
        )
        targets = ("mariadb", "mariadb-dump")
        version = MARIADB_VERSION
        banner_versions = (MARIADB_VERSION,)
        output_directory = "client"

    build = scratch / "client-build"
    openssl_paths = {
        "OPENSSL_INCLUDE_DIR": ssl / "include",
        "OPENSSL_SSL_LIBRARY": ssl / "lib/libssl.a",
        "OPENSSL_CRYPTO_LIBRARY": ssl / "lib/libcrypto.a",
    }
    run(
        cmake, "-S", source, "-B", build, *common,
        "-DWITHOUT_SERVER=ON", "-DWITH_UNIT_TESTS=OFF", "-DWITH_ZLIB=bundled",
        "-DWITH_SSL=system", "-DOPENSSL_USE_STATIC_LIBS=TRUE", f"-DOPENSSL_ROOT_DIR={ssl}",
        *(f"-D{key}={path}" for key, path in openssl_paths.items()), *options,
        env=env, timeout=540,
    )
    cache = (build / "CMakeCache.txt").read_text(encoding="utf-8")
    require(re.search(r"^WITHOUT_SERVER:BOOL=ON$", cache, re.M),
            "CMake did not confirm client-only mode")
    for key, path in openssl_paths.items():
        require(path.exists() and re.search(rf"^{key}:[^=]+={re.escape(str(path))}$", cache, re.M),
                f"CMake did not retain pinned {key}")
    if vendor == "mysql":
        version_header = (build / "include/mysql_version.h").read_text(encoding="utf-8")
        require(f'#define MYSQL_SERVER_VERSION_WITH_UPDATE "{MYSQL_VERSION}"'
                in version_header.splitlines(), "Generated MySQL header has an unexpected full version")
    print(f"Configured client-only targets for {vendor} {version} on {architecture}", flush=True)
    run(cmake, "--build", build, "--parallel", str(PARALLEL_BUILDS), "--target", *targets,
        env=env, timeout=1650)

    relocated = scratch / f"relocated {vendor} clients"
    relocated.mkdir()
    for name in targets:
        original = build / output_directory / name
        require(original.is_file(), f"Missing built target: {name}")
        binary = relocated / name
        shutil.move(original, binary)
        require(run("/usr/bin/lipo", "-archs", binary, capture=True, env=env).strip() == architecture,
                f"Wrong Mach-O architecture for {name}")
        run("/usr/bin/vtool", "-show-build", binary, env=env)
        dependencies = run("/usr/bin/otool", "-L", binary, capture=True, env=env)
        print(dependencies, end="")
        libraries = dependencies.splitlines()[1:]
        require(libraries and all(line.lstrip().startswith(("/usr/lib/", "/System/Library/"))
                                  for line in libraries),
                f"Non-system linked dependency in the relocated {name}")
        verify_version(binary, banner_versions, env)
    print(f"Probe passed: {vendor} client build, native Mach-O links and relocated versions.")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=("checkout", "package"))
    parser.add_argument("platform", choices=PLATFORMS)
    parser.add_argument("vendor", nargs="?", choices=("mysql", "mariadb"))
    args = parser.parse_args()
    check_checkout(args.platform)
    if args.mode == "checkout":
        require(args.vendor is None, "Checkout-only mode has no package")
        return
    require((args.platform, args.vendor) in PACKAGE_CELLS, "Unsupported priority package cell")
    runner_temp = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    require(runner_temp.is_dir(), "Missing runner scratch directory")
    start = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="native-feasibility-", dir=runner_temp) as directory:
        scratch = Path(directory)
        space = shutil.disk_usage(scratch)
        print(f"Probe scratch free bytes: {space.free}", flush=True)
        require(space.free >= (2 if args.platform == "windows-x64" else 8) * GIB,
                "Insufficient free space for the package probe")
        try:
            if args.platform == "windows-x64":
                probe_windows(scratch)
            else:
                probe_macos(scratch, args.platform, args.vendor)
        finally:
            print(f"Probe elapsed seconds: {time.monotonic() - start:.1f}; "
                  f"remaining free bytes: {shutil.disk_usage(scratch).free}", flush=True)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, OSError, subprocess.SubprocessError,
            tarfile.TarError, zipfile.BadZipFile) as error:
        raise SystemExit(f"Native feasibility failed: {error}")
