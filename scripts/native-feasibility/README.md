# Native packaging feasibility

The workflow accepts a full approved SHA-256 from the canonical repository's `main` branch. It checks native Git on macOS 15 arm64, macOS 15 x64, and Windows Server 2025 x64. Select **Also run the four priority package probes** to run these jobs after all checkout checks pass.

- Intel macOS builds `mysql` and `mysqldump` from Oracle MySQL 8.4.13.1 source. The probe checks the detached signature and the MacPorts-published SHA-256.
- Windows x64 verifies the Oracle 8.4.13.1 ZIP signature using an isolated keyring containing the pinned Oracle primary key. It checks the vendor MD5 and records a SHA-256. The probe stages the two clients and the private PE import closure, resolves host imports against System32 or Windows API sets, then runs both versions from the relocated directory.
- Each macOS architecture builds `mariadb` and `mariadb-dump` from the Foundation's SHA-256-pinned 11.4.14 source. The probe uses its bundled zlib and readline and pins the external OpenSSL, PCRE2, and fmt inputs. The Oracle source probe uses the same OpenSSL pin with its bundled zlib, editline, LZ4, and Zstd.

After verifying the MariaDB source archive, `patch_mariadb_readline` in `probe.py` makes `client/mysql.cc` select its headers according to the configured line-editing library. The probe records the original and patched file hashes. Keep the pinned archive and this patch recipe with any matching-source review. [MariaDB 11.4.14 client source](https://github.com/MariaDB/server/blob/mariadb-11.4.14/client/mysql.cc)

Mac builds select Xcode 16.4 with a macOS 15.0 deployment target. The probes record runner tool versions, source and selected output hashes, linked dependencies, free space, and elapsed time. A configure checkpoint is followed by separate build and relocated binary checks. Package files stay in temporary runner storage.

Oracle's client banner may report the three-part version. The Intel source probe verifies the full update in the generated MySQL version header. The Windows probe checks the executable's four-part PE file version.

Version checks exercise process startup. TLS, authentication and dynamic plugin loads, database connectivity, clean desktop launch, runtime redistribution and licensing need separate verification.

## Local checks

Run the standard-library fixtures with Python 3.12 or later.

```sh
python3 -I -B scripts/native-feasibility/self-test.py
```

## Sources

- [GitHub checkout v7.0.0 commit](https://github.com/actions/checkout/commit/9c091bb21b7c1c1d1991bb908d89e4e9dddfe3e0)
- [Oracle Windows ZIP listing](https://dev.mysql.com/downloads/mysql/8.4.html?os=3), [Oracle signing key fingerprint](https://dev.mysql.com/doc/refman/8.4/en/checking-gpg-signature.html), [Oracle source release tag](https://github.com/mysql/mysql-server/tree/mysql-8.4.13.1), and [MacPorts source archive checksum](https://raw.githubusercontent.com/macports/macports-ports/master/databases/mysql8/Portfile)
- [Oracle client version implementation](https://github.com/mysql/mysql-server/blob/mysql-8.4.13.1/mysys/print_version.cc), [generated version header](https://github.com/mysql/mysql-server/blob/mysql-8.4.13.1/include/mysql_version.h.in), and [Windows version resource template](https://github.com/mysql/mysql-server/blob/mysql-8.4.13.1/cmake/versioninfo.rc.in)
- [MariaDB Foundation release metadata](https://downloads.mariadb.org/rest-api/mariadb/11.4.14/)
- [OpenSSL 3.5.10](https://github.com/openssl/openssl/releases/expanded_assets/openssl-3.5.10), [PCRE2 10.49](https://github.com/PCRE2Project/pcre2/releases/expanded_assets/pcre2-10.49), and [fmt 12.2.0](https://github.com/fmtlib/fmt/releases/expanded_assets/12.2.0)
