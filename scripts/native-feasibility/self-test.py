import hashlib
import io
import runpy
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

PROBE = runpy.run_path(str(Path(__file__).with_name("probe.py")))


class NativeFeasibilityTests(unittest.TestCase):
    def test_revision_checks(self):
        approved = "ab" * 32
        check = PROBE["check_revision"]
        check(approved, approved, approved, "sha256")
        for arguments in (
            (approved, approved, "cd" * 32, "sha256"),
            (approved, "cd" * 32, approved, "sha256"),
            (approved, approved, approved, "sha1"),
            ("a" * 40, "a" * 40, "a" * 40, "sha256"),
            (approved.upper(), approved.upper(), approved.upper(), "sha256"),
            (approved + "\n", approved, approved, "sha256"),
        ):
            with self.subTest(arguments=arguments), self.assertRaises(ValueError):
                check(*arguments)

    def test_signature_status_requires_exact_primary(self):
        fingerprint = PROBE["MYSQL_FINGERPRINT"]
        status = f"[GNUPG:] VALIDSIG {fingerprint} 2026-11-24 1795478400 0 4 0 1 8 00 "
        check = PROBE["check_signature_status"]
        self.assertEqual(check(status + fingerprint), fingerprint)
        for invalid in (status + "F" * 40, status + fingerprint + "EXTRA",
                        status + fingerprint + "\n" + status + fingerprint, "[GNUPG:] GOODSIG"):
            with self.subTest(status=invalid), self.assertRaises(ValueError):
                check(invalid)
        for unacceptable in ("BADSIG", "ERRSIG", "EXPSIG", "EXPKEYSIG", "REVKEYSIG",
                             "KEYEXPIRED", "SIGEXPIRED", "KEYREVOKED"):
            with self.subTest(status=unacceptable), self.assertRaises(ValueError):
                check(f"{status}{fingerprint}\n[GNUPG:] {unacceptable} {fingerprint}")

    def test_mysql_signature_uses_only_the_pinned_read_only_keyring(self):
        verify = PROBE["verify_mysql_signature"]
        fingerprint = PROBE["MYSQL_FINGERPRINT"]
        fpr_record = f"fpr:::::::::{fingerprint}:\n"
        key_listing = f"pub:u::::::::\n{fpr_record}sub:u::::::::\nfpr:::::::::{'F' * 40}:\n"
        status = f"[GNUPG:] VALIDSIG {'F' * 40} 2026-11-24 1795478400 0 4 0 1 8 00 {fingerprint}"
        binary_key = b"\x99\x00\xa2\xff\x0d\x0a"
        for label, listing, accepted in (
            ("pinned primary with subkey", key_listing, True),
            ("additional primary", key_listing + "pub:u::::::::\n", False),
            ("unknown primary", key_listing.replace(fingerprint, "0" * 40), False),
        ):
            with self.subTest(label=label), tempfile.TemporaryDirectory(prefix="test gpg ") as directory:
                root = Path(directory)
                home = root / "probe home"
                home.mkdir()
                (home / "mysql.asc").write_bytes(b"armored key")
                archive = root / "payload with spaces.zip"
                with patch("subprocess.run") as process:
                    process.side_effect = [Mock(stdout=stdout) for stdout in (binary_key, listing, status)]
                    if accepted:
                        self.assertEqual(verify("gpg", archive, home, fingerprint), "F" * 40)
                    else:
                        with self.assertRaisesRegex(ValueError, "pinned Oracle public primary"):
                            verify("gpg", archive, home, fingerprint)
                    self.assertEqual((home / "mysql.gpg").read_bytes(), binary_key)
                    self.assertEqual(process.call_count, 3 if accepted else 2)
                    dearmor, show, *verification = process.call_args_list
                    self.assertEqual(dearmor.kwargs["input"], b"armored key")
                    self.assertEqual(dearmor.args[0][-3:], ("--output", "-", "--dearmor"))
                    self.assertEqual(show.args[0][-3:], ("--with-colons", "--show-keys", "./mysql.gpg"))
                    for call in process.call_args_list:
                        self.assertEqual(call.kwargs["cwd"], home)
                        self.assertNotIn("--import", call.args[0])
                    if verification:
                        argv = verification[0].args[0]
                        self.assertIn("--no-default-keyring", argv)
                        self.assertEqual(argv[argv.index("--keyring") + 1], "./mysql.gpg")
                        self.assertEqual(argv[-3:], ("--verify", "./package.asc", "../payload with spaces.zip"))

    def test_mariadb_readline_patch_is_exact_and_rejects_source_drift(self):
        apply = PROBE["patch_mariadb_readline"]
        mac_source = PROBE["mac_source"]
        original = (b"#if !defined(_WIN32)\n# ifdef __APPLE__\n#  include <editline/readline.h>\n"
                    b"# else\n#  include <readline.h>\n# endif\n#endif\n")
        expected = original.replace(b"ifdef __APPLE__", b"if defined(__APPLE__) && defined(USE_LIBEDIT_INTERFACE)")
        fixture = io.BytesIO()
        with tarfile.open(fileobj=fixture, mode="w:gz") as tar:
            member = tarfile.TarInfo(f"mariadb-{PROBE['MARIADB_VERSION']}/client/mysql.cc")
            member.size = len(original)
            tar.addfile(member, io.BytesIO(original))
        fixture_bytes = fixture.getvalue()

        def copy_fixture(_url, destination, _cap):
            destination.write_bytes(fixture_bytes)

        with tempfile.TemporaryDirectory() as directory:
            with patch.dict(mac_source.__globals__, download=copy_fixture,
                            MARIADB_SOURCE_SHA=hashlib.sha256(fixture_bytes).hexdigest()):
                source = mac_source(Path(directory), "mariadb")
            client = source / "client/mysql.cc"
            self.assertEqual(client.read_bytes(), expected)
            for unsupported in (expected, original * 2):
                client.write_bytes(unsupported)
                with self.assertRaisesRegex(ValueError, "Unexpected MariaDB client/mysql.cc readline context"):
                    apply(source)
                self.assertEqual(client.read_bytes(), unsupported)

    def test_windows_package_selects_read_only_verification_before_extraction(self):
        probe_windows = PROBE["probe_windows"]
        download = Mock()
        signature = Mock(side_effect=ValueError("fixture verification failed"))
        checksum = Mock()
        with tempfile.TemporaryDirectory() as directory:
            scratch = Path(directory)
            archive = scratch / f"mysql-{PROBE['MYSQL_VERSION']}-winx64.zip"
            with patch.dict(probe_windows.__globals__, download=download, mysql_signature=signature,
                            check_digest=checksum):
                with self.assertRaisesRegex(ValueError, "fixture verification failed"):
                    probe_windows(scratch)
            download.assert_called_once()
            signature.assert_called_once_with(archive, scratch, read_only_keyring=True)
            checksum.assert_not_called()

    def test_digest_rejects_changed_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            artifact = Path(directory) / "test archive"
            artifact.write_bytes(b"abc")
            expected = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
            PROBE["check_digest"](artifact, expected)
            artifact.write_bytes(b"abcd")
            with self.assertRaisesRegex(ValueError, "sha256 mismatch"):
                PROBE["check_digest"](artifact, expected)

    def test_client_version_tokens(self):
        check = PROBE["version_in_output"]
        mysql_versions = PROBE["MYSQL_CLIENT_VERSIONS"]
        for banner in ("mysql Ver 8.4.13 for macos", "mysqldump Ver 8.4.13.1 for Win64"):
            self.assertTrue(check(banner, mysql_versions))
        for banner in ("mysql Ver 8.4.13.2", "mysql Ver 8.4.130", "mysql Ver x8.4.13.1"):
            self.assertFalse(check(banner, mysql_versions))
        self.assertTrue(check("mariadb from 11.4.14-MariaDB", (PROBE["MARIADB_VERSION"],)))

    def test_verified_source_layout_and_bounds(self):
        for name, cap, succeeds in (
            ("source/client/CMakeLists.txt", 16, True),
            ("wrong/client/CMakeLists.txt", 16, False),
            ("source/../escape", 16, False),
            ("source/client/CMakeLists.txt", 1, False),
        ):
            with self.subTest(name=name, cap=cap), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                archive = root / "test archive.tar.gz"
                payload = b"client"
                with tarfile.open(archive, mode="w:gz") as tar:
                    member = tarfile.TarInfo(name)
                    member.size = len(payload)
                    tar.addfile(member, io.BytesIO(payload))
                if succeeds:
                    location = PROBE["unpack_source"](archive, root, "source", cap)
                    self.assertEqual((location / "client/CMakeLists.txt").read_bytes(), payload)
                else:
                    with self.assertRaises(ValueError):
                        PROBE["unpack_source"](archive, root, "source", cap)
                    self.assertFalse((root / "source").exists())
                    self.assertFalse((root / "escape").exists())


if __name__ == "__main__":
    unittest.main()
