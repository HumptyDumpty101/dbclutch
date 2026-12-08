import io
import runpy
import tarfile
import tempfile
import unittest
from pathlib import Path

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
