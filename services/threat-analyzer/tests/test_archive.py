"""Unit tests for Encrypted Archive Password Scraping and Safe In-Memory Unpacking."""

import unittest
import io
import tempfile
import subprocess
import os
import sys
import zipfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from parsers.archive import (
    scrape_passwords_from_dom,
    inspect_archive,
    MAX_INFLATED_SIZE_BYTES,
    MAX_COMPRESSION_RATIO,
    MAX_ENTRY_COUNT,
)
from parsers.apk import build_synthetic_apk


class TestArchiveScraper(unittest.TestCase):

    def test_multi_lingual_dom_password_scraping(self):
        """Test password extraction across multi-lingual DOM strings."""
        test_cases = [
            ("English", "Please enter password: SecretKey99 to view the document.", "SecretKey99"),
            ("Russian", "Пароль к архиву: RuSecure2024 для продолжения", "RuSecure2024"),
            ("Spanish", "La contraseña del archivo es: ClaveSecreta1", "ClaveSecreta1"),
            ("Chinese", "解压密码: cn_safe_888", "cn_safe_888"),
            ("French", "Mot de passe de l'archive: ParisPass75", "ParisPass75"),
            ("German", "Das Archiv-Passwort ist: BerlinKey99", "BerlinKey99"),
            ("Action Phrase", "Unzip with TargetKey42 to run installer", "TargetKey42"),
            ("Clipboard Button", '<button data-clipboard-text="ClipPass100">Copy</button>', "ClipPass100"),
            ("HTML Tag", "<p>Your code is: <code>DevToken777</code></p>", "DevToken777"),
        ]

        for lang, dom_str, expected_pwd in test_cases:
            with self.subTest(lang=lang):
                scraped = scrape_passwords_from_dom(dom_str)
                self.assertIn(expected_pwd, scraped, f"Failed to extract {expected_pwd} from {lang} text")

    def test_decrypt_encrypted_zip_with_scraped_password(self):
        """Test in-memory decryption of password-protected ZIP archive using DOM scraped password."""
        secret_password = "UnlockCode2026"
        dom_text = f"<html><body><h3>Your secure download</h3><p>Password: {secret_password}</p></body></html>"

        synthetic_apk = build_synthetic_apk(
            package_name="com.trojan.hidden",
            permissions=["android.permission.READ_SMS"],
        )

        with tempfile.TemporaryDirectory() as td:
            apk_path = os.path.join(td, "payload.apk")
            with open(apk_path, "wb") as f:
                f.write(synthetic_apk)

            zip_path = os.path.join(td, "archive.zip")
            subprocess.run(
                ["zip", "-P", secret_password, zip_path, "payload.apk"],
                cwd=td,
                check=True,
                capture_output=True,
            )

            with open(zip_path, "rb") as f:
                archive_bytes = f.read()

        # Inspect archive using scraped DOM text
        res = inspect_archive(archive_bytes, dom_content=dom_text)

        self.assertTrue(res.is_encrypted)
        self.assertTrue(res.decrypted_successfully)
        self.assertEqual(res.password_used, secret_password)
        self.assertEqual(res.extracted_apk_name, "payload.apk")
        self.assertIsNotNone(res.extracted_apk_bytes)
        self.assertEqual(len(res.extracted_apk_bytes), len(synthetic_apk))

    def test_zip_bomb_entry_count_limit(self):
        """Test safeguard against zip bombs with excessive entry count (> 128)."""
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            for i in range(MAX_ENTRY_COUNT + 10):
                zf.writestr(f"file_{i}.txt", b"x")

        res = inspect_archive(buf.getvalue())
        self.assertTrue(res.is_zip_bomb)
        self.assertIn("exceeds threshold", res.error_message)

    def test_zip_bomb_expansion_ratio_limit(self):
        """Test safeguard against zip bombs with extreme compression ratio (> 100:1)."""
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            # High compression: 2 MB of zeros compresses to ~2 KB (ratio ~ 1000:1)
            zf.writestr("large_zeroes.bin", b"\x00" * (2 * 1024 * 1024))

        res = inspect_archive(buf.getvalue())
        self.assertTrue(res.is_zip_bomb)
        self.assertIn("compression ratio", res.error_message)


if __name__ == "__main__":
    unittest.main()
