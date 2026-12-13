"""Unit tests for the APK Binary Inspector and Signature Verification."""

import unittest
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from models import SignatureStatus
from parsers.apk import build_synthetic_apk, inspect_apk


class TestAPKInspector(unittest.TestCase):

    def test_inspect_apk_v1_scheme(self):
        """Test in-memory APK inspection with JAR Scheme v1 signing."""
        apk_data = build_synthetic_apk(
            package_name="com.test.v1apk",
            version_code=10,
            version_name="1.0.0",
            min_sdk=21,
            target_sdk=29,
            permissions=["android.permission.INTERNET", "android.permission.READ_SMS"],
            sign_debug=True,
            sign_scheme="v1",
        )

        res = inspect_apk(apk_data)
        manifest = res["manifest"]
        cert = res["cert_info"]

        self.assertEqual(manifest.package_name, "com.test.v1apk")
        self.assertEqual(manifest.target_sdk_version, 29)
        self.assertIn("android.permission.READ_SMS", manifest.permissions)
        self.assertEqual(cert.status, SignatureStatus.DEBUG_KEYSTORE)
        self.assertTrue(cert.is_debug)
        self.assertEqual(cert.scheme, "v1")
        self.assertIsNotNone(cert.fingerprint_sha256)
        self.assertEqual(len(cert.fingerprint_sha256), 64)

    def test_inspect_apk_v2_scheme(self):
        """Test APK inspection with APK Signing Block Scheme v2."""
        apk_data = build_synthetic_apk(
            package_name="com.test.v2apk",
            version_code=2,
            target_sdk=30,
            sign_debug=True,
            sign_scheme="v2",
        )

        res = inspect_apk(apk_data)
        cert = res["cert_info"]

        self.assertEqual(res["manifest"].package_name, "com.test.v2apk")
        self.assertEqual(cert.status, SignatureStatus.DEBUG_KEYSTORE)
        self.assertEqual(cert.scheme, "v2")
        self.assertIsNotNone(cert.fingerprint_sha256)

    def test_brand_spoofing_detection(self):
        """Test that high-value brand packages signed with debug keys trigger SPOOFED_MISMATCH."""
        spoofed_apk = build_synthetic_apk(
            package_name="com.whatsapp.gold.update",
            version_code=1,
            sign_debug=True,
            sign_scheme="v1",
        )

        res = inspect_apk(spoofed_apk)
        cert = res["cert_info"]

        self.assertEqual(cert.status, SignatureStatus.SPOOFED_MISMATCH)

    def test_unsigned_apk(self):
        """Test handling of unsigned APKs."""
        unsigned_apk = build_synthetic_apk(
            package_name="com.unsigned.app",
            sign_debug=False,
        )

        res = inspect_apk(unsigned_apk)
        cert = res["cert_info"]

        self.assertEqual(cert.status, SignatureStatus.UNSIGNED)
        self.assertEqual(cert.scheme, "none")

    def test_invalid_archive_raises_value_error(self):
        """Test that non-zip buffer raises ValueError."""
        with self.assertRaises(ValueError):
            inspect_apk(b"NOT_A_ZIP_CONTAINER")


if __name__ == "__main__":
    unittest.main()
