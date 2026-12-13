"""Unit tests for the Pure-Python Binary AXML Parser."""

import unittest
import time
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from parsers.axml import parse_axml, build_synthetic_axml, AXMLDecodeError


class TestAXMLParser(unittest.TestCase):

    def test_parse_utf8_manifest(self):
        """Test parsing valid AXML encoded in UTF-8 string pool."""
        raw_axml = build_synthetic_axml(
            package_name="com.chille.secure.app",
            version_code=42,
            version_name="2.1.0",
            min_sdk=21,
            target_sdk=33,
            permissions=[
                "android.permission.INTERNET",
                "android.permission.ACCESS_NETWORK_STATE",
            ],
            application_flags={"debuggable": False, "allowBackup": True},
            utf8=True,
        )

        res = parse_axml(raw_axml)
        self.assertEqual(res.package_name, "com.chille.secure.app")
        self.assertEqual(res.version_code, 42)
        self.assertEqual(res.version_name, "2.1.0")
        self.assertEqual(res.min_sdk_version, 21)
        self.assertEqual(res.target_sdk_version, 33)
        self.assertIn("android.permission.INTERNET", res.permissions)
        self.assertIn("android.permission.ACCESS_NETWORK_STATE", res.permissions)
        self.assertFalse(res.application_flags.get("debuggable", True))
        self.assertTrue(res.application_flags.get("allowBackup", False))

    def test_parse_utf16_manifest(self):
        """Test parsing valid AXML encoded in UTF-16LE string pool."""
        raw_axml = build_synthetic_axml(
            package_name="com.test.utf16",
            version_code=1,
            version_name="1.0-alpha",
            min_sdk=19,
            target_sdk=28,
            permissions=["android.permission.RECEIVE_SMS"],
            utf8=False,
        )

        res = parse_axml(raw_axml)
        self.assertEqual(res.package_name, "com.test.utf16")
        self.assertEqual(res.target_sdk_version, 28)
        self.assertIn("android.permission.RECEIVE_SMS", res.permissions)

    def test_junk_chunk_tolerance(self):
        """Test resilience against obfuscated junk chunks inserted between elements."""
        valid_axml = build_synthetic_axml(
            package_name="com.obfuscated.sample",
            permissions=["android.permission.BIND_ACCESSIBILITY_SERVICE"],
        )

        # Insert a synthetic unknown chunk (type 0x9999, size 16) before the end
        junk_chunk = b"\x99\x99\x08\x00\x10\x00\x00\x00\xaa\xbb\xcc\xdd\x11\x22\x33\x44"
        corrupted_axml = valid_axml[:60] + junk_chunk + valid_axml[60:]

        # Parser should skip junk chunk safely using chunk_size
        res = parse_axml(corrupted_axml)
        self.assertIsNotNone(res)

    def test_truncated_header_raises_decode_error(self):
        """Test that truncated buffer raises AXMLDecodeError."""
        with self.assertRaises(AXMLDecodeError):
            parse_axml(b"\x03\x00\x08\x00")

    def test_invalid_magic_raises_decode_error(self):
        """Test that non-AXML data raises AXMLDecodeError."""
        with self.assertRaises(AXMLDecodeError):
            parse_axml(b"\x00\x00\x00\x00\x10\x00\x00\x00")

    def test_parse_performance(self):
        """Test that AXML decoding completes in under 5 milliseconds."""
        raw_axml = build_synthetic_axml(
            package_name="com.perf.test",
            permissions=[
                "android.permission.INTERNET",
                "android.permission.READ_SMS",
                "android.permission.RECEIVE_BOOT_COMPLETED",
                "android.permission.SYSTEM_ALERT_WINDOW",
            ],
        )

        # Warmup
        parse_axml(raw_axml)

        t0 = time.perf_counter()
        res = parse_axml(raw_axml)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        self.assertLess(elapsed_ms, 5.0, f"Parse took {elapsed_ms:.2f}ms, expected < 5ms")
        self.assertEqual(len(res.permissions), 4)


if __name__ == "__main__":
    unittest.main()
