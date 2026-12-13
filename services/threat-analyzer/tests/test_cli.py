"""Unit tests for the CLI and top-level analyzer entrypoint."""

import unittest
import tempfile
import os
import subprocess
import json
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from parsers.apk import build_synthetic_apk
from analyze import analyze_payload


ANALYZE_SCRIPT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "analyze.py")


class TestCLIAndTopLevel(unittest.TestCase):

    def test_analyze_payload_apk(self):
        """Test top-level analyze_payload on synthetic APK bytes."""
        apk_data = build_synthetic_apk(
            package_name="com.trojan.banker",
            permissions=[
                "android.permission.READ_SMS",
                "android.permission.RECEIVE_BOOT_COMPLETED",
                "android.permission.INTERNET",
            ],
            target_sdk=22,
            sign_debug=True,
            sign_scheme="v1",
        )

        res = analyze_payload(apk_data, filename="banker.apk", delivery_vector="drive_by")

        self.assertEqual(res.format.value, "APK")
        self.assertEqual(res.verdict, "CRITICAL_MALICIOUS")
        self.assertGreaterEqual(res.risk_score, 80.0)
        self.assertEqual(res.package_metadata["package_name"], "com.trojan.banker")
        self.assertTrue(len(res.sha256) == 64)

        # Validate JSON serialization
        json_str = res.to_json()
        parsed_json = json.loads(json_str)
        self.assertEqual(parsed_json["verdict"], "CRITICAL_MALICIOUS")
        self.assertEqual(parsed_json["format"], "APK")

    def test_cli_execution_with_apk(self):
        """Test executing analyze.py CLI subprocess."""
        apk_data = build_synthetic_apk(
            package_name="com.benign.calculator",
            permissions=["android.permission.INTERNET"],
            target_sdk=33,
            sign_debug=False,
        )

        with tempfile.NamedTemporaryFile(suffix=".apk", delete=False) as tf:
            tf.write(apk_data)
            tf_path = tf.name

        try:
            cmd = [
                sys.executable,
                ANALYZE_SCRIPT,
                tf_path,
                "--delivery", "explicit",
                "--json",
            ]
            proc = subprocess.run(cmd, capture_output=True, text=True, check=True)

            output = json.loads(proc.stdout)
            self.assertEqual(output["format"], "APK")
            self.assertEqual(output["verdict"], "SAFE")
            self.assertEqual(output["package_metadata"]["package_name"], "com.benign.calculator")
        finally:
            if os.path.exists(tf_path):
                os.remove(tf_path)

    def test_cli_fail_on_threat_flag(self):
        """Test --fail-on-threat causes non-zero exit code on malicious APK."""
        apk_data = build_synthetic_apk(
            package_name="com.rat.takeover",
            permissions=[
                "android.permission.BIND_ACCESSIBILITY_SERVICE",
                "android.permission.REQUEST_INSTALL_PACKAGES",
                "android.permission.INTERNET",
            ],
            target_sdk=21,
            sign_debug=True,
        )

        with tempfile.NamedTemporaryFile(suffix=".apk", delete=False) as tf:
            tf.write(apk_data)
            tf_path = tf.name

        try:
            cmd = [
                sys.executable,
                ANALYZE_SCRIPT,
                tf_path,
                "--delivery", "drive_by",
                "--fail-on-threat",
            ]
            proc = subprocess.run(cmd, capture_output=True, text=True)
            self.assertEqual(proc.returncode, 2, "Expected exit code 2 when --fail-on-threat detects malicious file")
        finally:
            if os.path.exists(tf_path):
                os.remove(tf_path)


if __name__ == "__main__":
    unittest.main()
