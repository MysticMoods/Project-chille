"""Unit tests for the Mathematical Risk Scoring Engine."""

import unittest
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from models import Severity, SignatureStatus
from scoring.engine import evaluate_apk_risk
from scoring.weights import PERMISSION_WEIGHTS, get_target_sdk_penalty


class TestScoringEngine(unittest.TestCase):

    def test_benign_safe_app(self):
        """Test that an app with minimal benign permissions receives SAFE verdict."""
        scoring = evaluate_apk_risk(
            permissions=["android.permission.INTERNET"],
            target_sdk_version=34,
            delivery_vector="explicit",
            cert_status=SignatureStatus.VALID_VERIFIED,
        )

        self.assertLessEqual(scoring.final_score, 29)
        self.assertEqual(scoring.verdict, Severity.SAFE)
        self.assertEqual(scoring.synergy_sum, 0.0)

    def test_banking_trojan_triad_synergy(self):
        """Test Banking Triad (+25 bonus points): READ_SMS + RECEIVE_BOOT_COMPLETED + INTERNET."""
        scoring = evaluate_apk_risk(
            permissions=[
                "android.permission.READ_SMS",
                "android.permission.RECEIVE_BOOT_COMPLETED",
                "android.permission.INTERNET",
            ],
            target_sdk_version=30,
            delivery_vector="explicit",
        )

        # Base: READ_SMS (16) + RECEIVE_BOOT_COMPLETED (8) = 24
        # Synergy: Banking Triad (+25) = 49
        self.assertEqual(scoring.base_sum, 24.0)
        self.assertEqual(scoring.synergy_sum, 25.0)
        self.assertGreaterEqual(scoring.final_score, 49)
        self.assertTrue(any("Banking Triad" in s["name"] for s in scoring.synergies_triggered))

    def test_autonomous_rat_quad_synergy(self):
        """Test Autonomous RAT Quad (+30 bonus points): BIND_ACCESSIBILITY_SERVICE + REQUEST_INSTALL_PACKAGES."""
        scoring = evaluate_apk_risk(
            permissions=[
                "android.permission.BIND_ACCESSIBILITY_SERVICE",
                "android.permission.REQUEST_INSTALL_PACKAGES",
                "android.permission.SYSTEM_ALERT_WINDOW",
                "android.permission.INTERNET",
            ],
            target_sdk_version=30,
            delivery_vector="explicit",
        )

        # Base: ACC (35) + INST (22) + OVERLAY (18) = 75
        # Synergy: Autonomous RAT (+30)
        self.assertEqual(scoring.base_sum, 75.0)
        self.assertEqual(scoring.synergy_sum, 30.0)
        self.assertEqual(scoring.final_score, 100)
        self.assertEqual(scoring.verdict, Severity.CRITICAL_MALICIOUS)

    def test_unprompted_dropper_synergy(self):
        """Test Unprompted Dropper (+20 bonus points): REQUEST_INSTALL_PACKAGES + WRITE_EXTERNAL_STORAGE + RECEIVE_BOOT_COMPLETED."""
        scoring = evaluate_apk_risk(
            permissions=[
                "android.permission.REQUEST_INSTALL_PACKAGES",
                "android.permission.WRITE_EXTERNAL_STORAGE",
                "android.permission.RECEIVE_BOOT_COMPLETED",
            ],
            target_sdk_version=30,
            delivery_vector="explicit",
        )

        # Base: INST (22) + WEXT (6) + BOOT (8) = 36
        # Synergy: Dropper (+20) = 56
        self.assertEqual(scoring.synergy_sum, 20.0)
        self.assertGreaterEqual(scoring.final_score, 56)
        self.assertTrue(any("Dropper" in s["name"] for s in scoring.synergies_triggered))

    def test_sms_worm_synergy(self):
        """Test SMS Worm (+15 bonus points): READ_CONTACTS + SEND_SMS."""
        scoring = evaluate_apk_risk(
            permissions=[
                "android.permission.READ_CONTACTS",
                "android.permission.SEND_SMS",
            ],
            target_sdk_version=30,
            delivery_vector="explicit",
        )

        # Base: CONT (10) + SEND_SMS (15) = 25
        # Synergy: SMS Worm (+15) = 40
        self.assertEqual(scoring.synergy_sum, 15.0)
        self.assertEqual(scoring.final_score, 40)
        self.assertEqual(scoring.verdict, Severity.SUSPICIOUS)

    def test_delivery_vector_multipliers(self):
        """Test delivery vector penalties (drive_by = 1.45, deceptive = 1.25, explicit = 1.00)."""
        perms = ["android.permission.SYSTEM_ALERT_WINDOW"]  # Base = 18.0

        score_explicit = evaluate_apk_risk(permissions=perms, target_sdk_version=30, delivery_vector="explicit")
        score_deceptive = evaluate_apk_risk(permissions=perms, target_sdk_version=30, delivery_vector="deceptive")
        score_drive_by = evaluate_apk_risk(permissions=perms, target_sdk_version=30, delivery_vector="drive_by")

        self.assertEqual(score_explicit.delivery_multiplier, 1.00)
        self.assertEqual(score_deceptive.delivery_multiplier, 1.25)
        self.assertEqual(score_drive_by.delivery_multiplier, 1.45)

        self.assertEqual(score_explicit.final_score, 18)
        self.assertEqual(score_deceptive.final_score, round(18 * 1.25))
        self.assertEqual(score_drive_by.final_score, round(18 * 1.45))

    def test_target_sdk_penalties(self):
        """Test SDK evasion adjustments: <23 (+20), <29 (+12), >=29 (0)."""
        self.assertEqual(get_target_sdk_penalty(21), 20.0)
        self.assertEqual(get_target_sdk_penalty(22), 20.0)
        self.assertEqual(get_target_sdk_penalty(23), 12.0)
        self.assertEqual(get_target_sdk_penalty(28), 12.0)
        self.assertEqual(get_target_sdk_penalty(29), 0.0)
        self.assertEqual(get_target_sdk_penalty(34), 0.0)

    def test_certificate_multipliers(self):
        """Test certificate reputation multipliers."""
        perms = ["android.permission.SYSTEM_ALERT_WINDOW"]  # Base = 18.0

        s_debug = evaluate_apk_risk(permissions=perms, target_sdk_version=30, cert_status=SignatureStatus.DEBUG_KEYSTORE)
        s_spoofed = evaluate_apk_risk(permissions=perms, target_sdk_version=30, cert_status=SignatureStatus.SPOOFED_MISMATCH)
        s_verified = evaluate_apk_risk(permissions=perms, target_sdk_version=30, cert_status=SignatureStatus.VALID_VERIFIED)

        self.assertEqual(s_debug.cert_multiplier, 1.35)
        self.assertEqual(s_spoofed.cert_multiplier, 1.50)
        self.assertEqual(s_verified.cert_multiplier, 0.50)

    def test_verdict_threshold_ranges(self):
        """Test that verdicts match exact score ranges: 0-29 SAFE, 30-59 SUSPICIOUS, 60-79 HIGH_RISK, 80-100 CRITICAL_MALICIOUS."""
        # Score 0 -> SAFE
        s_safe = evaluate_apk_risk(permissions=[], target_sdk_version=30)
        self.assertEqual(s_safe.verdict, Severity.SAFE)

        # Score ~38 -> SUSPICIOUS (READ_SMS: 16 + REQUEST_INSTALL_PACKAGES: 22 = 38)
        s_suspicious = evaluate_apk_risk(
            permissions=["android.permission.READ_SMS", "android.permission.REQUEST_INSTALL_PACKAGES"],
            target_sdk_version=30,
        )
        self.assertEqual(s_suspicious.verdict, Severity.SUSPICIOUS)

        # Score ~70 -> HIGH_RISK
        s_high = evaluate_apk_risk(
            permissions=["android.permission.BIND_ACCESSIBILITY_SERVICE", "android.permission.SYSTEM_ALERT_WINDOW"],
            target_sdk_version=28,  # +12
        )
        self.assertIn(s_high.verdict, (Severity.HIGH_RISK, Severity.CRITICAL_MALICIOUS))

        # Score >= 80 -> CRITICAL_MALICIOUS
        s_crit = evaluate_apk_risk(
            permissions=[
                "android.permission.BIND_ACCESSIBILITY_SERVICE",
                "android.permission.REQUEST_INSTALL_PACKAGES",
                "android.permission.INTERNET",
            ],
            target_sdk_version=22,
            delivery_vector="drive_by",
        )
        self.assertEqual(s_crit.verdict, Severity.CRITICAL_MALICIOUS)


if __name__ == "__main__":
    unittest.main()
