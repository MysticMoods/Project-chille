"""Unit tests for Non-APK Mobile Payload Evaluators (.ics, .mobileconfig, .pdf)."""

import unittest
import plistlib
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from models import Severity
from parsers.non_apk.ics import evaluate_ics
from parsers.non_apk.mobileconfig import evaluate_mobileconfig
from parsers.non_apk.pdf import evaluate_pdf


class TestNonAPKEvaluators(unittest.TestCase):

    def test_benign_calendar_invite(self):
        """Test benign iCalendar file."""
        ics_text = """BEGIN:VCALENDAR
VERSION:2.0
PRODID:-//Example Corp//EN
BEGIN:VEVENT
UID:uid1@example.com
DTSTAMP:20261117T120000Z
DTSTART:20261118T100000Z
DTEND:20261118T110000Z
SUMMARY:Team Standup
DESCRIPTION:Weekly sync meeting
END:VEVENT
END:VCALENDAR"""

        res = evaluate_ics(ics_text)
        self.assertEqual(res["format"], "ICS_CALENDAR")
        self.assertEqual(res["verdict"], Severity.SAFE.value)
        self.assertEqual(res["risk_score"], 0.0)

    def test_malicious_calendar_spam_and_alarm(self):
        """Test malicious iCalendar with VALARM notification flood and phishing link."""
        ics_text = """BEGIN:VCALENDAR
VERSION:2.0
BEGIN:VEVENT
UID:spam99@phish.xyz
SUMMARY:Critical Security Alert!
DESCRIPTION:Your account is locked. Click https://phish-login.xyz/renew
RRULE:FREQ=HOURLY;COUNT=50
BEGIN:VALARM
ACTION:DISPLAY
TRIGGER:-PT5M
DESCRIPTION:Wake up and click!
END:VALARM
END:VEVENT
END:VCALENDAR"""

        res = evaluate_ics(ics_text)
        self.assertEqual(res["format"], "ICS_CALENDAR")
        self.assertTrue(res["flood_detected"])
        self.assertEqual(res["alarm_count"], 1)
        self.assertIn("https://phish-login.xyz/renew", res["embedded_urls"])
        self.assertGreaterEqual(res["risk_score"], 70.0)
        self.assertIn(res["verdict"], (Severity.HIGH_RISK.value, Severity.CRITICAL_MALICIOUS.value))

    def test_mobileconfig_root_ca_injection(self):
        """Test .mobileconfig with com.apple.security.root triggers critical score 100."""
        profile = {
            "PayloadDisplayName": "Corporate Security Profile",
            "PayloadIdentifier": "com.rogue.rootca",
            "PayloadUUID": "12345678-1234-1234-1234-123456789abc",
            "PayloadType": "Configuration",
            "PayloadVersion": 1,
            "PayloadContent": [
                {
                    "PayloadType": "com.apple.security.root",
                    "PayloadDisplayName": "Rogue Root CA",
                    "PayloadIdentifier": "com.rogue.rootca.cert",
                    "PayloadContent": b"FAKECERTBYTES",
                }
            ],
        }
        raw_plist = plistlib.dumps(profile)
        res = evaluate_mobileconfig(raw_plist)

        self.assertEqual(res["format"], "MOBILECONFIG")
        self.assertEqual(res["risk_score"], 100.0)
        self.assertEqual(res["verdict"], Severity.CRITICAL_MALICIOUS.value)
        self.assertTrue(any(t["payload_type"] == "com.apple.security.root" for t in res["threat_details"]))

    def test_mobileconfig_vpn_hijack(self):
        """Test .mobileconfig with com.apple.vpn.managed triggers critical score 95."""
        profile = {
            "PayloadDisplayName": "Fast Free VPN",
            "PayloadIdentifier": "com.vpn.traffic.redirect",
            "PayloadContent": [
                {
                    "PayloadType": "com.apple.vpn.managed",
                    "PayloadIdentifier": "com.vpn.traffic.redirect.vpn",
                }
            ],
        }
        raw_plist = plistlib.dumps(profile)
        res = evaluate_mobileconfig(raw_plist)

        self.assertEqual(res["risk_score"], 95.0)
        self.assertEqual(res["verdict"], Severity.CRITICAL_MALICIOUS.value)

    def test_mobileconfig_benign(self):
        """Test benign .mobileconfig without critical takeover payloads."""
        profile = {
            "PayloadDisplayName": "Email Settings",
            "PayloadIdentifier": "com.company.email",
            "PayloadContent": [],
        }
        raw_plist = plistlib.dumps(profile)
        res = evaluate_mobileconfig(raw_plist)

        self.assertEqual(res["risk_score"], 0.0)
        self.assertEqual(res["verdict"], Severity.SAFE.value)

    def test_pdf_javascript_exploit(self):
        """Test PDF containing embedded executable /JavaScript stream."""
        pdf_bytes = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R /OpenAction << /S /JavaScript /JS (app.alert('pwned');) >> >>\nendobj\n%%EOF"
        res = evaluate_pdf(pdf_bytes)

        self.assertEqual(res["format"], "PDF_DOCUMENT")
        self.assertIn("/JavaScript", res["structural_indicators"])
        self.assertIn("/OpenAction", res["structural_indicators"])
        self.assertGreaterEqual(res["risk_score"], 40.0)

    def test_pdf_invoice_phishing(self):
        """Test PDF containing Geek Squad invoice fraud text without digital signature."""
        pdf_bytes = b"%PDF-1.4\nBT /F1 12 Tf 100 100 Td (Geek Squad Subscription Renewed! Call support immediately at 1-800-XXX) ET\n%%EOF"
        res = evaluate_pdf(pdf_bytes)

        self.assertEqual(res["format"], "PDF_DOCUMENT")
        self.assertIn("geek squad", res["matched_phishing_keywords"])
        self.assertIn("call support immediately", res["matched_phishing_keywords"])
        self.assertFalse(res["has_digital_signature"])
        self.assertGreaterEqual(res["risk_score"], 35.0)


if __name__ == "__main__":
    unittest.main()
