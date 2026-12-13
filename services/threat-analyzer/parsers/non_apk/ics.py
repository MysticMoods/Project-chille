"""iCalendar (.ics / RFC 5545) static threat evaluator.

Detects calendar spam floods, aggressive alarm triggers (VALARM),
and embedded phishing URLs according to RESEARCH-02-THREAT-INTEL Section 4.1.
"""

from __future__ import annotations
import re
from typing import Dict, Any, List
from models import Severity

URL_REGEX = re.compile(
    r"https?://[a-zA-Z0-9\-._~:/?#\[\]@!$&'()*+,;=%]+",
    re.IGNORECASE,
)


def evaluate_ics(data: bytes | str) -> Dict[str, Any]:
    """Inspect and score an iCalendar payload."""
    if isinstance(data, bytes):
        text = data.decode("utf-8", errors="replace")
    else:
        text = str(data)

    if "BEGIN:VCALENDAR" not in text:
        return {
            "format": "INVALID_ICS",
            "risk_score": 0.0,
            "verdict": Severity.SAFE.value,
            "error": "Missing BEGIN:VCALENDAR header",
        }

    # Count events
    vevent_matches = re.findall(r"BEGIN:VEVENT.*?END:VEVENT", text, re.DOTALL | re.IGNORECASE)
    event_count = len(vevent_matches) if vevent_matches else text.count("BEGIN:VEVENT")

    # Audit high-risk indicators
    valarm_matches = re.findall(r"BEGIN:VALARM.*?END:VALARM", text, re.DOTALL | re.IGNORECASE)
    alarm_count = len(valarm_matches) if valarm_matches else text.count("BEGIN:VALARM")

    # Audit recurrence flood (RRULE FREQ=DAILY/HOURLY and COUNT >= 30)
    flood_detected = False
    flood_reasons = []

    rrule_matches = re.findall(r"RRULE:([^\r\n]+)", text, re.IGNORECASE)
    for rule in rrule_matches:
        rule_upper = rule.upper()
        if "FREQ=HOURLY" in rule_upper or "FREQ=MINUTELY" in rule_upper:
            flood_detected = True
            flood_reasons.append(f"High frequency recurrence: {rule}")
        count_m = re.search(r"COUNT=(\d+)", rule_upper)
        if count_m and int(count_m.group(1)) >= 30:
            flood_detected = True
            flood_reasons.append(f"Excessive recurrence count ({count_m.group(1)}): {rule}")

    # Extract embedded URLs from URL, DESCRIPTION, SUMMARY, LOCATION
    embedded_urls: List[str] = []
    seen_urls = set()
    for line in text.splitlines():
        if any(line.upper().startswith(prefix) for prefix in ("URL:", "DESCRIPTION:", "SUMMARY:", "LOCATION:")):
            urls = URL_REGEX.findall(line)
            for u in urls:
                clean_u = u.strip().rstrip(".,;)")
                if clean_u not in seen_urls:
                    seen_urls.add(clean_u)
                    embedded_urls.append(clean_u)

    # Heuristic scoring formula:
    # R_ICS = min(100, round(w_url * N_url + w_alarm * N_alarm + w_flood * S_flood))
    # w_url = 15.0, w_alarm = 25.0, w_flood = 30.0
    w_url = 15.0
    w_alarm = 25.0
    w_flood = 30.0

    url_penalty = min(45.0, len(embedded_urls) * w_url)
    alarm_penalty = min(50.0, alarm_count * w_alarm)
    flood_penalty = w_flood if flood_detected else 0.0

    raw_score = url_penalty + alarm_penalty + flood_penalty
    final_score = max(0, min(100, round(raw_score)))

    if final_score <= 29:
        verdict = Severity.SAFE
    elif final_score <= 59:
        verdict = Severity.SUSPICIOUS
    elif final_score <= 79:
        verdict = Severity.HIGH_RISK
    else:
        verdict = Severity.CRITICAL_MALICIOUS

    return {
        "format": "ICS_CALENDAR",
        "event_count": event_count,
        "alarm_count": alarm_count,
        "flood_detected": flood_detected,
        "flood_reasons": flood_reasons,
        "embedded_urls": embedded_urls,
        "scoring_breakdown": {
            "url_penalty": url_penalty,
            "alarm_penalty": alarm_penalty,
            "flood_penalty": flood_penalty,
        },
        "risk_score": float(final_score),
        "verdict": verdict.value,
        "severity": verdict,
    }
