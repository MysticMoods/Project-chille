"""Synthetic adversarial & hard-negative URL dataset generator for Project Chille."""

from __future__ import annotations

import json
import random
from pathlib import Path

from .constants import CLASSES

# Representative benign domains across tech, finance, India UPI, cloud, docs, shopping
BENIGN_DOMAINS: tuple[str, ...] = (
    "google.com",
    "github.com",
    "microsoft.com",
    "apple.com",
    "amazon.com",
    "wikipedia.org",
    "stackoverflow.com",
    "mozilla.org",
    "cloudflare.com",
    "aws.amazon.com",
    "docs.python.org",
    "developer.android.com",
    "paypal.com",
    "stripe.com",
    "sbi.co.in",
    "hdfcbank.com",
    "icicibank.com",
    "paytm.com",
    "phonepe.com",
    "netflix.com",
    "linkedin.com",
    "reddit.com",
    "npmjs.com",
    "pypi.org",
    "ubuntu.com",
    "kernel.org",
    "jetbrains.com",
    "openai.com",
    "huggingface.co",
    "kaggle.com",
)

# Realistic benign paths INCLUDING auth/login/download paths (hard negatives!)
BENIGN_PATHS: tuple[str, ...] = (
    "/",
    "/docs/getting-started",
    "/3/library/urllib.parse.html",
    "/en-US/docs/Web/HTTP/Overview.html",
    "/blog/2026/security-update",
    "/pricing",
    "/support/tickets/1294",
    "/wiki/Public_key_infrastructure",
    "/login",
    "/signin?next=%2Fdashboard",
    "/oauth2/authorize?client_id=web-app&response_type=code&state=xyz987",
    "/account/security/settings",
    "/verify-email?token=eyJhbGciOiJIUzI1NiJ9",
    "/releases/v2.4.1/app-release.apk",
    "/downloads/archive/sdk-tools-linux.zip",
    "/products/item-48291?utm_source=newsletter",
    "/api/v2/status",
    "/help/otp-troubleshooting",
)

SPOOF_BRANDS: tuple[str, ...] = (
    "paypal",
    "sbi",
    "hdfc",
    "icici",
    "paytm",
    "phonepe",
    "gpay",
    "amazon",
    "netflix",
    "whatsapp",
    "microsoft",
    "apple",
    "binance",
    "metamask",
    "fedex",
    "dhl",
)

PHISH_TLDS: tuple[str, ...] = ("xyz", "top", "tk", "ml", "click", "icu", "shop", "cfd", "buzz", "info", "net")
PHISH_SUFFIXES: tuple[str, ...] = (
    "secure-login",
    "verify-kyc",
    "account-update",
    "billing-alert",
    "support-desk",
    "reward-claim",
    "otp-confirm",
    "auth-portal",
)

# Cyrillic lookalike substitutions for homograph URLs
HOMOGRAPH_MAP: dict[str, str] = {
    "a": "\u0430",  # Cyrillic small a
    "e": "\u0435",  # Cyrillic small ie
    "o": "\u043e",  # Cyrillic small o
    "p": "\u0440",  # Cyrillic small er
    "c": "\u0441",  # Cyrillic small es
    "i": "\u0456",  # Cyrillic small dotted i
}


def _make_homograph(brand: str, rng: random.Random) -> str:
    chars = list(brand)
    indices = [i for i, ch in enumerate(chars) if ch in HOMOGRAPH_MAP]
    if not indices:
        return f"xn--{brand}-0qa.com"
    idx = rng.choice(indices)
    chars[idx] = HOMOGRAPH_MAP[chars[idx]]
    return "".join(chars)


def _rand_token(rng: random.Random, length: int = 8) -> str:
    alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
    return "".join(rng.choice(alphabet) for _ in range(length))


def generate_synthetic_records(count_per_class: int = 1500, seed: int = 42) -> list[dict[str, str]]:
    """Generate balanced synthetic URL records across all 4 classes."""
    rng = random.Random(seed)
    records: list[dict[str, str]] = []

    # 1. Benign (including hard negatives with login/oauth/apk on real domains)
    for i in range(count_per_class):
        domain = rng.choice(BENIGN_DOMAINS)
        path = rng.choice(BENIGN_PATHS)
        scheme = "https" if rng.random() > 0.05 else "http"
        sub = ""
        if rng.random() < 0.25 and "." in domain and domain.count(".") == 1:
            sub = rng.choice(["www", "docs", "accounts", "support", "cdn", "releases"]) + "."
        suffix_q = f"&id={rng.randint(100, 99999)}" if "?" in path and rng.random() < 0.3 else ""
        url = f"{scheme}://{sub}{domain}{path}{suffix_q}"
        records.append({"url": url, "label": "benign", "source": "synthetic_benign"})

    # 2. Phishing / credential harvesting
    for i in range(count_per_class):
        brand = rng.choice(SPOOF_BRANDS)
        tld = rng.choice(PHISH_TLDS)
        lure = rng.choice(PHISH_SUFFIXES)
        variant = i % 5
        if variant == 0:
            # Brand spoofing hyphenated domain
            host = f"{brand}-{lure}-{_rand_token(rng, 4)}.{tld}"
            path = rng.choice(["/login", "/kyc/update", "/verify-otp", "/signin.php"])
            url = f"https://{host}{path}"
        elif variant == 1:
            # Deep subdomain brand spoof
            host = f"{brand}.secure.verify-{_rand_token(rng, 5)}.{tld}"
            path = f"/session/{_rand_token(rng, 10)}/confirm"
            url = f"http://{host}{path}"
        elif variant == 2:
            # Homograph IDN or punycode across varied domains & login paths
            if rng.random() < 0.7:
                spoof = _make_homograph(brand, rng)
                host = f"{spoof}.{rng.choice(['com', 'net', 'org', 'xyz'])}"
            else:
                host = f"xn--{brand}-{_rand_token(rng, 3)}.{tld}"
            path = rng.choice(["/account/login", "/signin/verify", "/login", "/auth/otp"])
            url = f"https://{host}{path}"
        elif variant == 3:
            # Userinfo @ trick
            legit = rng.choice(["paypal.com", "google.com", "sbi.co.in"])
            host = f"{legit}@{_rand_token(rng, 7)}.{tld}"
            url = f"https://{host}/auth/verify"
        else:
            # Typosquatting
            typo = brand.replace("l", "1").replace("o", "0").replace("a", "aa")
            if typo == brand:
                typo = f"{brand}support"
            host = f"{typo}-{_rand_token(rng, 3)}.{tld}"
            url = f"https://{host}/billing/unlock?step=password"

        records.append({"url": url, "label": "phishing_credential", "source": "synthetic_phishing"})

    # 3. Malware delivery (APK droppers, raw IP executables, encrypted archive lures)
    apk_names = (
        "Urgent_Security_Fix.apk",
        "KYC_Verify_Update.apk",
        "Bank_Rewards_v4.apk",
        "System_Patch_2026.apk",
        "WhatsApp_Gold_Pro.apk",
        "Invoice_29481.zip",
        "Document_Scan.rar",
        "Payload_Installer.xapk",
    )
    for i in range(count_per_class):
        variant = i % 4
        fname = rng.choice(apk_names)
        if variant == 0:
            ip = f"{rng.randint(11, 223)}.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"
            port = rng.choice(["", ":8080", ":8443", ":9001"])
            url = f"http://{ip}{port}/dl/{_rand_token(rng, 6)}/{fname}"
        elif variant == 1:
            tld = rng.choice(PHISH_TLDS)
            brand = rng.choice(SPOOF_BRANDS)
            url = f"https://{brand}-app-update-{_rand_token(rng, 4)}.{tld}/files/{fname}"
        elif variant == 2:
            tld = rng.choice(PHISH_TLDS)
            url = f"http://cdn-{_rand_token(rng, 8)}.{tld}/bin/{fname}?dl=1&pass=chille"
        else:
            ip = f"{rng.randint(45, 198)}.{rng.randint(1, 254)}.{rng.randint(1, 254)}.{rng.randint(1, 254)}"
            url = f"http://{ip}/gate/{_rand_token(rng, 8)}/update.exe"

        records.append({"url": url, "label": "malware_delivery", "source": "synthetic_malware"})

    # 4. Suspicious redirects / cloaked TDS / auth-token tripwires
    shorteners = ("bit.ly", "tinyurl.com", "cutt.ly", "rb.gy", "is.gd", "shorturl.at")
    for i in range(count_per_class):
        variant = i % 4
        tld = rng.choice(PHISH_TLDS)
        if variant == 0:
            # Open redirect smuggling external target
            dest = f"https://{_rand_token(rng, 7)}.{tld}/claim-bonus"
            url = f"https://track-{_rand_token(rng, 5)}.{tld}/click?redirect={dest}&cid={rng.randint(10, 999)}"
        elif variant == 1:
            # Shortener with lure slug or tracking params
            short = rng.choice(shorteners)
            url = f"https://{short}/{_rand_token(rng, 7)}?utm_source=sms&ref=http://drop.{tld}/go"
        elif variant == 2:
            # Multi-hop redirect + auth token / tripwire
            url = f"https://go.{_rand_token(rng, 6)}.{tld}/out?next=https://login.{_rand_token(rng, 5)}.{tld}/&uid={_rand_token(rng, 10)}"
        else:
            # Double-slash path traversal / scheme redirect
            url = f"http://portal-{_rand_token(rng, 5)}.{tld}/r//https://bonus.{tld}/pay?token={_rand_token(rng, 12)}"

        records.append({"url": url, "label": "suspicious_redirect", "source": "synthetic_redirect"})

    rng.shuffle(records)
    for rec in records:
        assert rec["label"] in CLASSES
    return records


def write_synthetic_jsonl(out_path: Path, count_per_class: int = 1500, seed: int = 42) -> int:
    """Write synthetic records to a JSONL file."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    records = generate_synthetic_records(count_per_class=count_per_class, seed=seed)
    with out_path.open("w", encoding="utf-8") as fh:
        for rec in records:
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
    return len(records)


if __name__ == "__main__":
    target = Path(__file__).resolve().parents[2] / "data" / "raw" / "synthetic" / "synthetic_urls.jsonl"
    n = write_synthetic_jsonl(target)
    print(f"Generated {n} synthetic URLs -> {target}")
