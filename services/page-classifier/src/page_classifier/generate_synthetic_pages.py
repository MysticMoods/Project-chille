"""Diverse synthetic mobile DOM & social-engineering webpage generator (with hard negatives)."""

from __future__ import annotations

import random

from .constants import PAGE_CLASSES

BENIGN_PORTALS = (
    ("github.com", "GitHub Releases", "Download verified open-source Android APK release and SHA-256 checksums.", ["Download APK", "View Checksums"], ["text"], ["q"], "/releases"),
    ("f-droid.org", "F-Droid Free Software Repository", "Installable catalog of free and open-source Android applications verified by reproducible builds.", ["Download APK", "Source Code"], ["text"], ["q"], "/packages"),
    ("accounts.google.com", "Sign in - Google Accounts", "Use your Google Account to sign in securely to the connected application.", ["Next", "Create account"], ["email", "password"], ["identifier", "Passwd"], "/signin"),
    ("docs.python.org", "Python Standard Library Documentation", "Official technical reference and API specification. Copyright Python Software Foundation.", ["Previous", "Next"], ["text"], ["q"], "/search"),
    ("sbi.co.in", "State Bank of India - Personal Banking", "Welcome to OnlineSBI personal banking. Never share your OTP or password with anyone. Copyright State Bank of India.", ["Login", "Continue to Login"], ["text", "password"], ["userName", "password"], "/login.htm"),
    ("stripe.com", "Stripe Billing Documentation", "Configure webhooks, payment intents, and subscription invoices using our REST API. Copyright Stripe Inc.", ["Read API docs", "Get API keys"], ["text"], ["search"], "/docs"),
    ("hdfcbank.com", "HDFC Bank NetBanking Login", "Enter your Customer ID to access NetBanking securely. Copyright HDFC Bank Ltd.", ["Continue", "Forgot Customer ID"], ["text"], ["fldLoginUserId"], "/netbanking"),
    ("npmjs.com", "npm Registry Package Documentation", "Install JavaScript and TypeScript libraries cleanly with lockfile verification.", ["Install", "Repository"], ["text"], ["q"], "/search"),
    ("wikipedia.org", "Wikipedia Encyclopedia Article", "Freely editable encyclopedia covering science, security protocols, and engineering.", ["Contents", "References"], ["text"], ["search"], "/w/index.php"),
)

SPOOF_BRANDS = (
    ("PayPal", "paypal"),
    ("SBI", "sbi"),
    ("HDFC Bank", "hdfc"),
    ("ICICI Bank", "icici"),
    ("Paytm", "paytm"),
    ("PhonePe", "phonepe"),
    ("Google Pay", "gpay"),
    ("WhatsApp", "whatsapp"),
    ("Microsoft 365", "microsoft"),
    ("Apple ID", "apple"),
    ("Amazon", "amazon"),
    ("Binance", "binance"),
    ("FedEx", "fedex"),
    ("DHL Express", "dhl"),
    ("Telegram", "telegram"),
    ("Netflix", "netflix"),
)

SCAM_TLDS = ("xyz", "top", "icu", "click", "shop", "cfd", "tk", "info", "work", "vip")


def _tok(rng: random.Random, n: int = 5) -> str:
    return "".join(rng.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(n))


def generate_synthetic_pages(per_class: int = 2000, seed: int = 42) -> list[dict[str, object]]:
    """Generate diverse non-duplicate synthetic DOM captures across all 4 intent classes."""
    rng = random.Random(seed)
    records: list[dict[str, object]] = []

    # 1. Benign content
    benign_topics = (
        "API documentation and developer guide",
        "Verified release build notes and checksums",
        "Two-factor authentication security guide",
        "Quarterly product changelog and benchmarks",
        "Account settings and privacy controls",
        "Customer support knowledge base article",
    )
    for i in range(per_class):
        domain, base_title, body, ctas, itypes, inames, action = rng.choice(BENIGN_PORTALS)
        ver = f"v{rng.randint(1, 9)}.{rng.randint(0, 9)}.{rng.randint(0, 19)}"
        topic = rng.choice(benign_topics)
        title = f"{base_title} ({ver} #{i % 97})"
        records.append({
            "url": f"https://{domain}/{_tok(rng, 5)}",
            "final_url": f"https://{domain}/{_tok(rng, 5)}",
            "title": title,
            "headings": [title],
            "visible_text": f"{body} Topic: {topic}. Build {ver}. Copyright {domain}.",
            "cta_texts": ctas,
            "form_actions": [action] if action else [],
            "input_types": itypes,
            "input_names": inames,
            "hidden_iframe_count": 0,
            "redirect_depth": 0,
            "label": "benign_content",
            "source": "synthetic:benign_page",
        })

    # 2. Credential phishing (including passwordless OTP/PIN/KYC/seed-phrase forms)
    phish_headers = (
        "Urgent KYC Verification Required",
        "Security Alert: Account Temporarily Restricted",
        "Action Required: Confirm Your Identity",
        "Billing Verification Failed — Update Details",
        "Unusual Sign-In Blocked — Verify Now",
    )
    phish_bodies = (
        "Your {brand} profile has been flagged for incomplete verification (Ref #{ref}). Enter your mobile number, PAN card, and 6-digit OTP within {hrs} hours to avoid permanent suspension.",
        "An unauthorized login attempt was detected on your {brand} account from {city}. Confirm your login ID, password, and PIN immediately to restore full access.",
        "Mandatory security migration for {brand} users: validate your 12-word recovery seed phrase and passcode before midnight (Ticket {ref}).",
        "Your recent {brand} transaction was held. Re-enter your card number, expiry date, CVV, and registered phone number to unlock.",
    )
    cities = ("Mumbai", "Singapore", "Frankfurt", "Lagos", "London", "Unknown Proxy")
    for i in range(per_class):
        brand_name, brand_slug = rng.choice(SPOOF_BRANDS)
        tld = rng.choice(SCAM_TLDS)
        host = f"{brand_slug}-verify-{_tok(rng, 5)}.{tld}"
        title = f"{brand_name} — {rng.choice(phish_headers)}"
        body = rng.choice(phish_bodies).format(
            brand=brand_name,
            ref=_tok(rng, 6).upper(),
            hrs=rng.choice([2, 6, 12, 24]),
            city=rng.choice(cities),
        )
        form_choice = i % 4
        if form_choice == 0:
            itypes, inames = ["tel", "text", "text"], ["mobile", "pan_number", "otp_code"]
            ctas = ["Verify & Restore Access", "Submit OTP"]
        elif form_choice == 1:
            itypes, inames = ["text", "password", "number"], ["userid", "password", "pin"]
            ctas = ["Sign In & Confirm", "Unlock Account"]
        elif form_choice == 2:
            itypes, inames = ["text", "textarea"], ["wallet_addr", "seed_phrase"]
            ctas = ["Validate Wallet", "Restore Access"]
        else:
            itypes, inames = ["text", "text", "text"], ["cardnumber", "expiry", "cvv"]
            ctas = ["Update Payment Method"]

        ext_collector = f"https://collect-{_tok(rng, 5)}.{tld}/submit.php" if rng.random() < 0.6 else "/post"
        records.append({
            "url": f"https://{host}/auth/login",
            "final_url": f"https://{host}/auth/verify",
            "title": title,
            "headings": [title],
            "visible_text": body,
            "cta_texts": ctas,
            "form_actions": [ext_collector],
            "input_types": itypes,
            "input_names": inames,
            "hidden_iframe_count": 1 if rng.random() < 0.3 else 0,
            "redirect_depth": rng.randint(1, 3),
            "label": "credential_phishing",
            "source": "synthetic:phishing_page",
        })

    # 3. Malware / APK lures (diverse headlines, file names, permissions, sizes)
    apk_headlines = (
        "Critical Android Security Update Required",
        "{brand} Support Helper APK Required",
        "Urgent System Patch Available for Android",
        "Download {brand} Gold Pro Mod APK",
        "Encrypted Parcel Invoice Viewer Required",
        "Verify Device with Official {brand} Installer",
    )
    apk_actions = (
        "enable Install from Unknown Sources and grant Accessibility permission",
        "allow SMS and overlay permissions to finish KYC verification",
        "tap Install Package after downloading ({size} MB) to protect your banking session",
        "extract the password-protected archive (pass: chille{yr}) and install the APK",
    )
    apk_prefixes = ("Urgent_Security_Fix", "KYC_Verify", "System_Patch", "Support_Helper", "Gold_Pro", "Bank_Shield", "Invoice_Viewer")
    for i in range(per_class):
        brand_name, brand_slug = rng.choice(SPOOF_BRANDS)
        tld = rng.choice(SCAM_TLDS)
        host = f"{brand_slug}-update-{_tok(rng, 5)}.{tld}"
        ver = f"v{rng.randint(2, 9)}.{rng.randint(0, 9)}"
        ext = rng.choice([".apk", ".apk", ".xapk", ".zip"])
        fname = f"{brand_slug}_{rng.choice(apk_prefixes)}_{ver}{ext}"
        title = rng.choice(apk_headlines).format(brand=brand_name)
        instr = rng.choice(apk_actions).format(size=round(rng.uniform(3.2, 24.5), 1), yr=rng.randint(2024, 2026))
        body = (
            f"Warning: {brand_name} requires {fname} on your Android device (Build #{_tok(rng, 4)}). "
            f"Download {fname} immediately, then {instr}."
        )
        records.append({
            "url": f"https://{host}/dl/{fname}",
            "final_url": f"https://{host}/dl/{fname}",
            "title": title,
            "headings": [title],
            "visible_text": body,
            "cta_texts": [f"Download {fname}", "Install Update Now"],
            "form_actions": [],
            "input_types": [],
            "input_names": [],
            "hidden_iframe_count": 1 if rng.random() < 0.4 else 0,
            "redirect_depth": rng.randint(0, 2),
            "label": "malware_apk_lure",
            "source": "synthetic:apk_lure",
        })

    # 4. Financial / UPI / Tech-Support scams
    scam_headers = (
        "Congratulations! Claim Your {brand} Cashback Reward",
        "Browser Security Warning — Call Support Helpline",
        "Parcel Customs Fee Pending — Immediate Payment",
        "Exclusive {brand} Airdrop Bonus Live",
        "Refund Approved: Collect Rs {amt} via UPI",
    )
    scam_bodies = (
        "You have won Rs {amt} instant cashback from {brand} (Voucher {ref}). Tap Claim Reward and approve the UPI collect request in your payment app.",
        "Critical alert: your browser and {brand} session are compromised! Call our toll-free tech support helpline +1-800-555-{num} immediately.",
        "Your {brand} courier parcel #{ref} is held at customs. Pay the small clearance fee of $2.99 today to avoid return.",
        "Verified {brand} reward campaign: verify your wallet address or UPI ID to claim double bonus funds within 15 minutes.",
    )
    for i in range(per_class):
        brand_name, brand_slug = rng.choice(SPOOF_BRANDS)
        tld = rng.choice(SCAM_TLDS)
        host = f"promo-{brand_slug}-{_tok(rng, 5)}.{tld}"
        amt = rng.choice([1500, 2500, 5000, 10000, 25000])
        ref = _tok(rng, 6).upper()
        title = rng.choice(scam_headers).format(brand=brand_name, amt=amt)
        body = rng.choice(scam_bodies).format(
            brand=brand_name, amt=amt, ref=ref, num=rng.randint(1000, 9999)
        )
        records.append({
            "url": f"https://{host}/claim",
            "final_url": f"https://{host}/claim?step=pay",
            "title": title,
            "headings": [title],
            "visible_text": body,
            "cta_texts": ["Claim Instant Cashback", "Approve UPI Payment"],
            "form_actions": [],
            "input_types": ["tel"] if i % 2 == 0 else [],
            "input_names": ["upi_id"] if i % 2 == 0 else [],
            "hidden_iframe_count": 0,
            "redirect_depth": rng.randint(0, 2),
            "label": "financial_or_support_scam",
            "source": "synthetic:scam_page",
        })

    rng.shuffle(records)
    for r in records:
        assert r["label"] in PAGE_CLASSES
    return records
