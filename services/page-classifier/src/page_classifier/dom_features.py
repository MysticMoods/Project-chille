"""Deterministic DOM & webpage text formatting and 18-dim structural feature extraction."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

import tldextract
from bs4 import BeautifulSoup

from .constants import (
    APK_LURE_HINTS,
    BRAND_KEYWORDS,
    CREDENTIAL_HINTS,
    FINANCIAL_SCAM_HINTS,
    HIGH_RISK_TLDS,
    NUM_DOM_FEATURES,
    OTP_HINTS,
    PAYMENT_HINTS,
    URGENCY_HINTS,
)

_TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())
_WS_RE = re.compile(r"\s+")


@dataclass
class PageInput:
    """Normalized webpage snapshot extracted either by Chromium or offline HTML parser."""

    url: str
    final_url: str = ""
    title: str = ""
    headings: list[str] = field(default_factory=list)
    visible_text: str = ""
    cta_texts: list[str] = field(default_factory=list)
    form_actions: list[str] = field(default_factory=list)
    input_types: list[str] = field(default_factory=list)
    input_names: list[str] = field(default_factory=list)
    hidden_iframe_count: int = 0
    redirect_depth: int = 0


def _clean_text(s: str, max_len: int = 1400) -> str:
    return _WS_RE.sub(" ", s or "").strip()[:max_len]


def _host_and_etld(raw_url: str) -> tuple[str, str, str, str]:
    u = (raw_url or "").strip()
    if u and "://" not in u:
        u = f"http://{u}"
    try:
        parts = urlsplit(u)
        scheme = (parts.scheme or "http").lower()
        host = (parts.hostname or "").lower().rstrip(".")
        path = parts.path or "/"
    except ValueError:
        return "http", "", "", "/"
    if not host:
        return scheme, "", "", path
    ext = _TLD_EXTRACTOR(host)
    etld = f"{ext.domain}.{ext.suffix}" if ext.domain and ext.suffix else host
    tld = ext.suffix.split(".")[-1].lower() if ext.suffix else ""
    return scheme, host, etld, path


def _is_ip(host: str) -> bool:
    if not host:
        return False
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def format_page_text(page: PageInput) -> str:
    """Build compact structured text prompt for the Transformer backbone."""
    target_url = page.final_url or page.url
    _, host, _, path = _host_and_etld(target_url)
    headings = " ; ".join(_clean_text(h, 120) for h in page.headings[:6] if h.strip())
    ctas = " ; ".join(_clean_text(c, 80) for c in page.cta_texts[:8] if c.strip())
    inputs = " ".join(
        f"{t}:{n}" for t, n in zip(page.input_types[:10], page.input_names[:10])
    ).strip()
    body = _clean_text(page.visible_text, 1200)

    segments = [
        f"URL: {host}{path[:120]}",
        f"TITLE: {_clean_text(page.title, 180)}",
    ]
    if headings:
        segments.append(f"HEADINGS: {headings}")
    if ctas:
        segments.append(f"CTAS: {ctas}")
    if inputs:
        segments.append(f"FORMS: {inputs}")
    if body:
        segments.append(f"TEXT: {body}")
    return " | ".join(segments)


def extract_dom_structural_features(page: PageInput) -> list[float]:
    """Extract 18 deterministic DOM + URL structural features."""
    target_url = page.final_url or page.url
    scheme, host, etld, _ = _host_and_etld(target_url)

    input_types_lower = [t.lower() for t in page.input_types]
    input_meta_lower = " ".join(page.input_names + page.input_types).lower()
    full_text_lower = " ".join(
        [page.title, " ".join(page.headings), " ".join(page.cta_texts), page.visible_text, input_meta_lower]
    ).lower()

    has_password = 1.0 if ("password" in input_types_lower or "password" in input_meta_lower) else 0.0
    has_otp = 1.0 if any(h in input_meta_lower or h in full_text_lower for h in OTP_HINTS) else 0.0
    has_payment = 1.0 if any(h in input_meta_lower or h in full_text_lower for h in PAYMENT_HINTS) else 0.0

    external_form = 0.0
    for act in page.form_actions:
        act_s = (act or "").strip()
        if act_s.startswith(("http://", "https://", "//")):
            _, _, act_etld, _ = _host_and_etld(act_s)
            if act_etld and etld and act_etld != etld:
                external_form = 1.0
                break

    form_count = max(len(page.form_actions), 1 if page.input_types else 0)
    input_count = len(page.input_types)

    has_apk = 1.0 if any(h in full_text_lower or h in target_url.lower() for h in APK_LURE_HINTS) else 0.0
    has_urgency = 1.0 if any(h in full_text_lower for h in URGENCY_HINTS) else 0.0
    has_fin_scam = 1.0 if any(h in full_text_lower for h in FINANCIAL_SCAM_HINTS) else 0.0
    has_cred_lure = 1.0 if any(h in full_text_lower for h in CREDENTIAL_HINTS) else 0.0

    etld_root = etld.split(".")[0] if etld else host
    title_and_head = f"{page.title} {' '.join(page.headings[:3])}".lower()
    brand_mentions = [b for b in BRAND_KEYWORDS if b in title_and_head]
    brand_mismatch = (
        1.0
        if (brand_mentions and not any(etld_root in (b, f"{b}bank", f"{b}accounts") for b in brand_mentions))
        else 0.0
    )

    tld = etld.split(".")[-1] if "." in etld else ""
    has_copyright = 1.0 if ("copyright" in full_text_lower or "©" in full_text_lower) else 0.0

    vec = [
        has_password,
        has_otp,
        has_payment,
        external_form,
        min(form_count / 5.0, 2.0),
        min(input_count / 12.0, 2.0),
        min(page.hidden_iframe_count / 3.0, 2.0),
        min(page.redirect_depth / 5.0, 2.0),
        has_apk,
        has_urgency,
        has_fin_scam,
        has_cred_lure,
        brand_mismatch,
        1.0 if scheme == "https" else 0.0,
        1.0 if _is_ip(host) else 0.0,
        1.0 if tld in HIGH_RISK_TLDS else 0.0,
        min(len(page.visible_text) / 1500.0, 2.0),
        has_copyright,
    ]
    assert len(vec) == NUM_DOM_FEATURES
    return vec


def parse_html_to_page_input(
    url: str,
    html: str,
    final_url: str = "",
    redirect_depth: int = 0,
) -> PageInput:
    """Parse raw HTML string into a normalized PageInput using BeautifulSoup."""
    soup = BeautifulSoup(html or "", "html.parser")
    for tag in soup(["script", "style", "noscript", "svg"]):
        tag.decompose()

    title = soup.title.get_text(" ", strip=True) if soup.title else ""
    headings = [h.get_text(" ", strip=True) for h in soup.find_all(["h1", "h2", "h3"])[:8]]

    cta_texts: list[str] = []
    for el in soup.find_all(["button", "a"]):
        txt = el.get_text(" ", strip=True)
        if txt and 2 <= len(txt) <= 80:
            cta_texts.append(txt)
        if len(cta_texts) >= 12:
            break

    form_actions = [str(f.get("action") or "") for f in soup.find_all("form")[:8]]
    input_types: list[str] = []
    input_names: list[str] = []
    for inp in soup.find_all(["input", "select", "textarea"])[:16]:
        itype = str(inp.get("type") or inp.name or "text")
        iname = " ".join(
            str(inp.get(attr) or "")
            for attr in ("name", "id", "placeholder", "aria-label")
        ).strip()
        input_types.append(itype)
        input_names.append(iname)

    hidden_iframes = 0
    for ifr in soup.find_all("iframe"):
        style = str(ifr.get("style") or "").lower()
        w = str(ifr.get("width") or "")
        h = str(ifr.get("height") or "")
        if "display:none" in style or "visibility:hidden" in style or w in ("0", "1") or h in ("0", "1"):
            hidden_iframes += 1

    visible_text = _clean_text(soup.get_text(" ", strip=True), 2000)

    return PageInput(
        url=url,
        final_url=final_url or url,
        title=title,
        headings=headings,
        visible_text=visible_text,
        cta_texts=cta_texts,
        form_actions=form_actions,
        input_types=input_types,
        input_names=input_names,
        hidden_iframe_count=hidden_iframes,
        redirect_depth=redirect_depth,
    )
