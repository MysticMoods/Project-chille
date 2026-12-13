"""Download real webpage phishing snapshots, scam corpora, and scrape live Tranco benign DOMs."""

from __future__ import annotations

import argparse
import csv
import json
import ssl
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

import pyarrow.parquet as pq

from .dom_features import PageInput, parse_html_to_page_input

csv.field_size_limit(10_000_000)

PROJECT_DIR = Path(__file__).resolve().parents[2]
DEFAULT_RAW_DIR = PROJECT_DIR / "data" / "raw"
TRANCO_FEED_PATH = PROJECT_DIR.parent / "url-classifier" / "data" / "raw" / "feeds" / "tranco_benign.jsonl"

USER_AGENT = "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Mobile Safari/537.36"

PHISHING_SNAPSHOT_SHARDS = (
    "https://huggingface.co/datasets/nyuuzyou/phishing-snapshots/resolve/main/data/train-00000-of-00028.parquet",
    "https://huggingface.co/datasets/nyuuzyou/phishing-snapshots/resolve/main/data/train-00001-of-00028.parquet",
)
SCAMWEB_PREVIEW_URL = (
    "https://huggingface.co/datasets/kirco567/ScamWeb-Dataset/resolve/main/preview/full-00000-of-00001.parquet"
)
EALVARADOB_TEXTS_URL = (
    "https://huggingface.co/datasets/ealvaradob/phishing-dataset/resolve/main/texts.json"
)
PHISHING_EMAIL_CSV_URL = (
    "https://huggingface.co/datasets/zefang-liu/phishing-email-dataset/resolve/main/Phishing_Email.csv"
)


def _download_file(url: str, dest: Path, timeout: int = 120) -> Path:
    dest.parent.mkdir(parents=True, exist_ok=True)
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp, dest.open("wb") as fh:
        while True:
            chunk = resp.read(1024 * 256)
            if not chunk:
                break
            fh.write(chunk)
    return dest


def _safe_str_list(val: object, limit: int = 12) -> list[str]:
    if val is None:
        return []
    if isinstance(val, list):
        out: list[str] = []
        for item in val[:limit]:
            if isinstance(item, dict):
                parts = [str(item.get(k) or "") for k in ("type", "name", "placeholder", "id") if item.get(k)]
                if parts:
                    out.append(" ".join(parts))
            elif item is not None:
                out.append(str(item))
        return out
    if isinstance(val, str):
        s = val.strip()
        if s.startswith("["):
            try:
                parsed = json.loads(s)
                if isinstance(parsed, list):
                    return _safe_str_list(parsed, limit=limit)
            except json.JSONDecodeError:
                pass
        return [s] if s else []
    return []


def _classify_phishing_snapshot(url: str, title: str, text: str) -> str:
    combined = f"{url} {title} {text}".lower()
    if any(k in combined for k in (".apk", "install update", "download apk", "security patch", ".exe")):
        return "malware_apk_lure"
    if any(k in combined for k in ("won a prize", "lottery", "claim reward", "cashback", "support helpline", "toll free", "refund", "gift card", "upi")):
        return "financial_or_support_scam"
    return "credential_phishing"


def fetch_phishing_snapshots(raw_dir: Path, max_rows: int = 8000) -> int:
    """Download phishing-snapshots parquet shards, extract DOM columns, and remove raw parquets."""
    out_path = raw_dir / "phishing_snapshots.jsonl"
    cols = [
        "url", "final_url", "title", "extracted_text", "form_actions",
        "input_fields", "iframe_srcs", "redirect_chain", "has_password_field",
    ]
    written = 0
    with out_path.open("w", encoding="utf-8") as out_fh:
        for idx, shard_url in enumerate(PHISHING_SNAPSHOT_SHARDS):
            if written >= max_rows:
                break
            tmp_pq = raw_dir / f"_tmp_snapshots_{idx}.parquet"
            try:
                print(f"[DL] Downloading phishing-snapshots shard {idx}...")
                _download_file(shard_url, tmp_pq, timeout=180)
                table = pq.read_table(tmp_pq, columns=cols)
                for row in table.to_pylist():
                    if written >= max_rows:
                        break
                    url = str(row.get("url") or "").strip()
                    title = str(row.get("title") or "").strip()
                    text = str(row.get("extracted_text") or "").strip()
                    if not url or (not title and len(text) < 25):
                        continue

                    raw_inputs = row.get("input_fields")
                    input_types: list[str] = []
                    input_names: list[str] = []
                    if isinstance(raw_inputs, list):
                        for item in raw_inputs[:16]:
                            if isinstance(item, dict):
                                input_types.append(str(item.get("type") or "text"))
                                input_names.append(str(item.get("name") or item.get("placeholder") or item.get("id") or ""))
                            else:
                                input_types.append("text")
                                input_names.append(str(item))
                    elif row.get("has_password_field"):
                        input_types.append("password")
                        input_names.append("password")

                    form_actions = _safe_str_list(row.get("form_actions"), limit=8)
                    redirects = _safe_str_list(row.get("redirect_chain"), limit=10)
                    iframes = _safe_str_list(row.get("iframe_srcs"), limit=8)

                    rec = {
                        "url": url,
                        "final_url": str(row.get("final_url") or url),
                        "title": title[:200],
                        "headings": [],
                        "visible_text": text[:1600],
                        "cta_texts": [],
                        "form_actions": form_actions,
                        "input_types": input_types,
                        "input_names": input_names,
                        "hidden_iframe_count": len(iframes),
                        "redirect_depth": max(0, len(redirects) - 1),
                        "label": _classify_phishing_snapshot(url, title, text),
                        "source": "hf:phishing-snapshots",
                    }
                    out_fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
                    written += 1
            finally:
                if tmp_pq.exists():
                    tmp_pq.unlink()
    print(f"[OK] phishing_snapshots: saved {written} DOM snapshots -> {out_path}")
    return written


def fetch_scamweb_preview(raw_dir: Path) -> int:
    """Download ScamWeb-Dataset preview parquet and map scam/benign samples."""
    out_path = raw_dir / "scamweb_preview.jsonl"
    tmp_pq = raw_dir / "_tmp_scamweb.parquet"
    written = 0
    try:
        _download_file(SCAMWEB_PREVIEW_URL, tmp_pq, timeout=60)
        cols = ["category", "url", "title", "scam_type", "description"]
        table = pq.read_table(tmp_pq, columns=cols)
        with out_path.open("w", encoding="utf-8") as fh:
            for row in table.to_pylist():
                url = str(row.get("url") or "").strip()
                title = str(row.get("title") or "").strip()
                desc = str(row.get("description") or "").strip()
                cat = str(row.get("category") or "").lower()
                scam_type = str(row.get("scam_type") or "").lower()
                if not url and not title:
                    continue
                if "benign" in cat or "legit" in cat or not scam_type or scam_type == "none":
                    label = "benign_content"
                elif any(k in scam_type or k in desc.lower() for k in ("apk", "malware", "download", "software")):
                    label = "malware_apk_lure"
                elif any(k in scam_type or k in cat for k in ("phish", "credential", "login")):
                    label = "credential_phishing"
                else:
                    label = "financial_or_support_scam"

                rec = {
                    "url": url or "https://scamweb.example.invalid/",
                    "final_url": url or "https://scamweb.example.invalid/",
                    "title": title[:200],
                    "headings": [str(row.get("scam_type") or "")],
                    "visible_text": desc[:1500],
                    "cta_texts": [],
                    "form_actions": [],
                    "input_types": [],
                    "input_names": [],
                    "hidden_iframe_count": 0,
                    "redirect_depth": 0,
                    "label": label,
                    "source": "hf:scamweb",
                }
                fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
                written += 1
    finally:
        if tmp_pq.exists():
            tmp_pq.unlink()
    print(f"[OK] scamweb_preview: saved {written} rows -> {out_path}")
    return written


def fetch_phishing_text_corpora(raw_dir: Path, max_per_source: int = 8000) -> int:
    """Download ealvaradob/texts.json and zefang-liu/Phishing_Email.csv for social-engineering text."""
    out_path = raw_dir / "phishing_texts.jsonl"
    written = 0

    with out_path.open("w", encoding="utf-8") as out_fh:
        # 1. ealvaradob/phishing-dataset texts.json
        tmp_json = raw_dir / "_tmp_ealvaradob_texts.json"
        try:
            _download_file(EALVARADOB_TEXTS_URL, tmp_json, timeout=120)
            data = json.loads(tmp_json.read_text(encoding="utf-8", errors="ignore"))
            items = data if isinstance(data, list) else data.get("data", [])
            count_e = 0
            for idx, item in enumerate(items):
                if count_e >= max_per_source:
                    break
                text = str(item.get("text") or "").strip()
                lbl = item.get("label")
                if len(text) < 25:
                    continue
                is_phish = str(lbl).lower() in ("1", "true", "phishing", "spam")
                label = "credential_phishing" if is_phish else "benign_content"
                rec = {
                    "url": f"https://text-corpus-{idx}.example.invalid/message",
                    "final_url": f"https://text-corpus-{idx}.example.invalid/message",
                    "title": text[:90],
                    "headings": [],
                    "visible_text": text[:1500],
                    "cta_texts": [],
                    "form_actions": [],
                    "input_types": [],
                    "input_names": [],
                    "hidden_iframe_count": 0,
                    "redirect_depth": 0,
                    "label": label,
                    "source": "hf:ealvaradob_texts",
                }
                out_fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
                count_e += 1
                written += 1
            print(f"[OK] ealvaradob_texts: saved {count_e} rows")
        except Exception as exc:  # noqa: BLE001
            print(f"[WARN] ealvaradob_texts failed: {exc}")
        finally:
            if tmp_json.exists():
                tmp_json.unlink()

        # 2. zefang-liu/phishing-email-dataset
        tmp_csv = raw_dir / "_tmp_phishing_email.csv"
        try:
            _download_file(PHISHING_EMAIL_CSV_URL, tmp_csv, timeout=120)
            count_z = 0
            with tmp_csv.open("r", encoding="utf-8", errors="ignore", newline="") as fh:
                reader = csv.DictReader(fh)
                for idx, row in enumerate(reader):
                    if count_z >= max_per_source:
                        break
                    text = (row.get("Email Text") or "").strip()
                    etype = (row.get("Email Type") or "").lower()
                    if len(text) < 25:
                        continue
                    if "phishing" in etype:
                        label = (
                            "financial_or_support_scam"
                            if any(k in text.lower() for k in ("lottery", "prize", "million", "wire", "refund", "invoice"))
                            else "credential_phishing"
                        )
                    else:
                        label = "benign_content"
                    rec = {
                        "url": f"https://email-corpus-{idx}.example.invalid/view",
                        "final_url": f"https://email-corpus-{idx}.example.invalid/view",
                        "title": text[:90],
                        "headings": [],
                        "visible_text": text[:1500],
                        "cta_texts": [],
                        "form_actions": [],
                        "input_types": [],
                        "input_names": [],
                        "hidden_iframe_count": 0,
                        "redirect_depth": 0,
                        "label": label,
                        "source": "hf:phishing_emails",
                    }
                    out_fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
                    count_z += 1
                    written += 1
            print(f"[OK] phishing_emails: saved {count_z} rows")
        except Exception as exc:  # noqa: BLE001
            print(f"[WARN] phishing_emails failed: {exc}")
        finally:
            if tmp_csv.exists():
                tmp_csv.unlink()

    return written


def _fetch_one_benign_site(url: str, timeout: float = 4.0) -> dict[str, object] | None:
    ctx = ssl.create_default_context()
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "text/html"})
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            ctype = (resp.headers.get("Content-Type") or "").lower()
            if "text/html" not in ctype and "application/xhtml" not in ctype:
                return None
            raw_html = resp.read(200_000).decode("utf-8", errors="ignore")
            final_url = resp.geturl() or url
        page: PageInput = parse_html_to_page_input(url=url, html=raw_html, final_url=final_url)
        if not page.title and len(page.visible_text) < 40:
            return None
        return {
            "url": page.url,
            "final_url": page.final_url,
            "title": page.title,
            "headings": page.headings,
            "visible_text": page.visible_text,
            "cta_texts": page.cta_texts,
            "form_actions": page.form_actions,
            "input_types": page.input_types,
            "input_names": page.input_names,
            "hidden_iframe_count": page.hidden_iframe_count,
            "redirect_depth": 0,
            "label": "benign_content",
            "source": "live:tranco_benign",
        }
    except Exception:  # noqa: BLE001
        return None


def scrape_tranco_benign(raw_dir: Path, target_pages: int = 1200) -> int:
    """Concurrently fetch live HTML DOMs from top Tranco benign domains."""
    out_path = raw_dir / "tranco_live_benign.jsonl"
    if not TRANCO_FEED_PATH.exists():
        print(f"[WARN] Tranco feed not found at {TRANCO_FEED_PATH}, skipping live scrape")
        return 0

    candidate_urls: list[str] = []
    seen_hosts: set[str] = set()
    with TRANCO_FEED_PATH.open("r", encoding="utf-8") as fh:
        for line in fh:
            obj = json.loads(line)
            u = obj["url"]
            # Use root + occasional login/docs paths on top domains
            base = u.split("/", 3)[:3]
            root_url = "/".join(base) + "/"
            if root_url not in seen_hosts:
                seen_hosts.add(root_url)
                candidate_urls.append(root_url)
            if len(candidate_urls) >= target_pages * 3:
                break

    written = 0
    with out_path.open("w", encoding="utf-8") as out_fh:
        with ThreadPoolExecutor(max_workers=24) as pool:
            futures = [pool.submit(_fetch_one_benign_site, u) for u in candidate_urls]
            for fut in as_completed(futures):
                res = fut.result()
                if res is not None:
                    out_fh.write(json.dumps(res, ensure_ascii=False) + "\n")
                    written += 1
                    if written % 250 == 0:
                        print(f"  scraped {written}/{target_pages} live benign pages...", flush=True)
                if written >= target_pages:
                    for pending in futures:
                        pending.cancel()
                    break

    print(f"[OK] tranco_live_benign: scraped {written} real benign DOMs -> {out_path}")
    return written


def main() -> None:
    parser = argparse.ArgumentParser(description="Download & scrape real webpage DOM/text datasets.")
    parser.add_argument("--raw-dir", type=Path, default=DEFAULT_RAW_DIR)
    parser.add_argument("--max-snapshots", type=int, default=8000)
    parser.add_argument("--max-text-per-source", type=int, default=6000)
    parser.add_argument("--target-benign-scrape", type=int, default=1200)
    args = parser.parse_args()

    args.raw_dir.mkdir(parents=True, exist_ok=True)
    fetch_phishing_snapshots(args.raw_dir, max_rows=args.max_snapshots)
    fetch_scamweb_preview(args.raw_dir)
    fetch_phishing_text_corpora(args.raw_dir, max_per_source=args.max_text_per_source)
    scrape_tranco_benign(args.raw_dir, target_pages=args.target_benign_scrape)


if __name__ == "__main__":
    main()
