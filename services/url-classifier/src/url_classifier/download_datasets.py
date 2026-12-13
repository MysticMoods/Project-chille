"""Download open benign & threat URL feeds (Tranco, URLhaus, OpenPhish)."""

from __future__ import annotations

import argparse
import csv
import io
import json
import urllib.request
import zipfile
from pathlib import Path

USER_AGENT = "ProjectChille-DatasetBuilder/1.0"
DEFAULT_FEEDS_DIR = Path(__file__).resolve().parents[2] / "data" / "raw" / "feeds"

TRANCO_LIST_URL = "https://tranco-list.eu/top-1m.csv.zip"
PHISHING_DB_URL = (
    "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-links-ACTIVE.txt"
)
OPENPHISH_FEED_URL = "https://openphish.com/feed.txt"


def _fetch_bytes(url: str, timeout: int = 30) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def download_tranco(out_file: Path, max_domains: int = 20000) -> int:
    """Download Tranco top-1M benign domains and convert to URLs."""
    raw_zip = _fetch_bytes(TRANCO_LIST_URL, timeout=45)
    records: list[dict[str, str]] = []
    # Diverse benign subdomain + path templates (shallow, deep, .html, API, query)
    sub_variants = ("", "", "www.", "docs.", "support.", "blog.", "en.", "developer.")
    path_variants = (
        "/",
        "/about",
        "/docs/getting-started/overview.html",
        "/3/library/reference/index.html",
        "/en/latest/guide/configuration.html",
        "/wiki/Network_security",
        "/articles/2026/12/release-notes",
        "/login",
        "/support/kb/articles/49201",
        "/pricing",
        "/blog/engineering/architecture-deep-dive",
        "/search?q=documentation&page=2",
        "/api/v2/users/profile",
    )

    with zipfile.ZipFile(io.BytesIO(raw_zip)) as zf:
        csv_name = zf.namelist()[0]
        with zf.open(csv_name) as member:
            reader = csv.reader(io.TextIOWrapper(member, encoding="utf-8", errors="ignore"))
            for idx, row in enumerate(reader):
                if idx >= max_domains or len(row) < 2:
                    break
                domain = row[1].strip().lower()
                if not domain:
                    continue
                sub = sub_variants[idx % len(sub_variants)]
                if sub and domain.count(".") > 1:
                    sub = ""
                path = path_variants[idx % len(path_variants)]
                records.append({"url": f"https://{sub}{domain}{path}", "label": "benign", "source": "tranco"})

    out_file.parent.mkdir(parents=True, exist_ok=True)
    with out_file.open("w", encoding="utf-8") as fh:
        for rec in records:
            fh.write(json.dumps(rec) + "\n")
    return len(records)


def download_phishing_db(out_file: Path, max_urls: int = 15000) -> int:
    """Download active phishing URLs from Phishing.Database community repository."""
    raw_text = _fetch_bytes(PHISHING_DB_URL, timeout=45).decode("utf-8", errors="ignore")
    records: list[dict[str, str]] = []
    for line in raw_text.splitlines():
        if len(records) >= max_urls:
            break
        url = line.strip()
        if url.startswith(("http://", "https://")):
            records.append({"url": url, "label": "phishing_credential", "source": "phishing_db"})

    out_file.parent.mkdir(parents=True, exist_ok=True)
    with out_file.open("w", encoding="utf-8") as fh:
        for rec in records:
            fh.write(json.dumps(rec) + "\n")
    return len(records)


def download_openphish(out_file: Path, max_urls: int = 10000) -> int:
    """Download OpenPhish community phishing feed."""
    raw_text = _fetch_bytes(OPENPHISH_FEED_URL, timeout=30).decode("utf-8", errors="ignore")
    records: list[dict[str, str]] = []
    for line in raw_text.splitlines():
        if len(records) >= max_urls:
            break
        url = line.strip()
        if url.startswith(("http://", "https://")):
            records.append({"url": url, "label": "phishing_credential", "source": "openphish"})

    out_file.parent.mkdir(parents=True, exist_ok=True)
    with out_file.open("w", encoding="utf-8") as fh:
        for rec in records:
            fh.write(json.dumps(rec) + "\n")
    return len(records)


def download_all(feeds_dir: Path = DEFAULT_FEEDS_DIR, max_per_feed: int = 15000) -> dict[str, int]:
    """Download all configured feeds, continuing cleanly if one feed fails."""
    counts: dict[str, int] = {}
    tasks = (
        ("tranco", download_tranco, feeds_dir / "tranco_benign.jsonl"),
        ("phishing_db", download_phishing_db, feeds_dir / "phishing_db.jsonl"),
        ("openphish", download_openphish, feeds_dir / "openphish_phishing.jsonl"),
    )
    for name, fn, out_path in tasks:
        try:
            count = fn(out_path, max_per_feed)
            counts[name] = count
            print(f"[OK] {name}: downloaded {count} URLs -> {out_path}")
        except Exception as exc:  # noqa: BLE001
            counts[name] = 0
            print(f"[WARN] {name}: download failed ({exc})")
    return counts


def main() -> None:
    parser = argparse.ArgumentParser(description="Download public URL training feeds.")
    parser.add_argument("--feeds-dir", type=Path, default=DEFAULT_FEEDS_DIR)
    parser.add_argument("--max-per-feed", type=int, default=15000)
    args = parser.parse_args()
    download_all(args.feeds_dir, args.max_per_feed)


if __name__ == "__main__":
    main()
