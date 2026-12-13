"""Dataset ingestion (Kaggle/local CSVs, public feeds, synthetic) and eTLD+1-disjoint splitting."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import random
from collections import Counter, defaultdict
from pathlib import Path

from .constants import CLASSES
from .features import extract_etld_plus_one
from .generate_synthetic import generate_synthetic_records

csv.field_size_limit(10_000_000)

PROJECT_DIR = Path(__file__).resolve().parents[2]
DATA_ROOT = PROJECT_DIR / "data"
DEFAULT_EXTRA_CSV_DIR = PROJECT_DIR.parents[1] / "CSV dataset"

# Map standard string labels into Chille's 4-class taxonomy
KAGGLE_LABEL_MAP: dict[str, str] = {
    "benign": "benign",
    "safe": "benign",
    "good": "benign",
    "legitimate": "benign",
    "phishing": "phishing_credential",
    "phish": "phishing_credential",
    "bad": "phishing_credential",
    "malicious": "phishing_credential",
    "malware": "malware_delivery",
    "defacement": "suspicious_redirect",
    "spam": "suspicious_redirect",
    "suspicious": "suspicious_redirect",
}

# Explicit polarity overrides for datasets with inverted/numeric 0-vs-1 conventions
DATASET_POLARITY_OVERRIDES: dict[str, dict[str, str]] = {
    "PhiUSIIL_Phishing_URL_Dataset.csv": {"0": "phishing_credential", "1": "benign"},
    "url_features_extracted1.csv": {"0": "phishing_credential", "1": "benign"},
    "urlset.csv": {"0": "benign", "0.0": "benign", "1": "phishing_credential", "1.0": "phishing_credential"},
}

# Skip feature-only or exact-mirror CSVs and social-handle-only lists
SKIP_CSV_FILES: frozenset[str] = frozenset(
    {
        "final_dataset_with_all_features.csv",
        "dataset_with_all_features v2.csv",
        "final_dataset_with_all_features_v3.1.csv",
        "uris.csv",
    }
)


def map_raw_label(raw_label: str, filename: str | None = None) -> str | None:
    """Normalize an external dataset label to one of CLASSES, or None if unrecognized."""
    cleaned = raw_label.strip().lower()
    if filename and filename in DATASET_POLARITY_OVERRIDES:
        return DATASET_POLARITY_OVERRIDES[filename].get(cleaned)
    if cleaned in CLASSES:
        return cleaned
    if cleaned in ("0", "0.0"):
        return "benign"
    if cleaned in ("1", "1.0"):
        return "phishing_credential"
    return KAGGLE_LABEL_MAP.get(cleaned)


def _is_clean_url(url: str) -> bool:
    """Reject empty, control-character, or binary-garbage strings."""
    if not url or len(url) < 4 or len(url) > 2048:
        return False
    if any(ord(ch) < 32 for ch in url):
        return False
    return "." in url


def _load_single_csv(
    csv_path: Path,
    max_per_class: int | None = None,
    seed: int = 42,
) -> list[dict[str, str]]:
    """Stream one CSV file, resolve columns & polarity safely, and cap per class via reservoir sampling."""
    if csv_path.name in SKIP_CSV_FILES:
        print(f"[SKIP] {csv_path.name}: duplicate/non-URL dataset")
        return []

    rng = random.Random(seed)
    by_class: dict[str, list[dict[str, str]]] = defaultdict(list)
    seen_counts: dict[str, int] = defaultdict(int)
    total_valid = 0

    with csv_path.open("r", encoding="utf-8", errors="ignore", newline="") as fh:
        reader = csv.DictReader(fh)
        if not reader.fieldnames:
            return []
        cols = {c.lstrip("\ufeff").strip().lower(): c for c in reader.fieldnames}
        url_col = (
            cols.get("url_normalized")
            or cols.get("url")
            or cols.get("urls")
            or cols.get("domain")
            or cols.get("link")
        )
        label_col = (
            cols.get("class_label")
            or cols.get("type")
            or cols.get("classlabel")
            or cols.get("label")
            or cols.get("status")
            or cols.get("class")
        )
        if not url_col or not label_col:
            print(f"[WARN] Skipping {csv_path.name}: missing url/label columns ({reader.fieldnames[:8]})")
            return []

        for row in reader:
            url = (row.get(url_col) or "").strip()
            if not _is_clean_url(url):
                continue
            mapped = map_raw_label(row.get(label_col) or "", filename=csv_path.name)
            if not mapped:
                continue

            total_valid += 1
            seen_counts[mapped] += 1
            rec = {"url": url, "label": mapped, "source": f"csv:{csv_path.name}"}

            if max_per_class is None:
                by_class[mapped].append(rec)
            else:
                bucket = by_class[mapped]
                if len(bucket) < max_per_class:
                    bucket.append(rec)
                else:
                    # Reservoir sampling preserves uniform sample across massive CSVs
                    j = rng.randrange(seen_counts[mapped])
                    if j < max_per_class:
                        bucket[j] = rec

    records = [rec for bucket in by_class.values() for rec in bucket]
    dist = {k: len(v) for k, v in by_class.items()}
    print(f"[OK] {csv_path.name}: scanned {total_valid} valid rows -> sampled {len(records)} {dist}")
    return records


def load_kaggle_csvs(
    csv_dirs: Path | list[Path],
    max_per_file_class: int | None = None,
    seed: int = 42,
) -> list[dict[str, str]]:
    """Load CSV files from one or more directories."""
    dirs = [csv_dirs] if isinstance(csv_dirs, Path) else csv_dirs
    records: list[dict[str, str]] = []
    for d in dirs:
        if not d.exists():
            continue
        for csv_path in sorted(d.glob("*.csv")):
            records.extend(_load_single_csv(csv_path, max_per_class=max_per_file_class, seed=seed))
    return records


def load_jsonl_dir(directory: Path) -> list[dict[str, str]]:
    """Load pre-normalized JSONL files from a directory."""
    records: list[dict[str, str]] = []
    if not directory.exists():
        return records
    for path in sorted(directory.glob("*.jsonl")):
        with path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                obj = json.loads(line)
                label = map_raw_label(str(obj.get("label", "")))
                url = str(obj.get("url", "")).strip()
                if _is_clean_url(url) and label:
                    records.append({"url": url, "label": label, "source": str(obj.get("source", path.stem))})
    return records


def split_domain_disjoint(
    records: list[dict[str, str]],
    val_ratio: float = 0.15,
    test_ratio: float = 0.15,
    seed: int = 42,
) -> tuple[list[dict[str, str]], list[dict[str, str]], list[dict[str, str]]]:
    """Deduplicate by URL and split so eTLD+1 domains never overlap across train/val/test."""
    deduped: dict[str, dict[str, str]] = {}
    for rec in records:
        norm_key = rec["url"].strip().lower()
        key = hashlib.sha256(norm_key.encode("utf-8", errors="ignore")).hexdigest()
        if key not in deduped:
            etld = extract_etld_plus_one(rec["url"]) or key[:12]
            deduped[key] = {**rec, "etld_plus_one": etld}

    groups: dict[str, list[dict[str, str]]] = defaultdict(list)
    for rec in deduped.values():
        groups[rec["etld_plus_one"]].append(rec)

    rng = random.Random(seed)
    by_label: dict[str, list[str]] = defaultdict(list)
    for etld, items in groups.items():
        top_label = Counter(it["label"] for it in items).most_common(1)[0][0]
        by_label[top_label].append(etld)

    train: list[dict[str, str]] = []
    val: list[dict[str, str]] = []
    test: list[dict[str, str]] = []

    for label in sorted(by_label):
        etlds = by_label[label]
        rng.shuffle(etlds)
        n = len(etlds)
        n_test = max(1, int(round(n * test_ratio))) if n >= 5 else 0
        n_val = max(1, int(round(n * val_ratio))) if n >= 5 else 0
        test_etlds = set(etlds[:n_test])
        val_etlds = set(etlds[n_test : n_test + n_val])

        for etld in etlds:
            bucket = test if etld in test_etlds else (val if etld in val_etlds else train)
            bucket.extend(groups[etld])

    rng.shuffle(train)
    rng.shuffle(val)
    rng.shuffle(test)
    return train, val, test


def prepare_dataset(
    data_root: Path = DATA_ROOT,
    extra_csv_dir: Path | None = DEFAULT_EXTRA_CSV_DIR,
    synthetic_per_class: int = 4000,
    max_per_file_class: int = 6000,
    seed: int = 42,
) -> dict[str, int]:
    """Combine feeds, CSV datasets, and synthetic URLs into processed train/val/test JSONL."""
    feeds = load_jsonl_dir(data_root / "raw" / "feeds")
    csv_dirs = [data_root / "raw" / "kaggle"]
    if extra_csv_dir is not None and extra_csv_dir.exists():
        csv_dirs.append(extra_csv_dir)

    csv_records = load_kaggle_csvs(csv_dirs, max_per_file_class=max_per_file_class, seed=seed)
    synthetic = generate_synthetic_records(count_per_class=synthetic_per_class, seed=seed)

    rng = random.Random(seed)
    by_feed_cls: dict[str, list[dict[str, str]]] = defaultdict(list)
    for rec in feeds:
        by_feed_cls[rec["label"]].append(rec)
    capped_feeds: list[dict[str, str]] = []
    for items in by_feed_cls.values():
        if len(items) > max_per_file_class:
            rng.shuffle(items)
            items = items[:max_per_file_class]
        capped_feeds.extend(items)

    combined = capped_feeds + csv_records + synthetic
    train, val, test = split_domain_disjoint(combined, seed=seed)

    processed_dir = data_root / "processed"
    processed_dir.mkdir(parents=True, exist_ok=True)
    for split_name, rows in (("train", train), ("val", val), ("test", test)):
        out_path = processed_dir / f"{split_name}.jsonl"
        with out_path.open("w", encoding="utf-8") as fh:
            for row in rows:
                fh.write(json.dumps(row, ensure_ascii=False) + "\n")

    summary = {
        "train": len(train),
        "val": len(val),
        "test": len(test),
        "total": len(train) + len(val) + len(test),
    }
    print(f"[DONE] Dataset prepared: {summary}")
    for split_name, rows in (("train", train), ("val", val), ("test", test)):
        dist = dict(Counter(r["label"] for r in rows))
        print(f"  {split_name}: {dist}")
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description="Build domain-disjoint URL dataset splits.")
    parser.add_argument("--data-root", type=Path, default=DATA_ROOT)
    parser.add_argument("--extra-csv-dir", type=Path, default=DEFAULT_EXTRA_CSV_DIR)
    parser.add_argument("--synthetic-per-class", type=int, default=4000)
    parser.add_argument("--max-per-file-class", type=int, default=6000)
    args = parser.parse_args()
    prepare_dataset(
        data_root=args.data_root,
        extra_csv_dir=args.extra_csv_dir,
        synthetic_per_class=args.synthetic_per_class,
        max_per_file_class=args.max_per_file_class,
    )


if __name__ == "__main__":
    main()
