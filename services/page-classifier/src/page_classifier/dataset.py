"""Combine real webpage DOMs, text corpora, and synthetic captures into eTLD+1-disjoint splits."""

from __future__ import annotations

import argparse
import hashlib
import json
import random
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import urlsplit

import tldextract

from .constants import PAGE_CLASSES
from .generate_synthetic_pages import generate_synthetic_pages

PROJECT_DIR = Path(__file__).resolve().parents[2]
DEFAULT_DATA_DIR = PROJECT_DIR / "data"
_TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())


def _etld(url: str) -> str:
    u = url if "://" in url else f"http://{url}"
    try:
        host = (urlsplit(u).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""
    if not host:
        return ""
    ext = _TLD_EXTRACTOR(host)
    return f"{ext.domain}.{ext.suffix}" if ext.domain and ext.suffix else host


def _load_jsonl(path: Path) -> list[dict[str, object]]:
    if not path.exists():
        return []
    rows: list[dict[str, object]] = []
    with path.open("r", encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if obj.get("label") in PAGE_CLASSES:
                rows.append(obj)
    return rows


def build_splits(
    data_dir: Path = DEFAULT_DATA_DIR,
    synthetic_per_class: int = 2000,
    max_per_source_class: int = 4000,
    seed: int = 42,
) -> dict[str, int]:
    """Deduplicate by (title + visible_text) and split domain-disjoint into train/val/test."""
    raw_dir = data_dir / "raw"
    rng = random.Random(seed)

    sources = [
        _load_jsonl(raw_dir / "phishing_snapshots.jsonl"),
        _load_jsonl(raw_dir / "scamweb_preview.jsonl"),
        _load_jsonl(raw_dir / "phishing_texts.jsonl"),
        _load_jsonl(raw_dir / "tranco_live_benign.jsonl"),
    ]

    combined: list[dict[str, object]] = []
    for batch in sources:
        by_cls: dict[str, list[dict[str, object]]] = defaultdict(list)
        for rec in batch:
            by_cls[str(rec["label"])].append(rec)
        for items in by_cls.values():
            if len(items) > max_per_source_class:
                rng.shuffle(items)
                items = items[:max_per_source_class]
            combined.extend(items)

    combined.extend(generate_synthetic_pages(per_class=synthetic_per_class, seed=seed))

    # Deduplicate by normalized (title + body snippet)
    deduped: dict[str, dict[str, object]] = {}
    for rec in combined:
        sig = f"{str(rec.get('title', '')).lower().strip()}||{str(rec.get('visible_text', ''))[:300].lower().strip()}"
        key = hashlib.sha256(sig.encode("utf-8", errors="ignore")).hexdigest()
        if key not in deduped:
            dom = _etld(str(rec.get("final_url") or rec.get("url") or "")) or key[:12]
            deduped[key] = {**rec, "etld_plus_one": dom}

    # Group by eTLD+1 for domain-disjoint splitting
    groups: dict[str, list[dict[str, object]]] = defaultdict(list)
    for rec in deduped.values():
        groups[str(rec["etld_plus_one"])].append(rec)

    by_label: dict[str, list[str]] = defaultdict(list)
    for dom, items in groups.items():
        top_lbl = Counter(str(it["label"]) for it in items).most_common(1)[0][0]
        by_label[top_lbl].append(dom)

    train: list[dict[str, object]] = []
    val: list[dict[str, object]] = []
    test: list[dict[str, object]] = []

    for lbl in sorted(by_label):
        doms = by_label[lbl]
        rng.shuffle(doms)
        n = len(doms)
        n_test = max(1, int(round(n * 0.15))) if n >= 5 else 0
        n_val = max(1, int(round(n * 0.15))) if n >= 5 else 0
        test_set = set(doms[:n_test])
        val_set = set(doms[n_test : n_test + n_val])
        for dom in doms:
            bucket = test if dom in test_set else (val if dom in val_set else train)
            bucket.extend(groups[dom])

    rng.shuffle(train)
    rng.shuffle(val)
    rng.shuffle(test)

    proc_dir = data_dir / "processed"
    proc_dir.mkdir(parents=True, exist_ok=True)
    for name, rows in (("train", train), ("val", val), ("test", test)):
        with (proc_dir / f"{name}.jsonl").open("w", encoding="utf-8") as fh:
            for r in rows:
                fh.write(json.dumps(r, ensure_ascii=False) + "\n")

    summary = {"train": len(train), "val": len(val), "test": len(test), "total": len(train) + len(val) + len(test)}
    print(f"[DONE] Stage 2 dataset prepared: {summary}")
    for name, rows in (("train", train), ("val", val), ("test", test)):
        print(f"  {name}: {dict(Counter(str(r['label']) for r in rows))}")
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description="Build Stage 2 domain-disjoint DOM/text splits.")
    parser.add_argument("--data-dir", type=Path, default=DEFAULT_DATA_DIR)
    parser.add_argument("--synthetic-per-class", type=int, default=2000)
    parser.add_argument("--max-per-source-class", type=int, default=4000)
    args = parser.parse_args()
    build_splits(
        data_dir=args.data_dir,
        synthetic_per_class=args.synthetic_per_class,
        max_per_source_class=args.max_per_source_class,
    )


if __name__ == "__main__":
    main()
