"""Unit tests for URL feature extraction, Kaggle CSV ingestion, domain-disjoint splitting, and model."""

from __future__ import annotations

import csv
from pathlib import Path

import torch

from url_classifier.constants import CLASSES, MAX_URL_LEN, NUM_STRUCTURAL_FEATURES, FEATURE_NAMES
from url_classifier.dataset import load_kaggle_csvs, map_raw_label, split_domain_disjoint
from url_classifier.features import extract_url_features
from url_classifier.model import HybridUrlClassifier


def test_feature_shapes_and_homograph_detection() -> None:
    enc = extract_url_features("https://p\u0430ypal.com/signin/verify")
    assert len(enc.char_ids) == MAX_URL_LEN
    assert len(enc.structural) == NUM_STRUCTURAL_FEATURES
    idx_non_ascii = FEATURE_NAMES.index("has_non_ascii_host")
    idx_mixed = FEATURE_NAMES.index("has_mixed_script_host")
    idx_brand_spoof = FEATURE_NAMES.index("brand_not_etld")
    assert enc.structural[idx_non_ascii] == 1.0
    assert enc.structural[idx_mixed] == 1.0
    assert enc.structural[idx_brand_spoof] == 1.0


def test_structural_flags_ip_apk_and_redirect() -> None:
    enc = extract_url_features("http://185.220.101.42:8080/dl/patch.apk?redirect=https://evil.xyz")
    assert enc.structural[FEATURE_NAMES.index("has_ip_host")] == 1.0
    assert enc.structural[FEATURE_NAMES.index("has_non_standard_port")] == 1.0
    assert enc.structural[FEATURE_NAMES.index("has_executable_ext")] == 1.0
    assert enc.structural[FEATURE_NAMES.index("has_redirect_param")] == 1.0
    assert enc.structural[FEATURE_NAMES.index("is_https")] == 0.0


def test_domain_disjoint_split_has_zero_overlap() -> None:
    records = [
        {"url": f"https://sub{i}.domain{d}.com/path/{i}", "label": "benign" if d % 2 == 0 else "phishing_credential"}
        for d in range(30)
        for i in range(3)
    ]
    train, val, test = split_domain_disjoint(records, val_ratio=0.2, test_ratio=0.2, seed=7)
    train_domains = {r["etld_plus_one"] for r in train}
    val_domains = {r["etld_plus_one"] for r in val}
    test_domains = {r["etld_plus_one"] for r in test}

    assert train and val and test
    assert train_domains.isdisjoint(val_domains)
    assert train_domains.isdisjoint(test_domains)
    assert val_domains.isdisjoint(test_domains)


def test_kaggle_csv_ingestion_mapping(tmp_path: Path) -> None:
    csv_file = tmp_path / "malicious_phish.csv"
    with csv_file.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(["url", "type"])
        writer.writerow(["https://example.org/docs", "benign"])
        writer.writerow(["http://bad-login.xyz/auth", "phishing"])
        writer.writerow(["http://1.2.3.4/drop.apk", "malware"])
        writer.writerow(["http://defaced.info/go?next=http://x.tk", "defacement"])

    loaded = load_kaggle_csvs(tmp_path)
    assert [r["label"] for r in loaded] == [
        "benign",
        "phishing_credential",
        "malware_delivery",
        "suspicious_redirect",
    ]
    assert map_raw_label("SAFE") == "benign"
    assert map_raw_label("0", filename="PhiUSIIL_Phishing_URL_Dataset.csv") == "phishing_credential"
    assert map_raw_label("1", filename="PhiUSIIL_Phishing_URL_Dataset.csv") == "benign"
    assert map_raw_label("0", filename="url_features_extracted1.csv") == "phishing_credential"
    assert map_raw_label("1", filename="url_features_extracted1.csv") == "benign"
    assert map_raw_label("unknown_tag") is None


def test_model_forward_output_shape() -> None:
    model = HybridUrlClassifier()
    model.eval()
    c = torch.ones((4, MAX_URL_LEN), dtype=torch.long)
    s = torch.zeros((4, NUM_STRUCTURAL_FEATURES), dtype=torch.float32)
    with torch.no_grad():
        logits = model(c, s)
    assert logits.shape == (4, len(CLASSES))
