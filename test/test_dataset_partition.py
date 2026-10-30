import json
from pathlib import Path
import pytest

from scripts.make_research_split import infer_family, extract_param_keys, compute_group_id


def test_infer_family():
    assert infer_family("http://localhost/view?id=1 union select 1,2", "") == "sql_injection"
    assert infer_family("http://localhost/page", "<script>alert(1)</script>") == "xss"
    assert infer_family("http://localhost/read?file=../../etc/passwd", "") == "path_traversal"
    assert infer_family("http://localhost/exec?cmd=; uname -a", "") == "command_injection"
    assert infer_family("http://localhost/normal?x=1", "") == "other_anomalous"


def test_extract_param_keys():
    q = "id=1&name=test&ref=xyz"
    b = "token=abc&id=2"
    params = extract_param_keys(q, b)
    assert params == ("id", "name", "ref", "token")


def test_compute_group_id():
    gid1 = compute_group_id("GET", "/test", "sql_injection", ("id", "name"))
    gid2 = compute_group_id("GET", "/test", "sql_injection", ("id", "name"))
    gid3 = compute_group_id("POST", "/test", "sql_injection", ("id", "name"))
    assert gid1 == gid2
    assert gid1 != gid3


def test_partition_manifest_integrity():
    manifest_path = Path("data/processed/manifests/dataset_partition_manifest.json")
    if not manifest_path.exists():
        pytest.skip("Partition manifest not yet generated.")

    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    ids = data["partition_id_lists"]

    s_seed = set(ids["attack_seed_ids"])
    s_fb = set(ids["attack_feedback_ids"])
    s_hold = set(ids["attack_holdout_ids"])
    s_bdev = set(ids["benign_dev_ids"])
    s_bhold = set(ids["benign_holdout_ids"])

    # Strict leakage prevention: disjoint sets
    assert s_seed.isdisjoint(s_fb), "Seed and Feedback overlap!"
    assert s_seed.isdisjoint(s_hold), "Seed and Holdout overlap!"
    assert s_fb.isdisjoint(s_hold), "Feedback and Holdout overlap!"
    assert s_bdev.isdisjoint(s_bhold), "Benign Dev and Benign Holdout overlap!"

    # Positive counts
    assert len(s_seed) > 0
    assert len(s_fb) > 0
    assert len(s_hold) > 0
    assert len(s_bdev) > 0
    assert len(s_bhold) > 0
