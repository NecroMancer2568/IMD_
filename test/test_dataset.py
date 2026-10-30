"""
Automated tests for Phase 2 dataset preparation, grouping, partitioning, and leakage auditing.
"""

import json
import tempfile
from pathlib import Path
import pytest

from src.ids_agent.dataset import (
    infer_family,
    extract_param_keys,
    compute_group_id,
    normalize_path,
    partition_dataset,
    audit_partitions,
    audit_near_duplicates,
)


def test_normalize_path():
    assert normalize_path("http://localhost:8080/tienda1/publico/anadir.jsp?id=1") == "/tienda1/publico/anadir.jsp"
    assert normalize_path("/tienda1/publico/anadir.jsp") == "/tienda1/publico/anadir.jsp"
    assert normalize_path("//tienda1//publico//anadir.JSP") == "/tienda1/publico/anadir.jsp"
    assert normalize_path("") == "/"


def test_group_id_determinism():
    gid1 = compute_group_id("GET", "/tienda1/anadir.jsp", "sql_injection", ("id", "nombre"))
    gid2 = compute_group_id("GET", "/tienda1/anadir.jsp", "sql_injection", ("id", "nombre"))
    assert gid1 == gid2
    assert len(gid1) == 16

    # Different method or path produces different group ID
    gid3 = compute_group_id("POST", "/tienda1/anadir.jsp", "sql_injection", ("id", "nombre"))
    assert gid1 != gid3


def test_partitioning_determinism_and_disjointness():
    # Construct 10 synthetic requests across 3 groups
    requests = []
    for i in range(15):
        # 3 groups of 5 requests each
        grp_idx = i % 3
        requests.append({
            "dataset_id": i,
            "method": "GET",
            "path": f"/endpoint_{grp_idx}",
            "target": f"/endpoint_{grp_idx}?id={i}",
            "query": f"id={i}",
            "body": "",
            "headers": {},
            "raw": f"GET /endpoint_{grp_idx}?id={i} HTTP/1.1\r\n\r\n",
            "label": "malicious",
            "source_file": "anomalousTrafficTest.txt",
        })

    # Add 4 benign requests (2 train, 2 test)
    for j in range(15, 17):
        requests.append({
            "dataset_id": j,
            "method": "GET",
            "path": "/normal",
            "target": "/normal",
            "query": "",
            "body": "",
            "headers": {},
            "raw": "GET /normal HTTP/1.1\r\n\r\n",
            "label": "benign",
            "source_file": "normalTrafficTraining.txt",
        })
    for k in range(17, 19):
        requests.append({
            "dataset_id": k,
            "method": "GET",
            "path": "/normal",
            "target": "/normal",
            "query": "",
            "body": "",
            "headers": {},
            "raw": "GET /normal HTTP/1.1\r\n\r\n",
            "label": "benign",
            "source_file": "normalTrafficTest.txt",
        })

    # Run partition
    parts1, groups1, stats1 = partition_dataset(requests, random_seed=42)
    parts2, groups2, stats2 = partition_dataset(requests, random_seed=42)

    # 1. Determinism
    assert groups1 == groups2
    assert stats1 == stats2
    assert len(parts1["attack_seed"]) == len(parts2["attack_seed"])

    # 2. Hard Disjointness
    audit = audit_partitions(parts1, groups1)
    assert audit["status"] == "PASSED"

    # 3. Preservation of all original fields
    sample = parts1["attack_seed"][0]
    for required_key in ["dataset_id", "original_dataset_id", "method", "target", "path", "query", "body", "headers", "raw", "label", "inferred_family", "group_id", "research_partition"]:
        assert required_key in sample


def test_near_duplicate_audit():
    partitions = {
        "attack_seed": [
            {
                "dataset_id": "seed_1",
                "original_dataset_id": 1,
                "path": "/a",
                "query": "id=1 union select 1,2",
                "body": "",
                "research_partition": "attack_seed",
                "inferred_family": "sql_injection",
            }
        ],
        "attack_feedback": [],
        "attack_holdout": [
            {
                "dataset_id": "holdout_1",
                "original_dataset_id": 2,
                "path": "/b",
                "query": "id=1 union select 1,2",  # exact payload on different endpoint
                "body": "",
                "research_partition": "attack_holdout",
                "inferred_family": "sql_injection",
            }
        ],
        "benign_dev": [],
        "benign_holdout": [],
    }

    res = audit_near_duplicates(partitions, sample_size=10)
    assert res["status"] == "COMPLETED"
    assert res["cross_partition_exact_payload_matches"] == 1
