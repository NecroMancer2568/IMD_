#!/usr/bin/env python3
"""
Research-grade group-wise dataset partitioning for CSIC-2010.

Guarantees:
1. Complete separation between:
   - Attack Seed (60%)
   - Attack Feedback / Dev Eval (20%)
   - Attack Locked Holdout (20%)
   - Benign Development (from normalTrafficTraining.txt)
   - Benign Locked Holdout (from normalTrafficTest.txt)
2. Group-wise template clustering:
   - Requests targeting the same endpoint and parameter signatures belong to the same group.
   - Groups are partitioned atomically to prevent near-identical attack leakage across splits.
3. Deterministic reproducibility via fixed PRNG seed.
4. Generates data/processed/manifests/dataset_partition_manifest.json with file and partition hashes.
"""

import hashlib
import json
import random
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import parse_qs

# Add src to sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from ids_agent.csic import parse_blocks, parse_request

RANDOM_SEED = 42

PATTERNS = {
    "sql_injection": r"(union(\+|%20|\s)+select|select(\+|%20|\s)+.*from|or(\+|%20|\s)+1=1|--|%27|%22)",
    "xss": r"(<script|javascript:|onerror\s*=|onload\s*=|%3cscript|%3c%2fscript)",
    "path_traversal": r"(\.\./|\.\.%2f|%2e%2e%2f|/etc/passwd|boot\.ini)",
    "command_injection": r"(\|\||&&|;\s*(cat|id|whoami|uname)|%7c%7c|%26%26)",
}


def infer_family(target, body):
    s = (str(target) + " " + str(body)).lower()
    for name, p in PATTERNS.items():
        if re.search(p, s, re.I):
            return name
    return "other_anomalous"


def extract_param_keys(query_str, body_str):
    keys = set()
    if query_str:
        for k in parse_qs(query_str, keep_blank_values=True).keys():
            keys.add(k.strip())
    if body_str:
        for k in parse_qs(body_str, keep_blank_values=True).keys():
            keys.add(k.strip())
    return tuple(sorted(list(keys)))


def compute_group_id(method, path, family, param_keys):
    key_str = f"{method.upper()}|{path}|{family}|{','.join(param_keys)}"
    return hashlib.sha256(key_str.encode("utf-8")).hexdigest()[:16]


def file_sha256(filepath):
    p = Path(filepath)
    if not p.exists():
        return None
    return hashlib.sha256(p.read_bytes()).hexdigest()


def load_raw_dataset(path, source_name, label):
    blocks = parse_blocks(path)
    records = []
    for raw in blocks:
        r = parse_request(raw)
        if r["method"] == "UNKNOWN":
            continue
        r["source_file"] = source_name
        r["label"] = label
        records.append(r)
    return records


def build_partitions(
    train_normal_path="data/csic2010/normalTrafficTraining.txt",
    test_normal_path="data/csic2010/normalTrafficTest.txt",
    test_anomalous_path="data/csic2010/anomalousTrafficTest.txt",
    manifest_out="data/processed/manifests/dataset_partition_manifest.json",
    output_dir="data/processed",
):
    print("=" * 70)
    print("CSIC-2010 RESEARCH PARTITION GENERATOR")
    print("=" * 70)

    train_normal_p = Path(train_normal_path)
    test_normal_p = Path(test_normal_path)
    test_anomalous_p = Path(test_anomalous_path)

    if not (train_normal_p.exists() and test_normal_p.exists() and test_anomalous_p.exists()):
        raise FileNotFoundError("One or more CSIC-2010 source files are missing.")

    source_hashes = {
        "normalTrafficTraining.txt": file_sha256(train_normal_p),
        "normalTrafficTest.txt": file_sha256(test_normal_p),
        "anomalousTrafficTest.txt": file_sha256(test_anomalous_p),
    }

    # 1. Load data
    print("[+] Loading normalTrafficTraining.txt (Benign Train)...")
    train_benign = load_raw_dataset(train_normal_p, "normalTrafficTraining.txt", "benign")

    print("[+] Loading normalTrafficTest.txt (Benign Test)...")
    test_benign = load_raw_dataset(test_normal_p, "normalTrafficTest.txt", "benign")

    print("[+] Loading anomalousTrafficTest.txt (Anomalous Test)...")
    test_anomalous = load_raw_dataset(test_anomalous_p, "anomalousTrafficTest.txt", "malicious")

    # 2. Assign unique dataset IDs
    all_requests = []
    dataset_id = 0

    for r in train_benign:
        r["dataset_id"] = dataset_id
        dataset_id += 1
        all_requests.append(r)

    for r in test_benign:
        r["dataset_id"] = dataset_id
        dataset_id += 1
        all_requests.append(r)

    for r in test_anomalous:
        r["dataset_id"] = dataset_id
        dataset_id += 1
        all_requests.append(r)

    print(f"[+] Total parsed valid requests: {len(all_requests)}")
    print(f"    Train Benign: {len(train_benign)}")
    print(f"    Test Benign : {len(test_benign)}")
    print(f"    Test Attack : {len(test_anomalous)}")

    # 3. Label inferred families and group IDs for anomalous requests
    anomalous_by_family = defaultdict(list)
    anomalous_groups = defaultdict(list)

    for r in test_anomalous:
        fam = infer_family(r.get("target", ""), r.get("body", ""))
        r["inferred_family"] = fam
        params = extract_param_keys(r.get("query", ""), r.get("body", ""))
        gid = compute_group_id(r.get("method", "GET"), r.get("path", ""), fam, params)
        r["group_id"] = gid
        anomalous_groups[gid].append(r)
        anomalous_by_family[fam].append(r)

    print(f"[+] Grouped anomalous requests into {len(anomalous_groups)} distinct attack templates/groups.")

    # 4. Group-wise partition of anomalous traffic: 60% Seed, 20% Feedback, 20% Holdout
    rng = random.Random(RANDOM_SEED)

    # Group list per family to ensure balanced representation across families
    family_to_groups = defaultdict(list)
    for gid, reqs in anomalous_groups.items():
        fam = reqs[0]["inferred_family"]
        family_to_groups[fam].append(gid)

    attack_seed_ids = []
    attack_feedback_ids = []
    attack_holdout_ids = []

    group_assignments = {}

    for fam, gids in sorted(family_to_groups.items()):
        rng.shuffle(gids)
        n = len(gids)
        n_seed = int(round(0.60 * n))
        n_fb = int(round(0.20 * n))
        # Ensure at least 1 group in each partition if n >= 3
        if n >= 3:
            n_seed = max(1, min(n - 2, n_seed))
            n_fb = max(1, min(n - n_seed - 1, n_fb))
        n_hold = n - n_seed - n_fb

        seed_gids = gids[:n_seed]
        fb_gids = gids[n_seed:n_seed + n_fb]
        hold_gids = gids[n_seed + n_fb:]

        for gid in seed_gids:
            group_assignments[gid] = "attack_seed"
            for r in anomalous_groups[gid]:
                r["research_partition"] = "attack_seed"
                attack_seed_ids.append(r["dataset_id"])

        for gid in fb_gids:
            group_assignments[gid] = "attack_feedback"
            for r in anomalous_groups[gid]:
                r["research_partition"] = "attack_feedback"
                attack_feedback_ids.append(r["dataset_id"])

        for gid in hold_gids:
            group_assignments[gid] = "attack_holdout"
            for r in anomalous_groups[gid]:
                r["research_partition"] = "attack_holdout"
                attack_holdout_ids.append(r["dataset_id"])

    # 5. Benign partition: Train -> benign_dev, Test -> benign_holdout
    benign_dev_ids = []
    for r in train_benign:
        r["inferred_family"] = "benign"
        r["group_id"] = "benign_train"
        r["research_partition"] = "benign_dev"
        benign_dev_ids.append(r["dataset_id"])

    benign_holdout_ids = []
    for r in test_benign:
        r["inferred_family"] = "benign"
        r["group_id"] = "benign_test"
        r["research_partition"] = "benign_holdout"
        benign_holdout_ids.append(r["dataset_id"])

    # 6. Leakage assertions
    s_seed = set(attack_seed_ids)
    s_fb = set(attack_feedback_ids)
    s_hold = set(attack_holdout_ids)
    s_bdev = set(benign_dev_ids)
    s_bhold = set(benign_holdout_ids)

    assert s_seed.isdisjoint(s_fb), "Leakage detected: seed and feedback overlap!"
    assert s_seed.isdisjoint(s_hold), "Leakage detected: seed and holdout overlap!"
    assert s_fb.isdisjoint(s_hold), "Leakage detected: feedback and holdout overlap!"
    assert s_bdev.isdisjoint(s_bhold), "Leakage detected: benign dev and holdout overlap!"
    assert len(s_seed) + len(s_fb) + len(s_hold) == len(test_anomalous), "Anomalous count mismatch"
    assert len(s_bdev) + len(s_bhold) == len(train_benign) + len(test_benign), "Benign count mismatch"

    print("[+] All leakage prevention assertions PASSED.")
    print(f"    Attack Seeds    : {len(s_seed)} requests ({len([g for g, p in group_assignments.items() if p == 'attack_seed'])} groups)")
    print(f"    Attack Feedback : {len(s_fb)} requests ({len([g for g, p in group_assignments.items() if p == 'attack_feedback'])} groups)")
    print(f"    Attack Holdout  : {len(s_hold)} requests ({len([g for g, p in group_assignments.items() if p == 'attack_holdout'])} groups)")
    print(f"    Benign Dev      : {len(s_bdev)} requests")
    print(f"    Benign Holdout  : {len(s_bhold)} requests")

    # 7. Write JSONL partitions
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    def write_jsonl(filename, id_set):
        target = out_dir / filename
        cnt = 0
        with target.open("w", encoding="utf-8") as f:
            for r in all_requests:
                if r["dataset_id"] in id_set:
                    f.write(json.dumps(r, ensure_ascii=False) + "\n")
                    cnt += 1
        return target, cnt

    write_jsonl("attack_seeds.jsonl", s_seed)
    write_jsonl("attack_feedback.jsonl", s_fb)
    write_jsonl("attack_holdout.jsonl", s_hold)
    write_jsonl("benign_dev.jsonl", s_bdev)
    write_jsonl("benign_holdout.jsonl", s_bhold)

    # Combined Dev Eval and Locked Holdout
    dev_eval_ids = s_fb.union(s_bdev)
    locked_holdout_ids = s_hold.union(s_bhold)
    write_jsonl("dev_evaluation.jsonl", dev_eval_ids)
    write_jsonl("locked_holdout.jsonl", locked_holdout_ids)

    # 8. Produce machine-readable partition manifest
    manifest_p = Path(manifest_out)
    manifest_p.parent.mkdir(parents=True, exist_ok=True)

    partition_summary = {
        "attack_seed_count": len(s_seed),
        "attack_feedback_count": len(s_fb),
        "attack_holdout_count": len(s_hold),
        "benign_dev_count": len(s_bdev),
        "benign_holdout_count": len(s_bhold),
        "total_requests": len(all_requests),
        "anomalous_groups_count": len(anomalous_groups),
        "family_breakdown": {
            fam: len(reqs) for fam, reqs in anomalous_by_family.items()
        },
    }

    manifest_data = {
        "manifest_version": "1.0",
        "description": "Reproducible group-wise train/dev/holdout partition for CSIC-2010.",
        "random_seed": RANDOM_SEED,
        "source_file_hashes": source_hashes,
        "partition_summary": partition_summary,
        "group_partition_map": group_assignments,
        "partition_id_lists": {
            "attack_seed_ids": sorted(list(s_seed)),
            "attack_feedback_ids": sorted(list(s_fb)),
            "attack_holdout_ids": sorted(list(s_hold)),
            "benign_dev_ids": sorted(list(s_bdev)),
            "benign_holdout_ids": sorted(list(s_bhold)),
        },
    }

    manifest_p.write_text(json.dumps(manifest_data, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"[+] Wrote manifest: {manifest_p} ({manifest_p.stat().st_size} bytes)")
    print("=" * 70)

    return manifest_data


if __name__ == "__main__":
    build_partitions()
