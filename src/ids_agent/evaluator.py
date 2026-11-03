import json
import re
import subprocess
import tempfile
from collections import defaultdict
from pathlib import Path


def _flow_key(source_ip, source_port, destination_ip, destination_port, protocol="tcp"):
    """Generate canonical 5-tuple key."""
    return (
        str(source_ip),
        int(source_port),
        str(destination_ip),
        int(destination_port),
        str(protocol).lower(),
    )


def extract_sid_from_rule(rule_text):
    """Extract integer SID from Suricata rule string if present."""
    if not rule_text:
        return None
    m = re.search(r"\bsid\s*:\s*(\d+)\s*;", str(rule_text))
    return int(m.group(1)) if m else None


def load_ground_truth(path):
    """
    Load request-level ground truth and index by flow tuple.

    Supports:
      - Structured JSON with "requests" list
      - JSONL line-delimited records
      - Raw dictionary of {request_id: label} (for independent test fixtures)
      - List of request dictionaries

    Guarantees:
      - Every request has a unique flow key or identifier
      - Rejects duplicate flow keys in ground truth
    """
    path_obj = Path(path) if isinstance(path, (str, Path)) else None

    raw_data = None
    if path_obj and path_obj.exists():
        if path_obj.suffix.lower() == ".json":
            raw_data = json.loads(path_obj.read_text(encoding="utf-8"))
            if isinstance(raw_data, dict) and "requests" in raw_data:
                raw_data = raw_data["requests"]
        elif path_obj.suffix.lower() == ".jsonl":
            raw_data = []
            with path_obj.open("r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if line:
                        raw_data.append(json.loads(line))
    elif isinstance(path, list):
        raw_data = path
    elif isinstance(path, dict):
        if "requests" in path:
            raw_data = path["requests"]
        else:
            # Handle fixture dict: { "req1": "malicious", "req2": "benign" }
            # or { flow_tuple: label }
            raw_data = []
            for k, v in path.items():
                if isinstance(v, dict):
                    req_item = dict(v)
                    if "request_id" not in req_item:
                        req_item["request_id"] = k
                    raw_data.append(req_item)
                elif isinstance(k, tuple) and len(k) == 5:
                    raw_data.append({
                        "source_ip": k[0],
                        "source_port": k[1],
                        "destination_ip": k[2],
                        "destination_port": k[3],
                        "protocol": k[4],
                        "label": v,
                        "request_id": f"{k[0]}:{k[1]}",
                    })
                else:
                    # Generic string key identifier
                    raw_data.append({
                        "request_id": str(k),
                        "label": str(v),
                    })

    if raw_data is None:
        raise ValueError(f"Could not load ground truth from: {path}")

    standardized = []
    seen_keys = set()

    for idx, item in enumerate(raw_data):
        if not isinstance(item, dict):
            raise TypeError(f"Ground truth entry at index {idx} must be a dict, got {type(item)}")

        req_id = item.get("request_id", item.get("dataset_id", idx))
        label = item.get("label")
        if label not in ("malicious", "benign"):
            raise ValueError(
                f"Invalid ground truth label '{label}' for request {req_id}. "
                "Must be 'malicious' or 'benign'."
            )

        src_ip = item.get("source_ip")
        src_port = item.get("source_port")
        dst_ip = item.get("destination_ip")
        dst_port = item.get("destination_port")
        proto = item.get("protocol", "tcp")

        if src_ip is not None and src_port is not None and dst_ip is not None and dst_port is not None:
            flow_key = _flow_key(src_ip, src_port, dst_ip, dst_port, proto)
            if flow_key in seen_keys:
                raise ValueError(
                    f"Duplicate network-flow tuple in ground truth: {flow_key} for request {req_id}"
                )
            seen_keys.add(flow_key)
        else:
            flow_key = None

        record = dict(item)
        record["request_id"] = req_id
        record["label"] = label
        record["flow_key"] = flow_key
        standardized.append(record)

    return standardized


def parse_eve_alerts(eve_path):
    """
    Parse Suricata EVE JSON file and extract structured alerts.

    Returns:
        dict:
            flow_key -> list of alert dicts:
                {
                    "sid": int,
                    "msg": str,
                    "flow_id": int or None,
                    "timestamp": str,
                    "raw_event": dict
                }
    """
    eve_path = Path(eve_path)
    alerts_by_flow = defaultdict(list)
    total_alert_events = 0
    malformed_lines = 0

    if not eve_path.exists():
        return alerts_by_flow, total_alert_events, malformed_lines

    with eve_path.open("r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue

            try:
                event = json.loads(line)
            except Exception:
                malformed_lines += 1
                continue

            if event.get("event_type") != "alert":
                continue

            total_alert_events += 1

            src_ip = event.get("src_ip")
            src_port = event.get("src_port")
            dst_ip = event.get("dest_ip")
            dst_port = event.get("dest_port")
            proto = event.get("proto", "tcp")

            if None in (src_ip, src_port, dst_ip, dst_port):
                continue

            flow_key = _flow_key(src_ip, src_port, dst_ip, dst_port, proto)
            alert_obj = event.get("alert", {})
            sid = alert_obj.get("signature_id")
            msg = alert_obj.get("signature", "")
            flow_id = event.get("flow_id")
            ts = event.get("timestamp", "")

            alerts_by_flow[flow_key].append({
                "sid": int(sid) if sid is not None else None,
                "msg": msg,
                "flow_id": flow_id,
                "timestamp": ts,
                "event": event,
            })

    return alerts_by_flow, total_alert_events, malformed_lines


def build_alerted_flows(eve_path):
    """
    Legacy compatibility wrapper for extracting unique alerted flows.
    """
    alerts_by_flow, _, _ = parse_eve_alerts(eve_path)
    alerted = defaultdict(set)
    for flow_key, alert_list in alerts_by_flow.items():
        # Set occurrence 1 (unique flow representation)
        alerted[flow_key].add(1)
        alerted[flow_key].add(0)  # Support old evaluator offset
    return alerted


def metrics(
    ground_truth,
    alerted_flows,
    target_sid=None,
    target_sids=None,
):
    """
    Calculate TP, FP, TN, FN at request level with rigorous correctness.

    Parameters:
        ground_truth: list of request dicts or path or dict
        alerted_flows: dict of flow_key -> list of alert dicts (from parse_eve_alerts)
                       OR dict of flow_key -> set of occurrences (legacy)
                       OR set of flow_keys / request_ids (independent test fixtures)
        target_sid: int, optional SID to attribute alerts to
        target_sids: set of int, optional SIDs to attribute alerts to

    Ground-truth logic:
      - Malicious request alerted   -> Exactly 1 TP
      - Malicious request unalerted -> Exactly 1 FN
      - Benign request alerted      -> Exactly 1 FP
      - Benign request unalerted    -> Exactly 1 TN

    Guarantees:
      - Every ground truth request is classified exactly once
      - TP + FP + TN + FN == len(ground_truth)
      - Per-SID attribution avoids crediting a rule for other rules' alerts
      - Multiple alerts for the same request count as ONE binary detection
    """
    gt_requests = load_ground_truth(ground_truth)

    if target_sid is not None and target_sids is None:
        target_sids = {int(target_sid)}
    elif target_sids is not None:
        target_sids = {int(s) for s in target_sids}

    # Normalize alerted_flows into flow_key -> set of SIDs
    # and set of raw string keys for fixture compatibility
    flow_to_sids = defaultdict(set)
    raw_alerted_keys = set()

    if isinstance(alerted_flows, set):
        raw_alerted_keys = alerted_flows
    elif isinstance(alerted_flows, dict):
        for k, v in alerted_flows.items():
            if isinstance(v, list):
                # Format from parse_eve_alerts: list of alert dicts
                for a in v:
                    sid = a.get("sid")
                    if sid is not None:
                        flow_to_sids[k].add(sid)
                    else:
                        flow_to_sids[k].add(-1)
            elif isinstance(v, set):
                # Legacy occurrence set or SID set
                flow_to_sids[k].update(v)
            else:
                flow_to_sids[k].add(-1)

    tp = 0
    fp = 0
    tn = 0
    fn = 0

    decisions = []
    matched_flow_alerts = defaultdict(list)

    for req in gt_requests:
        req_id = req["request_id"]
        label = req["label"]
        flow_key = req.get("flow_key")

        # Determine if this request was alerted
        alerted = False
        alert_sids = set()

        if flow_key is not None and flow_key in flow_to_sids:
            triggered_sids = flow_to_sids[flow_key]
            if target_sids is not None:
                alert_sids = triggered_sids.intersection(target_sids)
                alerted = len(alert_sids) > 0
            else:
                alert_sids = triggered_sids
                alerted = len(triggered_sids) > 0
        elif str(req_id) in raw_alerted_keys or req_id in raw_alerted_keys:
            # Independent fixture match by request_id
            alerted = True
            alert_sids = {-1}
        elif flow_key is not None and flow_key in raw_alerted_keys:
            alerted = True
            alert_sids = {-1}

        # Request classification
        if label == "malicious":
            if alerted:
                tp += 1
                decision = "TP"
            else:
                fn += 1
                decision = "FN"
        elif label == "benign":
            if alerted:
                fp += 1
                decision = "FP"
            else:
                tn += 1
                decision = "TN"
        else:
            raise ValueError(f"Unknown ground truth label: {label}")

        decisions.append({
            "request_id": req_id,
            "flow_key": str(flow_key) if flow_key else None,
            "label": label,
            "alerted": alerted,
            "decision": decision,
            "sids": sorted(list(alert_sids)),
        })

    total = tp + fp + tn + fn
    if total != len(gt_requests):
        raise AssertionError(
            f"Classification integrity failure: sum(TP, FP, TN, FN) = {total} "
            f"does not match ground-truth count {len(gt_requests)}."
        )

    accuracy = (tp + tn) / total if total > 0 else 0.0
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    f1 = (
        (2 * precision * recall) / (precision + recall)
        if (precision + recall) > 0
        else 0.0
    )

    return {
        "tp": int(tp),
        "fp": int(fp),
        "tn": int(tn),
        "fn": int(fn),
        "total": int(total),
        "accuracy": float(accuracy),
        "precision": float(precision),
        "tpr": float(recall),
        "recall": float(recall),
        "fpr": float(fpr),
        "f1": float(f1),
        "decisions": decisions,
    }


def evaluate_rule(
    rule,
    pcap,
    ground_truth,
    suricata="suricata",
    config=None,
    target_sid=None,
    target_sids=None,
):
    """
    Evaluate one or more IDS rules against a PCAP with per-SID attribution.
    """
    gt = load_ground_truth(ground_truth)

    # Determine target SID from rule if not explicitly passed
    if target_sid is None and target_sids is None and isinstance(rule, str):
        target_sid = extract_sid_from_rule(rule)

    with tempfile.TemporaryDirectory() as d:
        rules_path = Path(d) / "rules.rules"
        output_dir = Path(d) / "eve"
        output_dir.mkdir(parents=True, exist_ok=True)

        rules_path.write_text(rule.strip() + "\n", encoding="utf-8")

        cmd = [
            suricata,
            "-r",
            str(pcap),
            "-l",
            str(output_dir),
            "-S",
            str(rules_path),
            "-k",
            "none",  # Scapy packets have verified checksums, but -k none prevents NIC offload drops
        ]

        if config:
            config_p = Path(config)
            if not config_p.exists():
                raise FileNotFoundError(f"Suricata configuration file not found: {config}")
            cmd += ["-c", str(config_p)]

        result = subprocess.run(
            cmd,
            text=True,
            capture_output=True,
        )

        eve_file = output_dir / "eve.json"

        if result.returncode != 0:
            return {
                "error": "suricata_failed",
                "returncode": result.returncode,
                "stdout": result.stdout[-4000:],
                "stderr": result.stderr[-4000:],
                "tp": 0,
                "fp": 0,
                "tn": sum(1 for x in gt if x["label"] == "benign"),
                "fn": sum(1 for x in gt if x["label"] == "malicious"),
                "total": len(gt),
                "accuracy": 0.0,
                "precision": 0.0,
                "tpr": 0.0,
                "recall": 0.0,
                "fpr": 0.0,
                "f1": 0.0,
                "alerts": 0,
            }

        alerts_by_flow, total_alert_events, malformed_lines = parse_eve_alerts(eve_file)

        result_metrics = metrics(
            gt,
            alerts_by_flow,
            target_sid=target_sid,
            target_sids=target_sids,
        )

        # Count alerts attributed to target_sid vs total
        sid_counts = defaultdict(int)
        for _, alert_list in alerts_by_flow.items():
            for a in alert_list:
                sid = a.get("sid")
                if sid is not None:
                    sid_counts[sid] += 1

        result_metrics["alerts"] = (
            sid_counts.get(target_sid, 0)
            if target_sid is not None
            else total_alert_events
        )
        result_metrics["total_raw_alerts"] = total_alert_events
        result_metrics["alerts_by_sid"] = dict(sid_counts)
        result_metrics["ground_truth_requests"] = len(gt)
        result_metrics["target_sid"] = target_sid
        result_metrics["malformed_eve_lines"] = malformed_lines

        return result_metrics
