"""
Script to generate adjudicated Step 6.11 per-request attack-family ground truth.
Includes full single and double decoded representations, context-aware comment resolution,
and adjudication metadata.
"""

import json
from pathlib import Path
from urllib.parse import unquote_plus
from scapy.all import rdpcap, TCP, Raw
from src.ids_agent.dataset.family_classifier import classify_payload_evidence

def build_step6_11_gt(pcap_path: str, gt_json_path: str, out_json: str, out_jsonl: str, fb_records: dict, benign_records: dict):
    pcap = rdpcap(pcap_path)
    gt_data = json.load(open(gt_json_path, 'r', encoding='utf-8'))
    requests = gt_data['requests']

    # Map flows by source port
    flow_payloads = {}
    for pkt in pcap:
        if TCP in pkt and Raw in pkt:
            sport = pkt[TCP].sport
            if sport not in flow_payloads:
                flow_payloads[sport] = pkt[Raw].load

    annotated = []
    family_distribution = {}

    for req in requests:
        req_id = req['request_id']
        label = req['label']
        sport = req['source_port']
        pcap_raw_bytes = flow_payloads.get(sport, b"")
        raw_http_str = pcap_raw_bytes.decode('latin1', errors='replace')

        orig_rec = fb_records.get(req_id) or benign_records.get(req_id) or {}
        query = orig_rec.get('query', '')
        body = orig_rec.get('body', '')
        payload = body if req['method'] == 'POST' else query
        if not payload and body:
            payload = body
        if not payload and query:
            payload = query

        dec1 = unquote_plus(payload) if payload else ""
        dec2 = unquote_plus(dec1) if dec1 else ""

        rec = {
            "request_index": req['request_index'],
            "request_id": req_id,
            "original_source_record_id": orig_rec.get('original_dataset_id'),
            "source_ip": req['source_ip'],
            "source_port": req['source_port'],
            "destination_ip": req['destination_ip'],
            "destination_port": req['destination_port'],
            "protocol": req['protocol'],
            "flow_key": req['flow_key'],
            "method": req['method'],
            "path": req['path'],
            "query": query,
            "body": body,
            "raw_payload": payload,
            "single_decoded_payload": dec1,
            "double_decoded_payload": dec2,
            "headers": orig_rec.get('headers', {}),
            "raw_http": raw_http_str,
            "label": label,  # Original binary label preserved
        }

        if label == "malicious":
            c_res = classify_payload_evidence(payload, raw_http_str)
            rec.update({
                "attack_family": c_res['attack_family'],
                "attack_subtype": c_res['attack_subtype'],
                "attack_family_confidence": c_res['attack_family_confidence'],
                "annotation_evidence": c_res['annotation_evidence'],
                "annotation_source": "forensic_contextual_payload_audit",
                "annotation_reviewer": "adjudicated_rule_audit_v2",
                "adjudication_status": "adjudicated",
                "secondary_families": c_res['secondary_families'],
            })
            fam = c_res['attack_family']
            family_distribution[fam] = family_distribution.get(fam, 0) + 1
        else:
            rec.update({
                "attack_family": "benign",
                "attack_subtype": "benign_normal",
                "attack_family_confidence": "high",
                "annotation_evidence": "Ground truth benign traffic from CSIC normal dataset",
                "annotation_source": "dataset_provenance",
                "annotation_reviewer": "csic_normal_corpus",
                "adjudication_status": "gold_standard",
                "secondary_families": [],
            })
            family_distribution["benign"] = family_distribution.get("benign", 0) + 1

        annotated.append(rec)

    out_obj = {
        "dataset_name": Path(gt_json_path).stem,
        "version": "step6_11_adjudicated_v2",
        "total_requests": len(annotated),
        "family_distribution": family_distribution,
        "requests": annotated,
    }

    Path(out_json).parent.mkdir(parents=True, exist_ok=True)
    with open(out_json, 'w', encoding='utf-8') as f:
        json.dump(out_obj, f, indent=2)

    with open(out_jsonl, 'w', encoding='utf-8') as f:
        for r in annotated:
            f.write(json.dumps(r) + "\n")

    print(f"Generated {out_json} (total: {len(annotated)})")
    print(f"Family breakdown: {family_distribution}")

def main():
    fb_records = {}
    with open('data/processed/research_v1/partitions/attack_feedback.jsonl', 'r', encoding='utf-8') as f:
        for line in f:
            r = json.loads(line)
            fb_records[r['dataset_id']] = r

    benign_records = {}
    with open('data/processed/research_v1/partitions/benign_dev.jsonl', 'r', encoding='utf-8') as f:
        for line in f:
            r = json.loads(line)
            benign_records[r['dataset_id']] = r

    out_dir = Path('data/processed/research_v1/experiments/step6_11_family_ground_truth')

    build_step6_11_gt(
        pcap_path='results/research_v1/experiments/pilot_step6_9/experiment_discovery.pcap',
        gt_json_path='results/research_v1/experiments/pilot_step6_9/experiment_discovery_gt.json',
        out_json=str(out_dir / 'discovery_family_gt.json'),
        out_jsonl=str(out_dir / 'discovery_family_gt.jsonl'),
        fb_records=fb_records,
        benign_records=benign_records,
    )

    build_step6_11_gt(
        pcap_path='results/research_v1/experiments/pilot_step6_9/experiment_acceptance.pcap',
        gt_json_path='results/research_v1/experiments/pilot_step6_9/experiment_acceptance_gt.json',
        out_json=str(out_dir / 'acceptance_family_gt.json'),
        out_jsonl=str(out_dir / 'acceptance_family_gt.jsonl'),
        fb_records=fb_records,
        benign_records=benign_records,
    )

if __name__ == '__main__':
    main()

