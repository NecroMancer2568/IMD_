"""
Script to generate per-request attack-family ground truth for Step 6.10.
Decodes requests from discovery and acceptance partitions and PCAPs, attaches forensic annotations,
and saves annotated datasets to data/processed/research_v1/experiments/step6_10_family_ground_truth/.
"""

import json
from pathlib import Path
from scapy.all import rdpcap, TCP, Raw
from src.ids_agent.dataset.family_classifier import classify_payload_evidence

def annotate_dataset(pcap_path: str, gt_json_path: str, output_json_path: str, output_jsonl_path: str, feedback_records: dict, benign_records: dict):
    pcap = rdpcap(pcap_path)
    gt_data = json.load(open(gt_json_path, 'r', encoding='utf-8'))
    requests = gt_data['requests']

    # Map flows from PCAP by source port
    flow_payloads = {}
    for pkt in pcap:
        if TCP in pkt and Raw in pkt:
            sport = pkt[TCP].sport
            if sport not in flow_payloads:
                flow_payloads[sport] = pkt[Raw].load

    annotated_requests = []
    family_distribution = {}

    for req in requests:
        req_id = req['request_id']
        label = req['label']
        sport = req['source_port']
        pcap_raw_bytes = flow_payloads.get(sport, b"")
        raw_http_str = pcap_raw_bytes.decode('latin1', errors='replace')

        orig_rec = feedback_records.get(req_id) or benign_records.get(req_id) or {}
        query = orig_rec.get('query', '')
        body = orig_rec.get('body', '')
        payload = body if req['method'] == 'POST' else query
        if not payload and body:
            payload = body
        if not payload and query:
            payload = query

        annotated_record = {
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
            "headers": orig_rec.get('headers', {}),
            "raw_http": raw_http_str,
            "label": label,  # Original binary label preserved
        }

        if label == "malicious":
            c_res = classify_payload_evidence(payload, raw_http_str)
            annotated_record.update({
                "attack_family": c_res['attack_family'],
                "attack_subtype": c_res['attack_subtype'],
                "attack_family_confidence": c_res['attack_family_confidence'],
                "annotation_evidence": c_res['annotation_evidence'],
                "annotation_source": c_res['annotation_source'],
                "secondary_families": c_res['secondary_families'],
            })
            fam = c_res['attack_family']
            family_distribution[fam] = family_distribution.get(fam, 0) + 1
        else:
            annotated_record.update({
                "attack_family": "benign",
                "attack_subtype": "benign_normal",
                "attack_family_confidence": "high",
                "annotation_evidence": "Ground truth benign traffic from CSIC normal dataset",
                "annotation_source": "dataset_provenance",
                "secondary_families": [],
            })
            family_distribution["benign"] = family_distribution.get("benign", 0) + 1

        annotated_requests.append(annotated_record)

    out_obj = {
        "dataset_name": Path(gt_json_path).stem,
        "total_requests": len(annotated_requests),
        "family_distribution": family_distribution,
        "requests": annotated_requests,
    }

    Path(output_json_path).parent.mkdir(parents=True, exist_ok=True)
    with open(output_json_path, 'w', encoding='utf-8') as f:
        json.dump(out_obj, f, indent=2)

    with open(output_json_path, 'w', encoding='utf-8') as f:
        json.dump(out_obj, f, indent=2)

    with open(output_jsonl_path, 'w', encoding='utf-8') as f:
        for r in annotated_requests:
            f.write(json.dumps(r) + "\n")

    print(f"Generated {output_json_path} (total: {len(annotated_requests)})")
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

    out_dir = Path('data/processed/research_v1/experiments/step6_10_family_ground_truth')

    annotate_dataset(
        pcap_path='results/research_v1/experiments/pilot_step6_9/experiment_discovery.pcap',
        gt_json_path='results/research_v1/experiments/pilot_step6_9/experiment_discovery_gt.json',
        output_json_path=str(out_dir / 'discovery_family_gt.json'),
        output_jsonl_path=str(out_dir / 'discovery_family_gt.jsonl'),
        feedback_records=fb_records,
        benign_records=benign_records,
    )

    annotate_dataset(
        pcap_path='results/research_v1/experiments/pilot_step6_9/experiment_acceptance.pcap',
        gt_json_path='results/research_v1/experiments/pilot_step6_9/experiment_acceptance_gt.json',
        output_json_path=str(out_dir / 'acceptance_family_gt.json'),
        output_jsonl_path=str(out_dir / 'acceptance_family_gt.jsonl'),
        feedback_records=fb_records,
        benign_records=benign_records,
    )

if __name__ == '__main__':
    main()

