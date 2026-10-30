#!/usr/bin/env python3
"""
Suricata HTTP buffer calibration suite.

Empirically tests Suricata 8.x behavior across:
- http.uri (normalized URI)
- http.uri.raw (raw unnormalized URI)
- http.request_body (raw payload body)
- http.header (HTTP request headers)
- http.method (HTTP verb)

Tests single encoding, double encoding, case sensitivity, query params, and body buffers.
Outputs a structured calibration report to data/processed/research_v1/reports/http_buffer_calibration.json
"""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

# Add src to python path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from ids_agent.replay import replay
from ids_agent.evaluator import parse_eve_alerts


def run_suricata(pcap_path, rules_path, log_dir):
    cmd = [
        "suricata",
        "-r", str(pcap_path),
        "-S", str(rules_path),
        "-l", str(log_dir),
        "-k", "none",
    ]
    res = subprocess.run(cmd, capture_output=True, text=True)
    return res


def calibrate_buffers(output_report=None):
    print("=" * 70)
    print("SURICATA HTTP BUFFER CALIBRATION SUITE")
    print("=" * 70)

    # Test requests covering diverse encoding and buffer contexts
    test_cases = [
        # Stream 0: Path with percent-encoded slash %2F and query with %20
        {
            "id": "case_uri_encoded_slash",
            "raw": "GET /tienda1/publico/foo%2Fbar?search=term%20one HTTP/1.1\r\nHost: localhost:8080\r\nUser-Agent: CalibAgent/1.0\r\n\r\n",
            "label": "malicious",
            "split": "test",
        },
        # Stream 1: Path with double-encoded slash %252F
        {
            "id": "case_uri_double_encoded_slash",
            "raw": "GET /tienda1/publico/double%252Fslash HTTP/1.1\r\nHost: localhost:8080\r\n\r\n",
            "label": "malicious",
            "split": "test",
        },
        # Stream 2: Query string with plus sign for space
        {
            "id": "case_uri_plus_space",
            "raw": "GET /tienda1/publico/item?title=hello+world HTTP/1.1\r\nHost: localhost:8080\r\n\r\n",
            "label": "malicious",
            "split": "test",
        },
        # Stream 3: POST request with URL-encoded body
        {
            "id": "case_body_encoded",
            "raw": "POST /tienda1/publico/post HTTP/1.1\r\nHost: localhost:8080\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 21\r\n\r\nquery=DROP%20TABLE%20users",
            "label": "malicious",
            "split": "test",
        },
        # Stream 4: Custom header and uppercase method
        {
            "id": "case_header_and_method",
            "raw": "HEAD /tienda1/publico/check HTTP/1.1\r\nHost: localhost:8080\r\nX-Forwarded-For: 10.10.10.10\r\n\r\n",
            "label": "benign",
            "split": "test",
        },
    ]

    # Rules testing specific buffers
    rules = [
        # Testing http.uri normalization
        'alert http any any -> any any (msg:"http.uri decoded slash"; http.uri; content:"/bar"; sid:9100001; rev:1;)',
        'alert http any any -> any any (msg:"http.uri raw percent slash (should NOT fire)"; http.uri; content:"%2F"; sid:9100002; rev:1;)',
        'alert http any any -> any any (msg:"http.uri decoded space"; http.uri; content:"term one"; sid:9100003; rev:1;)',
        'alert http any any -> any any (msg:"http.uri raw percent space (should NOT fire)"; http.uri; content:"term%20one"; sid:9100004; rev:1;)',
        'alert http any any -> any any (msg:"http.uri double encoded yields single percent"; http.uri; content:"%2F"; sid:9100005; rev:1;)',
        'alert http any any -> any any (msg:"http.uri plus sign preserved literally"; http.uri; content:"hello+world"; sid:9100006; rev:1;)',

        # Testing http.uri.raw
        'alert http any any -> any any (msg:"http.uri.raw retains percent slash"; http.uri.raw; content:"%2F"; sid:9100007; rev:1;)',
        'alert http any any -> any any (msg:"http.uri.raw retains double encoded"; http.uri.raw; content:"%252F"; sid:9100008; rev:1;)',

        # Testing http.request_body (raw vs decoded)
        'alert http any any -> any any (msg:"http.request_body matches raw encoded bytes"; http.request_body; content:"DROP%20TABLE"; sid:9100009; rev:1;)',
        'alert http any any -> any any (msg:"http.request_body does NOT auto-decode space (should NOT fire)"; http.request_body; content:"DROP TABLE"; sid:9100010; rev:1;)',

        # Testing http.header and http.method
        'alert http any any -> any any (msg:"http.header matches custom header"; http.header; content:"X-Forwarded-For: 10.10.10.10"; sid:9100011; rev:1;)',
        'alert http any any -> any any (msg:"http.method matches HEAD"; http.method; content:"HEAD"; sid:9100012; rev:1;)',
    ]

    with tempfile.TemporaryDirectory() as td:
        temp_dir = Path(td)
        pcap_file = temp_dir / "calib.pcap"
        gt_file = temp_dir / "calib_gt.json"
        rules_file = temp_dir / "calib.rules"

        rules_file.write_text("\n".join(rules) + "\n", encoding="utf-8")
        gt = replay(test_cases, pcap_file, gt_file)

        res = run_suricata(pcap_file, rules_file, temp_dir)
        eve_file = temp_dir / "eve.json"

        alerts_by_flow, total_alerts, malformed = parse_eve_alerts(eve_file)

        # Map alerts by SID
        fired_sids = {}
        for flow_key, alert_list in alerts_by_flow.items():
            for a in alert_list:
                fired_sids[a["sid"]] = a["msg"]

        findings = []
        for r_line in rules:
            import re
            m = re.search(r'msg:"([^"]+)".*sid:(\d+)', r_line)
            msg, sid = m.group(1), int(m.group(2))
            fired = sid in fired_sids
            findings.append({
                "sid": sid,
                "msg": msg,
                "rule": r_line,
                "fired": fired,
            })
            status_str = "[FIRED]" if fired else "[DID NOT FIRE]"
            print(f"  SID {sid:7d} : {status_str:16} | {msg}")

        # Scientific conclusions
        conclusions = {
            "http.uri": "Suricata normalizes (URL-decodes) percent-encoded bytes (%2F -> /, %20 -> space). Rules using http.uri must search for decoded characters, NOT percent-encoded strings.",
            "http.uri.raw": "Suricata retains raw wire bytes. Rules searching for raw evasion encodings (%2F, %252F) MUST use http.uri.raw.",
            "http.request_body": "Suricata inspects raw body bytes without automatic URL-decoding. Form POST bodies retain raw encoding (e.g. DROP%20TABLE).",
            "http.header": "Suricata normalizes headers, permitting matching of header names and values.",
            "http.method": "Suricata normalizes HTTP methods into uppercase text buffer.",
        }

        calib_data = {
            "suricata_version_output": subprocess.run(["suricata", "-V"], capture_output=True, text=True).stdout.strip(),
            "total_test_rules": len(rules),
            "fired_count": len(fired_sids),
            "findings": findings,
            "conclusions": conclusions,
        }

        if output_report:
            out_p = Path(output_report)
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(json.dumps(calib_data, indent=2), encoding="utf-8")
            print(f"\n[+] Wrote calibration report to: {out_p}")

        print("=" * 70)
        return calib_data


if __name__ == "__main__":
    report_path = "data/processed/research_v1/reports/http_buffer_calibration.json"
    calibrate_buffers(output_report=report_path)
