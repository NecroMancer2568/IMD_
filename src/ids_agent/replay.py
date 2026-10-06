import json
import platform
import socket
import threading
import time
from collections import defaultdict
from pathlib import Path
from http.server import BaseHTTPRequestHandler, HTTPServer
import warnings

with warnings.catch_warnings():
    warnings.simplefilter("ignore")
    from scapy.all import IP, TCP, wrpcap, Ether

class Handler(BaseHTTPRequestHandler):
    def _consume(self):
        length = int(self.headers.get("Content-Length", "0") or 0)
        if length:
            self.rfile.read(length)

    def _ok(self):
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"OK")

    def do_GET(self): self._ok()
    def do_POST(self):
        self._consume()
        self._ok()
    def do_PUT(self):
        self._consume()
        self._ok()
    def do_DELETE(self):
        self._consume()
        self._ok()
    def do_HEAD(self):
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()
    def log_message(self, *args): pass


def interface_auto():
    if platform.system() == "Darwin": return "lo0"
    return "lo"

def normalize(raw):
    raw = raw.replace("\r\n", "\n").replace("\r", "\n")
    return (
        raw.replace("\n", "\r\n").rstrip("\r\n")
        + "\r\n\r\n"
    ).encode("utf-8", "replace")

def resolve_host(host):
    try:
        return socket.gethostbyname(host)
    except socket.gaierror:
        return host


def replay(
    rows,
    pcap,
    gt_path,
    host="127.0.0.1",
    port=8080,
    interface="auto",
    delay=0.005,
):
    """
    Replay CSIC HTTP requests and generate the PCAP using Scapy directly.
    """
    pcap = Path(pcap)
    pcap.parent.mkdir(parents=True, exist_ok=True)
    gt_path = Path(gt_path)
    gt_path.parent.mkdir(parents=True, exist_ok=True)
    destination_ip = resolve_host(host)

    pkts = []
    ground = []
    sport = 30000

    print("[+] Generating PCAP traffic directly with Scapy...")

    for index, row in enumerate(rows):
        sport += 1
        if sport > 60000:
            sport = 30000

        payload = normalize(row["raw"])
        
        # TCP Handshake
        syn = Ether()/IP(dst=destination_ip, src="127.0.0.1")/TCP(sport=sport, dport=port, flags="S", seq=100)
        syn_ack = Ether()/IP(dst="127.0.0.1", src=destination_ip)/TCP(sport=port, dport=sport, flags="SA", seq=200, ack=101)
        ack = Ether()/IP(dst=destination_ip, src="127.0.0.1")/TCP(sport=sport, dport=port, flags="A", seq=101, ack=201)
        
        # HTTP Request
        push = Ether()/IP(dst=destination_ip, src="127.0.0.1")/TCP(sport=sport, dport=port, flags="PA", seq=101, ack=201)/payload
        
        # Server ACK
        plen = len(payload)
        server_ack = Ether()/IP(dst="127.0.0.1", src=destination_ip)/TCP(sport=port, dport=sport, flags="A", seq=201, ack=101+plen)
        
        # Server HTTP Response (Dummy 200 OK)
        resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK"
        server_push = Ether()/IP(dst="127.0.0.1", src=destination_ip)/TCP(sport=port, dport=sport, flags="PA", seq=201, ack=101+plen)/resp
        client_ack = Ether()/IP(dst=destination_ip, src="127.0.0.1")/TCP(sport=sport, dport=port, flags="A", seq=101+plen, ack=201+len(resp))

        # FIN
        fin = Ether()/IP(dst=destination_ip, src="127.0.0.1")/TCP(sport=sport, dport=port, flags="FA", seq=101+plen, ack=201+len(resp))
        server_fin = Ether()/IP(dst="127.0.0.1", src=destination_ip)/TCP(sport=port, dport=sport, flags="FA", seq=201+len(resp), ack=102+plen)
        final_ack = Ether()/IP(dst=destination_ip, src="127.0.0.1")/TCP(sport=sport, dport=port, flags="A", seq=102+plen, ack=202+len(resp))

        pkts.extend([syn, syn_ack, ack, push, server_ack, server_push, client_ack, fin, server_fin, final_ack])

        ground.append({
            "request_index": index,
            "request_id": row["dataset_id"],
            "source_ip": "127.0.0.1",
            "source_port": sport,
            "destination_ip": destination_ip,
            "destination_port": int(port),
            "protocol": "tcp",
            "tuple_occurrence": 1,
            "label": row["label"],
            "split": row["split"],
        })

    wrpcap(str(pcap), pkts)

    # Write JSONL
    jsonl_path = gt_path.with_suffix(".jsonl")
    with jsonl_path.open("w", encoding="utf-8") as f:
        for item in ground:
            f.write(json.dumps(item, ensure_ascii=False) + "\n")

    # Write JSON
    summary = {
        "total": len(ground),
        "benign": sum(1 for x in ground if x["label"] == "benign"),
        "malicious": sum(1 for x in ground if x["label"] == "malicious"),
    }
    structured = {
        "version": 2,
        "description": "Scapy-generated CSIC replay ground truth.",
        "summary": summary,
        "requests": ground,
    }
    gt_path.write_text(json.dumps(structured, indent=2, ensure_ascii=False), encoding="utf-8")

    print()
    print("[+] Replay complete")
    print(f"    Requests generated : {len(ground)}")
    print(f"    Benign             : {summary['benign']}")
    print(f"    Malicious          : {summary['malicious']}")
    print(f"    PCAP                : {pcap}")
    print(f"    Ground truth JSON   : {gt_path}")
    print(f"    Ground truth JSONL  : {jsonl_path}")

    return ground