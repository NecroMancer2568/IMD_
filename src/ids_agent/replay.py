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
    from scapy.all import IP, TCP, wrpcap, Ether, Raw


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

    def do_GET(self):
        self._ok()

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

    def log_message(self, *args):
        pass


def interface_auto():
    if platform.system() == "Darwin":
        return "lo0"
    return "lo"


def normalize(raw):
    """Normalize HTTP request line endings to standard CRLF."""
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8", "replace")
    raw = raw.replace("\r\n", "\n").replace("\r", "\n")
    return (raw.replace("\n", "\r\n").rstrip("\r\n") + "\r\n\r\n").encode("utf-8", "replace")


def resolve_host(host):
    try:
        return socket.gethostbyname(host)
    except socket.gaierror:
        return host


def allocate_flow_tuple(index, base_sport=10000, max_sport=60000, base_ip="127.0.0.1"):
    """
    Allocate an unambiguous 5-tuple for request at index.
    
    Uses 127.0.0.0/8 loopback address space. For indices within the port
    range [base_sport, max_sport], uses base_ip (127.0.0.1).
    When ports are exhausted, advances IP across 127.x.y.z subnet.
    
    Capacity: ~16.7M IPs * 50,000 ports > 800 billion unique flows.
    """
    ports_per_ip = max_sport - base_sport + 1
    if ports_per_ip <= 0:
        raise ValueError(f"Invalid port range: [{base_sport}, {max_sport}]")

    ip_offset = index // ports_per_ip
    port_offset = index % ports_per_ip
    sport = base_sport + port_offset

    if ip_offset == 0:
        src_ip = base_ip
    else:
        # Advance through 127.0.1.1, 127.0.1.2, etc.
        octet2 = (ip_offset >> 16) & 0xFF
        octet3 = ((ip_offset >> 8) & 0xFF) + 1
        octet4 = ip_offset & 0xFF
        if octet4 == 0:
            octet4 = 1
        src_ip = f"127.{octet2}.{octet3}.{octet4}"

    return src_ip, sport


def replay(
    rows,
    pcap,
    gt_path,
    host="127.0.0.1",
    port=8080,
    interface="auto",
    delay=0.005,
    max_capacity=10_000_000,
):
    """
    Replay CSIC HTTP requests and generate PCAP using Scapy directly.
    
    Guarantees:
    1. Every replayed request is assigned a strictly unique network 5-tuple.
    2. Zero occurrence collision or port wrap without distinct IP.
    3. Ground truth retains request ID (dataset_id), flow tuple, and label.
    4. Exact flow-to-request mapping without guessing.
    5. Incomplete replay operations are detected and fail fast.
    """
    if len(rows) > max_capacity:
        raise ValueError(
            f"Requested replay size {len(rows)} exceeds maximum capacity {max_capacity}."
        )

    pcap = Path(pcap)
    pcap.parent.mkdir(parents=True, exist_ok=True)
    gt_path = Path(gt_path)
    gt_path.parent.mkdir(parents=True, exist_ok=True)
    destination_ip = resolve_host(host)
    dport = int(port)

    pkts = []
    ground = []
    seen_tuples = set()
    failed_requests = []

    print(f"[+] Generating PCAP traffic for {len(rows)} requests directly with Scapy...")

    for index, row in enumerate(rows):
        if not row or "raw" not in row:
            failed_requests.append({"index": index, "reason": "Missing raw HTTP content"})
            continue

        payload = normalize(row["raw"])
        if not payload or len(payload) < 4:
            failed_requests.append({"index": index, "reason": "Empty or corrupt payload"})
            continue

        src_ip, sport = allocate_flow_tuple(index)
        flow_key = (src_ip, sport, destination_ip, dport, "tcp")

        if flow_key in seen_tuples:
            raise RuntimeError(
                f"Duplicate network tuple detected at index {index}: {flow_key}. "
                "Tuple allocation collision."
            )
        seen_tuples.add(flow_key)

        # ----------------------------------------------------
        # TCP Handshake
        # ----------------------------------------------------
        syn = Ether() / IP(src=src_ip, dst=destination_ip) / TCP(sport=sport, dport=dport, flags="S", seq=100)
        syn_ack = Ether() / IP(src=destination_ip, dst=src_ip) / TCP(sport=dport, dport=sport, flags="SA", seq=200, ack=101)
        ack = Ether() / IP(src=src_ip, dst=destination_ip) / TCP(sport=sport, dport=dport, flags="A", seq=101, ack=201)

        # ----------------------------------------------------
        # HTTP Request (Client PUSH)
        # ----------------------------------------------------
        push = Ether() / IP(src=src_ip, dst=destination_ip) / TCP(sport=sport, dport=dport, flags="PA", seq=101, ack=201) / Raw(load=payload)

        # ----------------------------------------------------
        # Server ACK & HTTP Response
        # ----------------------------------------------------
        plen = len(payload)
        server_ack = Ether() / IP(src=destination_ip, dst=src_ip) / TCP(sport=dport, dport=sport, flags="A", seq=201, ack=101 + plen)

        resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK"
        rlen = len(resp)
        server_push = Ether() / IP(src=destination_ip, dst=src_ip) / TCP(sport=dport, dport=sport, flags="PA", seq=201, ack=101 + plen) / Raw(load=resp)
        client_ack = Ether() / IP(src=src_ip, dst=destination_ip) / TCP(sport=sport, dport=dport, flags="A", seq=101 + plen, ack=201 + rlen)

        # ----------------------------------------------------
        # TCP Teardown (FIN/ACK handshake)
        # ----------------------------------------------------
        fin = Ether() / IP(src=src_ip, dst=destination_ip) / TCP(sport=sport, dport=dport, flags="FA", seq=101 + plen, ack=201 + rlen)
        server_fin = Ether() / IP(src=destination_ip, dst=src_ip) / TCP(sport=dport, dport=sport, flags="FA", seq=201 + rlen, ack=102 + plen)
        final_ack = Ether() / IP(src=src_ip, dst=destination_ip) / TCP(sport=sport, dport=dport, flags="A", seq=102 + plen, ack=202 + rlen)

        pkts.extend([syn, syn_ack, ack, push, server_ack, server_push, client_ack, fin, server_fin, final_ack])

        dataset_id = row.get("dataset_id", index)
        ground.append({
            "request_index": index,
            "request_id": dataset_id,
            "source_ip": src_ip,
            "source_port": sport,
            "destination_ip": destination_ip,
            "destination_port": dport,
            "protocol": "tcp",
            "tuple_occurrence": 1,  # Kept for backward compatibility; each tuple is strictly unique
            "flow_key": f"{src_ip}:{sport}->{destination_ip}:{dport}/tcp",
            "label": row.get("label") or row.get("expected_label") or "unknown",
            "split": row.get("split", "unknown"),
            "method": row.get("method", "UNKNOWN"),
            "path": row.get("path", ""),
        })

    if failed_requests:
        raise RuntimeError(
            f"Replay failed for {len(failed_requests)} requests: {failed_requests[:5]}"
        )

    expected_packet_count = len(ground) * 10
    if len(pkts) != expected_packet_count:
        raise RuntimeError(
            f"Replay packet count mismatch: expected {expected_packet_count}, generated {len(pkts)}."
        )

    # Write PCAP
    wrpcap(str(pcap), pkts)
    if not pcap.exists() or pcap.stat().st_size == 0:
        raise RuntimeError(f"PCAP write failed or file is empty: {pcap}")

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
        "unique_flows": len(seen_tuples),
    }
    structured = {
        "version": 3,
        "description": "Hardened Scapy-generated CSIC replay ground truth with unique 5-tuples.",
        "summary": summary,
        "requests": ground,
    }
    gt_path.write_text(json.dumps(structured, indent=2, ensure_ascii=False), encoding="utf-8")

    print()
    print("[+] Replay complete")
    print(f"    Requests generated : {len(ground)}")
    print(f"    Unique flows       : {summary['unique_flows']}")
    print(f"    Benign             : {summary['benign']}")
    print(f"    Malicious          : {summary['malicious']}")
    print(f"    PCAP               : {pcap} ({pcap.stat().st_size} bytes)")
    print(f"    Ground truth JSON  : {gt_path}")
    print(f"    Ground truth JSONL : {jsonl_path}")

    return ground
