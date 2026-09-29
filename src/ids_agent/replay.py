import json
import platform
import socket
import subprocess
import threading
import time
from collections import defaultdict
from pathlib import Path
from http.server import BaseHTTPRequestHandler, HTTPServer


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
    raw = raw.replace("\r\n", "\n").replace("\r", "\n")

    return (
        raw.replace("\n", "\r\n").rstrip("\r\n")
        + "\r\n\r\n"
    ).encode("utf-8", "replace")


def resolve_host(host):
    """
    Resolve the replay host to an IPv4 address.
    """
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
    Replay CSIC HTTP requests and capture the traffic.

    Ground truth is maintained at request level.

    IMPORTANT:
    source_port is NOT assumed to be globally unique.
    Repeated source ports are handled using an occurrence number.
    """

    if interface == "auto":
        interface = interface_auto()

    pcap = Path(pcap)
    pcap.parent.mkdir(parents=True, exist_ok=True)

    gt_path = Path(gt_path)
    gt_path.parent.mkdir(parents=True, exist_ok=True)

    destination_ip = resolve_host(host)

    # ------------------------------------------------------------
    # Start HTTP server
    # ------------------------------------------------------------

    server = HTTPServer((host, port), Handler)

    thread = threading.Thread(
        target=server.serve_forever,
        daemon=True,
    )

    thread.start()

    time.sleep(0.25)

    # ------------------------------------------------------------
    # Start tcpdump
    # ------------------------------------------------------------

    cmd = [
        "sudo",
        "tcpdump",
        "-i",
        interface,
        "-n",
        "-s",
        "0",
        "-w",
        str(pcap),
        "tcp",
        "port",
        str(port),
    ]

    print("[+] Starting packet capture:")
    print("    ", " ".join(cmd))

    capture = subprocess.Popen(
        cmd,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    time.sleep(1.0)

    # ------------------------------------------------------------
    # Ground truth
    # ------------------------------------------------------------

    ground = []

    # Count occurrences of each network tuple.
    #
    # This is necessary because macOS can reuse an ephemeral source
    # port across different TCP connections.
    tuple_occurrences = defaultdict(int)

    try:

        for index, row in enumerate(rows):

            sock = None

            try:
                sock = socket.socket(
                    socket.AF_INET,
                    socket.SOCK_STREAM,
                )

                sock.settimeout(3)

                # Connect.
                sock.connect((host, port))

                source_ip, source_port = sock.getsockname()

                tuple_key = (
                    source_ip,
                    int(source_port),
                    destination_ip,
                    int(port),
                    "tcp",
                )

                occurrence = tuple_occurrences[tuple_key]
                tuple_occurrences[tuple_key] += 1

                # Send request.
                payload = normalize(row["raw"])
                sock.sendall(payload)

                # Consume response.
                try:
                    while True:
                        data = sock.recv(4096)

                        if not data:
                            break

                except socket.timeout:
                    pass
                except Exception:
                    pass

                ground.append(
                    {
                        "request_index": index,
                        "request_id": row["dataset_id"],

                        "source_ip": source_ip,
                        "source_port": int(source_port),

                        "destination_ip": destination_ip,
                        "destination_port": int(port),

                        "protocol": "tcp",

                        "tuple_occurrence": occurrence,

                        "label": row["label"],
                        "split": row["split"],
                    }
                )

            except Exception as exc:
                print(
                    f"[WARN] replay request "
                    f"{index} ({row.get('dataset_id')}): {exc}"
                )

            finally:

                if sock is not None:
                    try:
                        sock.shutdown(socket.SHUT_RDWR)
                    except Exception:
                        pass

                    try:
                        sock.close()
                    except Exception:
                        pass

            time.sleep(delay)

    finally:

        # Stop tcpdump.
        capture.terminate()

        try:
            capture.wait(timeout=5)
        except subprocess.TimeoutExpired:
            capture.kill()

        # Stop HTTP server.
        server.shutdown()
        server.server_close()

    # ------------------------------------------------------------
    # Write canonical JSONL ground truth
    # ------------------------------------------------------------

    jsonl_path = gt_path.with_suffix(".jsonl")

    with jsonl_path.open("w", encoding="utf-8") as f:

        for item in ground:
            f.write(
                json.dumps(
                    item,
                    ensure_ascii=False,
                )
                + "\n"
            )

    # ------------------------------------------------------------
    # Write structured JSON ground truth
    # ------------------------------------------------------------

    summary = {
        "total": len(ground),
        "benign": sum(
            1
            for x in ground
            if x["label"] == "benign"
        ),
        "malicious": sum(
            1
            for x in ground
            if x["label"] == "malicious"
        ),
    }

    structured = {
        "version": 2,
        "description": (
            "Request-level CSIC replay ground truth. "
            "Source ports are not assumed to be globally unique."
        ),
        "summary": summary,
        "requests": ground,
    }

    gt_path.write_text(
        json.dumps(
            structured,
            indent=2,
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )

    print()
    print("[+] Replay complete")
    print(f"    Requests replayed : {len(ground)}")
    print(f"    Benign             : {summary['benign']}")
    print(f"    Malicious          : {summary['malicious']}")
    print(f"    PCAP                : {pcap}")
    print(f"    Ground truth JSON   : {gt_path}")
    print(f"    Ground truth JSONL  : {jsonl_path}")

    return ground