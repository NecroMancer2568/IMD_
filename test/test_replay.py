import tempfile
import pytest
from pathlib import Path
from scapy.all import rdpcap, TCP, IP

from src.ids_agent.replay import allocate_flow_tuple, normalize, replay


def test_allocate_flow_tuple():
    # Index 0: 127.0.0.1:10000
    ip0, port0 = allocate_flow_tuple(0, base_sport=10000, max_sport=60000)
    assert ip0 == "127.0.0.1"
    assert port0 == 10000

    # Index 50000: 127.0.0.1:60000
    ip50k, port50k = allocate_flow_tuple(50000, base_sport=10000, max_sport=60000)
    assert ip50k == "127.0.0.1"
    assert port50k == 60000

    # Index 50001: advances to next IP in 127.0.0.0/8
    ip50k1, port50k1 = allocate_flow_tuple(50001, base_sport=10000, max_sport=60000)
    assert ip50k1 != "127.0.0.1"
    assert ip50k1.startswith("127.")
    assert port50k1 == 10000


def test_normalize():
    raw = "GET /index.html HTTP/1.1\r\nHost: test\r\n\r\n"
    norm = normalize(raw)
    assert norm.endswith(b"\r\n\r\n")

    raw_lf = "GET /index.html HTTP/1.1\nHost: test\n\n"
    norm_lf = normalize(raw_lf)
    assert norm_lf.endswith(b"\r\n\r\n")


def test_replay_pcap_generation():
    rows = [
        {
            "dataset_id": 1,
            "raw": "GET /test1 HTTP/1.1\r\nHost: localhost:8080\r\n\r\n",
            "label": "malicious",
            "split": "test",
            "method": "GET",
            "path": "/test1",
        },
        {
            "dataset_id": 2,
            "raw": "POST /test2 HTTP/1.1\r\nHost: localhost:8080\r\nContent-Length: 4\r\n\r\ndata",
            "label": "benign",
            "split": "test",
            "method": "POST",
            "path": "/test2",
        },
    ]

    with tempfile.TemporaryDirectory() as td:
        pcap_path = Path(td) / "test.pcap"
        gt_path = Path(td) / "gt.json"

        gt = replay(rows, pcap_path, gt_path)

        assert len(gt) == 2
        assert pcap_path.exists()
        assert gt_path.exists()

        # Check unique tuples
        tuples = [(r["source_ip"], r["source_port"]) for r in gt]
        assert len(tuples) == len(set(tuples))

        # Inspect PCAP with scapy
        pkts = rdpcap(str(pcap_path))
        # 10 packets per stream * 2 streams = 20 packets
        assert len(pkts) == 20

        # Verify TCP handshake flags
        assert pkts[0][TCP].flags == "S"
        assert pkts[1][TCP].flags == "SA"
        assert pkts[2][TCP].flags == "A"


def test_replay_capacity_limit():
    rows = [{"raw": "GET / HTTP/1.1\r\n\r\n"}] * 5
    with tempfile.TemporaryDirectory() as td:
        with pytest.raises(ValueError, match="exceeds maximum capacity"):
            replay(rows, Path(td) / "test.pcap", Path(td) / "gt.json", max_capacity=3)
