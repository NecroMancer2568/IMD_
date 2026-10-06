from scapy.all import rdpcap, Raw

pkts = rdpcap("results/pcap/csic_replay.pcap")
found = 0
for p in pkts:
    if p.haslayer(Raw):
        payload = p[Raw].load.decode(errors="ignore")
        if "id=2%2F" in payload or "id=2/" in payload:
            print(f"Found in PCAP payload: {payload[:200]}")
            found += 1

print(f"Total found in PCAP: {found}")
