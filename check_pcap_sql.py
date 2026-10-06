from scapy.all import rdpcap, Raw

pkts = rdpcap("results/pcap/csic_replay.pcap")
for p in pkts:
    if p.haslayer(Raw):
        payload = p[Raw].load.decode(errors="ignore")
        if "DROP+TABLE" in payload or "DROP TABLE" in payload:
            print(f"SQL INJECTION PAYLOAD:\n{payload}\n---")
