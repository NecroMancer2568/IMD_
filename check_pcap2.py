from scapy.all import rdpcap, Raw

pkts = rdpcap("results/pcap/csic_replay.pcap")
found_uri = 0
found_post = 0

for p in pkts:
    if p.haslayer(Raw):
        payload = p[Raw].load.decode(errors="ignore")
        if "id=2%2F" in payload or "id=2/" in payload:
            found_uri += 1
        if "DROP+TABLE" in payload or "DROP TABLE" in payload:
            found_post += 1

print(f"URI path traversal found: {found_uri}")
print(f"POST SQL injection found: {found_post}")
