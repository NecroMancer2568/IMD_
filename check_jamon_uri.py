from scapy.all import rdpcap, Raw

pkts = rdpcap("results/pcap/csic_replay.pcap")
for p in pkts:
    if p.haslayer(Raw):
        payload = p[Raw].load.decode(errors="ignore")
        if "Jam%F3n" in payload:
            print(payload.splitlines()[0])
