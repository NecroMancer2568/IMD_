from scapy.all import rdpcap, TCP, Raw

pkts = rdpcap("results/pcap/csic_replay.pcap")
for i, p in enumerate(pkts):
    if p.haslayer(Raw):
        payload = p[Raw].load.decode(errors="ignore")
        if "DROP+TABLE" in payload:
            print(f"Packet {i}, sport: {p[TCP].sport}, dport: {p[TCP].dport}")
