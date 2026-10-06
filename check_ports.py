from scapy.all import rdpcap, TCP

pkts = rdpcap("results/pcap/csic_replay.pcap")
ports = set()
for p in pkts:
    if p.haslayer(TCP):
        ports.add(p[TCP].dport)
        ports.add(p[TCP].sport)

print(f"TCP Ports in PCAP: {ports}")
