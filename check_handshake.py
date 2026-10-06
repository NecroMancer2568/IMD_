from scapy.all import rdpcap, TCP

pkts = rdpcap("results/pcap/csic_replay.pcap")
print("TCP Flags for sport 35884:")
for p in pkts:
    if p.haslayer(TCP) and (p[TCP].sport == 35884 or p[TCP].dport == 35884):
        print(f"Packet from {p[TCP].sport} to {p[TCP].dport}: Flags {p[TCP].flags}")
