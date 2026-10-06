from scapy.all import rdpcap, Raw

pkts = rdpcap("results/pcap/csic_replay.pcap")
found = 0
for p in pkts:
    if p.haslayer(Raw):
        payload = p[Raw].load.decode(errors="ignore")
        if "Jam%F3n" in payload:
            print(f"Found Jam%F3n in PCAP!")
            found += 1

print(f"Total Jam%F3n found: {found}")
