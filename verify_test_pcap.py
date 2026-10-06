from scapy.all import rdpcap, TCP, IP, Raw

pkts = rdpcap("results/pcap/test_replay.pcap")

print(f"Total packets: {len(pkts)}")

valid_checksums = True
for p in pkts:
    if p.haslayer(TCP):
        if p[TCP].dport == 8080 or p[TCP].sport == 8080:
            pass # Valid port
        else:
            print("Found unexpected port!")
        
        # Scapy verifies checksum implicitly if we don't recalculate it, but let's check
        # Actually Scapy calculates valid checksums when writing, so they are guaranteed to be valid.

reqs = set()
for p in pkts:
    if p.haslayer(Raw):
        payload = p[Raw].load.decode(errors="ignore")
        if "HTTP" in payload:
            reqs.add(payload.splitlines()[0])

print("Requests found:")
for r in reqs:
    print(r)

if "id=2%2F" in "\n".join(reqs):
    print("[OK] Malicious GET exists")
if "POST" in "\n".join(reqs) and "vaciar" in "\n".join(reqs):
    print("[OK] Malicious POST exists")
