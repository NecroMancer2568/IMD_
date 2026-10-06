import sys
sys.path.insert(0, "src")
from ids_agent.rules import parse_file, save_jsonl

rows = parse_file("data/rules/suricata.rules")
save_jsonl(rows, "data/processed/suricata_rules.jsonl")
print(f"[OK] Parsed {len(rows)} Suricata rules.")
