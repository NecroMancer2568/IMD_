"""
Creates an explicit, reproducible attack-family grouping for CSIC.

This is a development aid, not a claim that CSIC supplies official family labels.
The family is inferred from request content using transparent lexical rules.
Original CSIC train/test files are never overwritten.
"""

import json, re
from collections import Counter
from pathlib import Path

PATTERNS = {
    "sql_injection": r"(union(\+|%20|\s)+select|select(\+|%20|\s)+.*from|or(\+|%20|\s)+1=1|--|%27|%22)",
    "xss": r"(<script|javascript:|onerror\s*=|onload\s*=|%3cscript|%3c%2fscript)",
    "path_traversal": r"(\.\./|\.\.%2f|%2e%2e%2f|/etc/passwd|boot\.ini)",
    "command_injection": r"(\|\||&&|;\s*(cat|id|whoami|uname)|%7c%7c|%26%26)",
}

def family(row):
    s=(row.get("target","")+" "+row.get("body","")).lower()
    for name,p in PATTERNS.items():
        if re.search(p,s,re.I): return name
    return "other_anomalous"

rows=[]
with open("data/processed/csic2010_requests.jsonl",encoding="utf-8") as f:
    for line in f:
        if line.strip(): rows.append(json.loads(line))

counts=Counter()
for r in rows:
    r["inferred_family"]=family(r)
    counts[(r["split"],r["label"],r["inferred_family"])]+=1

out=Path("data/processed/csic2010_family_labeled.jsonl")
out.parent.mkdir(parents=True,exist_ok=True)
with out.open("w",encoding="utf-8") as f:
    for r in rows:f.write(json.dumps(r)+"\n")

print("[OK] Wrote",out)
for k,v in sorted(counts.items()): print(k,v)
