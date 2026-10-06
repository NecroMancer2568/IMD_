import json, os, sys
from pathlib import Path
sys.path.insert(0, "src")
from ids_agent.rag import HybridRAG

rules=[]
with open("data/processed/suricata_rules.jsonl",encoding="utf-8") as f:
    for line in f:
        if line.strip(): rules.append(json.loads(line))

model=os.getenv("EMBEDDING_MODEL","sentence-transformers/all-MiniLM-L6-v2")
rag=HybridRAG(rules,top_k=5,rrf_k=60,embedding_model=model)
rag.save("data/processed/rag_index/hybrid_rag.pkl")
print(f"[OK] Built hybrid RAG over {len(rules)} rules.")
