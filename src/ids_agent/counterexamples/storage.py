"""
Counterexample serialization and persistence module.
"""

import json
from pathlib import Path
from typing import Any, Dict, List, Optional

from .schemas import Counterexample


class CounterexampleStorage:
    """
    Persists extracted and diagnosed counterexamples to disk.
    """

    def __init__(self, root_dir: str = "results/research_v1/counterexamples"):
        self.root_dir = Path(root_dir)
        self.root_dir.mkdir(parents=True, exist_ok=True)

    def save(
        self,
        counterexamples: Dict[str, List[Counterexample]],
        metadata: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, str]:
        """
        Save counterexamples to JSONL files and write summary JSON.
        """
        paths = {}

        for key in ["missed_attacks", "benign_false_positives", "successful_anchors"]:
            items = counterexamples.get(key, [])
            file_path = self.root_dir / f"{key}.jsonl"
            with file_path.open("w", encoding="utf-8") as f:
                for ce in items:
                    f.write(json.dumps(ce.to_dict(), ensure_ascii=False) + "\n")
            paths[key] = str(file_path)

        summary = {
            "missed_attacks_count": len(counterexamples.get("missed_attacks", [])),
            "benign_false_positives_count": len(counterexamples.get("benign_false_positives", [])),
            "successful_anchors_count": len(counterexamples.get("successful_anchors", [])),
            "metadata": metadata or {},
        }
        summary_path = self.root_dir / "counterexample_summary.json"
        with summary_path.open("w", encoding="utf-8") as f:
            json.dump(summary, f, indent=2)
        paths["summary"] = str(summary_path)

        return paths
