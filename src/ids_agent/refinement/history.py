"""
Candidate versioning and history tracking module.
"""

import json
from pathlib import Path
from typing import Any, Dict, List, Optional

from .schemas import CandidateRule


class CandidateHistoryTracker:
    """
    Maintains immutable logs of generated candidates, acceptance decisions, and rule artifacts.
    """

    def __init__(self, root_dir: str = "results/research_v1/refinement"):
        self.root_dir = Path(root_dir)
        self.accepted_dir = self.root_dir / "accepted_rules"
        self.rejected_dir = self.root_dir / "rejected_candidates"
        self.prompts_dir = self.root_dir / "prompt_history"

        self.root_dir.mkdir(parents=True, exist_ok=True)
        self.accepted_dir.mkdir(parents=True, exist_ok=True)
        self.rejected_dir.mkdir(parents=True, exist_ok=True)
        self.prompts_dir.mkdir(parents=True, exist_ok=True)

        self.history_file = self.root_dir / "candidate_history.jsonl"
        self._history: List[CandidateRule] = []

    def record_candidate(self, candidate: CandidateRule) -> str:
        """
        Record a generated candidate to disk.
        """
        self._history.append(candidate)

        # 1. Append to candidate_history.jsonl
        with self.history_file.open("a", encoding="utf-8") as f:
            f.write(json.dumps(candidate.to_dict(), ensure_ascii=False) + "\n")

        # 2. Save prompt if present
        if candidate.prompt_used:
            p_file = self.prompts_dir / f"prompt_v{candidate.candidate_version}_sid{candidate.sid}.txt"
            p_file.write_text(candidate.prompt_used, encoding="utf-8")

        # 3. Save accepted or rejected artifact
        if candidate.accepted:
            rule_file = self.accepted_dir / f"candidate_v{candidate.candidate_version}_sid{candidate.sid}.rules"
            rule_file.write_text(candidate.rule_text + "\n", encoding="utf-8")
        else:
            rej_file = self.rejected_dir / f"candidate_v{candidate.candidate_version}_sid{candidate.sid}.json"
            with rej_file.open("w", encoding="utf-8") as f:
                json.dump(candidate.to_dict(), f, indent=2)

        return candidate.candidate_id

    def get_latest_accepted(self) -> Optional[CandidateRule]:
        for c in reversed(self._history):
            if c.accepted:
                return c
        return None

    def get_history(self) -> List[CandidateRule]:
        return list(self._history)
