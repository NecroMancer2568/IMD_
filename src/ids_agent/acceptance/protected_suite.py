"""
Protected positive regression suite.

Maintains verified malicious requests successfully detected by previous accepted rules.
Subsequent candidates must preserve coverage on this suite within the configured regression budget.
"""

import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Set


class ProtectedPositiveSuite:
    """
    Maintains and persists protected malicious detection anchors.
    """

    def __init__(self, persistence_path: Optional[str] = None):
        self.persistence_path = Path(persistence_path) if persistence_path else None
        self._protected_records: Dict[str, Dict[str, Any]] = {}

    def add_detections(self, detected_records: List[Dict[str, Any]], rule_version: int, sid: Optional[int]) -> int:
        """
        Register verified malicious requests successfully alerted by an accepted rule.
        Returns count of newly added protected records.
        """
        new_count = 0
        for r in detected_records:
            req_id = str(r.get("dataset_id") or r.get("request_id") or r.get("mutation_id"))
            label = r.get("label") or r.get("expected_label")
            if label != "malicious":
                continue

            if req_id not in self._protected_records:
                self._protected_records[req_id] = {
                    "request_id": req_id,
                    "parent_id": r.get("parent_id"),
                    "parent_group_id": r.get("group_id") or r.get("parent_group_id"),
                    "mutation_operator": r.get("mutation_operator"),
                    "operator_split": r.get("operator_split"),
                    "first_detected_by_version": rule_version,
                    "first_detected_by_sid": sid,
                    "raw": r.get("raw") or r.get("mutated_request", ""),
                    "uri": r.get("uri") or r.get("path", "/"),
                    "method": r.get("method", "GET"),
                }
                new_count += 1

        if self.persistence_path and new_count > 0:
            self.save()

        return new_count

    @property
    def protected_ids(self) -> Set[str]:
        return set(self._protected_records.keys())

    def get_records(self) -> List[Dict[str, Any]]:
        return list(self._protected_records.values())

    def __len__(self) -> int:
        return len(self._protected_records)

    def save(self, filepath: Optional[str] = None) -> str:
        p = Path(filepath) if filepath else self.persistence_path
        if not p:
            raise ValueError("No persistence path configured for ProtectedPositiveSuite.")
        p.parent.mkdir(parents=True, exist_ok=True)
        with p.open("w", encoding="utf-8") as f:
            for rec in self._protected_records.values():
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        return str(p)

    def load(self, filepath: Optional[str] = None):
        p = Path(filepath) if filepath else self.persistence_path
        if not p or not p.exists():
            return
        with p.open("r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    rec = json.loads(line)
                    self._protected_records[rec["request_id"]] = rec
