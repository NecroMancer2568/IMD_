"""
Deduplication and provenance tracking for mutated requests.
"""

from typing import Dict, List, Tuple
from .schemas import MutationRecord


class MutationDeduplicator:
    def __init__(self):
        self._seen_hashes: Dict[str, MutationRecord] = {}
        self.duplicates_suppressed = 0

    def add_or_merge(self, record: MutationRecord) -> Tuple[bool, MutationRecord]:
        """
        Check for exact raw request duplication.
        
        If new, registers and returns (True, record).
        If duplicate, merges contributing operators and returns (False, existing_record).
        """
        h = record.mutated_value_hash
        if h in self._seen_hashes:
            self.duplicates_suppressed += 1
            existing = self._seen_hashes[h]
            if record.mutation_operator not in existing.contributing_operators:
                existing.contributing_operators.append(record.mutation_operator)
            return False, existing

        self._seen_hashes[h] = record
        return True, record

    def get_unique_records(self) -> List[MutationRecord]:
        return list(self._seen_hashes.values())
