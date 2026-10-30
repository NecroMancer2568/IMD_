"""Dataset preparation, grouping, partitioning, and leakage auditing package."""

from .grouping import infer_family, extract_param_keys, compute_group_id, normalize_path
from .partitioning import partition_dataset
from .leakage_audit import audit_partitions, audit_near_duplicates
from .manifests import generate_manifests, compute_file_sha256
from .preparation import prepare_research_dataset

__all__ = [
    "infer_family",
    "extract_param_keys",
    "compute_group_id",
    "normalize_path",
    "partition_dataset",
    "audit_partitions",
    "audit_near_duplicates",
    "generate_manifests",
    "compute_file_sha256",
    "prepare_research_dataset",
]
