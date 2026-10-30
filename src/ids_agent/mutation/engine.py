"""
Core Mutation Engine orchestrator.

Coordinates operator selection, rule conditioning, semantic validation,
provenance preservation, and deduplication for both attack variations
and benign near-miss requests.
"""

import random
from typing import Any, Dict, List, Optional, Tuple

from .deduplication import MutationDeduplicator
from .operators import BaseMutationOperator, OperatorRegistry
from .provenance import compute_string_sha256, generate_mutation_id, reconstruct_raw_http
from .rule_conditioning import RuleConditioningInspector
from .schemas import HTTPBuffer, MutationRecord, OperatorSplit, SemanticStatus
from .semantic_validation import SemanticValidator


class MutationEngine:
    def __init__(
        self,
        registry: Optional[OperatorRegistry] = None,
        validator: Optional[SemanticValidator] = None,
        random_seed: int = 42,
    ):
        self.registry = registry or OperatorRegistry()
        self.validator = validator or SemanticValidator()
        self.inspector = RuleConditioningInspector(self.registry)
        self.random_seed = random_seed
        self.rng = random.Random(random_seed)

    def generate_attack_mutations(
        self,
        parent_requests: List[Dict[str, Any]],
        max_mutations_per_parent: int = 5,
        operator_split: Optional[OperatorSplit] = None,
        candidate_rule: Optional[str] = None,
        max_composition_depth: int = 1,
    ) -> Tuple[List[MutationRecord], Dict[str, Any]]:
        """
        Generate attack-side mutations from parent requests.
        
        Supports:
        - Rule-independent generation (candidate_rule is None)
        - Rule-conditioned generation (candidate_rule is string)
        - Operator-split filtering (development, feedback, locked_holdout)
        - Bounded composition depth
        """
        deduplicator = MutationDeduplicator()
        rule_conditioned = candidate_rule is not None
        rule_sid = None
        target_buffer = "http.uri"

        if rule_conditioned:
            eligible_ops, rule_info = self.inspector.select_operators_for_rule(
                candidate_rule, split=operator_split
            )
            rule_sid = rule_info.get("sid")
            if rule_info.get("buffers"):
                target_buffer = rule_info["buffers"][0].value
        else:
            eligible_ops = self.registry.list_operators(split=operator_split)

        generated_candidates = 0
        verified_count = 0
        conditional_count = 0
        review_count = 0
        rejected_count = 0

        for req in parent_requests:
            parent_id = req.get("dataset_id", "unknown_parent")
            parent_gid = req.get("group_id", "unknown_group")
            orig_raw = req.get("raw", "")
            orig_hash = compute_string_sha256(orig_raw)

            mutations_for_this_parent = 0

            # 1. Depth-1 single operator transformations
            for op in eligible_ops:
                if mutations_for_this_parent >= max_mutations_per_parent:
                    break

                if not op.can_apply(req):
                    continue

                transformed_list = op.mutate(req, self.rng)
                for mutated_dict, params, init_status, init_evidence in transformed_list:
                    generated_candidates += 1

                    # Semantic validation
                    final_status, final_evidence = self.validator.validate_attack_mutation(
                        req, mutated_dict, op.operator_id, init_status, init_evidence
                    )

                    if final_status == SemanticStatus.INVALID_TRANSFORMATION:
                        rejected_count += 1
                        continue
                    elif final_status == SemanticStatus.VERIFIED_EQUIVALENT:
                        verified_count += 1
                    elif final_status == SemanticStatus.CONDITIONALLY_VERIFIED:
                        conditional_count += 1
                    elif final_status == SemanticStatus.REQUIRES_MANUAL_REVIEW:
                        review_count += 1

                    mut_raw = mutated_dict.get("raw", "")
                    mut_hash = compute_string_sha256(mut_raw)
                    mut_id = generate_mutation_id(parent_id, op.operator_id, params, mutations_for_this_parent)

                    rec = MutationRecord(
                        mutation_id=mut_id,
                        parent_id=parent_id,
                        parent_group_id=parent_gid,
                        candidate_rule_sid=rule_sid,
                        mutation_operator=op.operator_id,
                        mutation_operator_version=op.version,
                        operator_split=op.operator_split.value,
                        mutation_parameters=params,
                        original_value_hash=orig_hash,
                        mutated_value_hash=mut_hash,
                        original_request_id=str(req.get("original_dataset_id", parent_id)),
                        mutated_request=mut_raw,
                        raw=mut_raw,
                        method=mutated_dict.get("method", "GET"),
                        path=mutated_dict.get("path", "/"),
                        query=mutated_dict.get("query", ""),
                        body=mutated_dict.get("body", ""),
                        headers=mutated_dict.get("headers", {}),
                        expected_label="malicious",
                        label_source="parent_preserving_attack_mutation",
                        semantic_validation_status=final_status.value,
                        semantic_validation_evidence=final_evidence,
                        rule_conditioned=rule_conditioned,
                        target_http_buffer=target_buffer,
                        research_partition="attack_mutations",
                        composition_depth=1,
                        contributing_operators=[op.operator_id],
                    )

                    is_new, _ = deduplicator.add_or_merge(rec)
                    if is_new:
                        mutations_for_this_parent += 1

            # 2. Composition depth-2 combinations (if enabled and parent quota remains)
            if max_composition_depth >= 2 and mutations_for_this_parent < max_mutations_per_parent:
                # Apply secondary operator to first successful mutation
                first_batch = [r for r in deduplicator.get_unique_records() if r.parent_id == parent_id]
                for first_rec in first_batch:
                    if mutations_for_this_parent >= max_mutations_per_parent:
                        break

                    intermediate_dict = {
                        "method": first_rec.method,
                        "path": first_rec.path,
                        "query": first_rec.query,
                        "body": first_rec.body,
                        "headers": first_rec.headers,
                        "raw": first_rec.raw,
                    }

                    for op2 in eligible_ops:
                        if op2.operator_id == first_rec.mutation_operator:
                            continue  # Do not apply same operator consecutively
                        if not op2.can_apply(intermediate_dict):
                            continue

                        sec_transformed = op2.mutate(intermediate_dict, self.rng)
                        for sec_dict, sec_params, sec_status, sec_evidence in sec_transformed:
                            generated_candidates += 1
                            final_status, final_evidence = self.validator.validate_attack_mutation(
                                req, sec_dict, op2.operator_id, sec_status, sec_evidence
                            )

                            if final_status == SemanticStatus.INVALID_TRANSFORMATION:
                                rejected_count += 1
                                continue
                            elif final_status == SemanticStatus.VERIFIED_EQUIVALENT:
                                verified_count += 1
                            elif final_status == SemanticStatus.CONDITIONALLY_VERIFIED:
                                conditional_count += 1
                            else:
                                review_count += 1

                            sec_raw = sec_dict.get("raw", "")
                            sec_hash = compute_string_sha256(sec_raw)
                            comb_id = generate_mutation_id(
                                parent_id, f"{first_rec.mutation_operator}+{op2.operator_id}", sec_params, mutations_for_this_parent
                            )

                            comp_rec = MutationRecord(
                                mutation_id=comb_id,
                                parent_id=parent_id,
                                parent_group_id=parent_gid,
                                candidate_rule_sid=rule_sid,
                                mutation_operator=f"{first_rec.mutation_operator}+{op2.operator_id}",
                                mutation_operator_version="1.0",
                                operator_split=op2.operator_split.value,
                                mutation_parameters={
                                    "stage1": first_rec.mutation_parameters,
                                    "stage2": sec_params,
                                },
                                original_value_hash=orig_hash,
                                mutated_value_hash=sec_hash,
                                original_request_id=str(req.get("original_dataset_id", parent_id)),
                                mutated_request=sec_raw,
                                raw=sec_raw,
                                method=sec_dict.get("method", "GET"),
                                path=sec_dict.get("path", "/"),
                                query=sec_dict.get("query", ""),
                                body=sec_dict.get("body", ""),
                                headers=sec_dict.get("headers", {}),
                                expected_label="malicious",
                                label_source="composed_parent_preserving_attack_mutation",
                                semantic_validation_status=final_status.value,
                                semantic_validation_evidence=f"Stage1 ({first_rec.mutation_operator}) -> Stage2 ({op2.operator_id})",
                                rule_conditioned=rule_conditioned,
                                target_http_buffer=target_buffer,
                                research_partition="attack_mutations",
                                composition_depth=2,
                                contributing_operators=[first_rec.mutation_operator, op2.operator_id],
                            )

                            is_new, _ = deduplicator.add_or_merge(comp_rec)
                            if is_new:
                                mutations_for_this_parent += 1
                            break

        records = deduplicator.get_unique_records()
        summary = {
            "generated_candidates": generated_candidates,
            "unique_retained": len(records),
            "duplicates_suppressed": deduplicator.duplicates_suppressed,
            "verified_equivalent_count": verified_count,
            "conditionally_verified_count": conditional_count,
            "requires_manual_review_count": review_count,
            "rejected_count": rejected_count,
            "rule_conditioned": rule_conditioned,
            "candidate_rule_sid": rule_sid,
        }
        return records, summary

    def generate_benign_nearmisses(
        self,
        parent_requests: List[Dict[str, Any]],
        max_nearmisses_per_parent: int = 3,
        candidate_rule: Optional[str] = None,
    ) -> Tuple[List[MutationRecord], Dict[str, Any]]:
        """
        Generate benign near-miss requests from legitimate parent requests.
        """
        deduplicator = MutationDeduplicator()
        rule_conditioned = candidate_rule is not None
        rule_sid = None

        if rule_conditioned:
            rule_info = self.inspector.inspect_rule(candidate_rule)
            rule_sid = rule_info.get("sid")

        nearmiss_op = self.registry.get("benign_nearmiss_token_overlap")
        if not nearmiss_op:
            raise RuntimeError("Benign near-miss operator not found in registry.")

        generated = 0
        verified = 0
        rejected = 0

        for req in parent_requests:
            if req.get("label") != "benign":
                continue

            parent_id = req.get("dataset_id", "benign_parent")
            parent_gid = req.get("group_id", "benign_group")
            orig_raw = req.get("raw", "")
            orig_hash = compute_string_sha256(orig_raw)

            mutated_list = nearmiss_op.mutate(req, self.rng)
            for mut_dict, params, init_status, init_evidence in mutated_list:
                generated += 1
                final_status, final_evidence = self.validator.validate_benign_nearmiss(
                    req, mut_dict, init_status, init_evidence
                )

                if final_status == SemanticStatus.INVALID_TRANSFORMATION:
                    rejected += 1
                    continue
                verified += 1

                mut_raw = mut_dict.get("raw", "")
                mut_hash = compute_string_sha256(mut_raw)
                mut_id = generate_mutation_id(parent_id, nearmiss_op.operator_id, params, 0)

                rec = MutationRecord(
                    mutation_id=mut_id,
                    parent_id=parent_id,
                    parent_group_id=parent_gid,
                    candidate_rule_sid=rule_sid,
                    mutation_operator=nearmiss_op.operator_id,
                    mutation_operator_version=nearmiss_op.version,
                    operator_split=nearmiss_op.operator_split.value,
                    mutation_parameters=params,
                    original_value_hash=orig_hash,
                    mutated_value_hash=mut_hash,
                    original_request_id=str(req.get("original_dataset_id", parent_id)),
                    mutated_request=mut_raw,
                    raw=mut_raw,
                    method=mut_dict.get("method", "GET"),
                    path=mut_dict.get("path", "/"),
                    query=mut_dict.get("query", ""),
                    body=mut_dict.get("body", ""),
                    headers=mut_dict.get("headers", {}),
                    expected_label="benign",
                    label_source="benign_nearmiss_controlled_transformation",
                    semantic_validation_status=final_status.value,
                    semantic_validation_evidence=final_evidence,
                    rule_conditioned=rule_conditioned,
                    target_http_buffer=nearmiss_op.target_buffer.value,
                    research_partition="benign_nearmisses",
                    composition_depth=1,
                    contributing_operators=[nearmiss_op.operator_id],
                )

                deduplicator.add_or_merge(rec)

        records = deduplicator.get_unique_records()
        summary = {
            "generated_candidates": generated,
            "unique_retained": len(records),
            "duplicates_suppressed": deduplicator.duplicates_suppressed,
            "verified_equivalent_count": verified,
            "rejected_count": rejected,
            "candidate_rule_sid": rule_sid,
        }
        return records, summary
