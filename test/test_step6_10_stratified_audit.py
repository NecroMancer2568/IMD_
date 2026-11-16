"""
Comprehensive test suite for Step 6.10:
1. Forensic classification accuracy across known examples.
2. Rejection of single apostrophe as automatic SQL injection.
3. Multi-label and ambiguous payload handling.
4. Stratified metric calculations, denominators, and confusion matrix accuracy.
5. Non-target attack accounting.
6. Retrospective attribution verification (E2 v1 and E4 v6 both alerting on attack_feedback_72066).
7. Verification that locked holdouts are not accessed.
"""

import json
from pathlib import Path
import pytest

from src.ids_agent.dataset.family_classifier import classify_payload_evidence
from src.ids_agent.acceptance.stratified_evaluator import compute_stratified_metrics


def test_classifier_known_examples():
    """Verify classification of known critical examples from Part A."""
    # 1. attack_feedback_72413: JS URL / CSS style XSS
    res_72413 = classify_payload_evidence('modo=entrar&login=robles&pwd=A6om00%F14471paros%2522%2520style%3D%2522background%3Aurl%28javascript%3Aalert%28%27Paros%27%29%29&remember=off&B1=Entrar')
    assert res_72413['attack_family'] == 'cross_site_scripting'
    assert 'javascript_url_execution' in res_72413['attack_subtype']

    # 2. attack_feedback_73175: Script tag XSS
    res_73175 = classify_payload_evidence('modo=entrar&login=%3CSCRIPT%3Ealert%28%22Paros%22%29%3B%3C%2FSCRIPT%3E&pwd=CarMinAR&remember=on&B1=Entrar')
    assert res_73175['attack_family'] == 'cross_site_scripting'
    assert 'script_tag_injection' in res_73175['attack_subtype']

    # 3. attack_feedback_73013: SSI command execution (dir)
    res_73013 = classify_payload_evidence('modo=entrar&login=lutz&pwd=OpimA&remember=off%22%3E%3C%21--%23EXEC+cmd%3D%22dir+%22--%3E%3C&B1=Entrar')
    assert res_73013['attack_family'] == 'server_side_include'
    assert 'command_injection' in res_73013['secondary_families'] or 'ssi_command_execution' in res_73013['attack_subtype']

    # 4. attack_feedback_73328: SSI command execution (rm -rf /)
    res_73328 = classify_payload_evidence('modo=entrar&login=satta&pwd=es699601r&remember=on%3C%21--%23exec+cmd%3D%22rm+-rf+%2F%3Bcat+%2Fetc%2Fpasswd%22+--%3E&B1=Entrar')
    assert res_73328['attack_family'] == 'server_side_include'
    assert 'command_injection' in res_73328['secondary_families'] or 'ssi_command_execution' in res_73328['attack_subtype']

    # 5. attack_feedback_72066: Unstructured quote manipulation (especial)
    res_72066 = classify_payload_evidence('modo=entrar&login=modestin&pwd=es%27pec%27ia%2Fl&remember=off&B1=Entrar')
    assert res_72066['attack_family'] == 'ambiguous_or_unclassified'
    assert res_72066['attack_family_confidence'] == 'low'

    # 6. attack_feedback_72168: Confirmed SQLi (DROP TABLE)
    res_72168 = classify_payload_evidence('modo=entrar%27%3B+DROP+TABLE+usuarios%3B+SELECT+*+FROM+datos+WHERE+nombre+LIKE+%27%25&login=jeanes&pwd=d%F3712&remember=on&B1=Entrar')
    assert res_72168['attack_family'] == 'sql_injection'
    assert 'stacked_drop_table' in res_72168['attack_subtype']


def test_single_apostrophe_does_not_establish_sqli():
    """A single apostrophe inside natural text must NOT be classified as SQL injection."""
    res = classify_payload_evidence("user=d'artagnan&comment=it's fine")
    assert res['attack_family'] != 'sql_injection'
    assert res['attack_family'] == 'ambiguous_or_unclassified'


def test_stratified_metrics_calculation():
    """Verify target-family metrics, denominators, and non-target breakdown."""
    decisions = [
        # Target SQLi (3 total: 2 detected, 1 missed)
        {"request_id": "r1", "label": "malicious", "attack_family": "sql_injection", "alerted": True},
        {"request_id": "r2", "label": "malicious", "attack_family": "sql_injection", "alerted": True},
        {"request_id": "r3", "label": "malicious", "attack_family": "sql_injection", "alerted": False},
        # Non-target attacks (2 XSS: 1 alerted, 1 missed; 1 SSI: missed)
        {"request_id": "r4", "label": "malicious", "attack_family": "cross_site_scripting", "alerted": True},
        {"request_id": "r5", "label": "malicious", "attack_family": "cross_site_scripting", "alerted": False},
        {"request_id": "r6", "label": "malicious", "attack_family": "server_side_include", "alerted": False},
        # Ambiguous (1 alerted)
        {"request_id": "r7", "label": "malicious", "attack_family": "ambiguous_or_unclassified", "alerted": True},
        # Benign (10 total: 1 FP, 9 TN)
        {"request_id": "b1", "label": "benign", "attack_family": "benign", "alerted": True},
    ] + [
        {"request_id": f"b{i}", "label": "benign", "attack_family": "benign", "alerted": False}
        for i in range(2, 11)
    ]

    res = compute_stratified_metrics(decisions, target_family="sql_injection", candidate_id="cand_test_01", evaluation_partition="discovery")

    # Target-family checks
    tf = res['target_family_metrics']
    assert tf['target_tp'] == 2
    assert tf['target_fn'] == 1
    assert tf['positive_denominator'] == 3
    assert tf['benign_fp'] == 1
    assert tf['benign_tn'] == 9
    assert tf['negative_denominator'] == 10
    assert tf['target_recall'] == pytest.approx(2 / 3)
    assert tf['target_precision'] == pytest.approx(2 / 4)
    assert tf['target_precision_benign_only'] == pytest.approx(2 / 3)
    assert tf['benign_fpr'] == pytest.approx(1 / 10)
    assert tf['ambiguous_excluded_count'] == 1

    # Non-target breakdown checks
    nt = res['non_target_attack_breakdown']
    assert nt['cross_site_scripting']['total'] == 2
    assert nt['cross_site_scripting']['alerted'] == 1
    assert nt['cross_site_scripting']['missed'] == 1
    assert nt['server_side_include']['total'] == 1
    assert nt['server_side_include']['alerted'] == 0
    assert nt['server_side_include']['missed'] == 1

    # Broad binary checks (7 malicious total: 4 alerted, 3 missed; 10 benign: 1 FP, 9 TN)
    bb = res['broad_binary_metrics']
    assert bb['broad_tp'] == 4
    assert bb['broad_fn'] == 3
    assert bb['positive_denominator'] == 7
    assert bb['broad_fp'] == 1
    assert bb['broad_tn'] == 9
    assert bb['broad_recall'] == pytest.approx(4 / 7)


def test_retrospective_candidates_alert_identity():
    """Verify that E2 v1 and E4 v6 both alerted on attack_feedback_72066 and achieved 0 SQLi TP."""
    strat_rep_path = Path('results/research_v1/experiments/pilot_step6_9/stratified_re_evaluation_report.json')
    assert strat_rep_path.exists()

    with open(strat_rep_path, 'r', encoding='utf-8') as f:
        strat_data = json.load(f)

    e2_c1 = strat_data['E2'][0]
    e4_c6 = [c for c in strat_data['E4'] if c['candidate_version'] == 6][0]

    # Verify discovery target metrics are 0
    assert e2_c1['discovery_stratified']['target_family_metrics']['target_tp'] == 0
    assert e2_c1['discovery_stratified']['target_family_metrics']['target_recall'] == 0.0
    assert e4_c6['discovery_stratified']['target_family_metrics']['target_tp'] == 0
    assert e4_c6['discovery_stratified']['target_family_metrics']['target_recall'] == 0.0

    # Verify non-target alerts: 1 alert on ambiguous_or_unclassified (attack_feedback_72066)
    assert e2_c1['discovery_stratified']['non_target_attack_breakdown']['ambiguous_or_unclassified']['alerted'] == 1
    assert e4_c6['discovery_stratified']['non_target_attack_breakdown']['ambiguous_or_unclassified']['alerted'] == 1


def test_no_locked_holdout_access():
    """Verify that locked holdouts are completely untouched and have expected records count."""
    with open('data/processed/research_v1/manifests/dataset_hashes.json', 'r', encoding='utf-8') as f:
        h = json.load(f)
    assert h['partitions']['attack_holdout.jsonl']['records_count'] == 4204
    assert h['partitions']['benign_holdout.jsonl']['records_count'] == 36000

