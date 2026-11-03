"""
Retrospective evaluation script for Step 6.9 candidates using Step 6.10 family ground truth.
Saves machine-readable retrospective metrics to results/research_v1/experiments/pilot_step6_9/stratified_re_evaluation_report.json.
"""

import json
from pathlib import Path
from src.ids_agent.acceptance.stratified_evaluator import compute_stratified_metrics

def main():
    disc_gt = json.load(open('data/processed/research_v1/experiments/step6_10_family_ground_truth/discovery_family_gt.json', 'r', encoding='utf-8'))
    acc_gt = json.load(open('data/processed/research_v1/experiments/step6_10_family_ground_truth/acceptance_family_gt.json', 'r', encoding='utf-8'))

    disc_family_map = {r['request_id']: r.get('attack_family', 'benign') for r in disc_gt['requests']}
    acc_family_map = {r['request_id']: r.get('attack_family', 'benign') for r in acc_gt['requests']}

    step6_9_rep = json.load(open('results/research_v1/experiments/pilot_step6_9/pilot_comparison_report.json', 'r', encoding='utf-8'))

    re_evaluation_results = {}

    for mode in ['E0', 'E1', 'E2', 'E3', 'E4', 'E5']:
        mode_data = step6_9_rep.get(mode, {})
        sr = mode_data.get('seed_results', [{}])[0]
        history = sr.get('history', [])
        mode_evals = []

        for c in history:
            cand_id = c.get('candidate_id')
            cand_version = c.get('candidate_version')
            rule_text = c.get('rule_text')

            # 1. Discovery partition re-evaluation
            disc_m = c.get('discovery_metrics') or {}
            disc_decs = disc_m.get('decisions', [])
            enriched_disc_decs = []
            for d in disc_decs:
                rid = d.get('request_id')
                fam = disc_family_map.get(rid, "benign" if d.get('label') == 'benign' else "ambiguous_or_unclassified")
                ed = dict(d)
                ed['attack_family'] = fam
                enriched_disc_decs.append(ed)

            disc_strat = compute_stratified_metrics(
                decisions=enriched_disc_decs,
                target_family="sql_injection",
                candidate_id=cand_id,
                evaluation_partition="discovery"
            )

            # 2. Generalization-Validation partition re-evaluation (if evaluated)
            gen_val_strat = None
            gen_m = c.get('generalization_validation_metrics')
            if gen_m and gen_m.get('decisions'):
                gen_decs = gen_m.get('decisions', [])
                enriched_gen_decs = []
                for d in gen_decs:
                    rid = d.get('request_id')
                    fam = acc_family_map.get(rid, "benign" if d.get('label') == 'benign' else "ambiguous_or_unclassified")
                    ed = dict(d)
                    ed['attack_family'] = fam
                    enriched_gen_decs.append(ed)

                gen_val_strat = compute_stratified_metrics(
                    decisions=enriched_gen_decs,
                    target_family="sql_injection",
                    candidate_id=cand_id,
                    evaluation_partition="generalization_validation"
                )

            mode_evals.append({
                "candidate_id": cand_id,
                "candidate_version": cand_version,
                "iteration": c.get('iteration'),
                "rule_text": rule_text,
                "accepted_originally": c.get('accepted'),
                "discovery_stratified": disc_strat,
                "generalization_validation_stratified": gen_val_strat,
            })

        re_evaluation_results[mode] = mode_evals

    out_path = Path('results/research_v1/experiments/pilot_step6_9/stratified_re_evaluation_report.json')
    with open(out_path, 'w', encoding='utf-8') as f:
        json.dump(re_evaluation_results, f, indent=2)

    print(f"Retrospective re-evaluation saved to {out_path}")

    # Print summary for E2 v1 and E4 v6
    e2_c1 = re_evaluation_results['E2'][0]
    e4_c6 = [c for c in re_evaluation_results['E4'] if c['candidate_version'] == 6][0]

    print("\n--- E2 Candidate v1 Retrospective Metrics ---")
    print("Rule:", e2_c1['rule_text'])
    print("Discovery Target-Family Metrics:", e2_c1['discovery_stratified']['target_family_metrics'])
    print("Discovery Non-Target Alerts:", e2_c1['discovery_stratified']['non_target_attack_breakdown'])
    print("Discovery Broad Binary:", e2_c1['discovery_stratified']['broad_binary_metrics'])

    print("\n--- E4 Candidate v6 Retrospective Metrics ---")
    print("Rule:", e4_c6['rule_text'])
    print("Discovery Target-Family Metrics:", e4_c6['discovery_stratified']['target_family_metrics'])
    print("Discovery Non-Target Alerts:", e4_c6['discovery_stratified']['non_target_attack_breakdown'])
    print("Discovery Broad Binary:", e4_c6['discovery_stratified']['broad_binary_metrics'])

if __name__ == '__main__':
    main()

