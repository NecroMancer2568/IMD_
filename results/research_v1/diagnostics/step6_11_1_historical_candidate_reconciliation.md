# STEP 6.11.1 — Historical Candidate Reconciliation Report (E2 v1 & E4 v6)

## 1. Executive Summary

This report re-evaluates the historical Step 6.9 accepted candidates (Mode E2 v1 and Mode E4 v6) against the Step 6.11.1 stratified acceptance criteria.

Historical records in Step 6.9 accepted these two candidates under binary ground truth because each triggered an alert on request `attack_feedback_72066`.

---

## 2. Candidate Analysis

### 2.1 Mode E2 Candidate v1
- **Rule Text**:
  `alert http $HOME_NET any -> $HOME_NET 8080 ( msg:"Malicious login attempt"; content:"pwd=es%27pec%27ia%2Fl"; sid:9900001; rev:1; )`
- **Replay Alert Target**: `attack_feedback_72066` (`pwd=es'pec'ia/l`)
- **Forensic Family Classification of `attack_feedback_72066`**: `ambiguous_or_unclassified` (unstructured quote manipulation without SQL syntax, operators, or keywords).
- **Target Family Evaluation**:
  - `target_tp = 0` (Confirmed SQLi detections = 0).
  - `ambiguous_excluded_count = 1` (Excluded from SQLi detection credit).
  - `target_recall = 0.0`.
  - `benign_fpr = 0.0`.
- **Stratified Decision**: **`REJECTED_FOR_TARGET_FAMILY_ACCEPTANCE`** (Fails Gate 3: achieved 0 target true positives).

### 2.2 Mode E4 Candidate v6
- **Rule Text**:
  `alert http $HOME_NET any -> $HOME_NET 8080 ( msg:"Malicious login attempt"; content:"/tienda1/publico/autenticar.jsp"; content:"modo=entrar&login=modestin&pwd=es%27pec%27ia%2Fl&remember=off&B1=Entrar"; sid:9900001; rev:5; )`
- **Replay Alert Target**: `attack_feedback_72066`.
- **Target Family Evaluation**:
  - `target_tp = 0`.
  - `ambiguous_excluded_count = 1`.
  - `target_recall = 0.0`.
  - `benign_fpr = 0.0`.
- **Stratified Decision**: **`REJECTED_FOR_TARGET_FAMILY_ACCEPTANCE`** (Fails Gate 3: achieved 0 target true positives).

---

## 3. Preservation of Historical Artifacts

In compliance with strict execution rules, the original Step 6.9 candidate logs and decision records remain untouched in `results/research_v1/experiments/pilot_step6_9/`. The stratified re-evaluation is preserved in [`retrospective_step6_11.json`](file:///d:/IMDAI/results/research_v1/experiments/pilot_step6_9/retrospective_step6_11.json), providing side-by-side traceability between historical binary accounting and corrected stratified accounting.

