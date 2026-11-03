# STEP 6.11 — Metric Contract & Stratified Evaluation Specification

## 1. Overview and Formal Contract

The purpose of the Step 6.11 metric contract is to eliminate semantic confounding in IDS rule evaluation for target-family-specific rules (specifically SQL injection). Under legacy binary evaluation, non-SQLi malicious requests (such as XSS or SSI) triggered alerts that were misattributed as true positives for SQL injection rules, while undetected non-SQLi attacks inflated false negatives. Conversely, ambiguous requests were erroneously treated as valid ground truth.

This contract defines the exact mathematical formulations, invariants, and reporting schemas implemented in [`src/ids_agent/acceptance/stratified_evaluator.py`](file:///d:/IMDAI/src/ids_agent/acceptance/stratified_evaluator.py).

---

## 2. Mathematical Definitions

### 2.1 Target-Family Evaluation ($T = \text{sql\_injection}$)

Let $\mathcal{D}$ be the evaluation partition consisting of replayed HTTP requests. Each request $r \in \mathcal{D}$ is annotated with ground truth primary family $fam(r) \in \{\text{sql\_injection}, \text{xss}, \text{ssi}, \text{path\_traversal}, \text{command\_injection}, \text{ambiguous}, \text{benign}\}$. Let $alert(r) \in \{0, 1\}$ indicate Suricata detection.

1. **Target Positives ($P_{\text{target}}$):**
   $$P_{\text{target}} = \{r \in \mathcal{D} \mid fam(r) = \text{sql\_injection}\}$$
   - **Target True Positives ($TP_{\text{target}}$):**
     $$TP_{\text{target}} = |\{r \in P_{\text{target}} \mid alert(r) = 1\}|$$
   - **Target False Negatives ($FN_{\text{target}}$):**
     $$FN_{\text{target}} = |\{r \in P_{\text{target}} \mid alert(r) = 0\}|$$
   - **Target True Positive Denominator:**
     $$\text{Denom}_{\text{TP}} = TP_{\text{target}} + FN_{\text{target}} = |P_{\text{target}}|$$

2. **Target Recall ($\text{Recall}_{\text{target}}$):**
   $$\text{Recall}_{\text{target}} = \begin{cases} \frac{TP_{\text{target}}}{TP_{\text{target}} + FN_{\text{target}}}, & \text{if } |P_{\text{target}}| > 0 \\ 0.0, & \text{if } |P_{\text{target}}| = 0 \end{cases}$$

3. **Benign False Positive Accounting ($N_{\text{benign}}$):**
   $$N_{\text{benign}} = \{r \in \mathcal{D} \mid fam(r) = \text{benign}\}$$
   - **Benign False Positives ($FP_{\text{benign}}$):**
     $$FP_{\text{benign}} = |\{r \in N_{\text{benign}} \mid alert(r) = 1\}|$$
   - **Benign True Negatives ($TN_{\text{benign}}$):**
     $$TN_{\text{benign}} = |\{r \in N_{\text{benign}} \mid alert(r) = 0\}|$$
   - **Benign Negative Denominator:**
     $$\text{Denom}_{\text{TN}} = FP_{\text{benign}} + TN_{\text{benign}} = |N_{\text{benign}}|$$
   - **Benign False Positive Rate ($\text{FPR}_{\text{benign}}$):**
     $$\text{FPR}_{\text{benign}} = \frac{FP_{\text{benign}}}{FP_{\text{benign}} + TN_{\text{benign}}}$$

4. **Target Precision ($\text{Precision}_{\text{target}}$) and Zero-Division Contract:**
   $$\text{Predicted Target Positives} = TP_{\text{target}} + FP_{\text{benign}}$$
   $$\text{Precision}_{\text{target}} = \begin{cases} \frac{TP_{\text{target}}}{TP_{\text{target}} + FP_{\text{benign}}}, & \text{if } (TP_{\text{target}} + FP_{\text{benign}}) > 0 \\ \text{None (null)}, & \text{if } (TP_{\text{target}} + FP_{\text{benign}}) = 0 \end{cases}$$
   - When predicted positives equal zero, `precision_defined = False` and `target_precision = null`. It is mathematically invalid to impute $0.0$ or $1.0$.

5. **Target $F_1$ Score ($F1_{\text{target}}$):**
   $$F1_{\text{target}} = \begin{cases} \frac{2 \cdot \text{Precision}_{\text{target}} \cdot \text{Recall}_{\text{target}}}{\text{Precision}_{\text{target}} + \text{Recall}_{\text{target}}}, & \text{if } \text{precision\_defined} \land (\text{Precision} + \text{Recall}) > 0 \\ 0.0, & \text{otherwise} \end{cases}$$

### 2.2 Wilson Score Confidence Intervals

To handle small partition sample sizes without normal-approximation degradation, Wilson score intervals (with 95% confidence level, $z = 1.96$) are computed for both target recall and benign FPR:
$$CI_{95\%} = \frac{\hat{p} + \frac{z^2}{2n} \pm z \sqrt{\frac{\hat{p}(1-\hat{p})}{n} + \frac{z^2}{4n^2}}}{1 + \frac{z^2}{n}}$$
Bounded strictly within $[0.0, 1.0]$.

### 2.3 Non-Target Attack & Ambiguous Accounting

Non-target attacks (XSS, SSI, etc.) and ambiguous requests are segregated from target precision and recall:
- **Non-Target Attacks:** Alerts on non-target attacks are tracked in `non_target_breakdown` by attack family. They do NOT penalize `FP_benign` (because they are malicious), but do NOT count towards `TP_target`.
- **Ambiguous Requests:** Requests with ambiguous exploit tokens (e.g., `pwd=es%27pec%27ia%2Fl` / `attack_feedback_72066`) are tracked under `ambiguous_excluded_count`. They receive zero credit as target true positives.

### 2.4 Broad Binary Metrics (Legacy Baseline Compatibility)

To ensure retrospective comparability with Step 6.9 and Step 6.10:
$$\text{Broad } TP = |\{r \mid label(r) = \text{malicious} \land alert(r) = 1\}|$$
$$\text{Broad } FN = |\{r \mid label(r) = \text{malicious} \land alert(r) = 0\}|$$
$$\text{Broad } FP = |\{r \mid label(r) = \text{benign} \land alert(r) = 1\}|$$
$$\text{Broad } TN = |\{r \mid label(r) = \text{benign} \land alert(r) = 0\}|$$

---

## 3. Strict Denial and Invariant Rules

1. **Denomination Invariant:**
   $$(TP_{\text{target}} + FN_{\text{target}}) + (FP_{\text{benign}} + TN_{\text{benign}}) + \sum_{f \in \text{non-target}} (Alerts_f + Misses_f) + N_{\text{ambiguous}} = |\mathcal{D}|$$
2. **Alert Non-Duplication Invariant:**
   Deduplication occurs strictly on `request_id`. Multiple EVE JSON log records for the same HTTP flow do not increment detection counters more than once.
3. **Ambiguous Exclusion Invariant:**
   No candidate shall ever receive target true positive credit for matching an ambiguous payload.

