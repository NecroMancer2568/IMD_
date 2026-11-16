# STEP 6.11.1 — Corrected Metric Contract & Statistical Specification

## 1. Executive Summary

This specification supersedes the preliminary Step 6.11 metric contract.
In Step 6.11, the target-family precision was defined as:
$$\text{Precision}_{\text{target (legacy)}} = \frac{TP_{\text{target}}}{TP_{\text{target}} + FP_{\text{benign}}}$$

While this separated benign false alarms from attack detection, it **omitted alerts on confirmed non-target malicious attacks** (such as XSS, SSI, or other attack families). Consequently, a candidate that alerted on 1 SQL injection and 10 XSS attacks with 0 benign alerts would be assigned a misleadingly perfect 100% precision.

Under the Step 6.11.1 corrected contract implemented in [`src/ids_agent/acceptance/stratified_evaluator.py`](file:///d:/IMDAI/src/ids_agent/acceptance/stratified_evaluator.py), target-family precision correctly accounts for all determinate non-target alert positives, while keeping Benign False Positive Rate (FPR) completely independent.

---

## 2. Corrected Mathematical Definitions

Let $\mathcal{D}$ be the evaluated request set. Each request $r \in \mathcal{D}$ has a ground-truth family $fam(r)$ and an alert status $alert(r) \in \{0, 1\}$.

### 2.1 Target-Family Evaluation ($T = \text{sql\_injection}$)

1. **Target True Positives ($TP_{\text{target}}$):**
   $$TP_{\text{target}} = |\{r \in \mathcal{D} \mid fam(r) = T \land alert(r) = 1\}|$$
2. **Target False Negatives ($FN_{\text{target}}$):**
   $$FN_{\text{target}} = |\{r \in \mathcal{D} \mid fam(r) = T \land alert(r) = 0\}|$$
3. **Target Recall ($\text{Recall}_{\text{target}}$):**
   $$\text{Recall}_{\text{target}} = \frac{TP_{\text{target}}}{TP_{\text{target}} + FN_{\text{target}}}$$
4. **Benign False Positive Rate ($\text{FPR}_{\text{benign}}$) [Strictly Independent]:**
   $$FP_{\text{benign}} = |\{r \in \mathcal{D} \mid fam(r) = \text{benign} \land alert(r) = 1\}|$$
   $$TN_{\text{benign}} = |\{r \in \mathcal{D} \mid fam(r) = \text{benign} \land alert(r) = 0\}|$$
   $$\text{FPR}_{\text{benign}} = \frac{FP_{\text{benign}}}{FP_{\text{benign}} + TN_{\text{benign}}}$$
   *Crucial principle:* Non-target attacks (XSS, SSI) are NOT classified as benign and do not enter $\text{FPR}_{\text{benign}}$.

### 2.2 Known Non-Target Alert Positives & Primary SQLi Precision

Let $\mathcal{F}_{\text{non-target}} = \{\text{cross\_site\_scripting}, \text{server\_side\_include}, \text{other\_malicious}, \dots\}$.
1. **Non-Target Malicious Alerts ($Alerts_{\text{non-target}}$):**
   $$Alerts_{\text{non-target}} = \sum_{f \in \mathcal{F}_{\text{non-target}}} |\{r \in \mathcal{D} \mid fam(r) = f \land alert(r) = 1\}|$$
2. **Known Non-Target Alert Positives ($FP_{\text{known non-target}}$):**
   $$FP_{\text{known non-target}} = FP_{\text{benign}} + Alerts_{\text{non-target}}$$
3. **Primary SQLi Precision ($\text{Precision}_{\text{target}}$):**
   $$\text{Precision}_{\text{target}} = \begin{cases} \frac{TP_{\text{target}}}{TP_{\text{target}} + FP_{\text{known non-target}}}, & \text{if } (TP_{\text{target}} + FP_{\text{known non-target}}) > 0 \\ \text{None (null)}, & \text{if } (TP_{\text{target}} + FP_{\text{known non-target}}) = 0 \end{cases}$$
   - When predicted positives equal zero, `precision_defined = False` and `target_precision = null`.
4. **Ambiguous Request Handling ($N_{\text{ambiguous}}$):**
   - Ambiguous requests (e.g. `attack_feedback_72066`) are excluded from $TP_{\text{target}}$ credit.
   - Alerts on ambiguous requests are tracked in `ambiguous_alert_positives`. Because their true ground-truth family cannot be determinately established, they are reported separately and excluded from the primary precision denominator to avoid biasing against under-specified legacy CSIC samples.

### 2.3 Statistical Uncertainty & Clustered Interpretation

Wilson score 95% confidence intervals ($z = 1.96$) are computed for both target recall and benign FPR:
$$CI_{95\%} = \frac{\hat{p} + \frac{z^2}{2n} \pm z \sqrt{\frac{\hat{p}(1-\hat{p})}{n} + \frac{z^2}{4n^2}}}{1 + \frac{z^2}{n}}$$
**Methodological Caveat:** Because requests within the same group share payload templates, request-level Wilson intervals assume sample independence that is partially clustered. In Step 6.11.1, these intervals are documented with explicit recognition of template clustering.

