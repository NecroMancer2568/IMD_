# Step 6.11 Audit: Attack-Family Taxonomy and Contextual Comment Resolution Report

## 1. Executive Summary

This report establishes the audited attack-family taxonomy for Step 6.11, addressing the classification ambiguities identified in Step 6.10:
1. **Context-Aware Comment Resolution:** In Step 6.10, the regex rule for SQL comments (`--`) matched indiscriminately, resulting in HTML/SSI comment closing delimiters (`-->`) being flagged as secondary SQL injection. In Step 6.11, HTML and SSI comments (`<!-- ... -->`) are stripped prior to checking for SQL comment syntax. As a result, SSI commands (`dir`, `rm -rf`, `cat /etc/passwd`) are cleanly classified without false SQL injection secondary tags.
2. **Strict Primary Family Partitioning:** All 120 replayed requests (60 discovery and 60 acceptance) have been adjudicated into mutually exclusive primary families (`sql_injection`, `cross_site_scripting`, `server_side_include`, `ambiguous_or_unclassified`, `other_malicious`, `benign`).
3. **Preservation of Dual Ground Truth:** Binary labels (`malicious` vs `benign`) remain 100% identical to the original CSIC ground truth, while per-request attack family annotations provide fine-grained target-family ground truth.

---

## 2. Audited Attack-Family Taxonomy

| Primary Family | Definition & Invariant Criteria | Subtypes Supported | Secondary Family Interactions |
| :--- | :--- | :--- | :--- |
| **`sql_injection`** | Requires syntactic SQL structure: `WAITFOR DELAY`, `DROP TABLE`, `DELETE FROM`, `UNION SELECT`, `SELECT ... FROM`, Boolean tautologies (`'1'='1'`, `'OR'a='a'`, `OR 1=1`), or SQL comments (`--`) outside HTML syntax. An isolated apostrophe or quote does NOT qualify. | `stacked_drop_table`, `stacked_delete_from`, `time_based_delay`, `union_select`, `boolean_tautology_and`, `boolean_tautology_or`, `sql_comment_dash` | May co-occur with multi-stage injection. |
| **`cross_site_scripting`** | Requires verifiable executable script markup: `<script>` tags, `javascript:` pseudo-protocols, DOM exfiltration (`document.cookie`, `document.location`), or CSS JavaScript triggers. | `script_tag_injection`, `javascript_url_execution`, `css_style_javascript_execution`, `dom_cookie_theft`, `dom_location_hijack` | May co-occur with parameter tampering. |
| **`server_side_include`** | Requires SSI directive syntax: `<!--#exec ...-->` or `<!--#include ...-->`. | `ssi_command_execution`, `ssi_file_inclusion` | Co-occurs with `command_injection` when `exec cmd=` invokes system shells (`dir`, `ls`, `rm`, `cat`). |
| **`ambiguous_or_unclassified`** | Punctuation or quote insertions inside parameter values that lack identifiable SQL grammar, shell syntax, or script tags (e.g. `es'pec'ia/l`, `,c'oraje`, `forzam'ie/n/to`). | `unstructured_quote_manipulation` | Disallowed from qualifying as target SQLi positives. |
| **`other_malicious`** | Deliberate abnormal parameter tokens or synthetic fuzzing tokens (e.g. `'INJECTED_PARAM`). | `synthetic_parameter_injection_marker` | Evaluated under broad malicious, excluded from SQLi. |
| **`benign`** | Verified normal traffic from the CSIC 2010 normal corpus. | `benign_normal` | Used exclusively for Benign False Positive Rate (FPR). |

---

## 3. Disagreement and Adjudication Resolution

| Request ID | Previous Step 6.10 Status | Step 6.11 Adjudication Finding | Final Adjudicated Label |
| :--- | :--- | :--- | :--- |
| `attack_feedback_73013` | SSI with secondary SQLi | `--` was part of `-->` closing HTML comment delimiter. No SQL syntax present. | `server_side_include` (`secondary: ['command_injection']`) |
| `attack_feedback_73173` | SSI with secondary SQLi | `<!--#include file="archivo_secreto" -->` contained no SQL syntax. | `server_side_include` (`secondary: []`) |
| `attack_feedback_73328` | SSI with secondary SQLi | Root deletion command in SSI directive; `--` inside HTML comment. | `server_side_include` (`secondary: ['command_injection']`) |
| `attack_feedback_73838` | SSI with secondary SQLi | Directory listing command in SSI directive; `--` inside HTML comment. | `server_side_include` (`secondary: ['command_injection']`) |
| `attack_feedback_74521` | SSI with secondary SQLi | Root deletion command in SSI directive; `--` inside HTML comment. | `server_side_include` (`secondary: ['command_injection']`) |
| `attack_feedback_72066` | Ambiguous | Natural Spanish word *especial* with quote/slash fuzzing. Confirmed no SQL syntax. | `ambiguous_or_unclassified` (Confidence: Low) |

---

## 4. Final Adjudicated Distribution

- **Discovery Partition (60 requests):**
  - `sql_injection`: 9 (15.0% total, 30.0% of malicious)
  - `ambiguous_or_unclassified`: 12 (20.0% total, 40.0% of malicious)
  - `server_side_include`: 5 (8.3% total, 16.7% of malicious)
  - `cross_site_scripting`: 3 (5.0% total, 10.0% of malicious)
  - `other_malicious`: 1 (1.7% total, 3.3% of malicious)
  - `benign`: 30 (50.0% total)
- **Generalization Validation Partition (60 requests):**
  - `sql_injection`: 16 (26.7% total, 53.3% of malicious)
  - `cross_site_scripting`: 5 (8.3% total, 16.7% of malicious)
  - `server_side_include`: 5 (8.3% total, 16.7% of malicious)
  - `ambiguous_or_unclassified`: 3 (5.0% total, 10.0% of malicious)
  - `other_malicious`: 1 (1.7% total, 3.3% of malicious)
  - `benign`: 30 (50.0% total)

All annotated records are preserved at `data/processed/research_v1/experiments/step6_11_family_ground_truth/`.

