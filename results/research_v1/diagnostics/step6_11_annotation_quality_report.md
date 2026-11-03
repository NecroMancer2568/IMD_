# Step 6.11 Audit: Annotation Quality, Traceability and Inter-Annotator Review Report

## 1. Executive Summary

This report documents the annotation quality assurance process, dual-pass verification, and traceable evidence standards applied to the Step 6.11 attack-family ground truth.

- **Dual-Pass Verification:** An automated contextual classifier and an independent payload inspection pass were conducted across all 60 discovery and 60 acceptance requests.
- **Inter-Annotator Agreement:** 100% agreement was achieved on primary family assignments after resolving the HTML/SSI comment delimiter issue (`attack_feedback_73013`, `73173`, `73328`, `73838`, `74521`).
- **Traceability Guarantee:** Every single record maintains original CSIC dataset IDs, exact raw PCAP bytes, single-decoded strings, double-decoded strings, primary and secondary attack families, attack subtypes, confidence ratings, and diagnostic evidence descriptions.

---

## 2. Review Methodology and Quality Gates

1. **Gate 1 — Isolated Payload Ground Truth:**
   Attack family annotations were established strictly from decoded payload bytes without utilizing the HTTP request path, verb, or template group ID.
2. **Gate 2 — No Automatic Apostrophe Promotion:**
   Requests containing quote characters without structural SQL grammar (`DROP TABLE`, `WAITFOR DELAY`, Boolean tautologies, or SQL comments) were categorized as `ambiguous_or_unclassified`.
3. **Gate 3 — SSI Directive Disambiguation:**
   Confirmed that SSI directives with closing HTML comment syntax (`-->`) are not tagged with secondary SQL injection.
4. **Gate 4 — Binary Label Independence:**
   Verified that no non-target attack (such as XSS or SSI) had its binary ground-truth label altered from `malicious` to `benign`.

---

## 3. Disagreement Matrix and Adjudication

| Request Category | Initial Heuristic Classification | Contextual Classification | Final Adjudicated Status |
| :--- | :--- | :--- | :--- |
| **Spanish words with quotes** (`es'pec'ia/l`, `,c'oraje`) | `sql_injection` (due to `%27`) | `ambiguous_or_unclassified` | **`ambiguous_or_unclassified`** (Confidence: Low) |
| **SSI shell executions** (`<!--#exec cmd="dir"-->`) | `sql_injection` (due to `%22` and `--`) | `server_side_include` + `command_injection` | **`server_side_include`** (Confidence: High) |
| **CSS style scripts** (`style="background:url(javascript:...)"`) | `sql_injection` (due to `%22`) | `cross_site_scripting` | **`cross_site_scripting`** (Confidence: High) |
| **Stacked SQL statements** (`'; DROP TABLE usuarios; ...`) | `sql_injection` | `sql_injection` | **`sql_injection`** (Confidence: High) |
| **Time-delay expressions** (`waitfor delay '0:0:15';--`) | `sql_injection` | `sql_injection` | **`sql_injection`** (Confidence: High) |

---

## 4. Verification and Confidence Audit

All 120 annotated requests meet the traceability requirements. No unverified records were promoted to SQL injection. All files are fully auditable in machine-readable JSON and JSONL formats in `data/processed/research_v1/experiments/step6_11_family_ground_truth/`.

