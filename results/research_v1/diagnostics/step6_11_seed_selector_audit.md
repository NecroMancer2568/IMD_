# STEP 6.11 — Seed Selector Audit & Policy Report

## 1. Executive Summary

In Step 6.7 and Step 6.9, `attack_seed_72065` was utilized as the primary SQL injection development seed. However, forensic audit during Step 6.10 revealed that `attack_seed_72065` contains the query parameter payload:
`pwd=es%27pec%27ia%2Fl` (`pwd=es'pec'ia/l`)

This payload lacks any SQL grammar, keywords, tautologies, comments, or stacked statements. It constitutes ambiguous unstructured quote manipulation.

This audit establishes a formal seed selection policy and identifies verified pure SQL injection seeds for future experimental pilots.

---

## 2. Seed Selection Invariants

Any seed request chosen for SQL injection IDS generation must satisfy all three invariant conditions:
1. **Primary Family Purity**:
   `classify_payload_evidence(query_or_body)['attack_family'] == "sql_injection"` with `confidence == "high"`.
2. **Ambiguity Exclusion**:
   Must NOT belong to `ambiguous_or_unclassified` or contain isolated quote characters without SQL operators or expressions.
3. **Partition & Group Disjointness**:
   Must originate from the designated seed partition (`attack_seed.jsonl`) and possess a `group_id` that is strictly disjoint from all discovery and acceptance traffic partitions.

---

## 3. Disqualification of Legacy Seed (`attack_seed_72065`)

- **Dataset ID**: `attack_seed_72065`
- **Endpoint**: GET `/tienda1/publico/autenticar.jsp`
- **Group ID**: `8645e83b81dd3304`
- **Classified Family**: `ambiguous_or_unclassified`
- **Subtype**: `unstructured_quote_manipulation`
- **Status**: **RETIRED & DISQUALIFIED**.

---

## 4. Confirmed Valid SQL Injection Seeds in Group `8645e83b81dd3304`

A comprehensive scan of group `8645e83b81dd3304` in `data/processed/research_v1/partitions/attack_seed.jsonl` identified **119 confirmed SQL injection requests**.

Recommended seeds for future pilots:

| Dataset ID | Endpoint | Subtype | Forensic Payload Evidence | Recommended Role |
| :--- | :--- | :--- | :--- | :--- |
| `attack_seed_72167` | GET `/autenticar.jsp` | Stacked DROP / SELECT | `modo=entrar'; DROP TABLE usuarios; SELECT * FROM datos WHERE nombre LIKE '%` | **Primary Seed Candidate** |
| `attack_seed_73014` | GET `/autenticar.jsp` | Boolean Tautology OR | `pwd='OR'a'='a` | Secondary Tautology Seed |
| `attack_seed_73276` | GET `/autenticar.jsp` | Boolean Tautology AND | `login=trahan' AND '1'='1` | Secondary Conjunction Seed |
| `attack_seed_72864` | GET `/autenticar.jsp` | Time-Based Delay | `login=dadang','0','0');waitfor delay '0:0:15'--` | Secondary Blind SQLi Seed |

