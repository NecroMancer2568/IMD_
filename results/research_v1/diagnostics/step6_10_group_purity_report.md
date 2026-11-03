# Step 6.10 Audit: Attack-Family Group Purity Report

## 1. Executive Summary

This report evaluates the empirical attack-family purity of the development template groups previously identified as candidate SQL injection partitions in MG-SARR.

Based on per-request forensic classification across all requests within each group, every proposed group is visibly heterogeneous and contains multiple distinct web attack families.

**Final Classification: `GROUP_FAMILY_PURITY_REJECTED`**

---

## 2. Root Cause of False Purity Attribution

In Phase 1 and Phase 2 of this project, requests were grouped into 16-character SHA256 hashes using the formula:
```python
key_str = f"{method}|{normalized_path}|{inferred_family}|{','.join(param_keys)}"
```
The variable `inferred_family` was assigned via the lexical heuristic:
```python
PATTERNS = {
    "sql_injection": r"(union(\+|%20|\s)+select|select(\+|%20|\s)+.*from|or(\+|%20|\s)+1=1|--|%27|%22)",
    "xss": r"(<script|javascript:|onerror\s*=|onload\s*=|%3cscript|%3c%2fscript)",
    ...
}
```
Because the `sql_injection` pattern included `%27` (the URL-encoded apostrophe `'`) and `%22` (the quotation mark `"`), and because the CSIC 2010 anomalous dataset frequently quotes parameter values across all attack vectors, the heuristic matched `%27` and `%22` first. This prematurely routed requests containing XSS, SSI, and arbitrary punctuation into the `sql_injection` classification bucket.

---

## 3. Empirical Audit of the 6 Development Groups

Every request in the development partitions (`attack_seed.jsonl` and `attack_feedback.jsonl`) belonging to the 6 proposed groups was classified by payload evidence:

| Group ID | HTTP Method & Path | Total Malicious Requests | Confirmed SQLi Count (%) | Ambiguous Quote Count (%) | SSI / Command Injection (%) | XSS Count (%) | Other Malicious (%) | Purity Classification |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| `8645e83b81dd3304` | GET `/tienda1/publico/autenticar.jsp` | 323 | 119 (36.8%) | 119 (36.8%) | 40 (12.4%) | 31 (9.6%) | 14 (4.3%) | `REJECTED` |
| `f9ca5b682a2fe9a3` | POST `/tienda1/publico/autenticar.jsp` | 323 | 119 (36.8%) | 119 (36.8%) | 40 (12.4%) | 31 (9.6%) | 14 (4.3%) | `REJECTED` |
| `f7a5a6e57b15fd31` | GET `/tienda1/publico/anadir.jsp` | 268 | 128 (47.8%) | 37 (13.8%) | 50 (18.7%) | 41 (15.3%) | 12 (4.5%) | `REJECTED` |
| `8191ba2c96e919d4` | POST `/tienda1/publico/anadir.jsp` | 268 | 128 (47.8%) | 37 (13.8%) | 50 (18.7%) | 41 (15.3%) | 12 (4.5%) | `REJECTED` |
| `6fb42be11213009c` | GET `/tienda1/publico/registro.jsp` | 282 | 121 (42.9%) | 67 (23.8%) | 52 (18.4%) | 27 (9.6%) | 15 (5.3%) | `REJECTED` |
| `ef3f1a3d00f5816b` | POST `/tienda1/publico/registro.jsp` | 282 | 121 (42.9%) | 67 (23.8%) | 52 (18.4%) | 27 (9.6%) | 15 (5.3%) | `REJECTED` |

### Key Findings:
1. **Zero Pure Groups:** Not a single template group achieves even 50% SQL injection purity.
2. **Method Symmetry:** GET and POST counterpart groups have identical internal distributions because the CSIC test generation replayed the exact same payload dictionary across GET and POST verbs.
3. **Pervasive Attack Interleaving:** Within the exact same group, a user request may contain an XSS script tag, another may contain an SSI shell execution directive, and another may contain a SQL `DROP TABLE`.

---

## 4. Scientific Consequences and Constraints

1. **Preclusion of Monolithic Group Evaluation:**
   An IDS rule designed specifically for SQL injection cannot be fairly evaluated against a whole template group without stratified metrics. Counting missed XSS or SSI attacks as SQL injection false negatives introduces severe measurement error into recall.
2. **Preservation of Partition Boundaries:**
   In accordance with core project constraints, template groups **must not be arbitrarily split or cherry-picked** to artificially construct pure sub-partitions. Instead, stratified evaluation must filter and report metrics across verified target-family subsets and non-target classes.

