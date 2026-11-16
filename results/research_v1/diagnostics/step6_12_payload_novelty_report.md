# STEP 6.12 — Payload Novelty and Template Audit Report

## 1. Executive Summary

This report delivers a rigorous analysis of the payload novelty of the blind cross-endpoint validation groups (`/registro.jsp`) compared to the training endpoint (`/autenticar.jsp`) and previously exposed endpoint (`/anadir.jsp`).

The analysis distinguishes **exact exploit token novelty** from **canonical SQLi grammar subtype overlap**.

---

## 2. Multi-Level Novelty Audit

| Level | Definition | Finding | Scientific Interpretation |
| :--- | :--- | :---: | :--- |
| **Exact Payload Strings** | Full query/body string match | **100% Novel** (0/121 shared) | Every single SQLi payload string in `/registro.jsp` has unique parameter values, names, or encodings not found in `/autenticar.jsp` or `/anadir.jsp`. |
| **GET vs POST Dictionary** | Comparison of `6fb` vs `ef3` | **100% Identical** (121/121 match) | GET `/registro.jsp` and POST `/registro.jsp` share the exact same 121 SQLi payload dictionary. Testing across them measures **Method/Buffer Transfer**, not independent replications. |
| **Structural SQL Subtypes** | Grammatical SQLi archetype | **Shared Grammar Archetypes** | The 121 SQLi attacks belong to standard CSIC SQLi archetypes: Time-based delay (`waitfor delay`) [71], Boolean AND tautologies [21], Stacked DROP TABLE [17], Boolean OR tautologies [6], Stacked DELETE FROM [6]. |
| **Universal Benchmark Tokens** | Shared benchmark artifacts | 6 Universal Tokens | Minimal overlap of standard benchmark substrings (e.g., `'1'='1`, `DROP TABLE`). |

---

## 3. Generalization Attribution Rules

1. When evaluating on `/registro.jsp`, a successful detection demonstrates that the rule has learned **generalized SQL injection syntax** (e.g. quotes, comments, keywords) rather than memorizing endpoint-specific parameter keys (e.g. `login=jeanes` or `modo=entrar`).
2. However, because both registration groups share the same payload dictionary, results from GET and POST must be reported separately as **correlated buffer-transfer evaluations** (`http.uri` vs `http.request_body`) on an unseen endpoint.

