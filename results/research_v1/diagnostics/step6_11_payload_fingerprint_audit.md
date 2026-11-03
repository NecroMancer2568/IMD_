# Step 6.11 Audit: Payload Fingerprinting and Multi-Level Overlap Analysis

## 1. Executive Summary

In Step 6.11 Phase 2, we conducted a rigorous multi-level canonical fingerprinting analysis across all 1,746 requests belonging to the 6 primary development groups.

Fingerprints were extracted across four distinct abstraction layers:
1. **Raw Wire Hash:** Exact raw URL query or POST body string.
2. **Decoded String Hash:** Lowercased, whitespace-normalized, fully URL-decoded payload.
3. **Parameter-Aligned Template Hash:** Variable alphanumeric identifiers and numbers replaced with `{ID}`, `{PWD}`, `{VAL}`, and `{N}`.
4. **Pure Exploit Token Hash:** The specific SQL injection, XSS, or SSI expression extracted independently of the surrounding parameter name.

---

## 2. Quantitative Overlap Findings

| Pair of Groups | Endpoints & Verbs Compared | Parameter Template Overlap | Pure Exploit Token Overlap | Overlap Classification |
| :--- | :--- | :---: | :---: | :--- |
| `8645e83b81dd3304` vs `f9ca5b682a2fe9a3` | GET `/autenticar.jsp` vs POST `/autenticar.jsp` | **273 / 273 (100.0%)** | **235 / 235 (100.0%)** | **Identical Payload Dictionary (Method/Buffer Counterpart)** |
| `f7a5a6e57b15fd31` vs `8191ba2c96e919d4` | GET `/anadir.jsp` vs POST `/anadir.jsp` | **134 / 134 (100.0%)** | **71 / 71 (100.0%)** | **Identical Payload Dictionary (Method/Buffer Counterpart)** |
| `6fb42be11213009c` vs `ef3f1a3d00f5816b` | GET `/registro.jsp` vs POST `/registro.jsp` | **271 / 271 (100.0%)** | **255 / 255 (100.0%)** | **Identical Payload Dictionary (Method/Buffer Counterpart)** |
| `/autenticar.jsp` vs `/anadir.jsp` | Authentication vs Shopping Cart | **10 / 273 (3.7%)** | **19 / 235 (8.1%)** | **Endpoint Disjoint (Sparse Shared Exploit Tokens)** |
| `/autenticar.jsp` vs `/registro.jsp` | Authentication vs User Registration | **6 / 273 (2.2%)** | **15 / 235 (6.4%)** | **Endpoint Disjoint (Sparse Shared Exploit Tokens)** |
| `/anadir.jsp` vs `/registro.jsp` | Shopping Cart vs User Registration | **6 / 134 (4.5%)** | **18 / 71 (25.4%)** | **Endpoint Disjoint (Partial Shared Exploit Tokens)** |

---

## 3. Scientific Implications for Experimental Design

1. **GET/POST Counterparts are 100% Shared Payloads:**
   The groups `8645e83b81dd3304` and `f9ca5b682a2fe9a3` share 100% of their malicious payload templates. Evaluating a rule developed on GET `/autenticar.jsp` against POST `/autenticar.jsp` tests **Method and Buffer Transfer** (can the rule inspect POST bodies?), but does **NOT** test unseen-payload generalization.
2. **Cross-Endpoint Groups Provide Genuine Payload Separation:**
   Comparing `/autenticar.jsp` with `/anadir.jsp` or `/registro.jsp` demonstrates high payload independence: over 91.9% of the exploit tokens in `/anadir.jsp` and 93.6% in `/registro.jsp` are distinct from `/autenticar.jsp`.
3. **The 6 Shared Core Exploit Tokens:**
   The small cross-endpoint overlap consists of universal SQL injection and XSS benchmark strings present in the CSIC 2010 test suite:
   - `'; DROP TABLE usuarios; SELECT * FROM datos WHERE nombre LIKE '%`
   - `waitfor delay '0:0:15';--`
   - `' AND '1'='1`
   - `' OR '1'='1`
   - `<SCRIPT>alert("Paros");</SCRIPT>`
   - `<!--#EXEC cmd="dir "-->`
   These shared tokens represent the fundamental target patterns that a robust IDS signature is intended to detect across endpoints.

