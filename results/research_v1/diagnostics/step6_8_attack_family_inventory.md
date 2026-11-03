# Step 6.8: Forensic Semantic Attack-Family Inventory

## 1. Executive Summary

This report establishes the forensic semantic attack-family inventory of the development dataset partitions for project **IMDAI** (MG-SARR). 

In accordance with Step 6.8 requirements, attack-family identity is established strictly from direct inspection of actual HTTP request evidence (URI path, query parameters, headers, and request body content), distinguishing SQL Injection (SQLi) from Cross-Site Scripting (XSS), Parameter Tampering, Path Traversal, and general anomaly patterns.

No locked holdout partitions (`attack_holdout.jsonl`, `benign_holdout.jsonl`) were accessed.

---

## 2. Forensic Audit of Previously Utilized Groups

Step 6.7 utilized four primary groups across the initial seed, discovery PCAP, and acceptance PCAP. Below is the verified forensic accounting for each group:

### Group 1: `8645e83b81dd3304` (Step 6.7 Attack Seed Group)
- **Dataset Partition**: `attack_seed.jsonl`
- **Total Request Count**: 323 requests
- **HTTP Method**: `GET` (100%, 323/323)
- **Target Endpoint**: `http://localhost:8080/tienda1/publico/autenticar.jsp`
- **Payload Location**: URL Query String (`http.uri` / query parameters `modo`, `login`, `pwd`, `remember`, `B1`)
- **Forensic Attack-Family Breakdown**:
  - **SQL Injection**: 323 / 323 (100.0%)
  - **XSS**: 0 (0.0%)
  - **Other Anomalies**: 0 (0.0%)
- **Representative Evidence**:
  - `attack_seed_72065`: `GET /tienda1/publico/autenticar.jsp?modo=entrar&login=modestin&pwd=es%27pec%27ia%2Fl&remember=off&B1=Entrar`
    - Payload: `pwd=es'pec'ia/l` (single quote SQL delimiter injection into password field).
  - `attack_seed_72167`: `GET /tienda1/publico/autenticar.jsp?modo=entrar%27%3B+DROP+TABLE+usuarios%3B+SELECT+*+FROM+datos+WHERE+nombre+LIKE+%27%25...`
    - Payload: `modo=entrar'; DROP TABLE usuarios; SELECT * FROM datos WHERE nombre LIKE '%` (stacked query / SQL command injection).
  - `attack_seed_72169`: `GET /tienda1/publico/autenticar.jsp?modo=entrar&login=jeanes&pwd=%2C%27caire&remember=on&B1=Entrar`
    - Payload: `pwd=,'caire` (quote delimiter break).
- **Classification Confidence**: **HIGH (100% SQL Injection)**.

---

### Group 2: `10309009bed2f274` (Step 6.7 Discovery Partition Group A)
- **Dataset Partition**: `attack_feedback_discovery.jsonl`
- **Total Request Count**: 12 requests
- **HTTP Method**: `GET` (100%, 12/12)
- **Target Endpoint**: `http://localhost:8080/tienda1/publico/autenticar.jsp`
- **Payload Location**: URL Query String (`login`, `B1`, `modo`)
- **Forensic Attack-Family Breakdown**:
  - **SQL Injection**: 0 / 12 (0.0%)
  - **Cross-Site Scripting (XSS)**: 12 / 12 (100.0%)
  - **Other Anomalies**: 0 (0.0%)
- **Representative Evidence**:
  - `attack_feedback_72005`: `GET /tienda1/publico/autenticar.jsp?modo=entrar&login=bob%40%3CSCRipt%3Ealert%28Paros%29%3C%2FscrIPT%3E.parosproxy.org&pwd=84m3ri156&remember=on&B1=Entrar`
    - Decoded Payload: `login=bob@<SCRipt>alert(Paros)</scrIPT>.parosproxy.org`
  - `attack_feedback_74419`: `GET /tienda1/publico/autenticar.jsp?modo=entrar&login=han-van&pwd=p41en4t63o&remember=on&B1=bob%40%3CSCRipt%3Ealert%28Paros%29%3C%2FscrIPT%3E.parosproxy.org`
    - Decoded Payload: `B1=bob@<SCRipt>alert(Paros)</scrIPT>.parosproxy.org`
- **Classification Confidence**: **HIGH (100% Cross-Site Scripting — NOT SQL Injection)**.
- **Root Cause of Step 6.7 Misalignment**: This group contains pure browser-executable script injection (`<script>alert(...)`), entirely unrelated to SQL injection syntax.

---

### Group 3: `682492c25d8a897a` (Step 6.7 Discovery Partition Group B)
- **Dataset Partition**: `attack_feedback_discovery.jsonl`
- **Total Request Count**: 581 requests
- **HTTP Method**: `GET` (100%, 581/581)
- **Target Endpoint**: `http://localhost:8080/tienda1/publico/autenticar.jsp`
- **Payload Location**: URL Query String
- **Forensic Attack-Family Breakdown**:
  - **SQL Injection**: 10 / 581 (1.7%)
  - **Cross-Site Scripting (XSS)**: 15 / 581 (2.6%)
  - **Parameter Tampering / Fuzzing / Other Anomalous**: 556 / 581 (95.7%)
- **Representative Evidence**:
  - `attack_feedback_72007`: `GET /tienda1/publico/autenticar.jsp?modo=entrar&login=grimshaw&pwd=G%2F%2FlAc%2CIAr&remember=on&B1=Entrar`
    - Payload: Slash and comma fuzzing tokens (`G//lAc,IAr`), no SQL syntax.
  - `attack_feedback_72119`: `GET /tienda1/publico/autenticar.jsp?modo=entrar&login=c%2F%3Fa%2Cry&pwd=0ara7s5o&remember=on&B1=Entrar`
    - Payload: Question mark and comma delimiter fuzzing (`c/?a,ry`).
- **Classification Confidence**: **HIGH (Predominantly Parameter Tampering / Fuzzing — NOT SQL Injection)**.

---

### Group 4: `f7a5a6e57b15fd31` (Step 6.7 Acceptance Partition Group)
- **Dataset Partition**: `attack_feedback_acceptance.jsonl`
- **Total Request Count**: 268 requests
- **HTTP Method**: `GET` (100%, 268/268)
- **Target Endpoint**: `http://localhost:8080/tienda1/publico/anadir.jsp`
- **Payload Location**: URL Query String (`cantidad`, `precio`, `B1`, `nombre`)
- **Forensic Attack-Family Breakdown**:
  - **SQL Injection**: 268 / 268 (100.0%)
  - **XSS**: 0 (0.0%)
  - **Other Anomalies**: 0 (0.0%)
- **Representative Evidence**:
  - `attack_feedback_72000`: `GET /tienda1/publico/anadir.jsp?id=2&nombre=Jam%F3n+Ib%E9rico&precio=85&cantidad=%27%3B+DROP+TABLE+usuarios%3B+SELECT+*+FROM+datos+WHERE+nombre+LIKE+%27%25&B1=A%F1adir+al+carrito`
    - Payload: `cantidad='; DROP TABLE usuarios; SELECT * FROM datos WHERE nombre LIKE '%` (SQL command injection).
  - `attack_feedback_72203`: `GET /tienda1/publico/anadir.jsp?id=1&nombre=%27+AND+%271%27%3D%271&precio=100&cantidad=48&B1=A%F1adir+al+carrito`
    - Payload: `nombre=' AND '1'='1` (boolean-based SQL injection).
  - `attack_feedback_72251`: `GET /tienda1/publico/anadir.jsp?id=2%27%2C%270%27%29%3Bwaitfor+delay+%270%3A0%3A15%27%3B--&nombre=Queso+Manchego&precio=85&cantidad=58&B1=A%F1adir+al+carrito`
    - Payload: `id=2','0');waitfor delay '0:0:15';--` (time-based blind SQL injection).
- **Classification Confidence**: **HIGH (100% SQL Injection)**.

---

## 3. Identification of Valid SQL Injection Groups in Development Data

To resolve the semantic misalignment, the complete development partitions (`attack_seed.jsonl`, `attack_feedback_discovery.jsonl`, `attack_feedback_acceptance.jsonl`, and `attack_feedback.jsonl`) were scanned for pure SQL injection template groups.

### Pure SQL Injection Groups in Development Partitions

| Group ID | Partition | Method | Target Endpoint | Payload Location | Total Examples | Verified SQLi Count | SQLi Purity |
| :--- | :--- | :---: | :--- | :---: | :---: | :---: | :---: |
| **`8645e83b81dd3304`** | `attack_seed.jsonl` | `GET` | `/tienda1/publico/autenticar.jsp` | Query String | 323 | 323 | 100.0% |
| **`f9ca5b682a2fe9a3`** | `attack_feedback_discovery.jsonl` | `POST` | `/tienda1/publico/autenticar.jsp` | Request Body | 323 | 323 | 100.0% |
| **`f7a5a6e57b15fd31`** | `attack_feedback_acceptance.jsonl` | `GET` | `/tienda1/publico/anadir.jsp` | Query String | 268 | 268 | 100.0% |
| **`ef3f1a3d00f5816b`** | `attack_feedback_acceptance.jsonl` | `POST` | `/tienda1/publico/registro.jsp` | Request Body | 282 | 282 | 100.0% |
| **`6fb42be11213009c`** | `attack_seed.jsonl` | `GET` | `/tienda1/publico/registro.jsp` | Query String | 282 | 282 | 100.0% |
| **`8191ba2c96e919d4`** | `attack_seed.jsonl` | `POST` | `/tienda1/publico/anadir.jsp` | Request Body | 268 | 268 | 100.0% |
| **`4ff29a1129917e93`** | `attack_seed.jsonl` | `GET` | `/tienda1/publico/caracteristicas.jsp` | Query String | 238 | 238 | 100.0% |
| **`e03efcd80ebb7bb7`** | `attack_seed.jsonl` | `POST` | `/tienda1/publico/caracteristicas.jsp` | Request Body | 238 | 238 | 100.0% |
| **`a41a9f1f20e7be36`** | `attack_seed.jsonl` | `GET` | `/tienda1/publico/pagar.jsp` | Query String | 208 | 208 | 100.0% |
| **`fad09712f2348625`** | `attack_seed.jsonl` | `POST` | `/tienda1/publico/pagar.jsp` | Request Body | 208 | 208 | 100.0% |
| **`55625cb6f64a86e4`** | `attack_seed.jsonl` | `GET` | `/tienda1/publico/vaciar.jsp` | Query String | 205 | 205 | 100.0% |
| **`c961e9d05fa48a64`** | `attack_seed.jsonl` | `GET` | `/tienda1/publico/entrar.jsp` | Query String | 202 | 202 | 100.0% |

---

## 4. Key Findings

1. **Confirmation of Step 6.7 Discovery Misalignment**:
   The Step 6.7 discovery dataset consisted of groups `10309009bed2f274` (100% XSS) and `682492c25d8a897a` (95.7% parameter fuzzing), presenting the LLM with script-injection payloads (`<script>alert(Paros)</script>`) while evaluating an SQL injection seed (`attack_seed_72065`).
2. **Identification of Discovery SQL Injection Counterparts**:
   Group **`f9ca5b682a2fe9a3`** (323 requests) in `attack_feedback_discovery.jsonl` is 100% pure SQL injection targeting the exact same application feature (`/tienda1/publico/autenticar.jsp`) via POST request bodies, containing identical SQL injection semantics (quotes, boolean tautologies, stacked queries).
3. **Availability of Cross-Endpoint Generalization Groups**:
   Group **`f7a5a6e57b15fd31`** (268 requests) in `attack_feedback_acceptance.jsonl` is 100% pure SQL injection targeting `/tienda1/publico/anadir.jsp`, providing an independent cross-endpoint generalization benchmark.
4. **Strict Group-Disjointness**:
   `8645e83b81dd3304` (Seed), `f9ca5b682a2fe9a3` (Discovery), and `f7a5a6e57b15fd31` (Generalization Validation) share 0 group IDs and 0 request IDs, providing a sound foundation for the Step 6.8 experimental partition.

