# IMDAI — Step 6.5 Seed–Evaluation Alignment and Partition Audit Report

## 1. Executive Summary

This report documents the forensic investigation into the root cause of the universal zero-detection performance (`Recall = 0.0`, `F1 = 0.0`) observed across all experimental conditions (E0–E5) in Step 6.4, analyzes dataset partition distributions, and provides a method-aligned seed matching strategy for the IMDAI MG-SARR research pipeline.

```text
SEED_ALIGNMENT_ISSUE_CONFIRMED
```

---

## 2. Forensic Analysis of Step 6.4 Zero-Recall Phenomenon

In the Step 6.4 pilot rerun, candidate rules successfully navigated initial generation, Gate 0 semantic linting, Gate 1 Suricata 8.0.7 syntax validation, and live loopback traffic evaluation against `test_suricata_eve.yaml`. However, every experimental condition produced `TP = 0, FP = 1, FN = 30` (or `TP = 0, FP = 0, FN = 30`), resulting in 0 recall and 0 F1 across all conditions.

### 2.1 The Seed Request (`attack_seed_72001`)
- **Dataset ID:** `attack_seed_72001`
- **Template Group:** `8191ba2c96e919d4` (inferred family: `sql_injection`, size: 268)
- **HTTP Method:** `POST`
- **Target URL:** `http://localhost:8080/tienda1/publico/anadir.jsp`
- **Query String:** *(Empty)*
- **Body Content:**
  ```text
  id=2&nombre=Jam%F3n+Ib%E9rico&precio=85&cantidad=%27%3B+DROP+TABLE+usuarios%3B+SELECT+*+FROM+datos+WHERE+nombre+LIKE+%27%25&B1=A%F1adir+al+carrito
  ```
- **Generated Rule (Candidate v1):**
  ```suricata
  alert http $HOME_NET any -> $HOME_NET 8080 ( msg:"Malicious POST request to /anadir.jsp"; http.method; content:"POST"; http.uri; content:"/tienda1/publico/anadir.jsp"; sid:9900001; rev:1; )
  ```

### 2.2 Replayed Development Partitions Ground Truth
The evaluation environment utilizes replayed PCAP datasets captured from the development partitions:
1. **Discovery PCAP (`experiment_discovery.pcap` / `experiment_discovery_gt.jsonl`):**
   - **Malicious requests:** 30 requests.
   - **Distribution:** 100% (30/30) are HTTP **`GET`** to `http://localhost:8080/tienda1/publico/autenticar.jsp`.
   - **Payload location:** URL query string (e.g., `modo=entrar&login=bob%40%3CSCRipt%3Ealert%28Paros%29%3C%2FscrIPT%3E...`).
   - **HTTP `POST` requests in discovery partition:** 0 malicious requests.

2. **Acceptance PCAP (`experiment_acceptance.pcap` / `experiment_acceptance_gt.jsonl`):**
   - **Malicious requests:** 30 requests.
   - **Distribution:** 100% (30/30) are HTTP **`GET`** to `http://localhost:8080/tienda1/publico/anadir.jsp`.
   - **Payload location:** URL query string (e.g., `?id=2&nombre=Jam%F3n+Ib%E9rico&precio=85&cantidad=%27%3B+DROP+TABLE...`).
   - **HTTP `POST` requests in acceptance partition:** 0 malicious requests.
   - **Benign requests:** 22 `GET` requests, 8 `POST` requests across various endpoints. Specifically, `benign_dev_18002` is an HTTP `POST` to `/tienda1/publico/anadir.jsp`.

### 2.3 Mechanism of Failure
Because `attack_seed_72001` was an HTTP `POST` request, the LLM faithfully anchored its detection logic using `http.method; content:"POST";`. When evaluated against:
1. **Acceptance PCAP:** 
   - All 30 malicious requests to `/anadir.jsp` were sent via HTTP **`GET`** with the query string containing the attack parameters. Because of the `POST` method predicate, Suricata bypassed all 30 malicious requests (`TP = 0, FN = 30`).
   - Conversely, `benign_dev_18002` was a benign user submission using HTTP `POST` to `/tienda1/publico/anadir.jsp`. Suricata fired on this benign request, generating `FP = 1`.
2. **Discovery PCAP:**
   - All 30 malicious requests were HTTP `GET` requests targeting `/autenticar.jsp`. The refined rule attempted either to match the body payload inside `http.uri` (now blocked by `HTTP_EVIDENCE_BUFFER_MISMATCH`) or continued to require `POST`, resulting in zero true positives.

---

## 3. Dataset Distribution & Method Disjunction Across Partitions

An exhaustive scan of `data/processed/research_v1/manifests/group_manifest.json` and partition files confirmed a structural phenomenon in the CSIC 2010 dataset preprocessing:
- The dataset groups requests by URL and parameter schema.
- Template group `8191ba2c96e919d4` contains **268 requests**, all of which are HTTP `POST` to `/anadir.jsp`. This entire group was allocated to `attack_seed.jsonl`.
- Template group `f7a5a6e57b15fd31` contains **268 requests**, all of which are HTTP `GET` to `/anadir.jsp` with identical payload mutations (`id=2... DROP TABLE...`). This group was allocated to `attack_feedback.jsonl` (and partitioned into `attack_feedback_acceptance.jsonl`).
- Because group-based splitting strictly isolates template groups across partitions to avoid leakage, the `POST` variants and `GET` variants were assigned to separate partitions!

---

## 4. Aligned Seed Selection Strategy

To rigorously evaluate MG-SARR refinement without cross-method impedance or dataset leakage, seeds must be selected according to their alignment with the target evaluation endpoints and methods.

### Candidate Strategy Options:

1. **Option 1: Aligned `GET` Seed on `/tienda1/publico/autenticar.jsp`**
   - **Recommended Seed ID:** `attack_seed_72065`
   - **Endpoint:** `http://localhost:8080/tienda1/publico/autenticar.jsp`
   - **HTTP Method:** `GET`
   - **Query String:** `modo=entrar&login=modestin&pwd=es%27pec%27ia%2Fl&remember=off&B1=Entrar`
   - **Template Group:** `8645e83b81dd3304`
   - **Alignment:** Shares the target endpoint and method with `attack_feedback_discovery.jsonl` (where 100% of malicious requests are GET to `/autenticar.jsp`).

2. **Option 2: Aligned `GET` Seed on `/tienda1/publico/anadir.jsp`**
   - **Recommended Seed ID:** `attack_seed_72002`
   - **Endpoint:** `http://localhost:8080/tienda1/publico/anadir.jsp`
   - **HTTP Method:** `GET`
   - **Query String:** `id=2%2F&nombre=Jam%F3n+Ib%E9rico&precio=85&cantidad=49&B1=A%F1adir+al+carrito`
   - **Template Group:** `2bca38e4ec352fcd`
   - **Alignment:** Shares the target endpoint and method with `attack_feedback_acceptance.jsonl` (where 100% of malicious requests are GET to `/anadir.jsp`).

3. **Method-Agnostic Generation Directive:**
   - Ensure the LLM prompt does not overfit to the HTTP method when the attack payload resides in URI parameters that are processed identically regardless of method (or generate alternation `http.method; content:"GET|POST";` when valid in Suricata, or omit method constraint if unnecessary).

---

## 5. Holdout Partition Integrity

All audit procedures and dataset inspections were performed strictly within `data/processed/research_v1/partitions/attack_seed.jsonl`, `attack_feedback_discovery.jsonl`, `attack_feedback_acceptance.jsonl`, and `group_manifest.json`.
- `attack_holdout.jsonl` was NOT accessed.
- `benign_holdout.jsonl` was NOT accessed.

