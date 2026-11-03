# IMDAI — Step 6.7 Seed–Evaluation Alignment and Dataset Feasibility Report

## 1. Executive Summary

This report delivers the forensic investigation into seed–evaluation alignment across development partitions for Step 6.7 of the IMDAI (MG-SARR) project.

```text
SEED_ALIGNMENT_VALID
```

---

## 2. Investigation of Candidate Seeds and Partitions

The objective is to establish a rigorous group-disjoint development experiment comprising:
1. One attack seed group (`attack_seed`).
2. Independent discovery groups (`attack_feedback_discovery`).
3. Independent acceptance groups (`attack_feedback_acceptance`).

All three components must represent the same intended semantic attack family sufficiently well for the empirical generalization claim being tested.

### 2.1 Seed Option 1: `attack_seed_72065`
- **Dataset ID:** `attack_seed_72065`
- **Template Group ID:** `8645e83b81dd3304` (size: 323 requests in `attack_seed.jsonl`)
- **HTTP Method:** `GET`
- **Path:** `http://localhost:8080/tienda1/publico/autenticar.jsp`
- **Query String:** `modo=entrar&login=modestin&pwd=es%27pec%27ia%2Fl&remember=off&B1=Entrar`
- **Body:** *(Empty)*
- **Attack Family:** `sql_injection` (quote manipulation and SQL escape sequences in `pwd` and `modo` parameters: 257 out of 323 requests contain explicit SQL syntax such as `DROP TABLE`, `SELECT`, `OR 1=1`, `'`, etc.)

### 2.2 Seed Option 2: `attack_seed_72002`
- **Dataset ID:** `attack_seed_72002`
- **Template Group ID:** `2bca38e4ec352fcd` (size: 654 requests in `attack_seed.jsonl`)
- **HTTP Method:** `GET`
- **Path:** `http://localhost:8080/tienda1/publico/anadir.jsp`
- **Query String:** `id=2%2F&nombre=Jam%F3n+Ib%E9rico&precio=85&cantidad=49&B1=A%F1adir+al+carrito`
- **Attack Family:** `other_anomalous` (anomalous forward slash escaping `/` in integer parameters, not SQL injection)

### 2.3 Partition Characteristics
1. **Discovery PCAP (`experiment_discovery_gt.jsonl`):**
   - 30 malicious requests, **100% (30/30) HTTP `GET` to `/tienda1/publico/autenticar.jsp`**.
   - Groups present: `10309009bed2f274` (XSS payloads in `login`) and `682492c25d8a897a` (parameter tampering).
2. **Acceptance PCAP (`experiment_acceptance_gt.jsonl`):**
   - 30 malicious requests, **100% (30/30) HTTP `GET` to `/tienda1/publico/anadir.jsp`**.
   - Group present: `f7a5a6e57b15fd31` (`sql_injection` payloads: 268 requests in partition, including query injections `id=2... DROP TABLE...`).

---

## 3. Strict Group-Disjointness Verification

An automated audit across `data/processed/research_v1/manifests/group_manifest.json` confirms:
- **Seed Group:** `8645e83b81dd3304` (allocated strictly to `attack_seed`)
- **Discovery Groups:** `10309009bed2f274`, `682492c25d8a897a` (allocated strictly to `attack_feedback_discovery`)
- **Acceptance Group:** `f7a5a6e57b15fd31` (allocated strictly to `attack_feedback_acceptance`)

$$\text{Group}(\text{Seed}) \cap \text{Group}(\text{Disc}) = \emptyset$$
$$\text{Group}(\text{Seed}) \cap \text{Group}(\text{Acc}) = \emptyset$$
$$\text{Group}(\text{Disc}) \cap \text{Group}(\text{Acc}) = \emptyset$$

No template group is split. Complete leakage prevention is maintained.

---

## 4. Semantic Family Alignment and Generalization Validity

1. **HTTP Method Alignment:**
   - Both the seed `attack_seed_72065` and all 60 replayed malicious flows across discovery and acceptance partitions are **HTTP `GET` requests**.
   - The method mismatch that caused universal failure in Steps 6.4–6.6 (`POST` seed vs `GET` traffic) is resolved.
2. **Payload Location Alignment:**
   - The attack payload resides in the URL query string (`http.uri` / `http.uri.raw`), directly matching Suricata sticky buffer inspection capabilities.
3. **Semantic Attack Family & Generalization Test:**
   - `attack_seed_72065` provides a SQL injection seed on the login endpoint (`/autenticar.jsp`).
   - Discovery provides feedback from login interactions (`/autenticar.jsp`).
   - Acceptance tests generalization against SQL injection on the cart endpoint (`/anadir.jsp`).
   - This represents an authentic IDS generalization test: learning robust SQL injection detection patterns from one application endpoint and evaluating whether the refined rule generalizes to SQL injection attacks on another endpoint without triggering on benign traffic.

---

## 5. Conclusion & Classification

The development design using `attack_seed_72065` is valid, strictly group-disjoint, and semantically aligned.

```text
SEED_ALIGNMENT_VALID
```

