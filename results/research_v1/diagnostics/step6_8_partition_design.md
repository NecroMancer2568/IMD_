# Step 6.8: Partition Design and Experimental Data Roles

## 1. Objective and Hypothesis

The objective of Step 6.8 is to design a scientifically defensible, group-disjoint, semantic attack-family aligned experiment for conditions **E0–E5**.

### Research Hypothesis
**An IDS rule-generation agent can learn distinctive SQL injection detection characteristics from empirical discovery counterexamples on an initial feature, refine candidate predicates to achieve non-vacuous detection while controlling false positives, and produce frozen rules that generalize across independent application endpoints without empirical leakage from validation data.**

---

## 2. Experimental Allocations and Group-Disjoint Design

Based on the forensic inventory in [`step6_8_attack_family_inventory.md`](file:///d:/IMDAI/results/research_v1/diagnostics/step6_8_attack_family_inventory.md), we establish three strictly group-disjoint, 100% pure SQL injection allocations from the development partitions:

### 1. Seed Group (`attack_seed.jsonl`)
- **Group ID**: `8645e83b81dd3304`
- **Canonical Seed Request**: [`attack_seed_72065`](file:///d:/IMDAI/data/processed/research_v1/partitions/attack_seed.jsonl)
- **HTTP Method**: `GET`
- **Target Endpoint**: `http://localhost:8080/tienda1/publico/autenticar.jsp`
- **Attack Family**: `sql_injection` (100% verified)
- **Role**: Initial rule generation evidence (Candidate v1 prompt construction).
- **Integrity**: Evaluated only as a seed; no requests from this template group appear in discovery or generalization validation.

### 2. Empirical Discovery Group (`attack_feedback_discovery.jsonl` + `benign_dev_discovery.jsonl`)
- **Attack Group ID**: `f9ca5b682a2fe9a3`
- **Total Attack Examples**: 323 requests (30 selected for active PCAP evaluation)
- **HTTP Method**: `POST`
- **Target Endpoint**: `http://localhost:8080/tienda1/publico/autenticar.jsp`
- **Payload Location**: Request Body (`modo`, `login`, `pwd`, `remember`, `B1`)
- **Attack Family**: `sql_injection` (100% verified — quotes, stacked queries, boolean tautologies, comments)
- **Benign Requests**: 30 requests selected from `benign_dev_discovery.jsonl` on `/tienda1/publico/autenticar.jsp`
- **Role**: Empirical counterexample extraction, aggregate performance feedback, candidate iteration, and incumbent acceptance decisions.
- **Pairwise Disjointness**: Group ID `f9ca5b682a2fe9a3` $\neq$ Seed Group `8645e83b81dd3304`. Zero request ID overlap.

### 3. Generalization-Validation Group (`attack_feedback_acceptance.jsonl` + `benign_dev_acceptance.jsonl`)
- **Attack Group ID**: `f7a5a6e57b15fd31`
- **Total Attack Examples**: 268 requests (30 selected for active PCAP evaluation)
- **HTTP Method**: `GET`
- **Target Endpoint**: `http://localhost:8080/tienda1/publico/anadir.jsp` (cross-endpoint evaluation)
- **Payload Location**: Query String (`id`, `nombre`, `precio`, `cantidad`, `B1`)
- **Attack Family**: `sql_injection` (100% verified — single quotes, `DROP TABLE`, `UNION SELECT`, `waitfor delay`)
- **Benign Requests**: 30 requests selected from `benign_dev_acceptance.jsonl` on `/tienda1/publico/anadir.jsp`
- **Role**: Independent, one-time frozen candidate evaluation to measure cross-endpoint generalization.
- **Feedback Isolation**: **STRICT ISOLATION**. Generalization-validation metrics, confusion matrix values, request IDs, and rejection reasons are strictly prohibited from entering LLM prompts or driving refinement decisions.
- **Pairwise Disjointness**: Group ID `f7a5a6e57b15fd31` $\neq$ `8645e83b81dd3304` $\neq$ `f9ca5b682a2fe9a3`.

---

## 3. Disjointness Verification Matrix

| Property | Seed Allocation | Discovery Allocation | Generalization Validation |
| :--- | :---: | :---: | :---: |
| **Group ID** | `8645e83b81dd3304` | `f9ca5b682a2fe9a3` | `f7a5a6e57b15fd31` |
| **Partition Source** | `attack_seed.jsonl` | `attack_feedback_discovery.jsonl` | `attack_feedback_acceptance.jsonl` |
| **Attack Family** | SQL Injection (100%) | SQL Injection (100%) | SQL Injection (100%) |
| **HTTP Method** | GET | POST | GET |
| **Target Endpoint** | `/autenticar.jsp` | `/autenticar.jsp` | `/anadir.jsp` |
| **Payload Buffer** | `http.uri` (Query) | `http.request_body` (Body) | `http.uri` (Query) |
| **Pairwise Group Overlap** | None (Disjoint) | None (Disjoint) | None (Disjoint) |
| **Pairwise Request ID Overlap** | None (Disjoint) | None (Disjoint) | None (Disjoint) |
| **Holdout Boundary** | Compliant (Dev only) | Compliant (Dev only) | Compliant (Dev only) |

---

## 4. Scientific Merits of this Design

1. **Semantic Alignment**: The model is asked to detect SQL injection from an SQL injection seed, receives empirical feedback from independent SQL injection attacks on the same endpoint, and is tested for cross-endpoint generalization on independent SQL injection attacks on a different endpoint.
2. **Buffer & Method Generalization**: The seed is GET (`http.uri`), while discovery attacks are POST (`http.request_body`). This forces the agent to learn that SQL injection is a payload-level vulnerability that spans HTTP methods and buffers, rather than memorizing rigid method tokens.
3. **Cross-Endpoint Generalization**: The validation set targets `/anadir.jsp`, testing whether the refined rule abstracts beyond the endpoint literal or remains constrained to `/autenticar.jsp`.
4. **Leakage-Free Validation**: Generalization validation is executed only once on the final frozen candidate, preserving true out-of-sample validity within the development split.

---

## 5. Classification

**`SQLI_PARTITION_ALIGNMENT_VALID`**
*(All three allocations are 100% verified SQL injection, strictly pairwise group-disjoint, within development splits, and maintain perfect feedback isolation).*

