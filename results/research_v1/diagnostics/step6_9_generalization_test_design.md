# Step 6.9 Diagnostic: Orthogonal Generalization Test Design Report

## 1. Executive Summary

This diagnostic evaluates the feasibility of establishing **orthogonal generalization tests** within the development dataset allocations of MG-SARR. The goal is to determine whether available development groups support isolated evaluations across four dimensions of generalization:
1. Within-endpoint payload generalization.
2. Parameter generalization.
3. Method/buffer generalization.
4. Cross-endpoint generalization.

Based on an exhaustive inventory of available SQL injection groups in the development partition, this design is classified as:
**Classification: `ORTHOGONAL_GENERALIZATION_DESIGN_PARTIAL`**

---

## 2. Inventory of Available Development SQL Injection Groups

From the development dataset partitions (excluding the strictly forbidden holdout partitions `attack_holdout.jsonl` and `benign_holdout.jsonl`), the following SQL injection template groups are available:

| Group ID | HTTP Method | Endpoint Path | Primary Parameters | Count | Current Allocation |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `8645e83b81dd3304` | GET | `/tienda1/publico/autenticar.jsp` | `modo`, `login`, `pwd` | 323 | Seed Allocation (`attack_seed_72065`) |
| `f9ca5b682a2fe9a3` | POST | `/tienda1/publico/autenticar.jsp` | `modo`, `login`, `pwd` | 323 | Discovery Allocation |
| `f7a5a6e57b15fd31` | GET | `/tienda1/publico/anadir.jsp` | `id`, `nombre`, `precio`, `cantidad` | 268 | Generalization-Validation (Group A) |
| `8191ba2c96e919d4` | POST | `/tienda1/publico/anadir.jsp` | `id`, `nombre`, `precio`, `cantidad` | 268 | Available for Method Transfer |
| `6fb42be11213009c` | GET | `/tienda1/publico/registro.jsp` | `login`, `password`, `nombre`, `email` | 282 | Available for Cross-Endpoint Transfer |
| `ef3f1a3d00f5816b` | POST | `/tienda1/publico/registro.jsp` | `login`, `password`, `nombre`, `email` | 282 | Available for Dual-Method Cross-Endpoint |

---

## 3. Orthogonal Generalization Test Definitions

### Test 1: Within-Endpoint Payload Generalization
- **Hypothesis:** A rule trained on seed SQL injection variants within an endpoint detects novel SQL injection mutations on the same endpoint and parameter, without memorizing exact seed literals.
- **Source Group:** `8645e83b81dd3304` (GET `/autenticar.jsp`, `pwd`).
- **Target Test Group:** Unseen requests within `8645e83b81dd3304` or counterpart `f9ca5b682a2fe9a3`.
- **Status in Current Setup:** Fully supported and actively utilized during discovery refinement.

### Test 2: Parameter Generalization
- **Hypothesis:** A rule designed to detect SQL injection in one parameter (e.g. `pwd`) transfers to detect SQL injection in other parameters (e.g. `login` or `id`) when parameter names are omitted.
- **Source Group:** `8645e83b81dd3304` (parameters `modo`, `login`, `pwd`).
- **Target Test Group:** `f7a5a6e57b15fd31` (parameter `id`).
- **Status in Current Setup:** Supported, but conflated with cross-endpoint transfer because `/anadir.jsp` also changes the endpoint URL.

### Test 3: Method / Buffer Generalization
- **Hypothesis:** A rule targeting query strings (`http.uri;`) transfers to POST bodies (`http.request_body;`), or a method-agnostic rule successfully inspects both buffers.
- **Pair A:** `8645e83b81dd3304` (GET `/autenticar.jsp`) $\rightarrow$ `f9ca5b682a2fe9a3` (POST `/autenticar.jsp`).
- **Pair B:** `f7a5a6e57b15fd31` (GET `/anadir.jsp`) $\rightarrow$ `8191ba2c96e919d4` (POST `/anadir.jsp`).
- **Status in Current Setup:** Supported across paired GET/POST groups.

### Test 4: Cross-Endpoint Generalization
- **Hypothesis:** A rule trained on authentication SQL injection generalizes to shopping cart (`/anadir.jsp`) and registration (`/registro.jsp`) endpoints.
- **Source Group:** `/autenticar.jsp` (`8645e83b81dd3304` and `f9ca5b682a2fe9a3`).
- **Target Validation Group:** `/anadir.jsp` (`f7a5a6e57b15fd31`).
- **Status in Current Setup:** Actively deployed as the primary generalization validation test in Step 6.8 and Step 6.9.

---

## 4. Feasibility Classification and Conclusion

### Why Classification is `ORTHOGONAL_GENERALIZATION_DESIGN_PARTIAL`:
1. **Endpoint and Parameter Conflation:**
   In the CSIC 2010 dataset, each distinct endpoint features an entirely distinct parameter schema (`/autenticar.jsp` uses `modo`, `login`, `pwd`; `/anadir.jsp` uses `id`, `nombre`, `cantidad`). Therefore, testing cross-endpoint generalization simultaneously tests parameter generalization. True orthogonal separation between endpoint transfer and parameter transfer cannot be fully decoupled without synthetic parameter manipulation.
2. **Method/Buffer Transfer is Fully Orthogonal:**
   Because identical URLs and parameters exist in both GET and POST groups (`8645e83b81dd3304` vs `f9ca5b682a2fe9a3`, and `f7a5a6e57b15fd31` vs `8191ba2c96e919d4`), method transfer can be evaluated orthogonally to endpoint transfer.

### Recommendation:
Maintain the Step 6.8 group allocations for the Step 6.9 pilot to preserve direct comparability, while reporting the dual nature (cross-endpoint + cross-parameter) of the generalization validation partition.

