# Step 6.11 Audit: Partition Independence and Experiment Type Taxonomies

## 1. Executive Summary

This report establishes the experimental validity and independence boundaries across the available development template groups in MG-SARR.

Group-ID hash disjointness alone does **NOT** guarantee payload independence. Rather, the available groups fall into three distinct paired clusters that support specific, clearly demarcated scientific experiment types.

---

## 2. Experimental Group Topology

The six development groups cluster into three paired endpoint systems:

```
[Cluster A: Authentication Endpoint /tienda1/publico/autenticar.jsp]
  - Group 8645e83b81dd3304 (GET query parameters) [323 requests]
  - Group f9ca5b682a2fe9a3 (POST request body)   [323 requests]
  (Shared Payload Dictionary: 100.0%)

[Cluster B: Shopping Cart Endpoint /tienda1/publico/anadir.jsp]
  - Group f7a5a6e57b15fd31 (GET query parameters) [268 requests]
  - Group 8191ba2c96e919d4 (POST request body)   [268 requests]
  (Shared Payload Dictionary: 100.0%)

[Cluster C: User Registration Endpoint /tienda1/publico/registro.jsp]
  - Group 6fb42be11213009c (GET query parameters) [282 requests]
  - Group ef3f1a3d00f5816b (POST request body)   [282 requests]
  (Shared Payload Dictionary: 100.0%)
```

---

## 3. Supported Experiment Types

| Experiment Type | Operational Definition | Valid Source Partition | Valid Evaluation Partition | Generalization Scope |
| :--- | :--- | :--- | :--- | :--- |
| **Type A: Within-Endpoint Refinement** | Refinement of detection rules on unseen requests within the same endpoint and HTTP verb. | `8645e83b81dd3304` (Seed) | `8645e83b81dd3304` (Unseen split) | Within-endpoint parameter tuning. |
| **Type B: Method / Buffer Transfer** | Transfer of a rule from GET query string (`http.uri;`) to POST body (`http.request_body;`) on the same endpoint. | `8645e83b81dd3304` (GET) | `f9ca5b682a2fe9a3` (POST) | Protocol buffer adaptation. Payloads are identical. |
| **Type C: Endpoint Transfer (Exposed)** | Transfer of an authentication rule to the shopping cart endpoint. | Cluster A (`/autenticar.jsp`) | Cluster B (`/anadir.jsp`) | **Exposed in Steps 6.8–6.10.** Retrospective evidence only; cannot claim blind unseen generalization. |
| **Type D: Unseen Endpoint & Template Generalization** | Evaluation of rules on an endpoint and payload templates never used during refinement. | Cluster A (`/autenticar.jsp`) | Cluster C (`/registro.jsp`) | **True Unseen Generalization.** Group `6fb42be11213009c` or `ef3f1a3d00f5816b` have not been used in any refinement loop. |

---

## 4. Preservation of Partition Boundaries

In strict compliance with Phase 2 requirements:
- No template groups have been artificially partitioned or sub-sampled to manufacture purity.
- Group boundaries are preserved in their original form.
- The exposed status of group `f7a5a6e57b15fd31` is formally documented.

