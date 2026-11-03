# Step 6.8: Candidate Convergence, Mutation Dynamics, and Generalization Diagnostic Report

## 1. Executive Summary

This diagnostic report analyzes candidate convergence, no-op mutation tracking, bounded stagnation termination, and cross-endpoint generalization in the Step 6.8 controlled pilot across conditions **E0–E5**.

Key findings:
1. **Established Incumbent**: Condition E2 successfully established a valid incumbent on discovery traffic ($\text{TP}=1, \text{FP}=0, \text{F1}=0.0645$), demonstrating non-vacuous detection under discovery-based acceptance.
2. **Effective Stagnation Protection**: Conditions E1 and E3 were cleanly terminated early upon reaching 2 consecutive no-op mutations (`refinement_stalled_noop`), preserving computational budget and accurately reporting refinement stagnation.
3. **Cross-Endpoint Generalization Barrier**: All frozen rules evaluated on the generalization-validation partition achieved $\text{TP}=0$, quantitatively demonstrating that endpoint-specific and literal-specific rules fail to generalize to independent endpoints.

---

## 2. Experimental Condition Analysis (E0–E5)

### Condition E0: Zero-Shot Baseline
- **Candidate v1**:
  ```suricata
  alert http $HOME_NET any -> $HOME_NET 8080 ( msg:"Malicious login attempt"; http.method; content:"GET"; http.uri; content:"/tienda1/publico/autenticar.jsp"; sid:9900001; rev:1; )
  ```
- **Discovery Evaluation**: $\text{TP} = 0, \text{FP} = 1, \text{FPR} = 0.0333$.
  - Alerted on single benign GET request to `/autenticar.jsp`.
  - Failed non-vacuous threshold ($\text{TP}=0$ because discovery attacks were POST requests).
- **Outcome**: Immediate termination without refinement (`status: no_valid_incumbent`).
- **Bookkeeping**: `budget_exhausted` accurately recorded as `None` (not applicable).

---

### Condition E1: Aggregate Empirical Feedback
- **Candidate v1**: Evaluated on discovery data ($\text{TP}=0, \text{FP}=1$). Rejection reason provided to feedback formatter.
- **Iteration 1 (Candidate v2)**: Model narrowed by appending the full 79-character query string. Discovery $\text{TP}=0, \text{FP}=0$.
- **Iteration 2 (Candidate v3)**: Repeated Candidate v2 with incremented `rev:2`. Flagged as `is_no_op_mutation = True` (`consecutive_no_op_count = 1`).
- **Iteration 3 (Candidate v4)**: Repeated Candidate v2 with incremented `rev:3`. Flagged as `is_no_op_mutation = True` (`consecutive_no_op_count = 2`).
- **Outcome**: Bounded stagnation protection triggered; terminated with `status: refinement_stalled_noop` at iteration 3, saving 2 unnecessary iterations.

---

### Condition E2: Attack Counterexample Feedback
- **Candidate v1**:
  ```suricata
  alert http $HOME_NET any -> $HOME_NET 8080 ( msg:"Malicious login attempt"; content:"pwd=es%27pec%27ia%2Fl"; sid:9900001; rev:1; )
  ```
- **Discovery Evaluation**:
  - $\text{TP} = 1$ (detected attack request `attack_feedback_72066`), $\text{FP} = 0, \text{FPR} = 0.0000, \text{Recall} = 0.0333, \text{F1} = 0.0645$.
  - **Incumbent Accepted**: Passed all acceptance gates. Installed as Incumbent v1.
- **Iteration 1 (Candidate v2)**: Repeated Candidate v1 (`rev:1`, sid 9900002). Replaced/retained incumbent.
- **Iterations 2–5 (Candidates v3–v6)**:
  - Model attempted to generalize using pipe alternation: `content:"pwd=|';";`.
  - Gate 1 Suricata Syntax Validation caught invalid hex/delimiter formatting (`Syntax validation failed: bad option value formatting`).
  - Candidate rejected; incumbent Candidate v1 remained safely protected.
- **Frozen Incumbent Evaluation**: Candidate v1 evaluated on Generalization Validation PCAP (`/anadir.jsp`). $\text{TP} = 0, \text{FP} = 0$.

---

### Condition E3: Benign Counterexample Feedback
- **Candidate v1**: Same as E0/E1.
- **Iteration 1 (Candidate v2)**: Narrowed by appending full query string to eliminate benign FP. Discovery $\text{TP}=0, \text{FP}=0$.
- **Iterations 2–3 (Candidates v3–v4)**: Repeated identical predicates with incremented `rev` (`rev:2`, `rev:3`).
- **Outcome**: Terminated at Iteration 3 with `status: refinement_stalled_noop` (`consecutive_no_op_count = 2`).

---

### Condition E4: Dual-Sided Counterexamples
- **Candidate v1**: Generated GET `/autenticar.jsp`. Discovery $\text{TP}=0, \text{FP}=1$.
- **Iteration 1 (Candidate v2)**: Model attempted `content:"GET|POST";`. Caught by Gate 0 Semantic Linter (`METHOD_BUFFER_CONTENT_MISMATCH`).
- **Iteration 2 (Candidate v3)**: Model attempted method substitution `content:"POST"; http.uri; content:"/autenticar.jsp"; http.request_body; ...`.
  - Caught by Gate 0 Semantic Linter (`METHOD_EVIDENCE_MISMATCH`: rule expects POST but seed request was GET).
- **Iterations 3–5 (Candidates v4–v6)**: Model reverted to GET with full query string.
- **Outcome**: Budget exhausted without accepted incumbent (`status: no_valid_incumbent`).

---

### Condition E5: Dual-Sided Regression-Safe Refinement
- **Candidate v1**: Initial generation rejected ($\text{TP}=0, \text{FP}=1$).
- **Iterations 1–4 (Candidates v2–v5)**: Model repeatedly attempted `content:"GET|POST";`, repeatedly blocked by Gate 0 Semantic Linter.
- **Iteration 5 (Candidate v6)**: Model reverted to valid GET rule, rejected for $\text{TP}=0$.
- **Outcome**: Budget exhausted (`status: no_valid_incumbent`).

---

## 3. Metric and Stagnation Dynamics Summary

| Condition | Mode Description | Generated Candidates | Evaluated on Discovery | Evaluated on Validation | Accepted Incumbents | Meaningful Mutations | No-Op Mutations | Termination Status |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **E0** | Zero-Shot Baseline | 1 | 1 | 0 | 0 | 0 | 0 | `no_valid_incumbent` |
| **E1** | Aggregate Empirical | 4 | 4 | 1 | 0 | 1 | 2 | `refinement_stalled_noop` |
| **E2** | Attack Counterexamples | 6 | 2 | 1 | 1 | 2 | 1 | `completed` |
| **E3** | Benign Counterexamples | 4 | 4 | 1 | 0 | 1 | 2 | `refinement_stalled_noop` |
| **E4** | Dual-Sided Counterexamples | 6 | 4 | 1 | 0 | 3 | 2 | `no_valid_incumbent` |
| **E5** | Dual-Sided Regression-Safe | 6 | 2 | 1 | 0 | 5 | 0 | `no_valid_incumbent` |

---

## 4. Root Cause of Cross-Endpoint Generalization Failure

On the independent generalization-validation partition (`Group f7a5a6e57b15fd31`, `/tienda1/publico/anadir.jsp`), all evaluated candidates achieved $\text{TP} = 0$:
1. **Endpoint Dependency**: Candidates in E0, E1, E3, E4, and E5 explicitly hardcoded `http.uri; content:"/tienda1/publico/autenticar.jsp";`. Because validation attacks target `/tienda1/publico/anadir.jsp`, Suricata never matched these rules.
2. **Payload Specificity**: The accepted E2 candidate matched on `content:"pwd=es%27pec%27ia%2Fl";`. Because validation attacks on `/anadir.jsp` inject SQL payloads into cart parameters (`id`, `cantidad`, `precio`) rather than the `pwd` parameter, the literal string did not match.
3. **Core Conclusion**: The LLM (`qwen2.5:3b`) successfully learns to match features present in discovery counterexamples, but struggles to abstract from literal parameter names to generic SQL syntax structures without stronger structural prompt constraints.

