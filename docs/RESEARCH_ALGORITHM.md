# Research Algorithm: Mutation-Guided, Suricata-Aware and Regression-Safe Refinement (MG-SARR)

## 1. Algorithm Overview

**Algorithm Name:** Mutation-Guided, Suricata-Aware and Regression-Safe Refinement of LLM-Generated IDS Rules (MG-SARR)  
**Primary Goal:** Transform brittle zero-shot LLM IDS rules into generalized, evasion-resistant, and regression-safe Suricata rules through closed-loop empirical counterexample testing.

---

## 2. Formal Inputs & Outputs

### Inputs:
1. $s \in \mathcal{S}_{\text{seed}}$: Malicious seed HTTP request selected from attack seed partition.
2. $\mathcal{K}$: Hybrid RAG knowledge base (BM25 index + dense embeddings of public Suricata rules).
3. $\mathcal{D}_{\text{disc}}$: Development discovery traffic suite (attack feedback discovery + benign discovery + mutations).
4. $\mathcal{D}_{\text{acc}}$: Development acceptance traffic suite (attack feedback acceptance + benign acceptance; group-disjoint from $\mathcal{D}_{\text{disc}}$).
5. $\mathcal{M}_{\text{LLM}}$: Frozen Qwen 4B inference client.
6. $\mathcal{E}_{\text{Suricata}}$: Pinned Suricata 8.0.7 execution engine.
7. $N$: Maximum refinement iterations (e.g., $N = 3$).
8. $\alpha$: Maximum allowable false-positive rate budget (default $\alpha = 0.05$).
9. $\beta$: Maximum allowable regression rate on protected positives (default $\beta = 0.05$).
10. $K_{\text{att}}, K_{\text{ben}}, K_{\text{anc}}$: Quotas for missed attacks, benign FPs, and anchors.

### Outputs:
1. $R^*$: Final accepted Suricata rule.
2. $\mathcal{H}$: Complete immutable candidate history log.
3. $\mathcal{M}^*$: Final acceptance evaluation metrics on $\mathcal{D}_{\text{acc}}$.

---

## 3. Pseudocode Specification

```text
Algorithm: MG-SARR Refinement Protocol

Input: Seed request s, Knowledge base K, Discovery suite D_disc, 
       Acceptance suite D_acc, Model M_LLM, Engine E_Suricata, 
       Max iterations N, Thresholds alpha, beta

Output: Final accepted rule R*, History log H

 1: // Step 1: Initial Rule Generation
 2: q <- ExtractSearchQuery(s)
 3: k_retrieved <- K.Retrieve(q)
 4: prompt_0 <- FormatGenerationPrompt(s, k_retrieved, sid=GenerateSID())
 5: raw_0 <- M_LLM.Chat(SYSTEM, prompt_0)
 6: R_0 <- ExtractAndNormalizeRule(raw_0)
 7: 
 8: // Step 2: Initial Syntax Validation
 9: if not E_Suricata.ValidateSyntax(R_0) then
10:     H.Record(R_0, status="syntax_failed", accepted=False)
11:     return Failure("Initial candidate syntax invalid")
12: end if
13: 
14: // Step 3: Baseline Acceptance Evaluation & Protected Suite Initialization
15: M_0 <- E_Suricata.Evaluate(R_0, D_acc)
16: H.Record(R_0, metrics=M_0, accepted=True)
17: P <- ExtractTruePositives(M_0)  // Initialize Protected Positive Suite
18: R_incumbent <- R_0
19: 
20: // Step 4: Iterative Refinement Loop
21: for i = 1 to N do
22:     // 4.1 Evaluate incumbent on discovery traffic
23:     M_disc <- E_Suricata.Evaluate(R_incumbent, D_disc)
24:     
25:     // 4.2 Extract counterexamples
26:     CE_fn <- ExtractMissedAttacks(M_disc, D_disc)
27:     CE_fp <- ExtractBenignFalsePositives(M_disc, D_disc)
28:     CE_tp <- ExtractSuccessfulAnchors(M_disc, D_disc)
29:     
30:     // 4.3 Check convergence (zero failures)
31:     if Length(CE_fn) == 0 and Length(CE_fp) == 0 then
32:         break  // Perfect detection and 0 false alarms achieved on discovery
33:     end if
34:     
35:     // 4.4 Diagnose failure modes against Suricata buffer semantics
36:     DiagnoseCounterexamples(CE_fn, R_incumbent)
37:     DiagnoseCounterexamples(CE_fp, R_incumbent)
38:     
39:     // 4.5 Rank and select bounded diverse counterexamples
40:     CE_selected <- SelectDiverseCounterexamples(CE_fn, CE_fp, CE_tp, K_att, K_ben, K_anc)
41:     
42:     // 4.6 Format structured refinement prompt and query frozen LLM
43:     prompt_i <- FormatRefinementPrompt(s, R_incumbent, CE_selected, k_retrieved, rev=i+1)
44:     raw_i <- M_LLM.Chat(SYSTEM, prompt_i)
45:     R_cand <- ExtractAndNormalizeRule(raw_i)
46:     
47:     // 4.7 Gate 1: Syntax Validation
48:     if not E_Suricata.ValidateSyntax(R_cand) then
49:         H.Record(R_cand, status="syntax_failed", accepted=False, reason="Suricata syntax error")
50:         continue  // Rollback: retain R_incumbent
51:     end if
52:     
53:     // 4.8 Evaluate candidate on acceptance traffic
54:     M_cand <- E_Suricata.Evaluate(R_cand, D_acc)
55:     
56:     // 4.9 Gate 2: Evaluation Validity
57:     if M_cand.Failed or M_cand.Total != Length(D_acc) then
58:         H.Record(R_cand, status="unevaluable", accepted=False)
59:         continue  // Rollback: retain R_incumbent
60:     end if
61:     
62:     // 4.10 Gate 3: False-Positive Constraint
63:     if M_cand.FPR > alpha then
64:         H.Record(R_cand, metrics=M_cand, accepted=False, reason="FPR budget exceeded")
65:         continue  // Rollback: retain R_incumbent
66:     end if
67:     
68:     // 4.11 Gate 4: Positive Preservation (Regression Check)
69:     reg_report <- AnalyzeRegression(M_cand, P)
70:     if reg_report.RegressionRate > beta then
71:         H.Record(R_cand, metrics=M_cand, accepted=False, reason="Regression on protected positives")
72:         continue  // Rollback: retain R_incumbent
73:     end if
74:     
75:     // 4.12 Gate 5: Generalization Improvement Check
76:     if not HasImprovement(M_cand, R_incumbent.metrics) then
77:         H.Record(R_cand, metrics=M_cand, accepted=False, reason="No improvement over incumbent")
78:         continue  // Rollback: retain R_incumbent
79:     end if
80:     
81:     // 4.13 Gate 6: ACCEPT Candidate
82:     R_incumbent <- R_cand
83:     P.AddDetections(ExtractTruePositives(M_cand))  // Expand protected positive suite
84:     H.Record(R_cand, metrics=M_cand, accepted=True, regression=reg_report)
85: end for
86: 
87: return R_incumbent, H
```

---

## 4. Computational Complexity and Resource Considerations

### 4.1 Time Complexity
At each refinement iteration $i \in \{1 \dots N\}$:
1. **PCAP Evaluation:** Evaluates candidate against $|\mathcal{D}_{\text{disc}}|$ and $|\mathcal{D}_{\text{acc}}|$ requests. Suricata stream processing scales linearly with packet count: $\mathcal{O}(|\mathcal{D}|)$.
2. **Counterexample Diagnosis & Selection:** Bounded by $\mathcal{O}(|\mathcal{D}_{\text{disc}}| \log |\mathcal{D}_{\text{disc}}|)$ for sorting and diversity clustering.
3. **LLM Inference:** Exactly 1 inference request per iteration: $\mathcal{O}(L_{\text{prompt}} + L_{\text{completion}})$.
4. **Total Algorithm Complexity:** $\mathcal{O}(N \cdot (|\mathcal{D}_{\text{disc}}| + |\mathcal{D}_{\text{acc}}|))$, where $N \le 3$.

### 4.2 Memory & Storage Footprint
- Bounded traffic slices ($\le 500$ flows per test) consume $< 2$ MB RAM and $< 1$ MB PCAP storage per iteration.
- JSONL history logs are append-only and consume $< 100$ KB per run.
- Zero GPU memory required for training, as Qwen 4B remains strictly frozen.
