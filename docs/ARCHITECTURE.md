# Architecture

## Components

1. **CSIC parser**
   - Parses raw HTTP request blocks.
   - Preserves request, headers, target, query and body.

2. **Hybrid RAG**
   - BM25 sparse retrieval.
   - Sentence-Transformer semantic retrieval.
   - Reciprocal Rank Fusion.
   - Returns top-k public Suricata rules.

3. **LLM rule generator**
   - Generates a candidate Suricata rule from attack features and retrieved examples.
   - Supports any OpenAI-compatible chat-completions endpoint.

4. **Rule validator**
   - Executes Suricata in test mode against the candidate rule.
   - Invalid candidates are rejected before evaluation.

5. **Traffic replay**
   - Reconstructs real TCP HTTP traffic from CSIC.
   - Captures traffic with tcpdump.
   - Keeps a source-port → ground-truth mapping.

6. **Suricata evaluator**
   - Runs candidate rules against PCAP.
   - Parses EVE JSON.
   - Converts alerts into request-level decisions.
   - Computes TP, FP, TN, FN, precision, TPR, FPR, F1.

7. **Closed-loop refinement**
   - Sends empirical evaluation back to the LLM.
   - Generates a new candidate.
   - Validates and retests.
   - Repeats for configured iterations.

## Research-system boundary

The reference design uses RAG, rule generation/generalization and Suricata evaluation. This implementation adds the explicit empirical traffic-feedback loop as the main system-level extension.
