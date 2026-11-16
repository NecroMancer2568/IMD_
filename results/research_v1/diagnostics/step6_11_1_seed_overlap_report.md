# STEP 6.11.1 — Seed and Discovery Payload-Overlap Audit Report

## 1. Executive Summary

This report delivers a forensic audit of the payload overlap between the recommended seed request (`attack_seed_72167`) and the empirical discovery partition (`experiment_discovery.pcap` / group `f9ca5b682a2fe9a3`).

The audit definitively establishes:
1. **Identical Exploit Payload Pair:** Request `attack_seed_72167` (GET `/autenticar.jsp`) and request `attack_feedback_72168` (POST `/autenticar.jsp`) contain the exact same byte-for-byte exploit payload string:
   `modo=entrar%27%3B+DROP+TABLE+usuarios%3B+SELECT+*+FROM+datos+WHERE+nombre+LIKE+%27%25&login=jeanes&pwd=d%F3712&remember=on&B1=Entrar`
2. **Buffer & Verb Inversion:**
   - In `attack_seed_72167`, this payload appears as the URL query string (`http.uri` buffer) with method `GET`.
   - In `attack_feedback_72168`, this payload appears in the HTTP request body (`http.request_body` buffer) with method `POST`.
3. **Partition Scope:** Across the full discovery group `f9ca5b682a2fe9a3` ($N=323$), 15 requests share the stacked `DROP TABLE usuarios` exploit template. Exactly one (`attack_feedback_72168`) is included in the 30-request discovery evaluation sample.

---

## 2. Experimental Implications & Scientific Classification

- Because the payload dictionary is identical between group `8645e83b81dd3304` and group `f9ca5b682a2fe9a3`, testing Candidate rules derived from `attack_seed_72167` against discovery feedback **does NOT test unseen payload generalization**.
- It tests **Method and Sticky-Buffer Adaptation (Transfer)**: specifically, whether an LLM can recognize that an attack observed in the query string of a GET request transfers to the request body of a POST request on the same endpoint.
- Calling this "unseen request generalization" is scientifically inaccurate and misleading. It must be strictly classified as **Within-Endpoint Method/Buffer Transfer**.

