# IMDAI — Step 6.3.1: Sticky Buffer Keyword Taxonomy Audit

## 1. Context and Objective

In Step 6.3, we introduced the `EMPTY_STICKY_BUFFER` diagnostic to detect declared sticky buffers that lack subsequent matching patterns. During Step 6.3.1, we audited the Suricata 8.0.7 option taxonomy to ensure options were strictly classified into:
1. Actual matching predicates (can evaluate a condition on the buffer independently).
2. Modifiers requiring a preceding matching keyword (e.g. `startswith`, `endswith`, `offset`, `depth`).
3. Extraction and transformation operations (e.g. `byte_extract`, `byte_math`, `base64_decode`).
4. Sticky-buffer selectors (e.g. `http.uri`, `http.method`, `base64_data`, `ja3_hash`).
5. Metadata and non-matching options (e.g. `msg`, `sid`, `rev`, `flow`).

---

## 2. Taxonomy Classification Table

| Option / Keyword | Category | Suricata 8.0.7 Behavior & Empirical Verification | Satisfies Buffer Alone? |
|---|---|---|:---:|
| `content` | 1. Matching Predicate | Matches exact bytes within buffer. Verified valid. | **YES** |
| `pcre` | 1. Matching Predicate | Evaluates regular expression within buffer. Verified valid. | **YES** |
| `isdataat` | 1. Matching Predicate | Verifies payload length/data presence at offset. Verified valid. | **YES** |
| `byte_test` | 1. Matching Predicate | Evaluates numerical comparison on buffer bytes. Verified valid. | **YES** |
| `byte_jump` | 1. Matching Predicate | Adjusts match cursor conditionally on buffer. Verified valid. | **YES** |
| `bsize` | 1. Matching Predicate | Buffer size comparison (e.g. `bsize:<10`). Verified valid. | **YES** |
| `absent` | 1. Matching Predicate | Checks header/buffer absence (e.g. `http.referer; absent;`). Verified valid. | **YES** |
| `entropy` | 1. Matching Predicate | Evaluates Shannon entropy on buffer. Verified valid in Suricata. | **YES** |
| `startswith` | 2. Content Modifier | Requires preceding `content:`. Suricata reports `detect-depth: startswith needs a preceding content option`. | **NO** |
| `endswith` | 2. Content Modifier | Requires preceding `content:`. Suricata reports `detect-isdataat: endswith needs a preceding content option`. | **NO** |
| `offset` / `depth` | 2. Content Modifier | Modifiers specifying search window; require preceding `content:`. | **NO** |
| `distance` / `within` | 2. Content Modifier | Relative modifiers; require preceding `content:`. | **NO** |
| `nocase` / `rawbytes` | 2. Content Modifier | Case-insensitivity and raw byte modifiers on `content:`. | **NO** |
| `byte_extract` | 3. Extraction Operation | Extracts bytes into variable. Does not constitute a match condition on its own. | **NO** |
| `byte_math` | 3. Transformation Operation | Mathematical transform on variable. Does not match by itself. | **NO** |
| `base64_decode` | 3. Transformation Operation | Decodes buffer into internal base64 buffer. Does not match by itself. | **NO** |
| `base64_data` | 4. Sticky Buffer | Sticky buffer selector for decoded base64 data. Must be followed by match predicate (`content:`, etc.). | **NO (Selector)** |
| `ja3_hash` / `ja4_hash` | 4. Sticky Buffer | Sticky buffer selector for TLS hashes. Must be followed by matching predicate. Suricata reports `setup buffer ja3.hash but didn't add matches to it`. | **NO (Selector)** |
| `msg`, `sid`, `rev` | 5. Rule Metadata | Rule identification and documentation. | **NO** |
| `flow`, `flowbits` | 5. Flow State | Flow tracking options, not buffer matchers. | **NO** |

---

## 3. Linter Adjustments Applied

In `src/ids_agent/rule_linter.py`:
1. **Separated `PAYLOAD_MATCHING_PREDICATES`:** Restricted the set of keywords that satisfy a sticky buffer exclusively to true Category 1 predicates (`content`, `pcre`, `isdataat`, `byte_test`, `byte_jump`, `bsize`, `absent`, `entropy`).
2. **Reclassified Modifiers:** Moved `startswith` and `endswith` to `MODIFIER_KEYWORDS`. They no longer falsely satisfy an empty buffer.
3. **Reclassified Extraction / Transformation:** Moved `byte_extract`, `byte_math`, and `base64_decode` to `EXTRACTION_TRANSFORMATION_KEYWORDS`.
4. **Reclassified Selectors:** Added `base64_data`, `ja3_hash`, `ja3s_hash`, and `ja4_hash` to `KNOWN_STICKY_BUFFERS`.
5. **Decoded Data Pipeline Support:** Allowed `base64_decode` followed by `base64_data; content:"..."` as a valid pipeline transition while rejecting `base64_decode` without subsequent matchers.

---

## 4. Verification

The taxonomy was tested with 18 dedicated unit tests covering:
- Valid buffer usage (`http.uri; content:"/login";`, `http.method; content:"POST";`, `http.referer; absent;`, `http.uri; content:"/login"; startswith;`, `http.uri; content:".php"; endswith;`, `bsize`, `entropy`, `byte_extract` followed by `byte_test`, and `base64_decode` followed by `base64_data; content:"admin";`).
- Invalid buffer usage (`startswith;` alone, `endswith;` alone, `byte_extract` alone, `byte_math` alone, `base64_decode` alone, sticky buffers followed only by metadata, and empty adjacent buffers).

All **116 repository tests passed (100%)**.
Audit complete. Ready for Step 6.4 pilot execution.

