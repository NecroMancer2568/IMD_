"""
System and user prompts for rule generation and refinement.
"""

SURICATA_HTTP_CONTRACT = """SURICATA HTTP SIGNATURE CORRECTNESS CONTRACT:

1. CORRECT HTTP BUFFER SELECTION (REFERENCE LIST, NOT A CHECKLIST):
   - The buffer names below are a reference list of available selectors, NOT a checklist to include in your rule.
   - ONLY declare the specific HTTP buffer(s) required to inspect observed attack evidence.
   - NEVER declare every supported HTTP buffer to show knowledge of it.
   - Prefer the MINIMUM number of HTTP buffers needed for an accurate detection signature.
   - Available buffers:
     * Method: Use `http.method;` ONLY for HTTP verbs (e.g. GET, POST, HEAD).
     * Normalized URI: Use `http.uri;` for normalized URI paths and query strings (decoded %20, %2F).
     * Raw URI: Use `http.uri.raw;` for wire-encoded URI bytes with percent-encodings intact.
     * Request Body: Use `http.request_body;` when the actual request evidence contains the relevant body content, regardless of HTTP method.
     * Headers: Use `http.header;` for HTTP request headers.
     * Cookies: Use `http.cookie;` for cookies.
     * User-Agent: Use `http.user_agent;` for User-Agent strings.
     * Host: Use `http.host;` for Host headers.

2. NO EMPTY OR DANGLING STICKY BUFFERS (CRITICAL):
   - NEVER append an unused sticky buffer at the end of a rule.
   - Every declared sticky buffer MUST be immediately followed by at least one applicable matching keyword (`content:`, `pcre:`, `isdataat:`, `byte_test:`).
   - If you declare a buffer (such as `http.method;` or `http.uri;`), you MUST inspect content in it. If you have nothing to match in a buffer, DO NOT DECLARE IT.

POSITIVE EXAMPLE (VALID):
```suricata
alert http $HOME_NET any -> $HOME_NET 8080 (
    msg:"Example HTTP request detection";
    http.method;
    content:"POST";
    http.uri;
    content:"/login";
    sid:9900001;
    rev:1;
)
```
Explanation:
- `http.method` is followed immediately by a method matcher `content:"POST";`.
- `http.uri` is followed immediately by a URI matcher `content:"/login";`.
- No unnecessary buffers (like http.header, http.cookie, http.user_agent, http.host) are appended.

NEGATIVE EXAMPLE (INVALID - SURICATA WILL REJECT):
```suricata
alert http $HOME_NET any -> $HOME_NET 8080 (
    msg:"Invalid example";
    http.method;
    http.uri;
    http.header;
    http.cookie;
    sid:9900001;
    rev:1;
)
```
Explanation:
- The declared buffers have no matching keywords and cause `Error: detect: previous sticky buffer has no matches`. Never emit dangling buffers.

3. METHOD MATCHING (CRITICAL):
   - Correct: `http.method; content:"POST";` or `http.method; content:"GET";`
   - NEVER add offset or depth to exact full-method matches (e.g. NEVER `http.method; content:"POST"; offset:1;`).
     Starting an offset on a method token like POST makes matching impossible.
   - NEVER put URI, header, or body payload data in the `http.method;` buffer.
   - Treat standard HTTP methods as complete tokens. Use the observed request method.

4. URI AND QUERY-STRING MATCHING:
   - Distinguish URI paths, query parameters, and request bodies.
   - For attacks where the payload is in the request URL query string (e.g. /path?param=payload),
     match against `http.uri;` or `http.uri.raw;`, NOT `http.request_body;`.
   - Never add offset:1; to a URI content pattern that starts at the beginning of the URI (e.g. content:"/tienda1...").

5. REQUEST-BODY MATCHING (EVIDENCE-FIRST):
   - Select `http.request_body;` when actual request evidence demonstrates the relevant content occurs in the body.
   - Never infer body presence solely from POST or body absence solely from GET.
   - If an attack occurs in the URI query parameters on a request with an empty or absent body, match against `http.uri;`.
   - Never add offset:1; to a body pattern that begins at the start of the body (e.g. content:"id=2...").

6. EXACT EVIDENCE PRESERVATION:
   - Preserve encoded content accurately from evidence (e.g. `%F3` must remain `%F3`, `%E9` must remain `%E9`).
   - Do not corrupt hex escapes into `%n` or `%nr`.

7. GENERALIZATION INSTEAD OF OVERFITTING:
   - Match the smallest distinctive attack-related signature (e.g. SQL injection snippet, XSS payload).
   - Avoid matching entire form bodies, session IDs, dynamic cookies, or unobserved paths.

8. STICKY-BUFFER TRANSITIONS:
   - A sticky buffer selector (e.g. `http.method;`, `http.uri;`, `http.request_body;`) applies to all
     subsequent `content:` and modifier keywords until another buffer is declared.
   - Always declare the sticky buffer immediately before the `content:` pattern it applies to.
"""


def generation_prompt(request, retrieved, sid):
    examples = "\n".join(
        f"- {x['rule']['raw']}" for x in retrieved
    )
    return f"""Generate a Suricata rule for this HTTP attack/request.

REQUEST:
{request['raw']}

METHOD: {request.get('method')}
PATH: {request.get('path')}
QUERY: {request.get('query')}
BODY: {request.get('body', '')}

RELATED PUBLIC RULES FROM HYBRID RAG:
{examples}

CANONICAL SURICATA 8.0.7 STRUCTURE:

alert http $HOME_NET any -> $HOME_NET 8080 (
    msg:"description";
    http.uri;
    content:"/malicious-path";
    sid:{sid};
    rev:1;
)

{SURICATA_HTTP_CONTRACT}

IMPORTANT SYNTAX RULES:
1. The HTTP buffer is a selector and MUST NOT receive a value directly.
   Correct:
       http.uri;
       content:"/malicious-path";
   Incorrect:
       http.uri:"/malicious-path";

2. Explicitly prohibited syntax:
   - NEVER use http.query or http_query
   - NEVER use key as a rule option
   - NEVER use port as a rule option (destination port belongs in the rule header, e.g. `-> $HOME_NET 8080`)
   - NEVER use http.uri:"..." or http.method:"..."

RULE GENERATION BEHAVIOR:
1. Inspect the complete HTTP request evidence.
2. Identify the actual malicious characteristic from the observed evidence.
3. Select the appropriate HTTP buffer corresponding to where the evidence actually resides.
4. Match the smallest distinctive attack signature without overfitting entire form bodies.
5. Generate valid Suricata 8.0.7 syntax.
6. Use sid:{sid}.
7. Use rev:1.
8. Return exactly one rule on a single line.
9. Return only the rule.
10. No Markdown, no code fences, no explanation.
"""


def initial_lint_correction_prompt(request, candidate_rule, lint_report, sid, retry_idx=1):
    errors = lint_report.get("errors", [])
    warnings = lint_report.get("warnings", [])

    err_lines = []
    for e in errors:
        err_lines.append(f"- [ERROR] {e.get('code')}: {e.get('explanation')}")
        err_lines.append(f"  Fix: {e.get('recommendation')}")

    warn_lines = []
    for w in warnings:
        warn_lines.append(f"- [WARNING] {w.get('code')}: {w.get('explanation')}")
        warn_lines.append(f"  Fix: {w.get('recommendation')}")

    diag_text = "\n".join(err_lines)
    if warn_lines:
        diag_text += "\n" + "\n".join(warn_lines)

    return f"""Correct the semantic lint errors in this Suricata rule (Initialization Retry {retry_idx}).

REQUEST EVIDENCE:
{request.get('raw', '')}

METHOD: {request.get('method')}
PATH: {request.get('path')}
QUERY: {request.get('query')}
BODY: {request.get('body', '')}

CURRENT REJECTED RULE:
{candidate_rule}

SEMANTIC LINT DIAGNOSTICS (CRITICAL ERRORS TO FIX):
{diag_text}

CANONICAL SURICATA 8.0.7 STRUCTURE:

alert http $HOME_NET any -> $HOME_NET 8080 (
    msg:"description";
    http.uri;
    content:"/malicious-path";
    sid:{sid};
    rev:1;
)

{SURICATA_HTTP_CONTRACT}

CORRECTION REQUIREMENTS:
1. Correct all reported semantic errors above immediately.
2. Remove any unused or dangling sticky buffers (do not declare buffers without immediately matching content).
3. Remove all impossible `offset:` and `depth:` options (especially on `http.method; content:"POST";` or `http.uri;`).
4. Preserve exact percent-encodings from request evidence (%F3, %E9); do not corrupt them into %n.
5. Place payload patterns in the buffer where evidence actually resides.
6. Match the minimal distinctive attack pattern rather than the entire 140+ character form body.
7. Do NOT simply reproduce the previous rule.
8. Return exactly one valid Suricata rule on a single line.
9. Return only the rule.
10. No Markdown, no code fences, no explanation.
"""


def initial_syntax_correction_prompt(request, candidate_rule, syntax_error, sid, retry_idx=1):
    """
    Constructs a diagnostic prompt when a candidate passes semantic linting but fails Suricata syntax validation (Gate 1).
    """
    error_hints = []
    if "previous sticky buffer has no matches" in syntax_error:
        error_hints.append(
            "- CRITICAL SYNTAX ERROR: You declared one or more HTTP sticky buffers (e.g. http.method;, http.uri;, etc.) "
            "without providing any content: match pattern following them. Remove all dangling or unused buffer declarations."
        )

    hints_str = "\n".join(error_hints) if error_hints else ""

    return f"""Correct the Suricata 8.0.7 syntax validation errors in this rule (Initialization Syntax Retry {retry_idx}).

REQUEST EVIDENCE:
{request.get('raw', '')}

METHOD: {request.get('method')}
PATH: {request.get('path')}
QUERY: {request.get('query')}
BODY: {request.get('body', '')}

CURRENT REJECTED RULE:
{candidate_rule}

SURICATA 8.0.7 ENGINE ERROR OUTPUT:
{syntax_error.strip()}

{hints_str}

CANONICAL SURICATA 8.0.7 STRUCTURE:

alert http $HOME_NET any -> $HOME_NET 8080 (
    msg:"description";
    http.uri;
    content:"/malicious-path";
    sid:{sid};
    rev:1;
)

{SURICATA_HTTP_CONTRACT}

CORRECTION REQUIREMENTS:
1. Correct the Suricata engine syntax error shown above without changing the detection objective.
2. Ensure every declared sticky buffer is immediately followed by a matching content: pattern.
3. Remove all trailing unused sticky buffers (e.g. do not end the rule with http.method; http.uri; http.header; etc.).
4. Return exactly one valid Suricata rule on a single line.
5. Return only the rule.
6. No Markdown, no code fences, no explanation.
"""


def refinement_prompt(request, current_rule, feedback, retrieved, sid):
    examples = "\n".join(
        f"- {x['rule']['raw']}" for x in retrieved
    )

    return f"""Refine this Suricata rule using empirical traffic feedback.

REQUEST:
{request['raw']}

CURRENT RULE:
{current_rule}

FEEDBACK:
{feedback}

RELATED PUBLIC RULES:
{examples}

CANONICAL SURICATA 8.0.7 STRUCTURE:

alert http $HOME_NET any -> $HOME_NET 8080 (
    msg:"description";
    http.uri;
    content:"/malicious-path";
    sid:{sid};
    rev:1;
)

{SURICATA_HTTP_CONTRACT}

REFINEMENT INSTRUCTIONS:
- Inspect the current rule and the empirical feedback / lint diagnostics.
- If the current rule is syntactically or semantically invalid (e.g. offset on method, payload in method buffer, URI query in request_body), fix the buffer and modifier assignments.
- If the rule produced zero alerts, verify whether the payload actually exists in the selected buffer.
- When the attack payload is in the URI query string, place it in `http.uri;` or `http.uri.raw;`, not in `http.request_body;`.
- Never put offsets on `http.method;`.
- Preserve valid percent-encodings exactly.
- Return exactly one valid Suricata rule on a single line.
- Return only the rule.
- No Markdown, no code fences, no explanation.
"""
