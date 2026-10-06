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

CANONICAL SURICATA 8.0.3 STRUCTURE:

alert http $HOME_NET any -> $HOME_NET any (
    msg:"description";
    http.uri;
    content:"/malicious-path";
    sid:{sid};
    rev:1;
)

IMPORTANT SYNTAX RULES:

1. The HTTP buffer is a selector and MUST NOT receive a value directly.
   Correct:
       http.uri;
       content:"/malicious-path";
   Incorrect:
       http.uri:"/malicious-path";

   Correct:
       http.method;
       content:"GET";
   Incorrect:
       http.method:"GET";

   Correct:
       http.request_body;
       content:"malicious-payload";
   Incorrect:
       http.request_body:"malicious-payload";

   Correct:
       http.header;
       content:"User-Agent";
   Incorrect:
       http.header:"User-Agent";

2. Use only ONE appropriate HTTP buffer in this project:
   - For URL/query-string characteristics: use http.uri;
   - For POST/request-body characteristics: use http.request_body;
   - For HTTP methods: use http.method;
   - For HTTP headers: use http.header;

3. Explicitly prohibited syntax:
   - NEVER use http.query
   - NEVER use http_query
   - NEVER use key as a rule option
   - NEVER use port as a rule option
   - NEVER use http.uri:"..."
   - NEVER use http.method:"..."
   - NEVER use http.request_body:"..."
   - NEVER use http.header:"..."

4. The destination port belongs in the rule header (e.g. `-> $HOME_NET 8080`), not as a `port:8080;` option.
5. Never invent Suricata keywords or rule options.
6. The HTTP buffer selector must appear BEFORE the content it applies to.

RULE GENERATION BEHAVIOR:
1. Inspect the complete HTTP request.
2. Identify the actual malicious characteristic.
3. Select the appropriate ONE HTTP buffer.
4. Match the smallest useful malicious characteristic.
5. Consider URL encoding where relevant.
6. Avoid copying the entire request unless necessary.
7. Avoid generic benign matches.
8. Generate valid Suricata 8.0.3 syntax.
9. Use sid:{sid}.
10. Use rev:1.
11. Return exactly one rule.
12. Return only the rule.
13. No Markdown.
14. No code fences.
15. No explanation.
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

CANONICAL SURICATA 8.0.3 STRUCTURE:

alert http $HOME_NET any -> $HOME_NET any (
    msg:"description";
    http.uri;
    content:"/malicious-path";
    sid:{sid};
    rev:1;
)

IMPORTANT SYNTAX RULES:

1. The HTTP buffer is a selector and MUST NOT receive a value directly.
   Correct:
       http.uri;
       content:"/malicious-path";
   Incorrect:
       http.uri:"/malicious-path";

   Correct:
       http.method;
       content:"GET";
   Incorrect:
       http.method:"GET";

   Correct:
       http.request_body;
       content:"malicious-payload";
   Incorrect:
       http.request_body:"malicious-payload";

   Correct:
       http.header;
       content:"User-Agent";
   Incorrect:
       http.header:"User-Agent";

2. Use only ONE appropriate HTTP buffer in this project:
   - For URL/query-string characteristics: use http.uri;
   - For POST/request-body characteristics: use http.request_body;
   - For HTTP methods: use http.method;
   - For HTTP headers: use http.header;

3. Explicitly prohibited syntax:
   - NEVER use http.query
   - NEVER use http_query
   - NEVER use key as a rule option
   - NEVER use port as a rule option
   - NEVER use http.uri:"..."
   - NEVER use http.method:"..."
   - NEVER use http.request_body:"..."
   - NEVER use http.header:"..."

4. The destination port belongs in the rule header (e.g. `-> $HOME_NET 8080`), not as a `port:8080;` option.
5. Never invent Suricata keywords or rule options.
6. The HTTP buffer selector must appear BEFORE the content it applies to.

REFINEMENT INSTRUCTIONS:
- Inspect the current rule.
- Inspect the empirical Suricata/replay feedback.
- If the current rule is syntactically invalid, completely replace it with a valid rule.
- Do not preserve invalid syntax from the current rule.
- If the rule produced zero alerts, reconsider the HTTP buffer.
- Consider the actual replay representation.
- Consider URL encoding.
- Reconsider the malicious characteristic.
- Generate a completely new rule when necessary.
- Use only the supported HTTP buffers.
- Use one appropriate HTTP buffer.
- Never invent keywords.
- Generate valid Suricata 8.0.3 syntax.
- Use sid:{sid}.
- Use rev:1.
- Return exactly one valid Suricata rule.
- Return only the rule.
- No Markdown.
- No code fences.
- No explanation.
"""
