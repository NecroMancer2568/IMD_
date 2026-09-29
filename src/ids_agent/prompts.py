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

Requirements:
- Detect the malicious characteristic, not the entire literal request when avoidable.
- Use Suricata HTTP buffers correctly.
- Keep false positives low.
- sid:{sid}; rev:1.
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

EMPIRICAL FEEDBACK:
{feedback}

RELATED PUBLIC RULES:
{examples}

Produce a corrected rule. It must address the observed miss/false-positive
behavior, remain valid Suricata 8 syntax, use sid:{sid}; rev:1, and avoid
over-broad matching."""
