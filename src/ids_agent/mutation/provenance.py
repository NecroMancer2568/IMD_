"""
Mutation provenance, stable identification, and hashing utilities.
"""

import hashlib
import json


def compute_string_sha256(s):
    return hashlib.sha256(str(s).encode("utf-8")).hexdigest()


def generate_mutation_id(parent_id, operator_id, params, iteration=0):
    """
    Generate stable, deterministic mutation identifier.
    Format: mut_<sha256(parent_id | operator_id | sorted_params | iteration)[:16]>
    """
    param_str = json.dumps(params, sort_keys=True)
    raw = f"{parent_id}|{operator_id}|{param_str}|{iteration}"
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]
    return f"mut_{digest}"


def reconstruct_raw_http(method, path, query, headers, body):
    """
    Reconstruct valid standard RFC HTTP request string from components.
    """
    target = path
    if query:
        target = f"{path}?{query}"

    lines = [f"{method.upper()} {target} HTTP/1.1"]

    # Normalize headers
    hdr_dict = dict(headers or {})
    if "host" not in {k.lower() for k in hdr_dict}:
        hdr_dict["Host"] = "localhost:8080"

    for k, v in sorted(hdr_dict.items()):
        lines.append(f"{k}: {v}")

    lines.append("")
    if body:
        lines.append(str(body))
    else:
        lines.append("")

    return "\r\n".join(lines).rstrip("\r\n") + "\r\n\r\n"
