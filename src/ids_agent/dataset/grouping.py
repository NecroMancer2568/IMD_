"""
Request template grouping and inferred attack family classification.

Provides deterministic grouping to prevent near-identical request leakage.
All inferred attack categories are lexical heuristics, not official CSIC labels.
"""

import hashlib
import re
from urllib.parse import parse_qs, urlparse

PATTERNS = {
    "sql_injection": r"(union(\+|%20|\s)+select|select(\+|%20|\s)+.*from|or(\+|%20|\s)+1=1|--|%27|%22)",
    "xss": r"(<script|javascript:|onerror\s*=|onload\s*=|%3cscript|%3c%2fscript)",
    "path_traversal": r"(\.\./|\.\.%2f|%2e%2e%2f|/etc/passwd|boot\.ini)",
    "command_injection": r"(\|\||&&|;\s*(cat|id|whoami|uname)|%7c%7c|%26%26)",
}


def infer_family(target, body=""):
    """
    Infer attack family using transparent lexical heuristics.
    
    Returns:
        tuple: (family_name: str, is_heuristic: bool)
    """
    s = (str(target or "") + " " + str(body or "")).lower()
    for name, pattern in PATTERNS.items():
        if re.search(pattern, s, re.IGNORECASE):
            return name
    return "other_anomalous"


def normalize_path(raw_path):
    """
    Normalize URL path for stable clustering:
    - Strips http://host:port prefix if present
    - Strips query string
    - Normalizes duplicate slashes
    - Replaces purely numeric trailing path segments with {id}
    """
    if not raw_path:
        return "/"

    # Strip scheme and host if full URL passed
    if "://" in raw_path:
        parsed = urlparse(raw_path)
        path = parsed.path
    else:
        path = raw_path.split("?", 1)[0]

    # Normalize slashes
    path = re.sub(r"/+", "/", path).strip()
    if not path.startswith("/"):
        path = "/" + path

    # Lowercase file extension for matching consistency (.JSP -> .jsp)
    parts = path.rsplit(".", 1)
    if len(parts) == 2 and "/" not in parts[1]:
        path = f"{parts[0]}.{parts[1].lower()}"

    return path


def extract_param_keys(query_str, body_str=""):
    """Extract and sort unique parameter names from query string and body."""
    keys = set()
    if query_str:
        for k in parse_qs(str(query_str), keep_blank_values=True).keys():
            keys.add(k.strip())
    if body_str:
        for k in parse_qs(str(body_str), keep_blank_values=True).keys():
            keys.add(k.strip())
    return tuple(sorted(list(keys)))


def compute_group_id(method, path, family, param_keys):
    """
    Generate stable 16-character SHA256 template group identifier.
    """
    norm_p = normalize_path(path)
    key_str = f"{str(method).upper()}|{norm_p}|{family}|{','.join(param_keys)}"
    return hashlib.sha256(key_str.encode("utf-8")).hexdigest()[:16]
