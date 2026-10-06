import json
import re
from pathlib import Path


def split_options(s):
    """
    Split Suricata rule options on semicolons while respecting
    quoted strings and escaped characters.
    """

    parts = []
    cur = []

    quote = False
    esc = False

    for c in s:

        if esc:
            cur.append(c)
            esc = False
            continue

        if c == "\\":
            cur.append(c)
            esc = True
            continue

        if c == '"':
            quote = not quote
            cur.append(c)
            continue

        if c == ";" and not quote:
            part = "".join(cur).strip()

            if part:
                parts.append(part)

            cur = []

        else:
            cur.append(c)

    part = "".join(cur).strip()

    if part:
        parts.append(part)

    return parts


def parse_options(opts):
    """
    Convert the option section of a Suricata rule into a dictionary.

    Example:

        msg:"test";
        content:"/login";
        sid:12345;
        rev:1;

    becomes:

        {
            "msg": ["\"test\""],
            "content": ["\"/login\""],
            "sid": ["12345"],
            "rev": ["1"]
        }
    """

    options = {}

    for part in split_options(opts):

        if ":" in part:

            key, value = part.split(":", 1)

            key = key.strip()
            value = value.strip()

            options.setdefault(key, []).append(value)

        else:

            key = part.strip()

            if key:
                options.setdefault(key, []).append(True)

    return options


def parse_rule(line):
    """
    Parse one Suricata rule.

    Expected general structure:

        action protocol src direction dst (options)
    """

    line = line.strip()

    if not line:
        return None

    # Ignore comments
    if line.startswith("#"):
        return None

    # Remove inline comments only when they occur outside quotes.
    # We intentionally do not aggressively strip '#' because '#' can
    # legitimately occur inside rule content.
    #
    # Find the first '(' that starts the options section.
    open_paren = line.find("(")

    if open_paren == -1:
        return None

    # Find the final ')' of the rule.
    close_paren = line.rfind(")")

    if close_paren <= open_paren:
        return None

    header = line[:open_paren].strip()
    opts = line[open_paren + 1:close_paren].strip()

    # Suricata rule header:
    #
    # action protocol source source_port direction
    # destination destination_port
    #
    # We only need to reliably identify the first five fields here.
    #
    # Example:
    #
    # alert http $HOME_NET any -> $EXTERNAL_NET any
    #
    header_match = re.match(
        r"^(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(.+)$",
        header,
    )

    if not header_match:
        return None

    action = header_match.group(1)
    protocol = header_match.group(2)
    src = header_match.group(3)
    src_port = header_match.group(4)
    direction = header_match.group(5)
    remainder = header_match.group(6)

    # The remainder normally contains destination and destination port.
    #
    # Example:
    #
    # $EXTERNAL_NET any
    #
    remainder_parts = remainder.split()

    if len(remainder_parts) < 2:
        return None

    dst = remainder_parts[0]
    dst_port = " ".join(remainder_parts[1:])

    options = parse_options(opts)

    # Extract SID
    sid = None

    if "sid" in options:

        try:
            sid = int(str(options["sid"][0]).strip())

        except (ValueError, TypeError):
            sid = None

    # Extract revision
    rev = None

    if "rev" in options:

        try:
            rev = int(str(options["rev"][0]).strip())

        except (ValueError, TypeError):
            rev = None

    return {
        "raw": line,
        "action": action,
        "protocol": protocol,
        "src": src,
        "src_port": src_port,
        "direction": direction,
        "dst": dst,
        "dst_port": dst_port,
        "options": options,
        "sid": sid,
        "rev": rev,
    }


def parse_file(path):
    """
    Parse all Suricata rules from a file.

    Supports:
        - comments
        - blank lines
        - normal Suricata rules
        - rules with complex option strings
        - quoted semicolons
    """

    rows = []

    path = Path(path)

    if not path.exists():
        raise FileNotFoundError(
            f"Rules file not found: {path}"
        )

    with path.open(
        encoding="utf-8",
        errors="replace",
    ) as f:

        for line_number, line in enumerate(f, start=1):

            rule = parse_rule(line)

            if rule is not None:
                rule["line_number"] = line_number
                rows.append(rule)

    return rows


def save_jsonl(rows, path):
    """
    Save parsed rules as JSONL.
    """

    path = Path(path)

    path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    with path.open(
        "w",
        encoding="utf-8",
    ) as f:

        for row in rows:

            f.write(
                json.dumps(
                    row,
                    ensure_ascii=False,
                )
                + "\n"
            )