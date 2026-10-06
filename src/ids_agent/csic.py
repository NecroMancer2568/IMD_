import json
import re
from pathlib import Path


HTTP_METHODS = (
    "GET",
    "POST",
    "PUT",
    "DELETE",
    "HEAD",
    "OPTIONS",
    "PATCH",
)


def parse_blocks(path):
    """
    Parse CSIC 2010 HTTP request files.

    A request starts when a line matches:
        GET /... HTTP/1.1
        POST /... HTTP/1.1
        ...

    We detect request boundaries from HTTP request lines rather than
    assuming a particular blank-line separator.
    """

    text = Path(path).read_text(
        encoding="utf-8",
        errors="replace"
    )

    # Normalize line endings
    text = text.replace("\r\n", "\n").replace("\r", "\n")

    lines = text.split("\n")

    blocks = []
    current = []

    request_start = re.compile(
        r"^(?:GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH)\s+\S+\s+HTTP/\d(?:\.\d)?\s*$",
        re.IGNORECASE,
    )

    for line in lines:

        # A new HTTP request starts here
        if request_start.match(line.strip()):

            # Save previous request
            if current:
                block = "\n".join(current).strip()

                if block:
                    blocks.append(block)

            current = [line]

        else:
            # Continue current request
            if current:
                current.append(line)

    # Save final request
    if current:
        block = "\n".join(current).strip()

        if block:
            blocks.append(block)

    return blocks


def parse_request(raw):

    raw = raw.replace("\r\n", "\n").replace("\r", "\n")

    lines = raw.split("\n")

    first = lines[0].strip() if lines else ""

    m = re.match(
        r"^([A-Z]+)\s+(\S+)\s+HTTP/(\d(?:\.\d)?)$",
        first,
        re.IGNORECASE,
    )

    method = m.group(1).upper() if m else "UNKNOWN"
    target = m.group(2) if m else ""

    headers = {}
    body = []

    in_body = False

    for line in lines[1:]:

        if not in_body and line.strip() == "":
            in_body = True
            continue

        if in_body:
            body.append(line)

        elif ":" in line:
            k, v = line.split(":", 1)

            headers[k.strip().lower()] = v.strip()

    return {
        "method": method,
        "target": target,
        "path": target.split("?", 1)[0],
        "query": (
            target.split("?", 1)[1]
            if "?" in target
            else ""
        ),
        "headers": headers,
        "body": "\n".join(body),
        "raw": raw,
    }


def load_csic(path, split, label):

    out = []

    blocks = parse_blocks(path)

    print(
        f"[+] {Path(path).name}: "
        f"detected {len(blocks)} requests "
        f"({split}, {label})"
    )

    for raw in blocks:

        r = parse_request(raw)

        # Ignore malformed blocks rather than silently
        # treating them as valid requests.
        if r["method"] == "UNKNOWN":
            continue

        r["split"] = split
        r["label"] = label

        out.append(r)

    return out


def prepare(
    train_file,
    normal_test,
    anomalous_test,
    output
):

    rows = []

    # --------------------------------------------------
    # TRAINING BENIGN
    # --------------------------------------------------

    rows += load_csic(
        train_file,
        "train",
        "benign"
    )

    # --------------------------------------------------
    # TEST BENIGN
    # --------------------------------------------------

    rows += load_csic(
        normal_test,
        "test",
        "benign"
    )

    # --------------------------------------------------
    # TEST MALICIOUS
    # --------------------------------------------------

    rows += load_csic(
        anomalous_test,
        "test",
        "malicious"
    )

    # --------------------------------------------------
    # SAVE
    # --------------------------------------------------

    Path(output).parent.mkdir(
        parents=True,
        exist_ok=True
    )

    with open(
        output,
        "w",
        encoding="utf-8"
    ) as f:

        for i, r in enumerate(rows):

            r["dataset_id"] = i

            f.write(
                json.dumps(
                    r,
                    ensure_ascii=False
                ) + "\n"
            )

    # --------------------------------------------------
    # STATISTICS
    # --------------------------------------------------

    train_benign = sum(
        1
        for r in rows
        if r["split"] == "train"
        and r["label"] == "benign"
    )

    test_benign = sum(
        1
        for r in rows
        if r["split"] == "test"
        and r["label"] == "benign"
    )

    test_malicious = sum(
        1
        for r in rows
        if r["split"] == "test"
        and r["label"] == "malicious"
    )

    print()
    print("=" * 60)
    print("CSIC DATASET PREPARATION")
    print("=" * 60)
    print(f"Total requests : {len(rows)}")
    print()
    print("TRAIN")
    print(f"  benign       : {train_benign}")
    print()
    print("TEST")
    print(f"  benign       : {test_benign}")
    print(f"  malicious    : {test_malicious}")
    print()
    print(f"Output: {output}")
    print("=" * 60)

    return len(rows)