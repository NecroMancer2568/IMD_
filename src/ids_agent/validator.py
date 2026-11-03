import re
import subprocess
import tempfile
from pathlib import Path

def normalize_sid(rule, sid):
    rule = re.sub(
        r"\bsid\s*:\s*\d+\s*;",
        f"sid:{sid};",
        rule,
    )
    if "sid:" not in rule:
        rule = rule.rstrip(")") + f"; sid:{sid};)"
    if "rev:" not in rule:
        rule = rule.rstrip(")") + " rev:1;)"
    return rule

def validate_rule(rule, suricata="suricata", config=None):
    if "http.query" in rule or "http_query" in rule:
        return {
            "valid": False,
            "returncode": 1,
            "stdout": "",
            "stderr": "Unsupported Suricata HTTP keyword: http.query",
            "error_type": "unsupported_keyword"
        }

    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "candidate.rules"
        path.write_text(rule + "\n", encoding="utf-8")
        cmd = [suricata, "-T", "-l", str(d), "-S", str(path)]
        if config:
            config_p = Path(config)
            if not config_p.exists():
                raise FileNotFoundError(f"Suricata configuration file not found: {config}")
            cmd += ["-c", str(config_p)]
        result = subprocess.run(
            cmd,
            text=True,
            capture_output=True,
        )
        return {
            "valid": result.returncode == 0,
            "returncode": result.returncode,
            "stdout": result.stdout[-4000:],
            "stderr": result.stderr[-4000:],
        }
