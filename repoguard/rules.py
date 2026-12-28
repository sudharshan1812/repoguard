"""Leaked secrets and risky calls."""
import ast
import math
import re
from collections import Counter

SECRETS = {
    "aws-access-key": re.compile(r"\b(?:AKIA|ASIA)[A-Z2-7]{16}\b"),
    "github-token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36}\b"),
    "slack-token": re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{20,}"),
    "stripe-live-key": re.compile(r"\b[sr]k_live_[A-Za-z0-9]{20,}"),
    "private-key": re.compile(r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----"),
}
ASSIGNED = re.compile(
    r"""(?i)[\w-]*(?:secret|passwd|password|token|api_?key)[\w-]*["']?\s*[:=]\s*["']([^"'\s]{16,})["']"""
)
PLACEHOLDER = re.compile(r"(?i)example|changeme|placeholder|your[_-]|xxxx|dummy|<|\$\{|\{\{")


def entropy(text):
    return -sum(n / len(text) * math.log2(n / len(text)) for n in Counter(text).values())


def find_secrets(path, text):
    for number, line in enumerate(text.splitlines(), 1):
        known = next(((rule, m[0]) for rule, rx in SECRETS.items() if (m := rx.search(line))), None)
        if not known and (m := ASSIGNED.search(line)) and entropy(m[1]) > 3.5:
            known = ("assigned-secret", m[1])
        if known and not PLACEHOLDER.search(known[1]):
            # Never print the whole value: reports end up in CI logs.
            yield {"rule": known[0], "path": path, "line": number, "message": f"Possible secret starting {known[1][:4]}…"}


RISKY = {
    "eval": "runs text as code",
    "exec": "runs text as code",
    "os.system": "passes text to a shell",
    "pickle.load": "can run code hidden in the data",
    "pickle.loads": "can run code hidden in the data",
}


def find_risky_calls(path, source):
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError):
        return
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = ast.unparse(node.func)
        constant = bool(node.args) and isinstance(node.args[0], ast.Constant)
        if name in RISKY and not constant:
            yield {"rule": name, "path": path, "line": node.lineno, "message": f"{name}() {RISKY[name]}"}
        elif name.startswith("subprocess.") and not constant and any(
            k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True for k in node.keywords
        ):
            yield {"rule": "shell-true", "path": path, "line": node.lineno, "message": f"{name}() passes text to a shell"}
