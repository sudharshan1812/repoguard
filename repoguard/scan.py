import hashlib
import json
from pathlib import Path

from . import deps, osv
from .reach import REACHABLE, UNKNOWN, UNREACHABLE, Project
from .rules import find_risky_calls, find_secrets

ADVISORIES = json.loads(Path(__file__).with_name("advisories.json").read_text("utf-8"))
RANK = {UNREACHABLE: 0, UNKNOWN: 1, REACHABLE: 2}


def is_test(path):
    parts = path.split("/")
    return any(p in ("test", "tests") for p in parts[:-1]) or parts[-1].startswith("test_") or parts[-1] == "conftest.py"


def scan(files, requirements="", *, library=False, executed=None, dismissed=None, lookup=osv.lookup, requires=deps.requires):
    """Scan {path: text}. Raises OSError when osv.dev cannot be reached: no answer is not a clean answer."""
    python = {p: t for p, t in files.items() if p.endswith(".py")}
    project = Project({p: t for p, t in python.items() if not is_test(p)}, library)
    pins, skipped = osv.parse_requirements(requirements)
    listed = deps.names_in(skipped)
    findings, users = [], {}

    def used_elsewhere(package, module):
        """Say why code outside the project might still reach the package, or return None."""
        for name in sorted(project.outside() - {module}):
            if deps.clean(deps.PACKAGES.get(name, name)) not in {*pins, *listed}:
                return f"{name} is not in the requirements, so it could not be checked"
        if package not in users:
            try:
                users[package] = deps.users_of(package, pins, listed, requires)
            except OSError:
                return "PyPI could not say which other packages use it"
        if users[package] is None:
            return "there are too many other packages to check"
        return f"{users[package][0]} depends on {package}" if users[package] else None

    for v in lookup(pins):
        known = ADVISORIES.get(v["id"])
        if known:
            verdict, evidence, path = project.verdict(known["module"], known["symbols"], executed)
            if verdict == UNREACHABLE and (why := used_elsewhere(v["package"], known["module"])):
                verdict, evidence = UNKNOWN, f"Your code does not reach it, but {why}"
        else:
            verdict, evidence, path = UNKNOWN, "The vulnerable function is not mapped yet", []
        findings.append({
            "kind": "dependency", "key": f"{v['id']}:{v['package']}", "rule": v["id"], "verdict": verdict,
            "message": f"{v['package']} {v['version']}: {v['summary']}", "evidence": evidence, "path": path,
        })
    for kind, find, sources in (("secret", find_secrets, files), ("code", find_risky_calls, python)):
        for path, text in sources.items():
            for f in find(path, text):
                line = text.splitlines()[f["line"] - 1].strip()
                digest = hashlib.sha256(f"{f['rule']}|{path}|{line}".encode()).hexdigest()[:12]
                findings.append({"kind": kind, "key": f"{f['rule']}:{digest}", "verdict": None, "evidence": f"{path}:{f['line']}", **f})
    for f in findings:
        f["status"] = status(f, (dismissed or {}).get(f["key"]))
    findings.sort(key=lambda f: (f["kind"], -RANK.get(f["verdict"], 1), f["key"]))
    return {"findings": findings, "unpinned": skipped, "unparsed": project.broken}


def status(finding, dismissal):
    """A dismissal holds only while the reason for it does."""
    if not dismissal:
        return "open"
    if RANK.get(finding["verdict"], 0) > RANK.get(dismissal["verdict"], 0):
        return "reopened"
    return "dismissed"


def sarif(report):
    results, rules = [], {}
    for f in report["findings"]:
        if f["status"] == "dismissed":
            continue
        rules[f["rule"]] = {"id": f["rule"]}
        path, _, rest = f["evidence"].partition(":")
        line = rest.split(" ")[0]
        located = line.isdigit()
        results.append({
            "ruleId": f["rule"],
            "level": "note" if f["verdict"] == UNREACHABLE else "warning" if f["verdict"] == UNKNOWN else "error",
            "message": {"text": f"{f['message']} [{f['verdict'] or f['kind']}: {f['evidence']}]"},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": path if located else "requirements.txt"},
                "region": {"startLine": int(line) if located else 1},
            }}],
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "RepoGuard", "rules": list(rules.values())}}, "results": results}],
    }
