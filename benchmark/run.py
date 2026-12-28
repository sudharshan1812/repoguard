"""Compare RepoGuard's verdicts with what each program really does. Usage: python -m benchmark.run"""
import json
import os
import re
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from benchmark.cases import CASES
from repoguard.scan import scan

STUBS = {
    # Stands in for PyYAML, so nothing unsafe is ever parsed.
    "yaml.py": 'def load(*a, **k): print("CALLED yaml.load")\ndef safe_load(*a, **k): return None\ndef dump(*a, **k): return ""\n',
    "confhelper.py": "import yaml\ndef read(text): return yaml.load(text)\n",
}
VULN = [{"id": "CVE-2020-14343", "package": "pyyaml", "version": "5.3.1", "summary": "unsafe loading"}]


def really_called(source, stubs):
    env = {**os.environ, "PYTHONPATH": stubs}
    with tempfile.TemporaryDirectory() as folder:
        main = Path(folder, "main.py")
        main.write_text(source, "utf-8")
        done = subprocess.run([sys.executable, str(main)], env=env, capture_output=True, text=True, timeout=30)
    if done.returncode:
        raise RuntimeError(done.stderr)
    return "CALLED yaml.load" in done.stdout


def measure():
    with tempfile.TemporaryDirectory() as stubs:
        for name, text in STUBS.items():
            Path(stubs, name).write_text(text, "utf-8")
        with ThreadPoolExecutor(6) as pool:
            truth = dict(zip(CASES, pool.map(lambda s: really_called(s, stubs), CASES.values())))
    rows = []
    for name, source in CASES.items():
        f = scan({"main.py": source}, lookup=lambda pins: VULN)["findings"]
        f = next(x for x in f if x["kind"] == "dependency")
        rows.append({
            "case": name, "called": truth[name], "verdict": f["verdict"], "evidence": f["evidence"],
            "text_search": bool(re.search(r"yaml\.load\b", source)),
        })
    called = [r for r in rows if r["called"]]
    quiet = [r for r in rows if not r["called"]]
    return {
        "cases": len(rows), "called": len(called), "not_called": len(quiet),
        "repoguard": {
            "missed": sum(r["verdict"] == "unreachable" for r in called),
            "noise_removed": sum(r["verdict"] == "unreachable" for r in quiet),
        },
        "text_search": {
            "missed": sum(not r["text_search"] for r in called),
            "noise_removed": sum(not r["text_search"] for r in quiet),
        },
        "rows": rows,
    }


if __name__ == "__main__":
    result = measure()
    for r in result["rows"]:
        wrong = "  <-- MISSED" if r["called"] and r["verdict"] == "unreachable" else ""
        print(f"{r['case']:<34} called={r['called']!s:<6} {r['verdict']}{wrong}")
    print(json.dumps({k: v for k, v in result.items() if k != "rows"}, indent=2))
    Path("public/benchmark.json").write_text(json.dumps(result, indent=2) + "\n", "utf-8")
