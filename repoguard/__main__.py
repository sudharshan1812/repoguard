import argparse
import json
import os
import sys
from pathlib import Path

from .scan import sarif, scan

SKIP = {".git", ".venv", "venv", "node_modules", "__pycache__", "dist", "build", "site-packages"}
MAX_BYTES = 1_000_000
STATE = ".repoguard.json"


def read_files(root):
    files = {}
    for folder, dirs, names in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIP]
        for name in names:
            path = Path(folder, name)
            if name == STATE or path.is_symlink() or path.stat().st_size > MAX_BYTES:
                continue
            try:
                files[path.relative_to(root).as_posix()] = path.read_text("utf-8")
            except UnicodeDecodeError:
                pass  # binary file
    return files


def read_coverage(path, root):
    data = json.loads(Path(path).read_text("utf-8"))
    root = Path(root).resolve()
    executed = {}
    for name, info in data["files"].items():
        full = Path(name.replace("\\", "/"))
        full = full if full.is_absolute() else root / full
        if full.is_relative_to(root):
            executed[full.relative_to(root).as_posix()] = set(info["executed_lines"])
    return executed


def main(argv=None):
    parser = argparse.ArgumentParser(prog="repoguard")
    parser.add_argument("path", nargs="?", default=".")
    parser.add_argument("--coverage", help="coverage.json from your test run")
    parser.add_argument("--sarif", help="write a SARIF report here")
    parser.add_argument("--dismiss", nargs=2, metavar=("KEY", "REASON"), help="hide a finding until its verdict gets worse")
    args = parser.parse_args(argv)
    sys.stdout.reconfigure(encoding="utf-8")

    root = Path(args.path)
    if not root.is_dir():
        parser.error(f"{root} is not a folder")
    state_file = root / STATE
    dismissed = json.loads(state_file.read_text("utf-8")) if state_file.exists() else {}
    files = read_files(root)
    requirements = "\n".join(t for p, t in files.items() if "/" not in p and p.startswith("requirements") and p.endswith(".txt"))
    try:
        report = scan(
            files, requirements, dismissed=dismissed,
            library=(root / "pyproject.toml").exists() or (root / "setup.py").exists(),
            executed=read_coverage(args.coverage, root) if args.coverage else None,
        )
    except OSError as error:
        print(f"Could not reach osv.dev, so dependencies were not checked: {error}", file=sys.stderr)
        return 2

    if args.dismiss:
        key, reason = args.dismiss
        finding = next((f for f in report["findings"] if f["key"] == key), None)
        if not finding:
            parser.error(f"no finding has the key {key}")
        dismissed[key] = {"verdict": finding["verdict"], "reason": reason}
        state_file.write_text(json.dumps(dismissed, indent=2) + "\n", "utf-8")
        print(f"Dismissed {key}")
        return 0

    shown = [f for f in report["findings"] if f["status"] != "dismissed"]
    for f in shown:
        label = (f["verdict"] or f["kind"]) + (" (reopened)" if f["status"] == "reopened" else "")
        print(f"{label.upper():<12} {f['key']}\n  {f['message']}\n  {f['evidence']}")
        if f.get("path"):
            print("  " + " > ".join(f["path"]))
    for line in report["unpinned"]:
        print(f"SKIPPED      {line}\n  Pin an exact version to check it")
    for path in report["unparsed"]:
        print(f"SKIPPED      {path}\n  Not valid Python for this version")
    urgent = [f for f in shown if f["verdict"] in ("reachable", None)]
    print(f"\n{len(urgent)} to fix now, {len(shown) - len(urgent)} other, {len(report['findings']) - len(shown)} dismissed")
    if args.sarif:
        Path(args.sarif).write_text(json.dumps(sarif(report), indent=2), "utf-8")
    return 1 if urgent else 0


if __name__ == "__main__":
    sys.exit(main())
