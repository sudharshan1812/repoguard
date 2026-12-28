import json

import pytest

from benchmark.run import VULN, measure
from repoguard import __main__ as cli
from repoguard import deps, osv
from repoguard.scan import ADVISORIES, sarif, scan


def verdict(source, **options):
    report = scan({"app.py": source}, lookup=lambda pins: VULN, **options)
    return next(f for f in report["findings"] if f["kind"] == "dependency")


DEAD = 'import yaml\ndef old():\n    return yaml.load("a")\n'


def test_benchmark_does_not_get_worse():
    result = measure()["repoguard"]
    assert result["missed"] == 0
    assert result["noise_removed"] >= 10


def test_test_run_overrides_a_static_unreachable():
    assert verdict(DEAD)["verdict"] == "unreachable"
    found = verdict(DEAD, executed={"app.py": {3}})
    assert found["verdict"] == "reachable"
    assert "your tests ran that line" in found["evidence"]


def test_reachable_findings_show_the_call_path():
    source = 'import yaml\ndef parse(): return yaml.load("a")\ndef start(): parse()\nstart()\n'
    assert verdict(source)["path"] == ["app.py", "start()", "parse()", "yaml.load"]
    assert verdict(DEAD)["path"] == []


@pytest.mark.parametrize("compat, app", [
    ("import yaml\n", "from compat import yaml as y\ny.load('a')\n"),
    ("import yaml\n", "import compat\ncompat.yaml.load('a')\n"),
    ("from yaml import load\n", "from compat import load as read\nread('a')\n"),
    ("from yaml import load\n", "from .compat import load as read\nread('a')\n"),
])
def test_names_are_followed_through_project_files(compat, app):
    report = scan({"src/compat.py": compat, "src/app.py": app}, lookup=lambda pins: VULN)
    assert report["findings"][0]["verdict"] == "reachable"


@pytest.mark.parametrize("app", [
    "from compat import *\nload('a')\n",
    "import yaml, compat\nyaml.__dict__['load']('a')\n",
    "from sys import modules\nmodules['yaml'].load('a')\n",
])
def test_unclear_routes_are_never_dismissed(app):
    report = scan({"compat.py": "from yaml import load\n", "app.py": app}, lookup=lambda pins: VULN)
    assert report["findings"][0]["verdict"] == "unknown"


def test_another_package_that_uses_it_blocks_a_dismissal():
    published = {"web": [("core", None)], "core": [("pyyaml", None)], "plain": [("pyyaml", "dev")]}
    def check(requirements, source="import yaml\nyaml.safe_load('a')\n"):
        report = scan({"app.py": source}, requirements, lookup=lambda p: VULN, requires=lambda name, version=None: published[name])
        return report["findings"][0]
    assert check("pyyaml==5.3.1\nplain==1\n")["verdict"] == "unreachable"
    assert "core depends on pyyaml" in check("pyyaml==5.3.1\nweb==1\n")["evidence"]
    assert "core depends on pyyaml" in check("pyyaml==5.3.1\nweb>=1\n")["evidence"]
    assert "helper is not in the requirements" in check("pyyaml==5.3.1\n", "import yaml, helper\nyaml.dump(1)\n")["evidence"]

    def offline(name, version=None):
        raise OSError
    report = scan({"app.py": "import yaml\n"}, "pyyaml==5.3.1\nweb==1\n", lookup=lambda p: VULN, requires=offline)
    assert report["findings"][0]["verdict"] == "unknown"


def test_every_mapped_function_belongs_to_its_module():
    for known in ADVISORIES.values():
        assert all(s == known["module"] or s.startswith(known["module"] + ".") for s in known["symbols"])


def test_library_functions_count_as_called():
    assert verdict(DEAD, library=True)["verdict"] == "reachable"


def test_unparsed_file_is_unknown_not_unreachable():
    report = scan({"app.py": "import yaml\n", "bad.py": "def ("}, lookup=lambda p: VULN)
    assert report["findings"][0]["verdict"] == "unknown"
    assert report["unparsed"] == ["bad.py"]


def test_unmapped_vulnerability_is_unknown():
    other = [{**VULN[0], "id": "CVE-0000-0001"}]
    assert scan({"app.py": "import yaml"}, lookup=lambda p: other)["findings"][0]["verdict"] == "unknown"


def test_dismissal_reopens_when_code_becomes_reachable():
    dismissed = {"CVE-2020-14343:pyyaml": {"verdict": "unreachable", "reason": "dead code"}}
    assert verdict(DEAD, dismissed=dismissed)["status"] == "dismissed"
    assert verdict(DEAD + "old()\n", dismissed=dismissed)["status"] == "reopened"


def test_secrets_are_found_and_never_printed():
    key = "AKIA" + "QWERTYUIOPASDFGH"
    text = f'key = "{key}"\napi_key = "your_api_key_goes_here"\n'
    report = scan({"a.txt": text}, lookup=lambda p: [])
    assert [f["rule"] for f in report["findings"]] == ["aws-access-key"]
    assert key not in json.dumps(report)


def test_risky_calls_ignore_constants():
    source = 'import os, subprocess\nos.system("ls")\nos.system(x)\nsubprocess.run(x, shell=True)\nsubprocess.run([x])\n'
    report = scan({"a.py": source}, lookup=lambda p: [])
    assert sorted(f["line"] for f in report["findings"]) == [3, 4]


def test_requirements_parsing():
    pins, skipped = osv.parse_requirements("PyYAML==5.3.1  # old\n-r other.txt\nflask>=2\nuvicorn[standard]==0.1 ; python_version>'3'\n")
    assert pins == {"pyyaml": "5.3.1", "uvicorn": "0.1"}
    assert skipped == ["flask>=2"]


def test_lookup_merges_duplicate_ids(monkeypatch):
    both = [{"id": "PYSEC-1", "aliases": ["CVE-1-1"], "details": "d"}, {"id": "GHSA-1", "aliases": ["CVE-1-1"], "summary": "s"}]
    monkeypatch.setattr(osv, "query", lambda name, version: both)
    assert [(f["id"], f["summary"]) for f in osv.lookup({"x": "1"})] == [("CVE-1-1", "s")]


def test_sarif_points_at_the_line_and_skips_dismissed():
    report = scan({"app.py": 'import yaml\nyaml.load("a")\n'}, lookup=lambda p: VULN)
    result = sarif(report)["runs"][0]["results"][0]
    assert result["level"] == "error"
    assert result["locations"][0]["physicalLocation"]["region"]["startLine"] == 2
    report["findings"][0]["status"] = "dismissed"
    assert sarif(report)["runs"][0]["results"] == []


@pytest.fixture
def repo(tmp_path, monkeypatch):
    (tmp_path / "requirements.txt").write_text("pyyaml==5.3.1\n")
    (tmp_path / "app.py").write_text(DEAD)
    monkeypatch.setattr(osv, "query", lambda name, version: [{"id": "CVE-2020-14343", "summary": "unsafe"}])
    monkeypatch.setattr(scan, "__kwdefaults__", {**scan.__kwdefaults__, "lookup": osv.lookup})
    return tmp_path


def test_cli_dismiss_then_reopen(repo, capsys):
    assert cli.main([str(repo)]) == 0
    assert cli.main([str(repo), "--dismiss", "CVE-2020-14343:pyyaml", "dead code"]) == 0
    assert cli.main([str(repo)]) == 0
    assert "1 dismissed" in capsys.readouterr().out
    (repo / "app.py").write_text(DEAD + "old()\n")
    assert cli.main([str(repo)]) == 1
    assert "REOPENED" in capsys.readouterr().out


def test_cli_reports_a_failed_lookup(repo, monkeypatch, capsys):
    def down(name, version):
        raise OSError("offline")
    monkeypatch.setattr(osv, "query", down)
    assert cli.main([str(repo)]) == 2
    assert "not checked" in capsys.readouterr().err
