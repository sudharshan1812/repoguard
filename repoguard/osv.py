"""Look up known vulnerabilities at osv.dev."""
import json
import re
import urllib.request
from concurrent.futures import ThreadPoolExecutor

URL = "https://api.osv.dev/v1/query"
PIN = re.compile(r"^([A-Za-z0-9][\w.-]*)(?:\[[^\]]*\])?\s*==\s*([\w.!+]+)\s*(?:[;#\\].*)?$")


def parse_requirements(text):
    """Return ({name: version}, [lines without an exact version])."""
    pins, skipped = {}, []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", "-")):
            continue
        match = PIN.match(line)
        if match:
            pins[re.sub(r"[-_.]+", "-", match[1]).lower()] = match[2]
        else:
            skipped.append(line)
    return pins, skipped


def query(name, version):
    vulns, token = [], None
    while True:
        body = {"version": version, "package": {"name": name, "ecosystem": "PyPI"}}
        if token:
            body["page_token"] = token
        request = urllib.request.Request(URL, json.dumps(body).encode(), {"Content-Type": "application/json"})
        with urllib.request.urlopen(request, timeout=15) as response:
            page = json.load(response)
        vulns += page.get("vulns", [])
        token = page.get("next_page_token")
        if not token:
            return vulns


def lookup(pins):
    """Return one record per vulnerability. PyPI and GitHub often list the same one twice."""
    found = {}
    with ThreadPoolExecutor(8) as pool:
        for (name, version), vulns in zip(pins.items(), pool.map(lambda p: query(*p), pins.items())):
            for v in vulns:
                if v.get("withdrawn"):
                    continue
                ids = [v["id"], *v.get("aliases", [])]
                key = next((i for i in sorted(ids) if i.startswith("CVE-")), v["id"])
                summary = v.get("summary") or v.get("details", "").strip().split("\n")[0][:140]
                record = {"id": key, "package": name, "version": version, "summary": summary}
                if (name, key) not in found or v.get("summary"):
                    found[name, key] = record
    return list(found.values())
