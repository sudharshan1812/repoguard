const $ = (id) => document.getElementById(id);
const el = (tag, text, cls) => {
  const e = document.createElement(tag);
  if (text != null) e.textContent = text;
  if (cls) e.className = cls;
  return e;
};

const SAMPLES = {
  "A mixed project": [
    `import yaml
from lxml import etree

def read_config(text):
    return yaml.safe_load(text)

def old_import(text):
    # Left over from version 1
    return yaml.load(text, Loader=yaml.FullLoader)

def feed_titles(path):
    return [n.text for _, n in etree.iterparse(path)]

def start():
    read_config("name: demo")
    print(feed_titles("feed.xml"))

start()
`, "pyyaml==5.3.1\nlxml==4.6.3\njoblib==1.1.0\n"],
  "Hidden behind three calls": [
    `from joblib import Parallel, delayed

def resize_all(files, workers):
    jobs = (delayed(resize)(f) for f in files)
    return Parallel(n_jobs=2, pre_dispatch=workers)(jobs)

def resize(path):
    return path + ".small"

def build_gallery(request):
    return resize_all(request["files"], request["workers"])

def handle(request):
    return build_gallery(request)

handle({"files": ["cat.png"], "workers": "2*n_jobs"})
`, "joblib==1.1.0\n"],
  "Too dynamic to be sure": [
    `import yaml

PARSERS = {"safe": "safe_load"}

def read(text, mode):
    parser = getattr(yaml, PARSERS.get(mode, mode))
    return parser(text)

print(read("a: 1", "safe"))
`, "pyyaml==5.3.1\n"],
};
const TITLES = { reachable: "Reachable", unknown: "Unknown", unreachable: "Not reached" };

for (const name of Object.keys(SAMPLES)) {
  const b = el("button", name);
  b.type = "button";
  b.onclick = () => load(name);
  document.querySelector(".samples").append(b);
}

function load(name) {
  [$("code").value, $("requirements").value] = SAMPLES[name];
  for (const b of document.querySelectorAll(".samples button")) b.setAttribute("aria-pressed", b.textContent === name);
  edit();
  scan();
}

function edit() {
  $("marked").hidden = $("edit").hidden = true;
  $("code").hidden = false;
}
$("edit").onclick = () => { edit(); $("code").focus(); };

const lineOf = (f) => Number(/^app\.py:(\d+)/.exec(f.evidence)?.[1] ?? 0);

function markCode(findings) {
  const byLine = new Map();
  // The list is sorted worst first, so the worst verdict wins on a shared line.
  for (const f of findings) if (lineOf(f) && !byLine.has(lineOf(f))) byLine.set(lineOf(f), f.verdict ?? "risk");
  $("marked").replaceChildren(...$("code").value.replace(/\n$/, "").split("\n").map((text, i) => {
    const li = el("li", null, byLine.get(i + 1));
    const body = text.trimStart();
    li.append(text.slice(0, text.length - body.length), el("span", body));
    return li;
  }));
  $("marked").scrollLeft = 0;
  $("code").hidden = true;
  $("marked").hidden = $("edit").hidden = false;
}

function show(f) {
  const line = $("marked").children[lineOf(f) - 1];
  for (const li of $("marked").children) li.classList.toggle("on", li === line);
  if (line) $("marked").scrollTop = line.offsetTop - $("marked").clientHeight / 2;
}

function finding(f) {
  const item = el("li", null, "find");
  const button = el("button");
  button.type = "button";
  const kind = f.verdict ?? "risk";
  button.append(
    el("span", TITLES[f.verdict] ?? (f.kind === "secret" ? "Leaked secret" : "Risky code"), `tag ${kind}`),
    el("span", f.message, "name"),
  );
  if (f.path?.length) {
    const path = el("span", null, "path");
    f.path.forEach((step, i) => { if (i) path.append(el("i", "→")); path.append(el("span", step)); });
    button.append(path);
  }
  button.append(el("span", `${f.evidence}. ${f.rule}`, "why"));
  button.onclick = () => show(f);
  item.append(button);
  return item;
}

function headline(findings) {
  if (!findings.length) return "Nothing found.";
  const urgent = findings.filter((f) => f.verdict === "reachable" || !f.verdict).length;
  if (urgent) return `Fix ${urgent} first. ${findings.length - urgent ? `${findings.length - urgent} can wait or need a look.` : ""}`;
  return findings.some((f) => f.verdict === "unknown") ? "Nothing proven, but some need a look." : "Your code reaches none of these.";
}

let latest = 0;
async function scan() {
  const run = ++latest;
  const out = $("result");
  $("go").disabled = true;
  $("go").textContent = "Reading your code…";
  try {
    const response = await fetch("/api/scan", {
      method: "POST", body: JSON.stringify({ code: $("code").value, requirements: $("requirements").value }),
    });
    const report = await response.json();
    if (run !== latest) return;
    if (!response.ok) throw new Error(report.error);
    const list = el("ul");
    list.append(...report.findings.map(finding));
    out.replaceChildren(el("p", headline(report.findings), "lead"), list);
    if (report.unparsed.length) out.prepend(el("p", "This is not valid Python, so nothing could be ruled out.", "error"));
    if (report.unpinned.length) out.append(el("p", `Not checked, because no exact version is given: ${report.unpinned.join(", ")}`, "skip"));
    markCode(report.findings);
  } catch (error) {
    if (run !== latest) return;
    const lost = error instanceof TypeError || error instanceof SyntaxError;
    out.replaceChildren(el("p", lost ? "The scan did not finish. Check your connection and try again." : error.message, "error"));
  } finally {
    if (run === latest) { $("go").disabled = false; $("go").textContent = "Scan this code"; }
  }
}
$("form").onsubmit = (event) => { event.preventDefault(); scan(); };

function bars(title, total, rows, cls) {
  const box = el("div");
  const list = el("dl", null, cls);
  for (const [name, n] of rows) {
    const dd = el("dd");
    const bar = el("span");
    bar.style.width = `${(n / total) * 60}%`;
    dd.append(bar, String(n), el("small", `of ${total}`));
    list.append(el("dt", name), dd);
  }
  box.append(el("h3", title), list);
  return box;
}

fetch("/benchmark.json").then((r) => r.json()).then((b) => {
  $("summary").textContent = `${b.called} of them really call the weak function and ${b.not_called} do not. We compared what each method said with what each program did.`;
  $("chart").append(
    bars("False alarms removed (more is better)", b.not_called, [["RepoGuard", b.repoguard.noise_removed], ["Searching the text", b.text_search.noise_removed], ["Reporting everything", 0]]),
    bars("Real problems wrongly dismissed (fewer is better)", b.called, [["RepoGuard", b.repoguard.missed], ["Searching the text", b.text_search.missed], ["Reporting everything", 0]], "bad"),
  );
  $("cases").append(...b.rows.map((r) => {
    const wrong = r.called && r.verdict === "unreachable";
    const li = el("li", null, wrong ? "wrong" : "");
    li.append(el("b", r.case.replaceAll("_", " ")), `${r.called ? "Calls it" : "Does not call it"}. RepoGuard said ${r.verdict}${wrong ? ", which is wrong" : ""}.`);
    return li;
  }));
});

load("A mixed project");
