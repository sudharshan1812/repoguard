# RepoGuard: Finds the Vulnerabilities Your Code Can Really Reach

![Language](https://img.shields.io/badge/Python-3.10%2B-blue) ![Dependencies](https://img.shields.io/badge/dependencies-none-green) ![Data](https://img.shields.io/badge/data-osv.dev-orange) ![Output](https://img.shields.io/badge/output-SARIF-purple) ![License](https://img.shields.io/badge/license-MIT-lightgrey)

RepoGuard is a security scanner for Python projects. It finds dependencies with known vulnerabilities, then answers the question that decides what to fix first: **can your code reach the vulnerable function?**

Each finding gets one of three verdicts (`reachable`, `unknown` or `unreachable`) together with the file, the line and the chain of calls behind it. RepoGuard also finds leaked keys and risky function calls. It runs in the terminal, in GitHub Actions and on a website.

**Live demo:** https://repoguard-seven.vercel.app

![A reachable finding, marked in the code with its call path](docs/screenshot.jpg)

## Table of Contents

- [Problem Statement](#problem-statement)
- [Our Solution](#our-solution)
- [Key Features](#key-features)
- [How It Works](#how-it-works)
- [System Architecture](#system-architecture)
- [Technology Stack](#technology-stack)
- [How a Verdict Is Decided](#how-a-verdict-is-decided)
- [Vulnerability Coverage](#vulnerability-coverage)
- [Results](#results)
- [Project Structure](#project-structure)
- [Getting Started](#getting-started)
- [Command-Line Usage](#command-line-usage)
- [GitHub Action](#github-action)
- [API Documentation](#api-documentation)
- [Example Use Case](#example-use-case)
- [Testing and Continuous Integration](#testing-and-continuous-integration)
- [Security and Data Privacy](#security-and-data-privacy)
- [Limitations and Future Enhancements](#limitations-and-future-enhancements)
- [Contributing](#contributing)
- [License](#license)

## Problem Statement

Modern Python projects install many packages, and each package can have known vulnerabilities. A dependency scanner compares the installed versions with a public database and lists every match.

The list is often long, and it treats every entry the same way. In practice, a vulnerability usually affects only a few functions in a package. If your project never calls them, the risk is much lower.

This causes several problems:

- **Alert fatigue.** Developers stop reading reports that are mostly noise.
- **Wrong order.** An urgent problem waits behind ten that do not matter yet.
- **No evidence.** The report names a package but not the line of code that is at risk.
- **Permanent dismissals.** A finding marked "not used" stays hidden, even after someone starts to use that function.

**The challenge:** how can a scanner separate the vulnerabilities that a project can reach from those it cannot, without hiding a real problem?

## Our Solution

RepoGuard combines three sources of evidence:

1. **Your code.** It reads the syntax tree of every Python file and builds a call graph.
2. **Your dependencies.** It asks PyPI which of your other packages use the vulnerable one.
3. **Your tests.** If you provide a coverage report, a vulnerable line that your tests ran is proof.

It follows one safety rule: **when the answer is not clear, the verdict is `unknown`, never `unreachable`.** Code that builds a function name while it runs, for example, cannot be settled by reading it, so the finding stays visible.

### What is different

| Common approach | RepoGuard |
|---|---|
| Lists every vulnerable package | Ranks findings by whether your code reaches them |
| Names the package | Shows the file, line and call path |
| A dismissed finding stays hidden | A dismissed finding reopens when its verdict gets worse |
| Reads code or runs tests | Uses both: a covered line overrides the static result |
| Accuracy is claimed | Accuracy is measured by running 50 test programs |

## Key Features

### 1. Three Clear Verdicts

| Verdict | Meaning | What to do |
|---|---|---|
| `reachable` | Your code can call the vulnerable function | Fix it now |
| `unknown` | It cannot be settled | Look at the reason shown |
| `unreachable` | Nothing that runs leads to the function | Fix it when convenient |

### 2. Call Path

A reachable finding shows how execution gets there, such as `app.py > read_settings() > yaml.load`.

### 3. Check of Other Packages

Before RepoGuard calls a finding unreachable, it reads the requirements that your other packages publish on PyPI. If one of them uses the vulnerable package, the verdict becomes `unknown` and names that package.

### 4. Proof From Your Tests

Pass a `coverage.json` file. A vulnerable line that your tests ran is always `reachable`, even if the static result says otherwise.

### 5. Dismissals That Expire

A dismissal stores the verdict it was based on. If the finding later moves from `unreachable` to `reachable`, it reopens by itself.

### 6. Leaked Secret Detection

Finds AWS access keys, GitHub tokens, Slack tokens, live Stripe keys, private keys, and random-looking values assigned to names such as `password` or `api_key`. Reports show only the first four characters.

### 7. Risky Call Detection

Finds `eval`, `exec`, `os.system`, `pickle.load`, `pickle.loads` and `subprocess` calls with `shell=True`. Calls with a fixed value are ignored.

### 8. SARIF Reports

Writes a SARIF 2.1.0 file, the format that GitHub code scanning uses to show findings next to the code.

### 9. Interactive Website

Paste code and a requirements list, and see the vulnerable line marked in the code with its call path.

### 10. No Dependencies

The scanner uses only the Python standard library, so it adds no packages of its own to your project.

## How It Works

1. **Read the project.** Collect Python files and the top-level `requirements*.txt` files.
2. **Look up versions.** Send each exact version to [osv.dev](https://osv.dev), a public vulnerability database.
3. **Find the vulnerable functions.** Match each vulnerability with the function map in `advisories.json`.
4. **Build the call graph.** Record every function, every name it uses, and what calls it.
5. **Follow names.** Resolve aliases and imports between the project's own files, so `compat.yaml.load` becomes `yaml.load`.
6. **Search for a path.** Start from code that runs on its own and follow calls to the vulnerable function.
7. **Check doubts.** Look for dynamic code, unreadable files and other packages that use the vulnerable one.
8. **Report.** Print the verdict, evidence and call path, and write SARIF if requested.

osv.dev lists vulnerable versions, but had no function names for the Python packages checked here. RepoGuard adds them in its own map.

## System Architecture

```text
   requirements.txt              Python files             coverage.json
          |                           |                     (optional)
          v                           v                         |
 +------------------+       +-------------------+               |
 |  osv.dev lookup  |       |   Syntax trees    |               |
 |     osv.py       |       |     reach.py      |               |
 +------------------+       +-------------------+               |
          |                           |                         |
          v                           v                         |
 +------------------+       +-------------------+               |
 |   Function map   |       |    Call graph     |               |
 | advisories.json  |       |     reach.py      |               |
 +------------------+       +-------------------+               |
          |                           |                         |
          +-------------+-------------+-------------------------+
                        |
                        v
              +-------------------+        +--------------------+
              |      Verdict      | <----- | PyPI: which other  |
              |      scan.py      |        | packages use it?   |
              +-------------------+        |      deps.py       |
                        |                  +--------------------+
                        |
         +--------------+--------------+
         |              |              |
         v              v              v
    +----------+   +----------+   +----------+
    | Terminal |   |  SARIF   |   | Website  |
    +----------+   +----------+   +----------+
```

## Technology Stack

| Component | Technology |
|---|---|
| Scanner | Python 3.10+, standard library only |
| Code analysis | `ast` module |
| Vulnerability data | osv.dev API |
| Package relations | PyPI JSON API |
| Website | HTML, CSS and JavaScript, without a framework |
| Web API | Python function on Vercel |
| Tests | pytest |
| Report format | SARIF 2.1.0 |
| Automation | GitHub Actions |

## How a Verdict Is Decided

The checks run in this order. The first one that applies gives the verdict.

| Check | Verdict |
|---|---|
| A test ran the vulnerable line | `reachable` |
| Code that runs leads to the vulnerable function | `reachable` |
| A project file could not be parsed | `unknown` |
| A file imports everything from the package (`import *`) | `unknown` |
| The package is passed around as a value | `unknown` |
| The project uses `eval`, `exec`, `importlib.import_module` or similar | `unknown` |
| The package is never imported, so another dependency may use it | `unknown` |
| Your code imports a package that is not in the requirements | `unknown` |
| Another installed package uses the vulnerable one | `unknown` |
| PyPI cannot be reached, or there are more than 80 packages | `unknown` |
| None of the above | `unreachable` |

Test files are left out of the call graph, because they do not run in production. If the project has a `pyproject.toml` or `setup.py`, it is treated as a library: its public functions count as called.

Function names are matched without type information. This gives the call graph extra connections rather than missing ones, so mistakes lean towards showing a finding.

## Vulnerability Coverage

The function map covers **35 vulnerabilities in 18 packages**:

| Package | Vulnerabilities |
|---|---|
| bleach | CVE-2021-23980 |
| cryptography | CVE-2023-49083, CVE-2024-26130 |
| idna | CVE-2024-3651 |
| joblib | CVE-2022-21797 |
| lxml | CVE-2020-27783, CVE-2021-28957, CVE-2021-43818, CVE-2022-2309, CVE-2026-41066 |
| Mako | CVE-2022-40023 |
| nltk | CVE-2021-3828, CVE-2021-43854 |
| orjson | CVE-2024-27454 |
| Pillow | CVE-2022-22815, CVE-2022-22816, CVE-2022-22817, CVE-2023-44271, CVE-2023-50447, CVE-2024-28219 |
| PyJWT | CVE-2022-29217 |
| PyYAML | CVE-2017-18342, CVE-2020-1747, CVE-2020-14343 |
| requests | CVE-2023-32681, CVE-2024-35195, CVE-2024-47081 |
| rsa | CVE-2020-25658 |
| scikit-learn | CVE-2024-5206 |
| sqlparse | CVE-2021-32839, CVE-2023-30608, CVE-2024-4340 |
| torch | CVE-2025-32434 |
| ujson | CVE-2022-31116 |
| zipp | CVE-2024-5569 |

Every other vulnerability that osv.dev knows is still reported, with the verdict `unknown`.

## Results

The benchmark contains 50 small programs. Each one is run to learn whether it really calls the vulnerable function: 31 do and 19 do not. The verdicts are then compared with what happened.

| Method | Real problems wrongly dismissed | False alarms removed |
|---|---|---|
| Report everything | 0 of 31 | 0 of 19 |
| Search the text for `yaml.load` | 13 of 31 | 11 of 19 |
| **RepoGuard** | **0 of 31** | **14 of 19** |

Run `python -m benchmark.run` to get the same numbers.

**How to read this.** An earlier version missed 2 of the first 21 programs that call the function. After those were fixed, 14 new programs were added, and 3 of the 10 that call it were missed on the first run. Those are fixed too, but the history shows that new tricks can still get through.

## Project Structure

```text
repoguard/
├── .github/workflows/
│   └── ci.yml               # Tests and benchmark
├── api/
│   └── scan.py              # Web API: POST /api/scan
├── benchmark/
│   ├── cases.py             # 50 test programs
│   └── run.py               # Runs them and compares the verdicts
├── docs/
│   └── screenshot.jpg
├── public/                  # Website
│   ├── app.js
│   ├── benchmark.json       # Latest benchmark result
│   ├── index.html
│   └── style.css
├── repoguard/               # The scanner
│   ├── __init__.py
│   ├── __main__.py          # Command line
│   ├── advisories.json      # Vulnerable function map
│   ├── deps.py              # Which packages use which
│   ├── osv.py               # Vulnerability lookup
│   ├── reach.py             # Call graph and verdicts
│   ├── rules.py             # Secrets and risky calls
│   └── scan.py              # Combines everything, SARIF output
├── tests/
│   └── test_repoguard.py
├── action.yml               # GitHub Action
├── dev.py                   # Local website server
├── LICENSE
├── pyproject.toml
├── README.md
└── vercel.json
```

## Getting Started

### Prerequisites

- Python 3.10 or later
- Git
- An internet connection, for osv.dev and PyPI

### 1. Clone the repository

```bash
git clone https://github.com/sudharshan1812/repoguard.git
cd repoguard
```

### 2. Create a virtual environment

```bash
python -m venv .venv
```

Activate it in Windows PowerShell:

```powershell
.venv\Scripts\Activate.ps1
```

Or on macOS and Linux:

```bash
source .venv/bin/activate
```

### 3. Install RepoGuard

```bash
pip install .
```

### 4. Scan a project

```bash
repoguard path/to/project
```

### 5. Run the website (optional)

```bash
python dev.py
```

Open http://localhost:4104.

### Deploy the website to Vercel (optional)

```bash
npx vercel deploy --prod
```

No environment variables are needed.

## Command-Line Usage

| Command | Purpose |
|---|---|
| `repoguard .` | Scan the current folder |
| `repoguard . --coverage coverage.json` | Use a test run as evidence |
| `repoguard . --sarif report.sarif` | Also write a SARIF report |
| `repoguard . --dismiss KEY "reason"` | Hide a finding until its verdict gets worse |

### Example

`app.py`:

```python
import yaml


def read_settings(path):
    with open(path) as file:
        return yaml.load(file, Loader=yaml.Loader)


print(read_settings("settings.yml"))
```

`requirements.txt`:

```text
PyYAML==5.3.1
requests>=2
```

Output:

```text
REACHABLE    CVE-2020-14343:pyyaml
  pyyaml 5.3.1: Improper Input Validation in PyYAML
  app.py:6 uses yaml.load
  app.py > read_settings() > yaml.load
SKIPPED      requests>=2
  Pin an exact version to check it

1 to fix now, 0 other, 0 dismissed
```

### Using your tests as evidence

```bash
pip install coverage pytest
coverage run -m pytest
coverage json
repoguard . --coverage coverage.json
```

### Dismissing a finding

```bash
repoguard . --dismiss CVE-2020-14343:pyyaml "only used in a removed importer"
```

The dismissal is saved in `.repoguard.json`. Commit this file to share it with your team.

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Nothing urgent |
| `1` | At least one reachable vulnerability, leaked secret or risky call |
| `2` | osv.dev could not be reached, so dependencies were not checked |

## GitHub Action

Add this to `.github/workflows/security.yml` in the project you want to scan:

```yaml
name: Security
on: [push, pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: sudharshan1812/repoguard@main
      - uses: github/codeql-action/upload-sarif@v4
        if: always()
        with:
          sarif_file: repoguard.sarif
```

| Input | Default | Purpose |
|---|---|---|
| `path` | `.` | Folder to scan |
| `sarif` | `repoguard.sarif` | Where to write the report |

The job fails when there is something to fix now. The last step shows the findings in the repository's **Security** tab.

## API Documentation

| Method | Endpoint | Purpose |
|---|---|---|
| `POST` | `/api/scan` | Scan one Python file and its requirements |

**Request:**

```json
{
  "code": "import yaml\nprint(yaml.load(open('a.yml'), Loader=yaml.Loader))",
  "requirements": "PyYAML==5.3.1"
}
```

**Response:**

| Field | Meaning |
|---|---|
| `findings` | List of findings, with the most urgent first in each kind |
| `findings[].kind` | `dependency`, `secret` or `code` |
| `findings[].verdict` | `reachable`, `unknown`, `unreachable`, or `null` for secrets and risky calls |
| `findings[].message` | Package, version and short description |
| `findings[].evidence` | File, line and reason |
| `findings[].path` | Chain of calls to the vulnerable function |
| `unpinned` | Requirement lines without an exact version |
| `unparsed` | Files that are not valid Python |

| Status | Meaning |
|---|---|
| `200` | The scan finished |
| `400` | The request is not valid, or has more than 40 requirement lines |
| `413` | The request is larger than 200 KB |
| `502` | osv.dev could not be reached, so nothing was checked |

## Example Use Case

A team runs a web application with an old version of PyYAML and an old version of lxml. A normal scanner lists several vulnerabilities, all marked as serious.

RepoGuard shows that:

- The settings loader calls `yaml.load`. This is `reachable`, and the call path points to the exact line.
- lxml is imported, but the vulnerable HTML cleaner is never used. This is `unreachable`.
- `idna` is not imported by the team's code, but `requests` depends on it. This is `unknown`, with the reason shown.

The team fixes PyYAML first and dismisses the lxml finding with a reason. Two months later, a developer adds the HTML cleaner. The dismissed finding reopens by itself, and the build fails before the change is released.

## Testing and Continuous Integration

```bash
pip install pytest
python -m pytest
python -m benchmark.run
```

The 23 automated tests cover:

- Call paths, re-exports and unclear routes
- Other packages that use the vulnerable one
- Coverage evidence
- Dismissals that reopen
- Secrets that are found and never printed in full
- Requirements parsing and duplicate vulnerability ids
- SARIF output and the command line
- The benchmark, which fails if a real problem is wrongly dismissed

GitHub Actions runs the tests and the benchmark on every push and pull request.

## Security and Data Privacy

- **Your code is read, never run.** RepoGuard only parses it.
- **Your code stays on your computer** when you use the command line. Only package names and versions are sent to osv.dev and PyPI.
- **On the website,** pasted code is sent to the server for scanning and is not stored. Leave out real passwords and keys.
- **Secrets are shortened** to four characters in every report, because reports often end up in build logs.
- **A failed lookup is an error.** RepoGuard never reports a project as clean when it could not check it.

## Limitations and Future Enhancements

### Current limitations

- The function map was written by hand from the advisory texts. It was not tested by attacking the packages.
- RepoGuard reads your code, not the code of your dependencies.
- Package relations come from what each package publishes on PyPI. Old packages sometimes publish nothing.
- The benchmark is small, uses one vulnerability, and was written by the same author as the tool.
- Only exact versions (`name==version`) in top-level `requirements*.txt` files are checked.
- One `eval`, `exec` or similar call turns every verdict that would have been `unreachable` into `unknown`.
- Only Python is supported.

### Possible improvements

These are ideas and are not implemented:

- A larger function map, with help from the community
- Support for `poetry.lock`, `uv.lock` and `Pipfile.lock`
- Call graphs that include the dependencies' own code
- A benchmark built from real open-source projects
- Suggested safe versions for each finding
- JavaScript and TypeScript support

## Contributing

Contributions, bug reports and suggestions are welcome. New entries for the function map are especially useful.

1. Fork the repository.
2. Create a branch for your change.
3. Make the change. For a new function map entry, link to the advisory that names the function.
4. Run `python -m pytest` and `python -m benchmark.run`.
5. Open a pull request that explains what changed and why.

Please never include a real key or password, even in a test.

## License

This project is available under the MIT License. See [LICENSE](LICENSE).

---

**RepoGuard: fix what your code can reach first.**
