# VulnGuard

**Local vulnerability assessment workstation** — Python · Nmap · Flask · SQLite

Discover services on an authorized lab host, correlate detected application versions with NVD CVE records, prioritize candidate findings by CVSS severity, and export an assessment report. This is a defensive portfolio project, not an enterprise vulnerability scanner or proof that a vulnerability is exploitable.

## Highlights

- Responsive dark dashboard, scan history, progress polling and severity filtering.
- Offline demonstration with fictional findings and no network requests.
- Authorized single-host TCP connect/service inventory using Nmap (20 or 100 common TCP ports).
- Strict private IPv4 allowlist, explicit permission confirmation, fixed argument list, no shell execution, bounded timeouts and one concurrent assessment.
- Optional NVD 2.0 enrichment using detected versioned application CPEs, with 24-hour SQLite cache and conservative rate pacing.
- CVSS v4/v3 severity, unscored results preserved, visible lookup failures and incomplete coverage.
- Remediation suggestions, PDF reports, JSON snapshots and CSV findings.
- Local-only interface, CSRF tokens, trusted host checks, CSP, escaped HTML and spreadsheet formula protection.
- Automated core and Flask integration tests and GitHub Actions workflow.

## 1. Install on Kali Linux

Extract the ZIP, then open a terminal in the `VulnGuard` folder:

```bash
sudo apt update
sudo apt install -y python3 python3-venv nmap
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python run.py
```

Open **http://127.0.0.1:5000** in your browser. Do not run the application with sudo. Alternatively use `./setup.sh` after installing the system prerequisites. Python 3.10+ is required. Dependencies are constrained by major release, not fully lockfile-pinned.

## 2. Start with the demo

Select **Run demo assessment**. The dashboard will show four fictional open services and five synthetic candidate findings (IDs begin `DEMO-`). Filter by severity and export PDF, CSV or JSON. The PDF example is in `docs/sample-report.pdf`. No real host or NVD query is involved.

## 3. Test live inventory locally

Default allowed target is `127.0.0.1`. On a machine you own, open a second terminal and create a temporary HTTP server rooted in an empty directory (do not serve personal files):

```bash
mkdir -p /tmp/vulnguard-demo-site
printf 'VulnGuard local test\n' > /tmp/vulnguard-demo-site/index.html
python3 -m http.server 8000 --bind 127.0.0.1 --directory /tmp/vulnguard-demo-site
```

In the dashboard, use `127.0.0.1`, select Standard, confirm authorization and start the assessment. Port 8000 may be found if it is among the installed Nmap version's top 100 ports. Other local services may appear too. Stop the HTTP server with Ctrl+C. An open service may not have an exact CPE and that is normal.

## 4. Authorize a private lab VM (optional)

Only use a VM or lab machine you own or have explicit written permission to assess. Prefer a host-only network. Stop VulnGuard before changing scope.

```bash
export VULNGUARD_ALLOWED_HOSTS='127.0.0.1,192.168.56.10'
python run.py
```

Replace the example address with the actual authorized private IPv4. The application rejects public IPs, CIDRs, ranges, hostnames, URLs and arbitrary Nmap flags. Do not add a host simply because it is reachable or private. The checkbox records a user assertion, not independent proof of permission.

## 5. Optional CVE enrichment

Select **Query NVD** when launching an authorized assessment. Only CPE strings are sent to the NVD API, not host IPs; product information may still be sensitive. You may obtain an API key at <https://nvd.nist.gov/developers/request-an-api-key> and set it for the current shell before launch:

```bash
read -rsp 'NVD API key: ' NVD_API_KEY; echo
export NVD_API_KEY
python run.py
```

The key is optional and never committed or stored by the app. NVD records are potential matches only. Complex CPE escaping is unsupported and skipped. The lookup is limited to eight distinct CPEs per assessment and 50 records per CPE; truncation and failures appear in the service inventory. Responses are cached for 24 hours. No internet means enrichment may fail, but inventory can still complete. Backported packages and compound applicability conditions may cause false positives. Consult vendor advisories, package inventory and local configuration before acting.

## 6. Run tests

```bash
source .venv/bin/activate
python -m pip install -r requirements-dev.txt
python -m pytest -q
```

All tests use fixtures, mocks or the synthetic demo; no real host scanning or NVD calls are performed. Core tests passed in the build environment; Flask tests were skipped because Flask could not be installed there. Nmap was also unavailable. Run the full suite and a localhost smoke test before presenting the project as operational.

## 7. Project structure

```text
VulnGuard/
├── run.py                        # Local server entry point
├── setup.sh                      # Virtual environment setup
├── requirements.txt
├── requirements-dev.txt
├── vulnguard/
│   ├── app.py                    # Routes, job handling, security headers
│   ├── scanner.py                # Scope validation and Nmap XML parser
│   ├── intelligence.py           # NVD API, cache, CVSS classification
│   ├── store.py                  # SQLite persistence
│   ├── demo.py                   # Offline synthetic data
│   ├── reports.py                # ReportLab PDF generator
│   ├── templates/                # Dashboard and assessment detail
│   └── static/                   # CSS and JavaScript
├── tests/                        # Core + web integration tests
├── docs/                         # Architecture, demo report, test notes
└── .github/workflows/tests.yml   # Continuous integration
```

## 8. Publish on GitHub

After reviewing the source, adding your chosen license and confirming the local tests pass, create an empty repository named `VulnGuard` on your GitHub account. From this folder:

```bash
git init
git add .
git commit -m "Build VulnGuard assessment workstation"
git branch -M main
git remote add origin https://github.com/YOUR_USERNAME/VulnGuard.git
git push -u origin main
```

The `.gitignore` excludes the runtime database, venv and `.env`. Do not publish actual scan results, access keys, private host information or screenshots from networks without permission. No license is assigned by default; choose one before public distribution.

## 9. Portfolio presentation

Suggested résumé bullet (after completing the local verification):

> Developed a Python-based vulnerability assessment workstation using Nmap, Flask and SQLite, implementing scope validation, CPE-based CVE correlation, CVSS severity classification, and automated PDF/CSV/JSON reporting with unit tests and CI.

## Limitations and deployment model

Local, single-user workstation only; run a single process bound to loopback. Not designed for public hosting, reverse proxies, multiple users or multiple workers. No login is necessary for the intended single-user local setup; other local processes/users may reach the HTTP port. No credentialed scanning, exploit execution, UDP scanning, comprehensive port coverage, OS patch validation, or proof of absence of vulnerabilities. Data is not encrypted at rest; reports may be confidential. See `SECURITY.md` and `docs/ARCHITECTURE.md`.

## References

- Nmap service detection: <https://nmap.org/book/vscan.html>
- Nmap XML: <https://nmap.org/book/output-formats-xml-output.html>
- NVD CVE API: <https://nvd.nist.gov/developers/vulnerabilities>
- CVSS: <https://www.first.org/cvss/>

This product uses data from the NVD API but is not endorsed or certified by the NVD.
