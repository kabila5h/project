# Shadow API Scanner v1.0
### Automated Detection and Security Validation of Shadow API Endpoints in SPAs
**COM 4901 – Final Year Individual Project | L. Kabilash (11034)**

---

## What It Does
This tool implements the 4-phase framework from the research proposal:

| Phase | Description |
|-------|-------------|
| 1 – Static Analysis | Parses JavaScript files (local or fetched from URL) to extract all API endpoint references using regex patterns |
| 2 – Shadow API Detection | Compares discovered endpoints against an OpenAPI/Swagger spec to classify them as documented vs. undocumented (shadow) |
| 3 – Security Validation | Runs automated penetration tests on each shadow endpoint |
| 4 – Risk Scoring & Report | Assigns a risk score (0–10) to each endpoint and generates JSON + HTML reports |

### Security Tests Run Per Endpoint
- **Reachability & Auth Check** – Is the endpoint publicly accessible without a token?
- **Broken Authentication** – Tests common auth bypass headers (X-Forwarded-For, null Bearer, etc.)
- **BOLA / IDOR** – Tries alternative IDs in path parameters to test unauthorised object access
- **Injection** – SQLi, XSS, SSTI payloads via query parameters
- **Sensitive Data Exposure** – Scans responses for passwords, tokens, PII, stack traces
- **Rate Limit Bypass** – Sends 15 rapid requests to detect missing rate limiting
- **HTTP Method Abuse** – Tests PUT, DELETE, PATCH, TRACE, OPTIONS for unexpected access

---

## Installation

```bash
# 1. Clone / copy the tool folder
cd shadow_api_tool

# 2. Install dependencies
pip install -r requirements.txt

# 3. Verify
python shadow_api_scanner.py --help
```

---

## Usage

### Scan a live SPA by URL
```bash
python shadow_api_scanner.py --url http://localhost:3000
```

### Scan local JS source files
```bash
python shadow_api_scanner.py --dir ./my-spa/src
```

### Compare against OpenAPI spec (recommended)
```bash
python shadow_api_scanner.py --url http://localhost:3000 --spec ./api-spec.yaml
```

### Authenticated scan (with Bearer token)
```bash
python shadow_api_scanner.py --url http://target.com --token eyJhbGci...
```

### Route traffic through Burp Suite proxy
```bash
python shadow_api_scanner.py --url http://target.com --proxy http://127.0.0.1:8080
```

### Detection only (skip security tests)
```bash
python shadow_api_scanner.py --url http://target.com --no-test
```

### Demo mode (OWASP Juice Shop)
```bash
# First start Juice Shop:
docker run -p 3000:3000 bkimminich/juice-shop

# Then run:
python shadow_api_scanner.py --demo
```

### All options
```
--url URL         Base URL of SPA to scan
--dir DIR         Local directory of JS source files
--spec FILE       OpenAPI / Swagger spec file (.json or .yaml)
--token TOKEN     Bearer token for authenticated requests
--proxy PROXY     HTTP proxy (e.g. http://127.0.0.1:8080)
--output DIR      Report output directory (default: ./reports)
--delay SEC       Delay between requests (default: 0.3s)
--no-test         Skip Phase 3 security validation
--verbose / -v    Verbose output
--demo            Run against OWASP Juice Shop on localhost:3000
```

---

## Output

Reports are saved to `./reports/` (or your `--output` path):

```
reports/
├── shadow_api_report_20260502_143022.json   ← machine-readable full data
└── shadow_api_report_20260502_143022.html   ← visual dashboard
```

The **HTML report** includes:
- Summary cards (total endpoints, shadow count, risk counts)
- Visual risk distribution bar
- List of all shadow (undocumented) endpoints
- Per-endpoint test results with severity badges
- Risk score (0–10) and label for each endpoint

---

## Recommended Test Targets (Lab Environment)

| App | Purpose | Run Command |
|-----|---------|-------------|
| OWASP Juice Shop | Full SPA (Angular), many shadow APIs | `docker run -p 3000:3000 bkimminich/juice-shop` |
| OWASP crAPI | BOLA/IDOR specific | `docker-compose up` from [crAPI repo](https://github.com/OWASP/crAPI) |
| vAPI | Vulnerable API collection | `docker run -p 5000:5000 roottusk/vapi` |

---

## Ethical Notice
This tool is built for academic research and authorised security testing only.
Only use against systems you own or have explicit written permission to test.
All testing in this project is conducted in an isolated lab environment.

---

## Project Info
- **Student:** L. Kabilash
- **ID:** 11034
- **Supervisor:** Mr. Ravishanka Silva
- **Module:** COM 4901 – Final Year Individual Project
- **Degree:** BSc Hons in Computer Networks & Cyber Security
