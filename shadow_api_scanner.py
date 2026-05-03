#!/usr/bin/env python3
"""
Shadow API Scanner - Automated Detection and Security Validation Tool
For Single-Page Applications (SPAs)
Author: L. Kabilash (Student ID: 11034)
Project: COM 4901 - Final Year Individual Project
"""

import argparse
import json
import os
import re
import sys
import time
import urllib.parse
from datetime import datetime
from pathlib import Path

# ─── Dependency check ────────────────────────────────────────────────────────
MISSING = []
try:
    import requests
    from requests.adapters import HTTPAdapter
    from urllib3.util.retry import Retry
except ImportError:
    MISSING.append("requests")

try:
    from bs4 import BeautifulSoup
except ImportError:
    MISSING.append("beautifulsoup4")

try:
    import yaml
except ImportError:
    MISSING.append("pyyaml")

try:
    from colorama import Fore, Style, init as colorama_init
    colorama_init(autoreset=True)
    COLOR = True
except ImportError:
    MISSING.append("colorama")
    COLOR = False

if MISSING:
    print(f"[!] Missing dependencies: {', '.join(MISSING)}")
    print(f"    Run: pip install {' '.join(MISSING)}")
    sys.exit(1)

# ─── Color helpers ────────────────────────────────────────────────────────────
def red(t):    return f"{Fore.RED}{t}{Style.RESET_ALL}" if COLOR else t
def green(t):  return f"{Fore.GREEN}{t}{Style.RESET_ALL}" if COLOR else t
def yellow(t): return f"{Fore.YELLOW}{t}{Style.RESET_ALL}" if COLOR else t
def cyan(t):   return f"{Fore.CYAN}{t}{Style.RESET_ALL}" if COLOR else t
def bold(t):   return f"{Style.BRIGHT}{t}{Style.RESET_ALL}" if COLOR else t

def banner():
    print(cyan("""
╔═══════════════════════════════════════════════════════════════╗
║          SHADOW API SCANNER v1.0                              ║
║   Automated Detection & Security Validation of Shadow APIs    ║
║   in Single-Page Applications (SPAs)                         ║
║                                                               ║
║   Student: L. Kabilash  |  ID: 11034  |  COM 4901            ║
╚═══════════════════════════════════════════════════════════════╝
"""))

# ─── Constants ────────────────────────────────────────────────────────────────
# Regex patterns to extract API endpoints from JavaScript source
JS_API_PATTERNS = [
    r"""(?:fetch|axios\.(?:get|post|put|delete|patch)|http\.(?:get|post|put|delete))\s*\(\s*[`'"]([^`'"]+)[`'"]""",
    r"""url\s*[=:]\s*[`'"]([^`'"]*(?:/api/|/v\d/|/rest/|/graphql)[^`'"]*)[`'"]""",
    r"""(?:endpoint|baseURL|apiUrl|API_URL)\s*[=:]\s*[`'"]([^`'"]+)[`'"]""",
    r"""[`'"](\/?(?:api|v\d|rest|graphql|service)\/[a-zA-Z0-9_\/\-\.{}:?=&%]+)[`'"]""",
    r"""XMLHttpRequest.*?open\s*\(\s*[`'"][A-Z]+[`'"]\s*,\s*[`'"]([^`'"]+)[`'"]""",
]

# Patterns that indicate sensitive data in responses
SENSITIVE_PATTERNS = {
    "Password/Token in response": [
        r'"password"\s*:', r'"token"\s*:', r'"secret"\s*:', r'"api_key"\s*:',
        r'"access_token"\s*:', r'"refresh_token"\s*:', r'"private_key"\s*:'
    ],
    "PII Data": [
        r'"ssn"\s*:', r'"social_security"\s*:', r'"credit_card"\s*:',
        r'"card_number"\s*:', r'"dob"\s*:', r'"date_of_birth"\s*:'
    ],
    "Internal Stack Trace": [
        r'at\s+\w+\s*\(', r'Traceback\s+\(most recent', r'Exception\s+in\s+thread',
        r'NullPointerException', r'SQLException', r'StackOverflow'
    ],
}

# Injection payloads
INJECTION_PAYLOADS = [
    "' OR '1'='1", "\" OR \"1\"=\"1", "1; DROP TABLE users--",
    "<script>alert(1)</script>", "{{7*7}}", "${7*7}",
    "../../../etc/passwd", "admin'--", "1 UNION SELECT null--",
]

# Auth bypass headers
AUTH_BYPASS_HEADERS = [
    {"X-Original-URL": "/admin"},
    {"X-Forwarded-For": "127.0.0.1"},
    {"X-Real-IP": "127.0.0.1"},
    {"X-Custom-IP-Authorization": "127.0.0.1"},
    {"Authorization": "Bearer null"},
    {"Authorization": "Bearer undefined"},
    {"Authorization": "Bearer "},
]

# BOLA/IDOR test IDs
IDOR_TEST_IDS = ["0", "1", "2", "99", "100", "-1", "admin", "null", "undefined", "../../etc/passwd"]

# Rate limit test config
RATE_LIMIT_REQUESTS = 15
RATE_LIMIT_WINDOW   = 5   # seconds


# ══════════════════════════════════════════════════════════════════════════════
# PHASE 1 – Static JS Analysis
# ══════════════════════════════════════════════════════════════════════════════

class StaticAnalyzer:
    """Extracts API endpoints from JavaScript source files."""

    def __init__(self, verbose=False):
        self.verbose = verbose
        self.found_endpoints: set = set()

    def analyze_js_content(self, content: str, source_label: str = "") -> list:
        """Apply all regex patterns to JS content and return unique endpoints."""
        hits = []
        for pattern in JS_API_PATTERNS:
            for m in re.finditer(pattern, content):
                ep = m.group(1).strip()
                if ep and len(ep) > 3 and not ep.startswith("//"):
                    hits.append(ep)
                    self.found_endpoints.add(ep)
        if self.verbose and hits:
            print(f"  {green('→')} {source_label}: found {len(hits)} endpoint reference(s)")
        return hits

    def analyze_file(self, filepath: str) -> list:
        try:
            content = Path(filepath).read_text(encoding="utf-8", errors="ignore")
            return self.analyze_js_content(content, filepath)
        except Exception as e:
            print(yellow(f"  [!] Could not read {filepath}: {e}"))
            return []

    def analyze_directory(self, directory: str) -> list:
        """Recursively find and parse .js files in a directory."""
        print(bold(f"\n[Phase 1] Static Analysis → Directory: {directory}"))
        all_eps = []
        js_files = list(Path(directory).rglob("*.js"))
        print(f"  Found {len(js_files)} JavaScript file(s)")
        for f in js_files:
            all_eps.extend(self.analyze_file(str(f)))
        return list(set(all_eps))

    def analyze_url(self, base_url: str, session: requests.Session) -> list:
        """Fetch the SPA HTML, pull all script tags, parse JS inline and linked."""
        print(bold(f"\n[Phase 1] Static Analysis → URL: {base_url}"))
        all_eps = []
        try:
            resp = session.get(base_url, timeout=15)
            soup = BeautifulSoup(resp.text, "html.parser")

            # Inline scripts
            for tag in soup.find_all("script"):
                if tag.string:
                    all_eps.extend(self.analyze_js_content(tag.string, "inline-script"))

            # External script sources
            for tag in soup.find_all("script", src=True):
                src = tag["src"]
                js_url = urllib.parse.urljoin(base_url, src)
                try:
                    js_resp = session.get(js_url, timeout=15)
                    all_eps.extend(self.analyze_js_content(js_resp.text, src))
                except Exception as e:
                    print(yellow(f"  [!] Could not fetch {js_url}: {e}"))
        except Exception as e:
            print(red(f"  [!] Could not fetch {base_url}: {e}"))
        return list(set(all_eps))


# ══════════════════════════════════════════════════════════════════════════════
# PHASE 2 – Shadow API Detection (OpenAPI diff + reachability)
# ══════════════════════════════════════════════════════════════════════════════

class ShadowAPIDetector:
    """Compares discovered endpoints against OpenAPI/Swagger spec."""

    def __init__(self, base_url: str = "", spec_path: str = "", verbose: bool = False):
        self.base_url   = base_url.rstrip("/")
        self.spec_path  = spec_path
        self.verbose    = verbose
        self.documented = set()

    def load_spec(self) -> bool:
        if not self.spec_path:
            return False
        try:
            content = Path(self.spec_path).read_text(encoding="utf-8")
            if self.spec_path.endswith((".yaml", ".yml")):
                spec = yaml.safe_load(content)
            else:
                spec = json.loads(content)

            # OpenAPI 3.x
            if "paths" in spec:
                for path in spec["paths"]:
                    self.documented.add(path)
            # Swagger 2.x basePath
            base = spec.get("basePath", "")
            for path in spec.get("paths", {}):
                self.documented.add(f"{base}{path}")

            print(f"  {green('✔')} Loaded {len(self.documented)} documented endpoint(s) from spec")
            return True
        except Exception as e:
            print(yellow(f"  [!] Could not load spec {self.spec_path}: {e}"))
            return False

    def classify(self, endpoints: list) -> dict:
        """Sort endpoints into documented vs shadow."""
        print(bold(f"\n[Phase 2] Shadow API Detection"))
        self.load_spec()

        shadow       = []
        documented_found = []

        for ep in endpoints:
            # Normalise: strip query string and trailing slash for comparison
            path = urllib.parse.urlparse(ep).path.rstrip("/") or ep.rstrip("/")
            is_doc = any(
                path == d.rstrip("/") or
                self._path_matches_template(path, d)
                for d in self.documented
            )
            if is_doc:
                documented_found.append(ep)
            else:
                shadow.append(ep)

        print(f"  Documented (in spec)  : {green(str(len(documented_found)))}")
        print(f"  Shadow (undocumented) : {red(str(len(shadow)))}")
        return {"shadow": shadow, "documented": documented_found}

    @staticmethod
    def _path_matches_template(path: str, template: str) -> bool:
        """Match /users/123 against /users/{id}."""
        pat = re.sub(r"\{[^}]+\}", r"[^/]+", re.escape(template))
        return bool(re.fullmatch(pat, path))

    def resolve_full_urls(self, endpoints: list) -> list:
        """Prepend base URL to relative endpoints."""
        resolved = []
        for ep in endpoints:
            if ep.startswith("http"):
                resolved.append(ep)
            else:
                resolved.append(self.base_url + "/" + ep.lstrip("/"))
        return resolved


# ══════════════════════════════════════════════════════════════════════════════
# PHASE 3 – Automated Security Validation
# ══════════════════════════════════════════════════════════════════════════════

class SecurityValidator:
    """Runs automated penetration tests against shadow API endpoints."""

    def __init__(self, session: requests.Session, verbose: bool = False, delay: float = 0.3):
        self.session = session
        self.verbose = verbose
        self.delay   = delay  # seconds between requests (be polite)

    # ── helpers ───────────────────────────────────────────────────────────────

    def _get(self, url, **kwargs):
        try:
            return self.session.get(url, timeout=10, **kwargs)
        except Exception:
            return None

    def _post(self, url, **kwargs):
        try:
            return self.session.post(url, timeout=10, **kwargs)
        except Exception:
            return None

    def _sleep(self):
        time.sleep(self.delay)

    # ── Test: Reachability & Auth Required ───────────────────────────────────

    def test_reachability(self, url: str) -> dict:
        result = {"test": "Reachability & Auth Check", "url": url, "findings": []}
        r = self._get(url)
        if r is None:
            result["findings"].append({"severity": "INFO", "detail": "Endpoint unreachable / connection error"})
            return result

        result["status_code"] = r.status_code

        if r.status_code == 200:
            result["findings"].append({
                "severity": "HIGH",
                "detail": f"Endpoint accessible without authentication (HTTP {r.status_code})"
            })
        elif r.status_code in (401, 403):
            result["findings"].append({
                "severity": "INFO",
                "detail": f"Endpoint protected (HTTP {r.status_code})"
            })
        elif r.status_code == 404:
            result["findings"].append({
                "severity": "INFO",
                "detail": "Endpoint returned 404 – may be inactive"
            })
        else:
            result["findings"].append({
                "severity": "LOW",
                "detail": f"Unexpected status code: {r.status_code}"
            })
        self._sleep()
        return result

    # ── Test: Broken Authentication (auth bypass headers) ────────────────────

    def test_broken_auth(self, url: str) -> dict:
        result = {"test": "Broken Authentication", "url": url, "findings": []}
        for headers in AUTH_BYPASS_HEADERS:
            r = self._get(url, headers=headers)
            if r and r.status_code == 200:
                result["findings"].append({
                    "severity": "CRITICAL",
                    "detail": f"Auth bypass succeeded with headers: {headers}"
                })
            self._sleep()
        if not result["findings"]:
            result["findings"].append({"severity": "PASS", "detail": "No auth bypass detected"})
        return result

    # ── Test: BOLA / IDOR ─────────────────────────────────────────────────────

    def test_bola_idor(self, url: str) -> dict:
        result = {"test": "BOLA / IDOR", "url": url, "findings": []}
        # Only test if URL contains an ID-like segment
        segments = urllib.parse.urlparse(url).path.split("/")
        id_indices = [i for i, s in enumerate(segments) if re.match(r"^\d+$", s)]

        if not id_indices:
            result["findings"].append({"severity": "INFO", "detail": "No numeric ID in path to test"})
            return result

        for idx in id_indices:
            original = segments[idx]
            for test_id in IDOR_TEST_IDS:
                segments[idx] = test_id
                test_url = url.replace(
                    urllib.parse.urlparse(url).path,
                    "/".join(segments)
                )
                r = self._get(test_url)
                if r and r.status_code == 200 and test_id != original:
                    result["findings"].append({
                        "severity": "HIGH",
                        "detail": f"IDOR: Accessed resource with ID '{test_id}' → {test_url} (HTTP 200)"
                    })
                self._sleep()
            segments[idx] = original  # restore

        if not any(f["severity"] != "INFO" for f in result["findings"]):
            result["findings"].append({"severity": "PASS", "detail": "No IDOR vulnerability detected"})
        return result

    # ── Test: Injection Attacks ───────────────────────────────────────────────

    def test_injection(self, url: str) -> dict:
        result = {"test": "Injection (SQLi / XSS / SSTI)", "url": url, "findings": []}
        parsed = urllib.parse.urlparse(url)
        params = urllib.parse.parse_qs(parsed.query)

        if not params:
            # Try appending a generic param
            params = {"id": ["1"]}

        for param_name in params:
            for payload in INJECTION_PAYLOADS:
                test_params = dict(params)
                test_params[param_name] = [payload]
                test_url = urllib.parse.urlunparse(
                    parsed._replace(query=urllib.parse.urlencode(test_params, doseq=True))
                )
                r = self._get(test_url)
                if r:
                    body = r.text.lower()
                    if any(x in body for x in ["sql", "syntax error", "mysql", "sqlite", "postgresql", "ora-"]):
                        result["findings"].append({
                            "severity": "CRITICAL",
                            "detail": f"SQLi indicator in response for payload '{payload}' on param '{param_name}'"
                        })
                    elif payload.lower() in body and "<script>" in payload.lower():
                        result["findings"].append({
                            "severity": "HIGH",
                            "detail": f"Reflected XSS: payload echoed back for param '{param_name}'"
                        })
                    elif str(49) in body and "{{7*7}}" in payload:  # SSTI: 7*7=49
                        result["findings"].append({
                            "severity": "CRITICAL",
                            "detail": f"SSTI detected: template expression evaluated for param '{param_name}'"
                        })
                self._sleep()

        if not any(f["severity"] not in ("INFO", "PASS") for f in result["findings"]):
            result["findings"].append({"severity": "PASS", "detail": "No injection vulnerability detected"})
        return result

    # ── Test: Sensitive Data Exposure ─────────────────────────────────────────

    def test_sensitive_exposure(self, url: str) -> dict:
        result = {"test": "Sensitive Data Exposure", "url": url, "findings": []}
        r = self._get(url)
        if r is None:
            result["findings"].append({"severity": "INFO", "detail": "Could not reach endpoint"})
            return result

        body = r.text
        for category, patterns in SENSITIVE_PATTERNS.items():
            for pattern in patterns:
                if re.search(pattern, body, re.IGNORECASE):
                    result["findings"].append({
                        "severity": "HIGH",
                        "detail": f"Sensitive data pattern detected: {category} (pattern: {pattern})"
                    })
                    break  # one finding per category is enough

        if not result["findings"]:
            result["findings"].append({"severity": "PASS", "detail": "No obvious sensitive data exposure"})
        self._sleep()
        return result

    # ── Test: Rate Limiting ───────────────────────────────────────────────────

    def test_rate_limiting(self, url: str) -> dict:
        result = {"test": "Rate Limit Bypass", "url": url, "findings": []}
        success_count = 0
        start = time.time()
        for _ in range(RATE_LIMIT_REQUESTS):
            r = self._get(url)
            if r and r.status_code == 200:
                success_count += 1
        elapsed = time.time() - start

        if success_count == RATE_LIMIT_REQUESTS:
            result["findings"].append({
                "severity": "MEDIUM",
                "detail": (
                    f"No rate limiting detected: {success_count}/{RATE_LIMIT_REQUESTS} "
                    f"requests succeeded in {elapsed:.1f}s"
                )
            })
        else:
            result["findings"].append({
                "severity": "PASS",
                "detail": f"Rate limiting active: only {success_count}/{RATE_LIMIT_REQUESTS} requests succeeded"
            })
        return result

    # ── Test: HTTP Method Abuse ───────────────────────────────────────────────

    def test_method_abuse(self, url: str) -> dict:
        result = {"test": "HTTP Method Abuse", "url": url, "findings": []}
        dangerous_methods = ["PUT", "DELETE", "PATCH", "TRACE", "OPTIONS"]
        for method in dangerous_methods:
            try:
                r = self.session.request(method, url, timeout=10)
                if r.status_code not in (405, 501, 403, 404):
                    result["findings"].append({
                        "severity": "MEDIUM",
                        "detail": f"Unexpected HTTP {method} allowed → HTTP {r.status_code}"
                    })
                self._sleep()
            except Exception:
                pass
        if not any(f["severity"] != "INFO" for f in result["findings"]):
            result["findings"].append({"severity": "PASS", "detail": "No unexpected HTTP methods allowed"})
        return result

    # ── Run all tests on one endpoint ─────────────────────────────────────────

    def validate_endpoint(self, url: str) -> dict:
        print(f"\n  {cyan('▶')} Testing: {url}")
        tests = [
            self.test_reachability,
            self.test_broken_auth,
            self.test_bola_idor,
            self.test_injection,
            self.test_sensitive_exposure,
            self.test_rate_limiting,
            self.test_method_abuse,
        ]
        results = []
        for test_fn in tests:
            r = test_fn(url)
            results.append(r)
            worst = self._worst_severity(r["findings"])
            icon = {"CRITICAL": red("✖"), "HIGH": red("!"), "MEDIUM": yellow("~"),
                    "LOW": yellow("-"), "PASS": green("✔"), "INFO": cyan("i")}.get(worst, " ")
            print(f"    {icon} {r['test']}: {worst}")
        return {"url": url, "tests": results}

    @staticmethod
    def _worst_severity(findings: list) -> str:
        order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "PASS", "INFO"]
        for level in order:
            if any(f["severity"] == level for f in findings):
                return level
        return "INFO"


# ══════════════════════════════════════════════════════════════════════════════
# PHASE 4 – Risk Scoring & Report Generation
# ══════════════════════════════════════════════════════════════════════════════

SEVERITY_SCORE = {"CRITICAL": 10, "HIGH": 7, "MEDIUM": 4, "LOW": 1, "PASS": 0, "INFO": 0}

def compute_risk_score(endpoint_result: dict) -> dict:
    """Calculate a composite risk score (0-10) for one endpoint."""
    max_score = 0
    for test in endpoint_result.get("tests", []):
        for finding in test.get("findings", []):
            s = SEVERITY_SCORE.get(finding["severity"], 0)
            if s > max_score:
                max_score = s
    if max_score >= 9:
        label = "CRITICAL"
    elif max_score >= 7:
        label = "HIGH"
    elif max_score >= 4:
        label = "MEDIUM"
    elif max_score >= 1:
        label = "LOW"
    else:
        label = "SAFE"
    return {"score": max_score, "label": label}


def generate_report(
    scan_meta: dict,
    static_endpoints: list,
    classification: dict,
    validation_results: list,
    output_dir: str
) -> tuple:
    """Generate JSON and HTML security reports."""
    os.makedirs(output_dir, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    # ── Build summary ─────────────────────────────────────────────────────────
    risk_summary = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "SAFE": 0}
    enriched = []
    for vr in validation_results:
        risk = compute_risk_score(vr)
        risk_summary[risk["label"]] += 1
        enriched.append({**vr, "risk": risk})

    report_data = {
        "scan_meta": scan_meta,
        "summary": {
            "total_endpoints_discovered": len(static_endpoints),
            "shadow_apis": len(classification.get("shadow", [])),
            "documented_apis": len(classification.get("documented", [])),
            "validated_endpoints": len(validation_results),
            "risk_distribution": risk_summary,
        },
        "static_endpoints": static_endpoints,
        "shadow_endpoints": classification.get("shadow", []),
        "documented_endpoints": classification.get("documented", []),
        "validation_results": enriched,
    }

    # ── JSON report ───────────────────────────────────────────────────────────
    json_path = os.path.join(output_dir, f"shadow_api_report_{timestamp}.json")
    with open(json_path, "w") as f:
        json.dump(report_data, f, indent=2)

    # ── HTML report ───────────────────────────────────────────────────────────
    html_path = os.path.join(output_dir, f"shadow_api_report_{timestamp}.html")
    html = _build_html_report(report_data, timestamp)
    with open(html_path, "w") as f:
        f.write(html)

    return json_path, html_path


def _build_html_report(data: dict, timestamp: str) -> str:
    meta    = data["scan_meta"]
    summary = data["summary"]
    rd      = summary["risk_distribution"]

    sev_color = {
        "CRITICAL": "#e74c3c", "HIGH": "#e67e22",
        "MEDIUM": "#f1c40f",   "LOW": "#3498db",
        "SAFE": "#2ecc71",     "PASS": "#2ecc71",
        "INFO": "#95a5a6"
    }

    def badge(level):
        c = sev_color.get(level, "#95a5a6")
        return f'<span style="background:{c};color:#fff;padding:2px 8px;border-radius:4px;font-size:12px;font-weight:bold">{level}</span>'

    # ── Endpoint cards ────────────────────────────────────────────────────────
    cards_html = ""
    for ep in data["validation_results"]:
        risk   = ep["risk"]
        color  = sev_color.get(risk["label"], "#95a5a6")
        tests_rows = ""
        for t in ep["tests"]:
            for f in t["findings"]:
                sev = f["severity"]
                fc  = sev_color.get(sev, "#95a5a6")
                tests_rows += f"""
                <tr>
                  <td style="padding:6px 10px">{t['test']}</td>
                  <td style="padding:6px 10px"><span style="color:{fc};font-weight:bold">{sev}</span></td>
                  <td style="padding:6px 10px;color:#555">{f['detail']}</td>
                </tr>"""

        cards_html += f"""
        <div style="border:2px solid {color};border-radius:8px;margin:16px 0;overflow:hidden">
          <div style="background:{color};color:#fff;padding:10px 16px;display:flex;justify-content:space-between;align-items:center">
            <code style="font-size:13px">{ep['url']}</code>
            <span style="background:rgba(0,0,0,0.2);padding:3px 10px;border-radius:4px;font-weight:bold">
              Risk: {risk['label']} ({risk['score']}/10)
            </span>
          </div>
          <table style="width:100%;border-collapse:collapse;font-size:13px">
            <thead>
              <tr style="background:#f8f9fa">
                <th style="padding:8px 10px;text-align:left;border-bottom:1px solid #dee2e6">Test</th>
                <th style="padding:8px 10px;text-align:left;border-bottom:1px solid #dee2e6">Severity</th>
                <th style="padding:8px 10px;text-align:left;border-bottom:1px solid #dee2e6">Finding</th>
              </tr>
            </thead>
            <tbody>{tests_rows}</tbody>
          </table>
        </div>"""

    # ── Shadow endpoints list ─────────────────────────────────────────────────
    shadow_list = "".join(
        f'<li><code style="background:#ffeeba;padding:2px 6px;border-radius:3px">{e}</code></li>'
        for e in data["shadow_endpoints"]
    ) or "<li><em>None detected</em></li>"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Shadow API Security Report</title>
  <style>
    * {{ box-sizing: border-box; margin: 0; padding: 0; }}
    body {{ font-family: 'Segoe UI', Arial, sans-serif; background: #f0f2f5; color: #2d3436; }}
    .header {{ background: linear-gradient(135deg, #2d3436 0%, #636e72 100%);
               color: #fff; padding: 32px 40px; }}
    .header h1 {{ font-size: 26px; margin-bottom: 6px; }}
    .header p  {{ opacity: 0.8; font-size: 14px; }}
    .container {{ max-width: 1100px; margin: 0 auto; padding: 24px 20px; }}
    .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
             gap: 16px; margin-bottom: 28px; }}
    .stat-card {{ background: #fff; border-radius: 10px; padding: 18px 20px;
                  box-shadow: 0 2px 8px rgba(0,0,0,.08); text-align: center; }}
    .stat-card .num {{ font-size: 32px; font-weight: 700; }}
    .stat-card .lbl {{ font-size: 12px; color: #636e72; margin-top: 4px; }}
    .section {{ background: #fff; border-radius: 10px; padding: 24px;
                margin-bottom: 24px; box-shadow: 0 2px 8px rgba(0,0,0,.08); }}
    .section h2 {{ font-size: 18px; margin-bottom: 16px; border-bottom: 2px solid #f0f2f5;
                   padding-bottom: 10px; }}
    .risk-bar {{ display: flex; height: 24px; border-radius: 6px; overflow: hidden;
                 margin-bottom: 16px; }}
    ul {{ padding-left: 20px; line-height: 2; }}
    code {{ font-family: 'Courier New', monospace; }}
    .footer {{ text-align: center; padding: 20px; color: #636e72; font-size: 13px; }}
  </style>
</head>
<body>
  <div class="header">
    <h1>🔍 Shadow API Security Report</h1>
    <p>Target: <strong>{meta.get('target', 'N/A')}</strong> &nbsp;|&nbsp;
       Scanned: <strong>{meta.get('scan_time', timestamp)}</strong> &nbsp;|&nbsp;
       Student: <strong>L. Kabilash (11034)</strong></p>
  </div>

  <div class="container">

    <!-- Summary Cards -->
    <div class="grid">
      <div class="stat-card">
        <div class="num" style="color:#3498db">{summary['total_endpoints_discovered']}</div>
        <div class="lbl">Endpoints Discovered</div>
      </div>
      <div class="stat-card">
        <div class="num" style="color:#e74c3c">{summary['shadow_apis']}</div>
        <div class="lbl">Shadow APIs</div>
      </div>
      <div class="stat-card">
        <div class="num" style="color:#2ecc71">{summary['documented_apis']}</div>
        <div class="lbl">Documented APIs</div>
      </div>
      <div class="stat-card">
        <div class="num" style="color:#e74c3c">{rd.get('CRITICAL', 0)}</div>
        <div class="lbl">Critical Risk</div>
      </div>
      <div class="stat-card">
        <div class="num" style="color:#e67e22">{rd.get('HIGH', 0)}</div>
        <div class="lbl">High Risk</div>
      </div>
      <div class="stat-card">
        <div class="num" style="color:#f1c40f">{rd.get('MEDIUM', 0)}</div>
        <div class="lbl">Medium Risk</div>
      </div>
      <div class="stat-card">
        <div class="num" style="color:#2ecc71">{rd.get('SAFE', 0)}</div>
        <div class="lbl">Safe</div>
      </div>
    </div>

    <!-- Risk Distribution Bar -->
    <div class="section">
      <h2>Risk Distribution</h2>
      <div class="risk-bar">
        {"".join(
            f'<div style="flex:{rd.get(l,0)};background:{sev_color[l]};'
            f'min-width:{2 if rd.get(l,0)>0 else 0}px" title="{l}: {rd.get(l,0)}"></div>'
            for l in ["CRITICAL","HIGH","MEDIUM","LOW","SAFE"]
        )}
      </div>
      <div style="display:flex;gap:16px;flex-wrap:wrap;font-size:13px">
        {"".join(f'<span>{badge(l)} {rd.get(l,0)}</span>' for l in ["CRITICAL","HIGH","MEDIUM","LOW","SAFE"])}
      </div>
    </div>

    <!-- Shadow Endpoints -->
    <div class="section">
      <h2>⚠️ Shadow API Endpoints (Undocumented)</h2>
      <ul>{shadow_list}</ul>
    </div>

    <!-- Detailed Results -->
    <div class="section">
      <h2>🧪 Endpoint Security Test Results</h2>
      {cards_html if cards_html else "<p><em>No endpoints were validated.</em></p>"}
    </div>

  </div>
  <div class="footer">
    Generated by Shadow API Scanner v1.0 &nbsp;|&nbsp;
    COM 4901 Final Year Project &nbsp;|&nbsp; L. Kabilash
  </div>
</body>
</html>"""


# ══════════════════════════════════════════════════════════════════════════════
# CLI Entry Point
# ══════════════════════════════════════════════════════════════════════════════

def build_session(token: str = "", proxy: str = "") -> requests.Session:
    session = requests.Session()
    retry = Retry(total=2, backoff_factor=0.5, status_forcelist=[500, 502, 503])
    session.mount("https://", HTTPAdapter(max_retries=retry))
    session.mount("http://",  HTTPAdapter(max_retries=retry))
    session.headers.update({
        "User-Agent": "ShadowAPIScanner/1.0 (Research Tool - COM4901)",
        "Accept": "application/json, text/html, */*",
    })
    if token:
        session.headers["Authorization"] = f"Bearer {token}"
    if proxy:
        session.proxies = {"http": proxy, "https": proxy}
        session.verify = False
    return session


def print_section(title: str):
    print(f"\n{bold('═' * 60)}")
    print(bold(f"  {title}"))
    print(bold('═' * 60))


def main():
    banner()
    parser = argparse.ArgumentParser(
        description="Shadow API Scanner – Detect and validate shadow APIs in SPAs",
        formatter_class=argparse.RawTextHelpFormatter
    )

    src = parser.add_mutually_exclusive_group()
    src.add_argument("--url",  metavar="URL",
                     help="Base URL of the SPA to scan (e.g. http://localhost:3000)")
    src.add_argument("--dir",  metavar="DIR",
                     help="Path to local directory containing SPA JS files")

    parser.add_argument("--spec",    metavar="FILE",
                        help="OpenAPI / Swagger spec file (.json or .yaml) to diff against")
    parser.add_argument("--token",   metavar="TOKEN",
                        help="Bearer token for authenticated requests")
    parser.add_argument("--proxy",   metavar="PROXY",
                        help="HTTP proxy URL (e.g. http://127.0.0.1:8080 for Burp Suite)")
    parser.add_argument("--output",  metavar="DIR",  default="./reports",
                        help="Output directory for reports (default: ./reports)")
    parser.add_argument("--delay",   metavar="SEC",  type=float, default=0.3,
                        help="Delay between requests in seconds (default: 0.3)")
    parser.add_argument("--no-test", action="store_true",
                        help="Only detect shadow APIs, skip security validation")
    parser.add_argument("--verbose", "-v", action="store_true",
                        help="Verbose output")
    parser.add_argument("--demo",    action="store_true",
                        help="Run a demo scan against OWASP Juice Shop (localhost:3000)")

    args = parser.parse_args()

    # Demo mode
    if args.demo:
        args.url = "http://localhost:3000"
        print(yellow("[Demo mode] Targeting OWASP Juice Shop at http://localhost:3000"))
        print(yellow("            Make sure it is running: docker run -p 3000:3000 bkimminich/juice-shop"))

    if not args.url and not args.dir and not args.demo:
        parser.print_help()
        print(red("\n[!] Please provide --url or --dir (or --demo)"))
        sys.exit(1)

    target = args.url or args.dir
    session = build_session(args.token or "", args.proxy or "")

    scan_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    print(f"\n{bold('Target:')} {target}")
    print(f"{bold('Time:')}   {scan_time}")
    if args.spec:
        print(f"{bold('Spec:')}   {args.spec}")
    if args.token:
        print(f"{bold('Auth:')}   Bearer token provided")

    # ── Phase 1: Static Analysis ──────────────────────────────────────────────
    print_section("PHASE 1 – Static JS Analysis")
    analyzer = StaticAnalyzer(verbose=args.verbose)

    if args.url:
        static_endpoints = analyzer.analyze_url(args.url, session)
    else:
        static_endpoints = analyzer.analyze_directory(args.dir)

    print(f"\n  {bold('Total unique endpoints extracted:')} {green(str(len(static_endpoints)))}")
    if args.verbose:
        for ep in sorted(static_endpoints):
            print(f"    • {ep}")

    if not static_endpoints:
        print(yellow("\n  [!] No endpoints found. The SPA may use bundled/minified JS."))
        print(yellow("      Try running through Burp Suite and use --url with --proxy."))

    # ── Phase 2: Shadow API Detection ─────────────────────────────────────────
    print_section("PHASE 2 – Shadow API Detection")
    base = args.url or ""
    detector = ShadowAPIDetector(base_url=base, spec_path=args.spec or "", verbose=args.verbose)
    classification = detector.classify(static_endpoints)

    shadow_eps = classification.get("shadow", [])
    if shadow_eps:
        print(f"\n  {red('Shadow API Endpoints Identified:')}")
        for ep in shadow_eps:
            print(f"    {red('⚠')}  {ep}")

    # ── Phase 3: Security Validation ──────────────────────────────────────────
    validation_results = []
    if not args.no_test:
        print_section("PHASE 3 – Automated Security Validation")
        validator = SecurityValidator(session, verbose=args.verbose, delay=args.delay)

        # Validate shadow endpoints (priority) + any reachable documented ones
        to_validate = shadow_eps if shadow_eps else static_endpoints
        if not to_validate:
            print(yellow("  [!] No endpoints to validate."))
        else:
            print(f"  Validating {len(to_validate)} endpoint(s)…")
            for ep in to_validate:
                full_url = ep if ep.startswith("http") else (base.rstrip("/") + "/" + ep.lstrip("/"))
                result = validator.validate_endpoint(full_url)
                validation_results.append(result)
    else:
        print(yellow("\n[Phase 3 skipped – --no-test flag set]"))

    # ── Phase 4: Risk Scoring & Report ────────────────────────────────────────
    print_section("PHASE 4 – Risk Scoring & Report Generation")

    scan_meta = {
        "target": target,
        "scan_time": scan_time,
        "spec_file": args.spec or "None",
        "auth_used": bool(args.token),
        "proxy_used": bool(args.proxy),
    }

    json_path, html_path = generate_report(
        scan_meta, static_endpoints, classification, validation_results, args.output
    )

    # ── Terminal Summary ───────────────────────────────────────────────────────
    print(f"\n  {bold('═══ SCAN SUMMARY ═══')}")
    print(f"  Endpoints discovered : {cyan(str(len(static_endpoints)))}")
    print(f"  Shadow APIs          : {red(str(len(shadow_eps)))}")
    print(f"  Documented APIs      : {green(str(len(classification.get('documented', []))))}")
    print(f"  Endpoints validated  : {cyan(str(len(validation_results)))}")

    if validation_results:
        risk_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "SAFE": 0}
        for vr in validation_results:
            risk_counts[compute_risk_score(vr)["label"]] += 1
        print(f"\n  {bold('Risk Distribution:')}")
        print(f"    {red('CRITICAL')} : {risk_counts['CRITICAL']}")
        print(f"    {red('HIGH')}     : {risk_counts['HIGH']}")
        print(f"    {yellow('MEDIUM')}   : {risk_counts['MEDIUM']}")
        print(f"    {cyan('LOW')}      : {risk_counts['LOW']}")
        print(f"    {green('SAFE')}     : {risk_counts['SAFE']}")

    print(f"\n  {bold('Reports saved:')}")
    print(f"    JSON : {json_path}")
    print(f"    HTML : {html_path}")
    print(f"\n{green('✔ Scan complete.')}\n")


if __name__ == "__main__":
    main()
