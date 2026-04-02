#!/usr/bin/env python3
"""
Authorized Website Vulnerability Scanner
-----------------------------------------
Scans client-authorized domains for common web vulnerabilities,
uses Claude AI to analyze findings, and emails a professional
report to the client with a consulting CTA.

IMPORTANT: Only scan domains you have written authorization to test.
"""

import argparse
import json
import smtplib
import socket
import ssl
import sys
from datetime import datetime
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from pathlib import Path
from urllib.parse import urljoin, urlparse

import anthropic
import requests
from requests.packages.urllib3.exceptions import InsecureRequestWarning

requests.packages.urllib3.disable_warnings(InsecureRequestWarning)

CONFIG_PATH = Path(__file__).parent / "config.json"

# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------

SECURITY_HEADERS = [
    ("Strict-Transport-Security", "HSTS", "high"),
    ("Content-Security-Policy", "CSP", "high"),
    ("X-Frame-Options", "Clickjacking protection", "medium"),
    ("X-Content-Type-Options", "MIME sniffing protection", "medium"),
    ("Referrer-Policy", "Referrer leakage protection", "low"),
    ("Permissions-Policy", "Permissions policy", "low"),
    ("Cross-Origin-Opener-Policy", "Cross-origin isolation", "low"),
]

SENSITIVE_PATHS = [
    "/.env",
    "/.env.backup",
    "/.git/config",
    "/.git/HEAD",
    "/wp-config.php",
    "/config.php",
    "/database.yml",
    "/config/database.yml",
    "/backup.zip",
    "/backup.sql",
    "/dump.sql",
    "/phpinfo.php",
    "/info.php",
    "/server-status",
    "/admin",
    "/administrator",
    "/.htpasswd",
    "/robots.txt",
    "/sitemap.xml",
    "/.DS_Store",
    "/web.config",
]


def check_security_headers(url: str, response: requests.Response) -> list[dict]:
    findings = []
    for header, label, severity in SECURITY_HEADERS:
        if header not in response.headers:
            findings.append({
                "type": "missing_header",
                "severity": severity,
                "title": f"Missing {label} header ({header})",
                "detail": (
                    f"The HTTP response does not include the {header} header. "
                    f"This header provides {label} for site visitors."
                ),
            })
    return findings


def check_ssl(hostname: str) -> list[dict]:
    findings = []
    try:
        ctx = ssl.create_default_context()
        conn = ctx.wrap_socket(socket.socket(), server_hostname=hostname)
        conn.settimeout(10)
        conn.connect((hostname, 443))
        cert = conn.getpeercert()
        conn.close()

        expire_str = cert.get("notAfter", "")
        if expire_str:
            expire_dt = datetime.strptime(expire_str, "%b %d %H:%M:%S %Y %Z")
            days_left = (expire_dt - datetime.utcnow()).days
            if days_left < 30:
                findings.append({
                    "type": "ssl_expiry",
                    "severity": "high" if days_left < 7 else "medium",
                    "title": f"SSL certificate expires in {days_left} day(s)",
                    "detail": (
                        f"The SSL certificate for {hostname} expires on {expire_str}. "
                        "Expired certificates cause browser warnings and break HTTPS."
                    ),
                })
    except ssl.SSLError as e:
        findings.append({
            "type": "ssl_error",
            "severity": "critical",
            "title": "SSL/TLS error",
            "detail": str(e),
        })
    except (socket.timeout, ConnectionRefusedError, OSError):
        findings.append({
            "type": "no_https",
            "severity": "high",
            "title": "HTTPS not available or unreachable on port 443",
            "detail": (
                f"Could not establish an HTTPS connection to {hostname}. "
                "All traffic may be sent over unencrypted HTTP."
            ),
        })
    return findings


def check_sensitive_files(base_url: str, session: requests.Session) -> list[dict]:
    findings = []
    for path in SENSITIVE_PATHS:
        try:
            r = session.get(urljoin(base_url, path), timeout=8, allow_redirects=False)
            if r.status_code == 200 and len(r.content) > 0:
                findings.append({
                    "type": "exposed_file",
                    "severity": "critical" if path in ("/.env", "/.git/config", "/wp-config.php", "/.htpasswd") else "medium",
                    "title": f"Exposed file: {path}",
                    "detail": (
                        f"The path {path} returned HTTP 200 with content "
                        f"({len(r.content)} bytes). This file may contain sensitive information."
                    ),
                })
        except requests.RequestException:
            pass
    return findings


def check_server_disclosure(response: requests.Response) -> list[dict]:
    findings = []
    server = response.headers.get("Server", "")
    x_powered = response.headers.get("X-Powered-By", "")
    if server and any(c.isdigit() for c in server):
        findings.append({
            "type": "server_disclosure",
            "severity": "low",
            "title": f"Server version disclosed: {server}",
            "detail": (
                f"The Server header reveals version information ({server}). "
                "Attackers can use this to target known vulnerabilities in that version."
            ),
        })
    if x_powered:
        findings.append({
            "type": "technology_disclosure",
            "severity": "low",
            "title": f"Technology stack disclosed: X-Powered-By: {x_powered}",
            "detail": (
                f"The X-Powered-By header exposes the backend technology ({x_powered}). "
                "Remove this header to reduce information leakage."
            ),
        })
    return findings


def check_insecure_cookies(response: requests.Response) -> list[dict]:
    findings = []
    for cookie in response.cookies:
        issues = []
        if not cookie.secure:
            issues.append("missing Secure flag")
        if not cookie.has_nonstandard_attr("HttpOnly"):
            issues.append("missing HttpOnly flag")
        if not cookie.has_nonstandard_attr("SameSite"):
            issues.append("missing SameSite attribute")
        if issues:
            findings.append({
                "type": "insecure_cookie",
                "severity": "medium",
                "title": f"Insecure cookie: {cookie.name}",
                "detail": f"Cookie '{cookie.name}' has: {', '.join(issues)}.",
            })
    return findings


def check_http_redirect(url: str, session: requests.Session) -> list[dict]:
    findings = []
    parsed = urlparse(url)
    if parsed.scheme == "https":
        http_url = url.replace("https://", "http://", 1)
        try:
            r = session.get(http_url, timeout=8, allow_redirects=False)
            if r.status_code not in (301, 302, 307, 308):
                findings.append({
                    "type": "no_http_redirect",
                    "severity": "medium",
                    "title": "HTTP does not redirect to HTTPS",
                    "detail": (
                        f"A request to {http_url} returned HTTP {r.status_code} instead of "
                        "a redirect to HTTPS. Users on plain HTTP are not automatically upgraded."
                    ),
                })
        except requests.RequestException:
            pass
    return findings


# ---------------------------------------------------------------------------
# Claude analysis
# ---------------------------------------------------------------------------

def analyze_with_claude(url: str, all_findings: list[dict], consultant: dict) -> str:
    client = anthropic.Anthropic()

    findings_text = json.dumps(all_findings, indent=2)
    prompt = f"""You are a senior web security consultant. A client's website has been scanned
with their explicit authorization. Below are the raw vulnerability findings for {url}.

Findings (JSON):
{findings_text}

Write a professional, clear security assessment report in HTML (body content only, no <html>/<head> tags).

Structure:
1. Executive Summary (2-3 sentences, business-focused)
2. Risk Overview (a styled summary table: Severity | Count — Critical, High, Medium, Low)
3. Detailed Findings (one subsection per finding: heading with severity badge, technical detail, and a specific remediation step)
4. Next Steps (recommend they contact {consultant['name']} at {consultant['email']} for a full security audit and remediation plan)

Style guidelines:
- Use inline CSS for a clean, professional look (muted palette, readable fonts)
- Severity badges: critical=red, high=orange, medium=yellow, low=blue
- Be factual, not alarmist
- Each remediation must be specific and actionable
- Keep the tone helpful and consultative, not scare-mongering
"""

    with client.messages.stream(
        model="claude-opus-4-6",
        max_tokens=8000,
        thinking={"type": "adaptive"},
        messages=[{"role": "user", "content": prompt}],
    ) as stream:
        return stream.get_final_message().content[-1].text


# ---------------------------------------------------------------------------
# Email
# ---------------------------------------------------------------------------

def send_email(config: dict, to_email: str, to_name: str, target_url: str, html_body: str) -> None:
    smtp_cfg = config["smtp"]
    consultant = config["consultant"]

    subject = f"Security Vulnerability Report — {urlparse(target_url).netloc}"

    wrapper = f"""
<html>
<body style="font-family: Arial, sans-serif; max-width: 800px; margin: 0 auto; padding: 20px; color: #333;">
  <div style="background: #2c3e50; color: white; padding: 20px 30px; border-radius: 4px 4px 0 0;">
    <h1 style="margin:0; font-size:22px;">Website Security Report</h1>
    <p style="margin:6px 0 0; opacity:0.8; font-size:14px;">
      Prepared by {consultant['name']} &bull; {datetime.utcnow().strftime('%B %d, %Y')}
    </p>
  </div>
  <div style="border: 1px solid #ddd; border-top: none; padding: 30px; border-radius: 0 0 4px 4px;">
    <p>Dear {to_name},</p>
    <p>
      Following your authorization, I completed a security scan of
      <strong>{target_url}</strong>. Please find the findings and recommendations below.
    </p>
    <hr style="border:none; border-top:1px solid #eee; margin: 20px 0;">
    {html_body}
    <hr style="border:none; border-top:1px solid #eee; margin: 30px 0 20px;">
    <p style="font-size:13px; color:#555;">
      <strong>Questions?</strong> Reply to this email or reach out directly:<br>
      {consultant['name']} &bull;
      <a href="mailto:{consultant['email']}">{consultant['email']}</a>
      {(' &bull; ' + consultant['phone']) if consultant.get('phone') else ''}
    </p>
    <p style="font-size:12px; color:#999;">
      This report was generated from an authorized security assessment.
      All findings should be remediated in a test environment before production.
    </p>
  </div>
</body>
</html>
"""

    msg = MIMEMultipart("alternative")
    msg["Subject"] = subject
    msg["From"] = f"{consultant['name']} <{smtp_cfg['from_email']}>"
    msg["To"] = f"{to_name} <{to_email}>"
    msg.attach(MIMEText(wrapper, "html"))

    with smtplib.SMTP_SSL(smtp_cfg["host"], smtp_cfg["port"]) as server:
        server.login(smtp_cfg["username"], smtp_cfg["password"])
        server.sendmail(smtp_cfg["from_email"], [to_email], msg.as_string())


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def run_scan(url: str) -> tuple[list[dict], requests.Response | None]:
    parsed = urlparse(url)
    hostname = parsed.netloc or parsed.path

    print(f"\n[*] Scanning: {url}")
    findings: list[dict] = []

    session = requests.Session()
    session.headers["User-Agent"] = "SecurityAudit/1.0 (Authorized Scan)"

    # Primary request
    response = None
    try:
        response = session.get(url, timeout=15, verify=False)
        print(f"    HTTP {response.status_code} — {len(response.content)} bytes")
    except requests.RequestException as e:
        print(f"    [!] Could not reach {url}: {e}")
        return findings, None

    print("[*] Checking security headers ...")
    findings += check_security_headers(url, response)

    print("[*] Checking SSL certificate ...")
    findings += check_ssl(hostname)

    print("[*] Checking sensitive file exposure ...")
    findings += check_sensitive_files(url, session)

    print("[*] Checking server disclosure ...")
    findings += check_server_disclosure(response)

    print("[*] Checking cookie security ...")
    findings += check_insecure_cookies(response)

    print("[*] Checking HTTP→HTTPS redirect ...")
    findings += check_http_redirect(url, session)

    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1

    print(f"\n[+] Scan complete — {len(findings)} finding(s): "
          f"critical={counts['critical']} high={counts['high']} "
          f"medium={counts['medium']} low={counts['low']}")

    return findings, response


def load_config() -> dict:
    if not CONFIG_PATH.exists():
        print(f"[!] Config file not found at {CONFIG_PATH}")
        print("    Copy config.example.json to config.json and fill in your details.")
        sys.exit(1)
    with open(CONFIG_PATH) as f:
        return json.load(f)


def main():
    parser = argparse.ArgumentParser(
        description="Authorized website vulnerability scanner with AI analysis + email report"
    )
    parser.add_argument("url", help="Target URL (e.g. https://client-site.com)")
    parser.add_argument("--client-email", required=True, help="Client's email address")
    parser.add_argument("--client-name", required=True, help="Client's name (for the email greeting)")
    parser.add_argument("--no-email", action="store_true", help="Skip sending email; print report to stdout")
    args = parser.parse_args()

    # Normalize URL
    url = args.url if args.url.startswith("http") else f"https://{args.url}"

    config = load_config()

    # Authorization gate — must be explicit
    print("\n" + "=" * 60)
    print("AUTHORIZATION CHECK")
    print("=" * 60)
    print(f"Target : {url}")
    print(f"Client : {args.client_name} <{args.client_email}>")
    print()
    print("By proceeding you confirm that you have WRITTEN AUTHORIZATION")
    print("from the domain owner to perform this security assessment.")
    print()
    confirm = input("Type 'AUTHORIZED' to continue: ").strip()
    if confirm != "AUTHORIZED":
        print("Aborted. Authorization not confirmed.")
        sys.exit(0)

    findings, _ = run_scan(url)

    if not findings:
        print("[+] No issues detected. The site passed all automated checks.")
        sys.exit(0)

    print("\n[*] Sending findings to Claude for analysis ...")
    html_report = analyze_with_claude(url, findings, config["consultant"])

    if args.no_email:
        print("\n" + "=" * 60)
        print(html_report)
    else:
        print(f"[*] Sending report to {args.client_email} ...")
        send_email(config, args.client_email, args.client_name, url, html_report)
        print(f"[+] Report sent to {args.client_email}")


if __name__ == "__main__":
    main()
