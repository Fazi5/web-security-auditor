"""Web Security Auditor: a passive check of a website's basic security settings.

It makes ordinary page requests, the same as a browser does, and reads the
answers. It does not attack, guess passwords or scan ports.
"""

import argparse
import html
import http.client
import json
import socket
import ssl
import sys
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from urllib.parse import urljoin, urlsplit

TIMEOUT = 10
MAX_REDIRECTS = 5
USER_AGENT = "web-security-auditor/1.0"
POINTS = {"high": 25, "medium": 10, "low": 5, "info": 0}


@dataclass
class Finding:
    severity: str  # high, medium, low or info
    title: str
    advice: str


@dataclass
class Response:
    url: str
    status: int
    headers: list  # (lower-case name, value) pairs; cookies can repeat

    def get(self, name):
        values = [value for key, value in self.headers if key == name]
        return ", ".join(values) if values else None

    def all(self, name):
        return [value for key, value in self.headers if key == name]


def normalise_url(text):
    """Accept 'example.com' as well as a full URL."""
    url = text if "://" in text else "https://" + text
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError(f"Not a web address: {text}")
    return url


def fetch(url):
    """Request one page without following redirects."""
    parts = urlsplit(url)
    if parts.scheme == "https":
        connection = http.client.HTTPSConnection(
            parts.hostname, parts.port, timeout=TIMEOUT,
            context=ssl.create_default_context(),
        )
    else:
        connection = http.client.HTTPConnection(
            parts.hostname, parts.port, timeout=TIMEOUT
        )
    path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    try:
        connection.request("GET", path, headers={"User-Agent": USER_AGENT})
        reply = connection.getresponse()
        headers = [(name.lower(), value) for name, value in reply.getheaders()]
        return Response(url, reply.status, headers)
    finally:
        connection.close()


def follow(url):
    """Request a page and follow redirects. Returns every response in order."""
    chain = [fetch(url)]
    while chain[-1].status in (301, 302, 303, 307, 308):
        target = chain[-1].get("location")
        if not target:
            break
        if len(chain) > MAX_REDIRECTS:
            raise ValueError("Too many redirects")
        chain.append(fetch(normalise_url(urljoin(chain[-1].url, target))))
    return chain


def check_headers(response):
    findings = []
    secure = response.url.startswith("https://")
    csp = (response.get("content-security-policy") or "").lower()

    if secure and not response.get("strict-transport-security"):
        findings.append(Finding(
            "medium", "No Strict-Transport-Security header",
            "Tell browsers to always use HTTPS: max-age=31536000; includeSubDomains"))
    if not csp:
        findings.append(Finding(
            "medium", "No Content-Security-Policy header",
            "List the sources scripts may load from, to limit cross-site scripting."))
    elif "'unsafe-inline'" in script_sources(csp):
        findings.append(Finding(
            "low", "Content-Security-Policy allows inline scripts",
            "Replace 'unsafe-inline' with nonces or hashes."))
    if not response.get("x-frame-options") and "frame-ancestors" not in csp:
        findings.append(Finding(
            "medium", "Page can be framed by other sites",
            "Set frame-ancestors in the CSP, or X-Frame-Options: DENY."))
    if (response.get("x-content-type-options") or "").lower() != "nosniff":
        findings.append(Finding(
            "low", "No X-Content-Type-Options: nosniff header",
            "Add it so browsers do not guess file types."))
    if not response.get("referrer-policy"):
        findings.append(Finding(
            "low", "No Referrer-Policy header",
            "Use strict-origin-when-cross-origin or stricter."))
    for name in ("server", "x-powered-by"):
        value = response.get(name)
        if value and any(character.isdigit() for character in value):
            findings.append(Finding(
                "low", f"Software version shown in {name}: {value}",
                "Hide version numbers; they help attackers find known bugs."))
    return findings


def script_sources(csp):
    """Return the CSP rule that applies to scripts."""
    rules = {}
    for rule in csp.split(";"):
        name, _, value = rule.strip().partition(" ")
        rules.setdefault(name, value)
    return rules.get("script-src", rules.get("default-src", ""))


def check_cookies(response):
    findings = []
    for cookie in response.all("set-cookie"):
        first, *attributes = cookie.split(";")
        name = first.split("=", 1)[0].strip()
        flags = {item.split("=", 1)[0].strip().lower() for item in attributes}
        missing = [label for label in ("Secure", "HttpOnly", "SameSite")
                   if label.lower() not in flags]
        if missing:
            findings.append(Finding(
                "medium" if "Secure" in missing else "low",
                f"Cookie '{name}' is missing {', '.join(missing)}",
                "Set these flags, above all on login cookies."))
    return findings


def check_https(url):
    """Check that HTTPS works and that plain HTTP leads to it."""
    parts = urlsplit(url)
    if parts.scheme == "http":
        final = follow(url)[-1]
        if not final.url.startswith("https://"):
            return [Finding("high", "Site does not use HTTPS",
                            "Install a certificate and redirect HTTP to HTTPS.")]
        return []
    if parts.port not in (None, 443):
        return []
    try:
        final = follow(f"http://{parts.hostname}/")[-1]
    except (OSError, ValueError, http.client.HTTPException):
        return []  # Plain HTTP is closed, which is fine.
    if not final.url.startswith("https://"):
        return [Finding("high", "HTTP does not redirect to HTTPS",
                        "Redirect every HTTP request to the HTTPS address.")]
    return []


def check_certificate(url):
    parts = urlsplit(url)
    if parts.scheme != "https":
        return []
    context = ssl.create_default_context()
    address = (parts.hostname, parts.port or 443)
    with socket.create_connection(address, timeout=TIMEOUT) as raw:
        with context.wrap_socket(raw, server_hostname=parts.hostname) as tls:
            expires = ssl.cert_time_to_seconds(tls.getpeercert()["notAfter"])
            version = tls.version()
    days = int((expires - datetime.now(timezone.utc).timestamp()) // 86400)
    findings = [Finding("info", f"{version}, certificate valid for {days} more days", "")]
    if days < 14:
        findings.append(Finding("medium", "Certificate expires soon",
                                "Renew it, and set up automatic renewal."))
    return findings


def check_security_txt(url):
    """Look for the file that tells people where to report security problems."""
    parts = urlsplit(url)
    try:
        page = follow(f"{parts.scheme}://{parts.netloc}/.well-known/security.txt")[-1]
    except (OSError, ValueError, http.client.HTTPException):
        return []
    if page.status == 200 and (page.get("content-type") or "").startswith("text/plain"):
        return []
    return [Finding("info", "No security.txt file",
                    "Add /.well-known/security.txt with a contact for security reports.")]


def audit(url):
    """Run every check. Returns the final URL and the findings."""
    try:
        response = follow(url)[-1]
    except ssl.SSLCertVerificationError as error:
        return url, [Finding("high", f"Certificate not trusted: {error.verify_message}",
                             "Install a valid certificate for this domain.")]
    findings = check_https(url) + check_certificate(response.url)
    findings += check_headers(response) + check_cookies(response)
    findings += check_security_txt(response.url)
    if response.status >= 400:
        findings.append(Finding(
            "info", f"The site answered with status {response.status}",
            "It may block automated requests, so results can be incomplete."))
    return response.url, findings


def score(findings):
    return max(0, 100 - sum(POINTS[finding.severity] for finding in findings))


def as_text(results):
    lines = []
    for result in results:
        lines += [result["url"], f"Score: {result['score']}/100", ""]
        for item in result["findings"]:
            lines.append(f"[{item.severity.upper():6}] {item.title}")
            if item.advice:
                lines.append(f"         {item.advice}")
        lines.append("")
    return "\n".join(lines)


def as_html(results):
    """Build a one-file report. Text from the site is escaped before it is shown."""
    sections = []
    for result in results:
        rows = "".join(
            f'<tr><td class="{item.severity}">{item.severity}</td>'
            f"<td>{html.escape(item.title)}<br><small>{html.escape(item.advice)}</small></td></tr>"
            for item in result["findings"])
        sections.append(f"<h2>{html.escape(result['url'])}</h2>"
                        f"<p>Score: <b>{result['score']}/100</b></p><table>{rows}</table>")
    created = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Website security report</title>
<style>
body {{ font: 16px/1.5 system-ui, sans-serif; max-width: 800px; margin: 2rem auto; padding: 0 1rem; color: #1c2430; }}
h2 {{ overflow-wrap: anywhere; }}
table {{ border-collapse: collapse; width: 100%; }}
td {{ border-top: 1px solid #d9dee5; padding: .6rem; vertical-align: top; overflow-wrap: anywhere; }}
td:first-child {{ width: 5rem; font-weight: 600; }}
small {{ color: #55606e; }}
.high {{ color: #b3261e; }} .medium {{ color: #8a5300; }} .low {{ color: #1f5fa8; }} .info {{ color: #55606e; }}
</style>
</head>
<body>
<h1>Website security report</h1>
<p>Created {created}. Passive check of one page per site.</p>
{"".join(sections)}
</body>
</html>
"""


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Passive check of a website's basic security settings.")
    parser.add_argument("urls", nargs="+", metavar="url",
                        help="for example example.com or https://example.com")
    parser.add_argument("--json", action="store_true", help="print the result as JSON")
    parser.add_argument("--html", metavar="FILE", help="also save an HTML report")
    options = parser.parse_args(argv)

    results = []
    for text in options.urls:
        try:
            final_url, findings = audit(normalise_url(text))
        except (OSError, ValueError, http.client.HTTPException) as error:
            print(f"Could not check {text}: {error}", file=sys.stderr)
            continue
        findings.sort(key=lambda finding: list(POINTS).index(finding.severity))
        results.append({"url": final_url, "score": score(findings), "findings": findings})

    if options.json:
        print(json.dumps([{**result, "findings": [asdict(item) for item in result["findings"]]}
                          for result in results], indent=2))
    elif results:
        print(as_text(results))
    if options.html and results:
        with open(options.html, "w", encoding="utf-8") as report:
            report.write(as_html(results))
        print(f"Report saved to {options.html}", file=sys.stderr)

    if len(results) < len(options.urls):
        return 2
    return int(any(item.severity == "high"
                   for result in results for item in result["findings"]))


if __name__ == "__main__":
    sys.exit(main())
