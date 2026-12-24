import contextlib
import io
import json
import os
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

import auditor
from auditor import Response

SAFE_HEADERS = [
    ("strict-transport-security", "max-age=31536000"),
    ("content-security-policy", "default-src 'self'; frame-ancestors 'none'"),
    ("x-content-type-options", "nosniff"),
    ("referrer-policy", "no-referrer"),
]


def titles(findings):
    return " | ".join(finding.title for finding in findings)


class HeaderTests(unittest.TestCase):
    def test_safe_headers_have_no_findings(self):
        response = Response("https://example.com", 200, SAFE_HEADERS)
        self.assertEqual(auditor.check_headers(response), [])

    def test_missing_headers_are_reported(self):
        found = titles(auditor.check_headers(Response("https://example.com", 200, [])))
        for name in ("Strict-Transport", "Content-Security", "framed", "nosniff", "Referrer"):
            self.assertIn(name, found)

    def test_hsts_is_not_expected_on_http(self):
        found = titles(auditor.check_headers(Response("http://example.com", 200, [])))
        self.assertNotIn("Strict-Transport", found)

    def test_inline_styles_do_not_count_as_inline_scripts(self):
        policy = "script-src 'self'; style-src 'unsafe-inline'"
        self.assertNotIn("'unsafe-inline'", auditor.script_sources(policy))
        self.assertIn("'unsafe-inline'", auditor.script_sources("default-src 'unsafe-inline'"))

    def test_only_version_numbers_are_reported(self):
        plain = Response("https://example.com", 200, SAFE_HEADERS + [("server", "nginx")])
        numbered = Response("https://example.com", 200, SAFE_HEADERS + [("server", "nginx/1.18.0")])
        self.assertEqual(auditor.check_headers(plain), [])
        self.assertIn("1.18.0", titles(auditor.check_headers(numbered)))


class CookieTests(unittest.TestCase):
    def test_flags(self):
        response = Response("https://example.com", 200, [
            ("set-cookie", "good=1; Path=/; Secure; HttpOnly; SameSite=Lax"),
            ("set-cookie", "bad=2; HttpOnly"),
        ])
        findings = auditor.check_cookies(response)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].title, "Cookie 'bad' is missing Secure, SameSite")


class UrlTests(unittest.TestCase):
    def test_normalise(self):
        self.assertEqual(auditor.normalise_url("example.com"), "https://example.com")
        with self.assertRaises(ValueError):
            auditor.normalise_url("ftp://example.com")


class ReportTests(unittest.TestCase):
    def test_html_report_escapes_text_from_the_site(self):
        finding = auditor.Finding("low", "Cookie '<script>alert(1)</script>'", "")
        page = auditor.as_html([{"url": "https://example.com/?<b>", "score": 95, "findings": [finding]}])
        self.assertNotIn("<script>", page)
        self.assertNotIn("?<b>", page)
        self.assertIn("&lt;script&gt;", page)


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/loop":
            self.send_response(302)
            self.send_header("Location", "/loop")
        elif self.path == "/old":
            self.send_response(301)
            self.send_header("Location", "/new")
        else:
            self.send_response(200)
            self.send_header("Set-Cookie", "session=1")
        self.end_headers()

    def log_message(self, *args):
        pass


class LocalServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = HTTPServer(("127.0.0.1", 0), Handler)
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_full_audit_follows_redirects(self):
        final_url, findings = auditor.audit(self.base + "/old")
        self.assertEqual(final_url, self.base + "/new")
        self.assertIn("Site does not use HTTPS", titles(findings))
        self.assertIn("Cookie 'session'", titles(findings))
        self.assertLess(auditor.score(findings), 100)

    def test_security_txt(self):
        self.assertIn("security.txt", titles(auditor.check_security_txt(self.base)))

    def test_several_sites_and_html_report(self):
        output = io.StringIO()
        with tempfile.TemporaryDirectory() as folder:
            report = os.path.join(folder, "report.html")
            with contextlib.redirect_stdout(output), contextlib.redirect_stderr(io.StringIO()):
                code = auditor.main([self.base, self.base + "/old", "--json", "--html", report])
            with open(report, encoding="utf-8") as saved:
                self.assertIn(self.base + "/new", saved.read())
        self.assertEqual(code, 1)
        self.assertEqual(len(json.loads(output.getvalue())), 2)

    def test_site_that_cannot_be_reached(self):
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(auditor.main(["http://127.0.0.1:1"]), 2)

    def test_redirect_loop_stops(self):
        with self.assertRaises(ValueError):
            auditor.follow(self.base + "/loop")


if __name__ == "__main__":
    unittest.main()
