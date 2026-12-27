# Copyright © 2026 Devin B. Royal. All Rights Reserved.
import json
import os
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import gate  # noqa: E402

SITE = Path(__file__).resolve().parent / "fixtures" / "site"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        routes = {
            "/": ("index.html", "text/html"),
            "/robots.txt": ("robots.txt", "text/plain"),
            "/sitemap.xml": ("sitemap.xml", "application/xml"),
            "/llms.txt": ("llms.txt", "text/plain"),
        }
        if self.path == "/old":
            self.send_response(301)
            self.send_header("Location", "/")
            self.end_headers()
            return
        if self.path == "/bare":
            body = b"<html><body>bare</body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path in routes:
            name, content_type = routes[self.path]
            body = (SITE / name).read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Strict-Transport-Security", "max-age=31536000")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy", "default-src 'self'")
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.end_headers()


class GateTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.port = cls.server.server_address[1]
        cls.base = f"http://127.0.0.1:{cls.port}"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def run_gate(self, tmp, *extra):
        argv = [
            "--urls", self.base + "/",
            "--allow-private",
            "--fail-on-error",
            "--report-output", str(Path(tmp) / "report.json"),
            *extra,
        ]
        return gate.main(argv)

    def report(self, tmp):
        return json.loads((Path(tmp) / "report.json").read_text(encoding="utf-8"))

    # --- unit: validation / SSRF ---
    def test_validate_url_rejects_scheme_and_credentials(self):
        for bad in ("ftp://example.com/", "file:///etc/passwd",
                    "https://user:pass@example.com/", "https://"):
            with self.assertRaises(gate.BlockedURL):
                gate.validate_url(bad)

    def test_ssrf_blocks_loopback_without_allow_private(self):
        result = gate.check_url(self.base + "/", timeout=5, allow_private=False)
        self.assertEqual(result["score"], 0)
        self.assertIn("SSRF guard", result["error"])

    def test_ssrf_blocks_private_literal(self):
        with self.assertRaises(gate.BlockedURL):
            gate.check_host_allowed("10.0.0.5", allow_private=False)
        gate.check_host_allowed("10.0.0.5", allow_private=True)  # no raise

    # --- unit: parsing / sanity / scoring ---
    def test_parse_page(self):
        parsed = gate.parse_page((SITE / "index.html").read_bytes())
        self.assertIn("Fixture Site", parsed["title"])
        self.assertTrue(parsed["meta_description"])
        self.assertEqual(parsed["canonical"], "https://example.com/")
        self.assertEqual(parsed["og_title"], "Fixture Site")

    def test_sitemap_sanity(self):
        self.assertTrue(gate.sitemap_sane((SITE / "sitemap.xml").read_bytes()))
        self.assertFalse(gate.sitemap_sane(b"<html>not a sitemap</html>"))
        self.assertFalse(gate.sitemap_sane(b"not xml at all"))

    def test_llms_sanity_rejects_homepage_html(self):
        self.assertTrue(gate.llms_sane((SITE / "llms.txt").read_bytes(), "text/plain"))
        self.assertFalse(
            gate.llms_sane(b"<!DOCTYPE html><html><body>home</body></html>", "text/html")
        )
        self.assertFalse(gate.llms_sane(b"", "text/plain"))

    def test_security_header_points(self):
        points, detail = gate.security_header_points({
            "strict-transport-security": "max-age=1",
            "x-content-type-options": "nosniff",
        })
        self.assertEqual(points, 3)
        self.assertFalse(detail["content-security-policy"])

    def test_score_weights_sum_100(self):
        self.assertEqual(sum(gate.WEIGHTS.values()), 100)
        full = {name: True for name in gate.WEIGHTS}
        full["opengraph"] = 10
        full["security_headers"] = 5
        self.assertEqual(gate.score_checks(full), 100)
        self.assertEqual(gate.score_checks({}), 0)

    # --- integration: local server ---
    def test_full_run_passes_fixture_site(self):
        with tempfile.TemporaryDirectory() as tmp:
            # http fixture: loses HTTPS 10 only -> 90
            self.assertEqual(self.run_gate(tmp, "--min-score", "85"), 0)
            report = self.report(tmp)
            self.assertEqual(report["result"], "pass")
            self.assertEqual(report["score"], 90)
            entry = report["urls"][0]
            self.assertTrue(entry["checks"]["robots_txt"])
            self.assertTrue(entry["checks"]["sitemap_xml"])
            self.assertTrue(entry["checks"]["llms_txt"])
            self.assertEqual(entry["checks"]["security_headers"], 5)

    def test_min_score_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(self.run_gate(tmp, "--min-score", "95"), 1)
            self.assertEqual(self.report(tmp)["result"], "fail")

    def test_redirect_chain_recorded(self):
        result = gate.check_url(self.base + "/old", timeout=5, allow_private=True)
        self.assertEqual(result["status"], 200)
        self.assertEqual(len(result["redirects"]), 1)
        self.assertTrue(result["checks"]["redirects_sane"])

    def test_bare_page_scores_low_with_findings(self):
        result = gate.check_url(self.base + "/bare", timeout=5, allow_private=True)
        self.assertLess(result["score"], 70)
        self.assertTrue(any("meta description" in f for f in result["findings"]))

    def test_404_fails_with_fail_on_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            code = gate.main([
                "--urls", self.base + "/missing",
                "--allow-private", "--fail-on-error", "--min-score", "0",
                "--report-output", str(Path(tmp) / "report.json"),
            ])
            self.assertEqual(code, 1)

    def test_github_outputs_written(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "out.txt"
            summary = Path(tmp) / "summary.md"
            os.environ["GITHUB_OUTPUT"] = str(output)
            os.environ["GITHUB_STEP_SUMMARY"] = str(summary)
            try:
                self.assertEqual(self.run_gate(tmp, "--min-score", "85"), 0)
            finally:
                del os.environ["GITHUB_OUTPUT"], os.environ["GITHUB_STEP_SUMMARY"]
            self.assertIn("result=pass", output.read_text(encoding="utf-8"))
            self.assertIn("score=90", output.read_text(encoding="utf-8"))
            self.assertIn("Site Evidence Gate", summary.read_text(encoding="utf-8"))

    def test_action_yml_structure(self):
        action = (Path(__file__).resolve().parents[1] / "action.yml").read_text(
            encoding="utf-8"
        )
        for needle in ("name: JAVA1KIND Site Evidence Gate", "using: composite",
                       "icon: globe", "src/gate.py", "allow-private"):
            self.assertIn(needle, action)


if __name__ == "__main__":
    unittest.main()

# Copyright © 2026 Devin B. Royal. All Rights Reserved.
