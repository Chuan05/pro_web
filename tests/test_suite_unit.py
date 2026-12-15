"""Unit and local integration tests for WAF rules, log parser, dashboard API, and benchmark runner."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
import sys
import tempfile
import threading
import unittest
import urllib.parse
import urllib.request

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from dashboard.log_parser import get_demo_events, load_events_from_log_dir, normalize_entry
from dashboard.server import create_server
from tests.dvwa_client import DVWAClient, extract_user_token
from tests.payloads import TEST_CASES
from tests.run_waf_benchmark import run_benchmark


class LogParserTests(unittest.TestCase):
    def test_modsecurity_sqli_normalization(self) -> None:
        raw = {
            "transaction": {
                "client_ip": "172.18.0.1",
                "time_stamp": "2026-12-15 09:00:00",
                "unique_id": "tx-modsec-1",
                "request": {"method": "GET", "uri": "/vulnerabilities/sqli/?id=1%27+OR+1%3D1"},
                "response": {"http_code": 403},
                "producer": {"modsecurity": "ModSecurity v3.0.12 (Linux)"},
                "messages": [
                    {
                        "message": "SQL Injection Attack Detected via libinjection",
                        "details": {
                            "ruleId": "942100",
                            "severity": "2",
                            "data": "Matched Data: s&1 found within ARGS:id",
                            "tags": ["attack-sqli", "OWASP_CRS"],
                        },
                    },
                    {
                        "message": "Inbound Anomaly Score Exceeded (Total Score: 5)",
                        "details": {"ruleId": "949110", "severity": "2", "data": ""},
                    },
                ],
            }
        }
        ev = normalize_entry(raw)
        self.assertIsNotNone(ev)
        assert ev is not None
        self.assertEqual(ev["engine"], "ModSecurity")
        self.assertEqual(ev["category"], "SQLi")
        self.assertEqual(ev["action"], "BLOCKED")
        self.assertEqual(ev["anomaly_score"], 5)
        self.assertEqual(ev["primary_rule_id"], "942100")

    def test_coraza_detection_only_xss_normalization(self) -> None:
        raw = {
            "transaction": {
                "client_ip": "127.0.0.1",
                "timestamp": "2026/12/15 09:01:00",
                "id": "tx-coraza-1",
                "request": {"method": "GET", "uri": "/vulnerabilities/xss_r/?name=<script>alert(1)</script>"},
                "response": {"status": 200},
                "producer": {"rule_engine": "DetectionOnly", "rulesets": ["OWASP_CRS/4.0.0"]},
            },
            "messages": [
                {
                    "message": "XSS Attack Detected",
                    "data": {
                        "id": 941100,
                        "severity": "critical",
                        "data": "<script>alert(1)</script>",
                        "tag": ["attack-xss", "OWASP_CRS"],
                    },
                }
            ],
        }
        ev = normalize_entry(raw)
        self.assertIsNotNone(ev)
        assert ev is not None
        self.assertEqual(ev["engine"], "Coraza")
        self.assertEqual(ev["category"], "XSS")
        self.assertEqual(ev["action"], "DETECTED")
        self.assertEqual(ev["primary_rule_id"], "941100")

    def test_load_mixed_multiline_and_ndjson_logs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_dir = Path(tmp)
            (log_dir / "modsec").mkdir()
            (log_dir / "coraza").mkdir()

            modsec_entry = {
                "transaction": {
                    "unique_id": "m1",
                    "request": {"method": "GET", "uri": "/vulnerabilities/fi/?page=../../etc/passwd"},
                    "response": {"http_code": 403},
                    "producer": {"modsecurity": "ModSecurity v3"},
                    "messages": [{"message": "LFI", "details": {"ruleId": "930100", "tags": ["attack-lfi"]}}],
                }
            }
            coraza_entry = {
                "transaction": {
                    "id": "c1",
                    "request": {"method": "POST", "uri": "/vulnerabilities/exec/", "body": "ip=127.0.0.1;id"},
                    "response": {"status": 403},
                    "producer": {"rule_engine": "On"},
                },
                "messages": [{"message": "CMDi", "data": {"id": 100401, "tag": ["attack-rce"]}}],
            }
            # Multi-line JSON for modsec, NDJSON for coraza
            (log_dir / "modsec" / "audit.log").write_text(json.dumps(modsec_entry, indent=2), encoding="utf-8")
            (log_dir / "coraza" / "audit.log").write_text(json.dumps(coraza_entry) + "\n", encoding="utf-8")

            events = load_events_from_log_dir(log_dir)
            self.assertEqual(len(events), 2)
            categories = {e["category"] for e in events}
            self.assertEqual(categories, {"LFI", "Command Injection"})

    def test_demo_events_cover_all_four_categories(self) -> None:
        demo = get_demo_events()
        self.assertEqual({e["category"] for e in demo}, {"SQLi", "XSS", "LFI", "Command Injection"})


class DashboardHTTPTests(unittest.TestCase):
    def test_dashboard_endpoints(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            log_dir = root / "logs"
            reports_dir = root / "reports"
            (log_dir / "modsec").mkdir(parents=True)
            (log_dir / "coraza").mkdir(parents=True)
            reports_dir.mkdir(parents=True)

            server = create_server("127.0.0.1", 0, log_dir, reports_dir)
            port = server.server_address[1]
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                base = f"http://127.0.0.1:{port}"
                with urllib.request.urlopen(f"{base}/api/health", timeout=5) as r:
                    health = json.loads(r.read().decode("utf-8"))
                    self.assertEqual(health["status"], "ok")

                with urllib.request.urlopen(f"{base}/api/events?demo=1", timeout=5) as r:
                    data = json.loads(r.read().decode("utf-8"))
                    self.assertTrue(data["is_demo_data"])
                    self.assertEqual(data["stats"]["total"], 4)
                    self.assertEqual(data["stats"]["blocked"], 4)

                with urllib.request.urlopen(f"{base}/api/events?demo=1&engine=Coraza&category=XSS", timeout=5) as r:
                    filtered = json.loads(r.read().decode("utf-8"))
                    self.assertEqual(len(filtered["events"]), 1)
                    self.assertEqual(filtered["events"][0]["engine"], "Coraza")

                with urllib.request.urlopen(f"{base}/", timeout=5) as r:
                    html = r.read().decode("utf-8")
                    self.assertIn("WAF Monitoring", html)
            finally:
                server.shutdown()
                server.server_close()


def _make_mock_dvwa_handler(waf_enabled: bool):
    """Build HTTP handler simulating DVWA + optional WAF blocking behavior."""

    class MockHandler(BaseHTTPRequestHandler):
        def _send(self, code: int, body: str, headers: dict[str, str] | None = None) -> None:
            raw = body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            if headers:
                for k, v in headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)

        def _is_malicious(self, path: str, query_params: dict[str, list[str]], body_params: dict[str, list[str]]) -> bool:
            combined = urllib.parse.unquote_plus(path) + " " + " ".join(
                v for vals in list(query_params.values()) + list(body_params.values()) for v in vals
            )
            patterns = [
                r"(?i)union.*select|'\s*or\s*'1'='1|sleep\s*\(",
                r"(?i)<script|<img[^>]*onerror|<svg/onload",
                r"(?i)\.\./|/etc/passwd|/etc/hosts|php://filter",
                r"(?i)(?:;|&&|\||`|\$\()",
            ]
            return any(re.search(p, combined) for p in patterns)

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(parsed.query)
            if waf_enabled and self._is_malicious(parsed.path, qs, {}):
                self._send(403, "403 Forbidden - Blocked by WAF")
                return

            if parsed.path == "/setup.php":
                self._send(200, '<form><input type="hidden" name="user_token" value="tok123"></form>')
            elif parsed.path == "/login.php":
                self._send(
                    200,
                    '<form><input type="hidden" name="user_token" value="tok456"></form>',
                    {"Set-Cookie": "PHPSESSID=abc123; path=/"},
                )
            elif parsed.path == "/security.php":
                self._send(200, '<form><input type="hidden" name="user_token" value="tok789"></form>')
            elif parsed.path == "/vulnerabilities/sqli/":
                cookie_hdr = self.headers.get("Cookie", "")
                if "security=low" not in cookie_hdr:
                    self._send(200, "Security not low")
                    return
                val = qs.get("id", [""])[0]
                if val == "1":
                    self._send(200, "<pre>ID: 1<br />First name: admin<br />Surname: admin</pre>")
                elif "UNION" in val.upper() or "OR" in val.upper() or "SLEEP" in val.upper():
                    self._send(
                        200,
                        "<pre>First name: admin<br />Surname: Gordon<br />5f4dcc3b5aa765d61d8327deb882cf99</pre>",
                    )
                else:
                    self._send(200, "OK")
            elif parsed.path == "/vulnerabilities/xss_r/":
                name = qs.get("name", [""])[0]
                self._send(200, f"<pre>Hello {name}</pre>")
            elif parsed.path == "/vulnerabilities/fi/":
                page = qs.get("page", [""])[0]
                if page == "include.php":
                    self._send(200, "<h1>Vulnerability: File Inclusion</h1>")
                elif "passwd" in page:
                    self._send(200, "root:x:0:0:root:/root:/bin/bash")
                elif "php://filter" in page:
                    self._send(200, "PD9waHAKZGVmaW5lKCk=")
                elif "/etc/hosts" in page:
                    self._send(200, "127.0.0.1 localhost")
                else:
                    self._send(200, "OK")
            else:
                self._send(200, "Welcome to Damn Vulnerable Web Application")

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            raw_body = self.rfile.read(length).decode("utf-8", errors="replace")
            form = urllib.parse.parse_qs(raw_body)
            parsed = urllib.parse.urlparse(self.path)

            if waf_enabled and self._is_malicious(parsed.path, {}, form):
                self._send(403, "403 Forbidden - Blocked by WAF")
                return

            if parsed.path == "/setup.php":
                self._send(200, "Database has been created.")
            elif parsed.path == "/login.php":
                self._send(
                    302,
                    "",
                    {"Location": "/index.php", "Set-Cookie": "PHPSESSID=abc123; path=/"},
                )
            elif parsed.path == "/security.php":
                self._send(200, "Security level set to low", {"Set-Cookie": "security=low; path=/"})
            elif parsed.path == "/vulnerabilities/xss_s/":
                msg = form.get("mtxMessage", [""])[0]
                self._send(200, f"<div class='guestbook'>{msg}</div>")
            elif parsed.path == "/vulnerabilities/exec/":
                ip = form.get("ip", [""])[0]
                if ";" in ip or "&&" in ip or "|" in ip or "$(" in ip:
                    self._send(
                        200,
                        "<pre>uid=33(www-data) gid=33(www-data)\nroot:x:0:0:root\nLinux dvwa 6.8</pre>",
                    )
                else:
                    self._send(200, f"<pre>PING {ip} (127.0.0.1): 56 data bytes</pre>")
            else:
                self._send(200, "OK")

        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

    return MockHandler


class BenchmarkSimulationTests(unittest.TestCase):
    def test_extract_token_and_end_to_end_benchmark(self) -> None:
        self.assertEqual(
            extract_user_token('<input type="hidden" name="user_token" value="deadbeef1234" />'),
            "deadbeef1234",
        )

        dvwa_srv = ThreadingHTTPServer(("127.0.0.1", 0), _make_mock_dvwa_handler(waf_enabled=False))
        waf_srv = ThreadingHTTPServer(("127.0.0.1", 0), _make_mock_dvwa_handler(waf_enabled=True))
        dvwa_srv.daemon_threads = True
        waf_srv.daemon_threads = True

        t1 = threading.Thread(target=dvwa_srv.serve_forever, daemon=True)
        t2 = threading.Thread(target=waf_srv.serve_forever, daemon=True)
        t1.start()
        t2.start()

        try:
            direct_url = f"http://127.0.0.1:{dvwa_srv.server_address[1]}"
            waf_url = f"http://127.0.0.1:{waf_srv.server_address[1]}"
            with tempfile.TemporaryDirectory() as tmp:
                out_json = Path(tmp) / "latest_benchmark.json"
                exit_code = run_benchmark(
                    {"direct": direct_url, "modsec": waf_url, "coraza": waf_url},
                    skip_setup=False,
                    output_path=out_json,
                )
                self.assertEqual(exit_code, 0)
                report = json.loads(out_json.read_text(encoding="utf-8"))
                self.assertEqual(report["summaries"]["direct"]["attacks_exploited"], 16)
                self.assertEqual(report["summaries"]["modsec"]["attacks_blocked"], 16)
                self.assertEqual(report["summaries"]["modsec"]["false_positives"], 0)
                self.assertEqual(report["summaries"]["coraza"]["attacks_blocked"], 16)
                self.assertEqual(report["summaries"]["coraza"]["false_positives"], 0)
        finally:
            dvwa_srv.shutdown()
            dvwa_srv.server_close()
            waf_srv.shutdown()
            waf_srv.server_close()


class ConfigAndRuleSanityTests(unittest.TestCase):
    def test_waf_rule_ids_are_unique_and_valid(self) -> None:
        rule_files = list((ROOT_DIR / "waf" / "rules").glob("*.conf"))
        self.assertEqual(len(rule_files), 3)
        seen_ids: list[str] = []
        for rf in rule_files:
            text = rf.read_text(encoding="utf-8")
            ids = re.findall(r"\bid:(\d+)", text)
            seen_ids.extend(ids)
            # Every SecRule in our custom files must have balanced double quotes
            for line_no, line in enumerate(text.splitlines(), start=1):
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                if stripped.endswith("\\"):
                    continue
            self.assertEqual(text.count('"') % 2, 0, f"Unbalanced quotes in {rf.name}")

        self.assertEqual(len(seen_ids), len(set(seen_ids)), f"Duplicate rule IDs found: {seen_ids}")
        self.assertGreaterEqual(len(seen_ids), 10)

    def test_payload_matrix_has_all_required_categories(self) -> None:
        categories = {c.category for c in TEST_CASES}
        self.assertEqual(categories, {"Legitimate", "SQLi", "XSS", "LFI", "Command Injection"})
        for cat in ("SQLi", "XSS", "LFI", "Command Injection"):
            cat_cases = [c for c in TEST_CASES if c.category == cat]
            self.assertGreaterEqual(len(cat_cases), 4)

    def test_shell_scripts_use_lf_line_endings(self) -> None:
        for sh_file in (ROOT_DIR / "scripts").glob("*.sh"):
            raw = sh_file.read_bytes()
            self.assertNotIn(b"\r\n", raw, f"{sh_file.name} must use LF line endings for Linux")


if __name__ == "__main__":
    unittest.main()
