#!/usr/bin/env python3
"""Lightweight HTTP + SSE server for real-time ModSecurity & Coraza WAF Monitoring Dashboard."""

from collections import Counter
from http import HTTPStatus
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import time
from typing import Any, Dict, List
from urllib.parse import parse_qs, urlparse

try:
    from log_parser import get_demo_events, load_events_from_log_dir
except ImportError:
    from dashboard.log_parser import get_demo_events, load_events_from_log_dir


BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
DEFAULT_LOG_DIR = Path(os.environ.get("WAF_LOG_DIR", str(BASE_DIR.parent / "logs")))
DEFAULT_REPORTS_DIR = Path(os.environ.get("WAF_REPORTS_DIR", str(BASE_DIR.parent / "reports")))


def build_events_payload(
    log_dir: Path,
    engine: str = "all",
    category: str = "all",
    action: str = "all",
    search: str = "",
    limit: int = 200,
    demo: bool = False,
) -> Dict[str, Any]:
    """Filter events and compute summary statistics for the dashboard API."""
    events = load_events_from_log_dir(log_dir)
    is_demo_data = False
    if not events and demo:
        events = get_demo_events()
        is_demo_data = True

    filtered: List[Dict[str, Any]] = []
    q = search.strip().lower()
    for ev in events:
        if engine != "all" and ev["engine"].lower() != engine.lower():
            continue
        if category != "all" and ev["category"].lower() != category.lower():
            continue
        if action != "all" and ev["action"].lower() != action.lower():
            continue
        if q:
            haystack = " ".join(
                [
                    ev["uri"],
                    ev["primary_rule_id"],
                    ev["primary_message"],
                    ev["payload_preview"],
                    " ".join(ev["rule_ids"]),
                ]
            ).lower()
            if q not in haystack:
                continue
        filtered.append(ev)

    category_counts = Counter(ev["category"] for ev in events)
    engine_counts = Counter(ev["engine"] for ev in events)
    action_counts = Counter(ev["action"] for ev in events)
    rule_counter: Counter[str] = Counter()
    for ev in events:
        for rid in ev["rule_ids"]:
            if rid not in ("949110", "959100", "980170", "980130"):
                rule_counter[rid] += 1

    return {
        "is_demo_data": is_demo_data,
        "log_sources": {
            "modsec_exists": (log_dir / "modsec" / "audit.log").is_file(),
            "coraza_exists": (log_dir / "coraza" / "audit.log").is_file(),
        },
        "stats": {
            "total": len(events),
            "filtered_total": len(filtered),
            "blocked": action_counts.get("BLOCKED", 0),
            "detected": action_counts.get("DETECTED", 0),
            "by_engine": dict(engine_counts),
            "by_category": {
                "SQLi": category_counts.get("SQLi", 0),
                "XSS": category_counts.get("XSS", 0),
                "LFI": category_counts.get("LFI", 0),
                "Command Injection": category_counts.get("Command Injection", 0),
                "Other": category_counts.get("Other", 0),
            },
            "top_rules": [
                {"rule_id": rid, "count": cnt} for rid, cnt in rule_counter.most_common(10)
            ],
        },
        "events": filtered[: max(1, min(limit, 500))],
    }


def load_latest_benchmark(reports_dir: Path) -> Dict[str, Any]:
    """Load latest automated benchmark JSON output if available."""
    report_file = reports_dir / "latest_benchmark.json"
    if not report_file.is_file():
        return {"available": False}
    try:
        data = json.loads(report_file.read_text(encoding="utf-8"))
        data["available"] = True
        return data
    except (OSError, json.JSONDecodeError) as exc:
        return {"available": False, "error": str(exc)}


class DashboardHandler(SimpleHTTPRequestHandler):
    """HTTP handler serving static UI and JSON/SSE WAF telemetry endpoints."""

    log_dir: Path = DEFAULT_LOG_DIR
    reports_dir: Path = DEFAULT_REPORTS_DIR

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, directory=str(STATIC_DIR), **kwargs)

    def _send_json(self, payload: Dict[str, Any], status: HTTPStatus = HTTPStatus.OK) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path == "/api/health":
            self._send_json(
                {
                    "status": "ok",
                    "log_dir": str(self.log_dir),
                    "reports_dir": str(self.reports_dir),
                    "modsec_log_exists": (self.log_dir / "modsec" / "audit.log").is_file(),
                    "coraza_log_exists": (self.log_dir / "coraza" / "audit.log").is_file(),
                }
            )
            return

        if parsed.path == "/api/events":
            qs = parse_qs(parsed.query)
            engine = qs.get("engine", ["all"])[0]
            category = qs.get("category", ["all"])[0]
            action = qs.get("action", ["all"])[0]
            search = qs.get("search", [""])[0]
            demo = qs.get("demo", ["0"])[0] in ("1", "true", "yes")
            try:
                limit = int(qs.get("limit", ["200"])[0])
            except ValueError:
                limit = 200
            payload = build_events_payload(
                self.log_dir,
                engine=engine,
                category=category,
                action=action,
                search=search,
                limit=limit,
                demo=demo,
            )
            self._send_json(payload)
            return

        if parsed.path == "/api/benchmark":
            self._send_json(load_latest_benchmark(self.reports_dir))
            return

        if parsed.path == "/api/stream":
            self._handle_sse()
            return

        if parsed.path == "/":
            self.path = "/index.html"
        super().do_GET()

    def _handle_sse(self) -> None:
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "keep-alive")
        self.end_headers()

        last_sig = ""
        try:
            for _ in range(120):
                sig_parts = []
                for sub in ("modsec/audit.log", "coraza/audit.log"):
                    p = self.log_dir / sub
                    if p.is_file():
                        st = p.stat()
                        sig_parts.append(f"{sub}:{st.st_mtime_ns}:{st.st_size}")
                bench = self.reports_dir / "latest_benchmark.json"
                if bench.is_file():
                    st = bench.stat()
                    sig_parts.append(f"bench:{st.st_mtime_ns}:{st.st_size}")
                sig = "|".join(sig_parts)
                if sig != last_sig:
                    last_sig = sig
                    self.wfile.write(f"event: update\ndata: {json.dumps({'sig': sig})}\n\n".encode("utf-8"))
                else:
                    self.wfile.write(b": keepalive\n\n")
                self.wfile.flush()
                time.sleep(1.5)
        except (BrokenPipeError, ConnectionResetError):
            return

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return


def create_server(host: str, port: int, log_dir: Path, reports_dir: Path) -> ThreadingHTTPServer:
    """Create configured ThreadingHTTPServer instance (useful for tests & runtime)."""

    class ConfiguredHandler(DashboardHandler):
        pass

    ConfiguredHandler.log_dir = log_dir
    ConfiguredHandler.reports_dir = reports_dir
    server = ThreadingHTTPServer((host, port), ConfiguredHandler)
    server.daemon_threads = True
    return server


def main() -> None:
    host = os.environ.get("DASHBOARD_HOST", "0.0.0.0")
    port = int(os.environ.get("DASHBOARD_PORT", "8085"))
    server = create_server(host, port, DEFAULT_LOG_DIR, DEFAULT_REPORTS_DIR)
    print(f"[+] WAF Monitoring Dashboard listening on http://{host}:{port}")
    print(f"    Log dir    : {DEFAULT_LOG_DIR}")
    print(f"    Reports dir: {DEFAULT_REPORTS_DIR}")
    server.serve_forever()


if __name__ == "__main__":
    main()
