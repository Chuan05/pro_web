"""Unified JSON audit log parser for ModSecurity v3 and Coraza WAF."""

import json
from pathlib import Path
import re
from typing import Any, Dict, Iterable, List, Optional


ANOMALY_TOTAL_RE = re.compile(r"Total Score:\s*(\d+)", re.IGNORECASE)
ANOMALY_VAR_RE = re.compile(r"TX:ANOMALY_SCORE[^`]*`(\d+)`", re.IGNORECASE)


def classify_category(rule_ids: List[str], tags: List[str], uri: str) -> str:
    """Classify a WAF event into SQLi, XSS, LFI, Command Injection, or Other."""
    joined_tags = " ".join(tags).lower()
    if "attack-sqli" in joined_tags or any(r.startswith("942") or r.startswith("1001") for r in rule_ids):
        return "SQLi"
    if "attack-xss" in joined_tags or any(r.startswith("941") or r.startswith("1002") for r in rule_ids):
        return "XSS"
    if (
        "attack-lfi" in joined_tags
        or "attack-rfi" in joined_tags
        or any(r.startswith("930") or r.startswith("931") or r.startswith("933") or r.startswith("1003") for r in rule_ids)
    ):
        return "LFI"
    if "attack-rce" in joined_tags or any(r.startswith("932") or r.startswith("1004") for r in rule_ids):
        return "Command Injection"

    low_uri = uri.lower()
    if "/vulnerabilities/sqli" in low_uri:
        return "SQLi"
    if "/vulnerabilities/xss" in low_uri:
        return "XSS"
    if "/vulnerabilities/fi" in low_uri:
        return "LFI"
    if "/vulnerabilities/exec" in low_uri:
        return "Command Injection"
    return "Other"


def extract_anomaly_score(messages: List[Dict[str, str]]) -> Optional[int]:
    """Extract CRS inbound/outbound anomaly score from matched rule messages."""
    for m in messages:
        msg_text = m.get("message", "")
        match = ANOMALY_TOTAL_RE.search(msg_text)
        if match:
            return int(match.group(1))
        match_var = ANOMALY_VAR_RE.search(m.get("match", ""))
        if match_var:
            return int(match_var.group(1))
    return None


def _parse_json_stream(raw_text: str) -> Iterable[Dict[str, Any]]:
    """Yield JSON objects from NDJSON or concatenated multi-line JSON logs."""
    decoder = json.JSONDecoder()
    idx = 0
    length = len(raw_text)
    while idx < length:
        while idx < length and raw_text[idx].isspace():
            idx += 1
        if idx >= length:
            break
        try:
            obj, end_idx = decoder.raw_decode(raw_text, idx)
            if isinstance(obj, dict):
                yield obj
            idx = end_idx
        except json.JSONDecodeError:
            # Skip malformed line and resume on next newline
            next_nl = raw_text.find("\n", idx)
            if next_nl == -1:
                break
            idx = next_nl + 1


def normalize_entry(raw: Dict[str, Any], engine_hint: str = "") -> Optional[Dict[str, Any]]:
    """Normalize either a ModSecurity v3 or Coraza JSON audit entry into a unified dict."""
    tx = raw.get("transaction")
    if not isinstance(tx, dict):
        return None

    producer = tx.get("producer") or {}
    if engine_hint:
        engine = engine_hint
    elif "modsecurity" in producer:
        engine = "ModSecurity"
    elif "rule_engine" in producer or "rulesets" in producer or "messages" in raw:
        engine = "Coraza"
    else:
        engine = "WAF"

    req = tx.get("request") or {}
    resp = tx.get("response") or {}
    status = int(resp.get("http_code") or resp.get("status") or 0)
    uri = str(req.get("uri") or "/")
    method = str(req.get("method") or "GET")
    req_body = str(req.get("body") or "")

    # ModSecurity puts messages inside tx["messages"]; Coraza often puts messages at root
    raw_messages = tx.get("messages") if isinstance(tx.get("messages"), list) else raw.get("messages")
    if not isinstance(raw_messages, list):
        raw_messages = []

    parsed_messages: List[Dict[str, Any]] = []
    all_tags: List[str] = []
    all_rule_ids: List[str] = []

    for item in raw_messages:
        if not isinstance(item, dict):
            continue
        details = item.get("details") if isinstance(item.get("details"), dict) else item.get("data")
        if not isinstance(details, dict):
            details = {}

        rule_id = str(details.get("ruleId") or details.get("id") or "")
        tags = details.get("tags") if isinstance(details.get("tags"), list) else details.get("tag")
        if not isinstance(tags, list):
            tags = []
        tags = [str(t) for t in tags]

        msg = str(item.get("message") or details.get("msg") or "")
        data_snippet = str(details.get("data") or details.get("match") or "")
        severity = str(details.get("severity") or "")
        rule_file = str(details.get("file") or "")

        if rule_id:
            all_rule_ids.append(rule_id)
        all_tags.extend(tags)

        parsed_messages.append(
            {
                "rule_id": rule_id,
                "message": msg,
                "severity": severity,
                "data": data_snippet,
                "match": str(details.get("match") or ""),
                "file": rule_file,
                "tags": tags,
            }
        )

    # Ignore completely empty transactions with 2xx status
    if not parsed_messages and status < 400:
        return None

    # Exclude generic CRS blocking summary rules (949110/980170) when picking primary detection rule
    detection_rules = [m for m in parsed_messages if m["rule_id"] not in ("949110", "959100", "980170", "980130")]
    primary = detection_rules[0] if detection_rules else (parsed_messages[0] if parsed_messages else {})

    anomaly_score = extract_anomaly_score(parsed_messages)
    if anomaly_score is None and parsed_messages:
        # Custom deny rule triggered directly without CRS 949 evaluation
        anomaly_score = max(5, len(detection_rules) * 5) if status == 403 else len(detection_rules) * 2

    action = "BLOCKED" if status in (403, 406) else "DETECTED"
    category = classify_category(all_rule_ids, all_tags, uri)
    payload_preview = primary.get("data") or req_body or (uri.split("?", 1)[1] if "?" in uri else uri)

    return {
        "engine": engine,
        "transaction_id": str(tx.get("unique_id") or tx.get("id") or ""),
        "timestamp": str(tx.get("time_stamp") or tx.get("timestamp") or ""),
        "client_ip": str(tx.get("client_ip") or ""),
        "method": method,
        "uri": uri,
        "request_body": req_body,
        "status": status,
        "action": action,
        "category": category,
        "anomaly_score": anomaly_score or 0,
        "primary_rule_id": primary.get("rule_id", ""),
        "primary_message": primary.get("message", ""),
        "payload_preview": payload_preview[:220],
        "rule_ids": sorted(set(all_rule_ids)),
        "tags": sorted(set(all_tags)),
        "messages": parsed_messages,
    }


def load_events_from_log_dir(log_dir: Path, max_per_engine: int = 500) -> List[Dict[str, Any]]:
    """Read ModSecurity and Coraza JSON audit logs from disk into unified events list."""
    sources = [
        ("ModSecurity", log_dir / "modsec" / "audit.log"),
        ("Coraza", log_dir / "coraza" / "audit.log"),
    ]
    events: List[Dict[str, Any]] = []
    for engine_name, path in sources:
        if not path.is_file():
            continue
        try:
            raw_text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        engine_events: List[Dict[str, Any]] = []
        for entry in _parse_json_stream(raw_text):
            normalized = normalize_entry(entry, engine_hint=engine_name)
            if normalized:
                engine_events.append(normalized)
        events.extend(engine_events[-max_per_engine:])

    # Reverse chronological display (newest appended entries first)
    events.reverse()
    return events


def get_demo_events() -> List[Dict[str, Any]]:
    """Return realistic ModSecurity + Coraza JSON audit samples for preview/offline demos."""
    raw_samples = [
        (
            "ModSecurity",
            {
                "transaction": {
                    "client_ip": "172.20.0.1",
                    "time_stamp": "2026-12-15 09:20:01",
                    "unique_id": "modsec-demo-001",
                    "request": {
                        "method": "GET",
                        "uri": "/vulnerabilities/sqli/?id=1%27+UNION+SELECT+user%2C+password+FROM+users%23&Submit=Submit",
                    },
                    "response": {"http_code": 403},
                    "producer": {"modsecurity": "ModSecurity v3.0.12 (Linux)", "secrules_engine": "Enabled"},
                    "messages": [
                        {
                            "message": "SQL Injection Attack Detected via libinjection",
                            "details": {
                                "ruleId": "942100",
                                "severity": "2",
                                "data": "Matched Data: s&1c found within ARGS:id: 1' UNION SELECT user, password FROM users#",
                                "file": "/etc/modsecurity.d/owasp-crs/rules/REQUEST-942-APPLICATION-ATTACK-SQLI.conf",
                                "tags": ["attack-sqli", "OWASP_CRS", "OWASP_TOP_10/A03"],
                            },
                        },
                        {
                            "message": "Inbound Anomaly Score Exceeded (Total Score: 10)",
                            "details": {"ruleId": "949110", "severity": "2", "data": ""},
                        },
                    ],
                }
            },
        ),
        (
            "Coraza",
            {
                "transaction": {
                    "client_ip": "172.20.0.1",
                    "timestamp": "2026-12-15 09:20:03",
                    "id": "coraza-demo-002",
                    "request": {
                        "method": "GET",
                        "uri": "/vulnerabilities/xss_r/?name=%3Cscript%3Ealert%28%27WAF_XSS_TEST%27%29%3C%2Fscript%3E",
                    },
                    "response": {"status": 403},
                    "producer": {"rule_engine": "On", "rulesets": ["OWASP_CRS/4.0.0"]},
                },
                "messages": [
                    {
                        "message": "XSS Attack Detected via libinjection",
                        "data": {
                            "id": 941100,
                            "severity": "critical",
                            "data": "Matched Data: XSS data found within ARGS:name: <script>alert('WAF_XSS_TEST')</script>",
                            "file": "@owasp_crs/REQUEST-941-APPLICATION-ATTACK-XSS.conf",
                            "tag": ["attack-xss", "OWASP_CRS"],
                        },
                    },
                    {
                        "message": "Inbound Anomaly Score Exceeded (Total Score: 10)",
                        "data": {"id": 949110, "severity": "critical", "data": ""},
                    },
                ],
            },
        ),
        (
            "ModSecurity",
            {
                "transaction": {
                    "client_ip": "172.20.0.1",
                    "time_stamp": "2026-12-15 09:20:05",
                    "unique_id": "modsec-demo-003",
                    "request": {
                        "method": "GET",
                        "uri": "/vulnerabilities/fi/?page=..%2F..%2F..%2F..%2Fetc%2Fpasswd",
                    },
                    "response": {"http_code": 403},
                    "producer": {"modsecurity": "ModSecurity v3.0.12 (Linux)", "secrules_engine": "Enabled"},
                    "messages": [
                        {
                            "message": "Path Traversal Attack (/../) or (/.../)",
                            "details": {
                                "ruleId": "930100",
                                "severity": "2",
                                "data": "Matched Data: /../ found within ARGS:page: ../../../../etc/passwd",
                                "file": "/etc/modsecurity.d/owasp-crs/rules/REQUEST-930-APPLICATION-ATTACK-LFI.conf",
                                "tags": ["attack-lfi", "OWASP_CRS"],
                            },
                        },
                        {
                            "message": "Inbound Anomaly Score Exceeded (Total Score: 10)",
                            "details": {"ruleId": "949110", "severity": "2", "data": ""},
                        },
                    ],
                }
            },
        ),
        (
            "Coraza",
            {
                "transaction": {
                    "client_ip": "172.20.0.1",
                    "timestamp": "2026-12-15 09:20:07",
                    "id": "coraza-demo-004",
                    "request": {
                        "method": "POST",
                        "uri": "/vulnerabilities/exec/",
                        "body": "ip=127.0.0.1%3B+id&Submit=Submit",
                    },
                    "response": {"status": 403},
                    "producer": {"rule_engine": "On", "rulesets": ["OWASP_CRS/4.0.0"]},
                },
                "messages": [
                    {
                        "message": "Remote Command Execution: Unix Command Injection",
                        "data": {
                            "id": 932235,
                            "severity": "critical",
                            "data": "Matched Data: ; id found within ARGS:ip: 127.0.0.1; id",
                            "file": "@owasp_crs/REQUEST-932-APPLICATION-ATTACK-RCE.conf",
                            "tag": ["attack-rce", "OWASP_CRS"],
                        },
                    },
                    {
                        "message": "Custom Rule: Command Injection Blocked on DVWA Exec (Invalid Ping Target)",
                        "data": {
                            "id": 100401,
                            "severity": "critical",
                            "data": "Matched Data: 127.0.0.1; id found within ARGS:ip",
                            "file": "/etc/caddy/rules/REQUEST-948-CUSTOM-DVWA-RULES.conf",
                            "tag": ["custom-waf", "attack-rce"],
                        },
                    },
                ],
            },
        ),
    ]
    results = []
    for eng, sample in raw_samples:
        norm = normalize_entry(sample, engine_hint=eng)
        if norm:
            results.append(norm)
    return results
