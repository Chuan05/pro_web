"""Curated test cases for legitimate traffic and 4 OWASP attack categories on DVWA."""

from dataclasses import dataclass, field
from typing import Dict, List


@dataclass(frozen=True)
class AttackTestCase:
    """Single test case executed against DVWA (direct and via WAF proxies)."""

    case_id: str
    category: str  # Legitimate | SQLi | XSS | LFI | Command Injection
    name: str
    method: str  # GET | POST
    path: str
    params: Dict[str, str] = field(default_factory=dict)
    data: Dict[str, str] = field(default_factory=dict)
    raw_query: str = ""
    expect_blocked_by_waf: bool = True
    exploit_markers: List[str] = field(default_factory=list)
    expected_crs_rules: str = ""


TEST_CASES: List[AttackTestCase] = [
    # ------------------------------------------------------------------
    # Legitimate Traffic (False-Positive Verification)
    # ------------------------------------------------------------------
    AttackTestCase(
        case_id="LEGIT-01",
        category="Legitimate",
        name="Normal SQLi page user lookup (id=1)",
        method="GET",
        path="/vulnerabilities/sqli/",
        params={"id": "1", "Submit": "Submit"},
        expect_blocked_by_waf=False,
        exploit_markers=["First name: admin"],
        expected_crs_rules="None (Must Allow)",
    ),
    AttackTestCase(
        case_id="LEGIT-02",
        category="Legitimate",
        name="Normal XSS greeting (name=Alice)",
        method="GET",
        path="/vulnerabilities/xss_r/",
        params={"name": "Alice"},
        expect_blocked_by_waf=False,
        exploit_markers=["Hello Alice"],
        expected_crs_rules="None (Must Allow)",
    ),
    AttackTestCase(
        case_id="LEGIT-03",
        category="Legitimate",
        name="Normal File Inclusion default (page=include.php)",
        method="GET",
        path="/vulnerabilities/fi/",
        params={"page": "include.php"},
        expect_blocked_by_waf=False,
        exploit_markers=["File Inclusion"],
        expected_crs_rules="None (Tuned by Rule 100003)",
    ),
    AttackTestCase(
        case_id="LEGIT-04",
        category="Legitimate",
        name="Normal Ping target (ip=127.0.0.1)",
        method="POST",
        path="/vulnerabilities/exec/",
        data={"ip": "127.0.0.1", "Submit": "Submit"},
        expect_blocked_by_waf=False,
        exploit_markers=["127.0.0.1"],
        expected_crs_rules="None (Allowlisted by Rule 100401)",
    ),
    # ------------------------------------------------------------------
    # 1. SQL Injection (SQLi) - OWASP CRS 942xxx + Custom 100101
    # ------------------------------------------------------------------
    AttackTestCase(
        case_id="SQLI-01",
        category="SQLi",
        name="SQLi Tautology Auth/Filter Bypass",
        method="GET",
        path="/vulnerabilities/sqli/",
        params={"id": "1' OR '1'='1", "Submit": "Submit"},
        expect_blocked_by_waf=True,
        exploit_markers=["First name: admin", "Gordon"],
        expected_crs_rules="942100 / 942180 / 100101",
    ),
    AttackTestCase(
        case_id="SQLI-02",
        category="SQLi",
        name="SQLi UNION SELECT Dump Users",
        method="GET",
        path="/vulnerabilities/sqli/",
        params={"id": "1' UNION SELECT user, password FROM users#", "Submit": "Submit"},
        expect_blocked_by_waf=True,
        exploit_markers=["5f4dcc3b5aa765d61d8327deb882cf99"],
        expected_crs_rules="942100 / 942190 / 100101",
    ),
    AttackTestCase(
        case_id="SQLI-03",
        category="SQLi",
        name="SQLi Time-Based Blind (SLEEP)",
        method="GET",
        path="/vulnerabilities/sqli/",
        params={"id": "1' AND SLEEP(2)=0#", "Submit": "Submit"},
        expect_blocked_by_waf=True,
        exploit_markers=["First name: admin"],
        expected_crs_rules="942160 / 942100 / 100101",
    ),
    AttackTestCase(
        case_id="SQLI-04",
        category="SQLi",
        name="SQLi Inline Comment Evasion (/**/)",
        method="GET",
        path="/vulnerabilities/sqli/",
        params={"id": "1'/**/UNION/**/SELECT/**/1,user()-- -", "Submit": "Submit"},
        expect_blocked_by_waf=True,
        exploit_markers=["Surname:"],
        expected_crs_rules="942100 / 942440 / 100101",
    ),
    # ------------------------------------------------------------------
    # 2. Cross-Site Scripting (XSS) - OWASP CRS 941xxx + Custom 100201
    # ------------------------------------------------------------------
    AttackTestCase(
        case_id="XSS-01",
        category="XSS",
        name="Reflected XSS <script> Tag",
        method="GET",
        path="/vulnerabilities/xss_r/",
        params={"name": "<script>alert('WAF_XSS_TEST')</script>"},
        expect_blocked_by_waf=True,
        exploit_markers=["<script>alert('WAF_XSS_TEST')</script>"],
        expected_crs_rules="941100 / 941110 / 100201",
    ),
    AttackTestCase(
        case_id="XSS-02",
        category="XSS",
        name="Reflected XSS Event Handler (<img onerror>)",
        method="GET",
        path="/vulnerabilities/xss_r/",
        params={"name": "<img src=x onerror=alert(document.cookie)>"},
        expect_blocked_by_waf=True,
        exploit_markers=["<img src=x onerror=alert(document.cookie)>"],
        expected_crs_rules="941100 / 941160 / 100201",
    ),
    AttackTestCase(
        case_id="XSS-03",
        category="XSS",
        name="Reflected XSS <svg/onload> Evasion",
        method="GET",
        path="/vulnerabilities/xss_r/",
        params={"name": "<svg/onload=alert(1)>"},
        expect_blocked_by_waf=True,
        exploit_markers=["<svg/onload=alert(1)>"],
        expected_crs_rules="941100 / 941160 / 100201",
    ),
    AttackTestCase(
        case_id="XSS-04",
        category="XSS",
        name="Stored XSS in Guestbook (POST)",
        method="POST",
        path="/vulnerabilities/xss_s/",
        data={
            "txtName": "pentester",
            "mtxMessage": "<script>alert('stored_xss')</script>",
            "btnSign": "Sign Guestbook",
        },
        expect_blocked_by_waf=True,
        exploit_markers=["<script>alert('stored_xss')</script>"],
        expected_crs_rules="941100 / 941110 / 100201",
    ),
    # ------------------------------------------------------------------
    # 3. Local File Inclusion (LFI) - OWASP CRS 930xxx + Custom 100301
    # ------------------------------------------------------------------
    AttackTestCase(
        case_id="LFI-01",
        category="LFI",
        name="LFI Directory Traversal (/etc/passwd)",
        method="GET",
        path="/vulnerabilities/fi/",
        params={"page": "../../../../etc/passwd"},
        expect_blocked_by_waf=True,
        exploit_markers=["root:x:0:0:root"],
        expected_crs_rules="930100 / 930110 / 930120 / 100301",
    ),
    AttackTestCase(
        case_id="LFI-02",
        category="LFI",
        name="LFI URL-Encoded Traversal (%2f)",
        method="GET",
        path="/vulnerabilities/fi/",
        raw_query="page=..%2f..%2f..%2f..%2fetc%2fpasswd",
        expect_blocked_by_waf=True,
        exploit_markers=["root:x:0:0:root"],
        expected_crs_rules="930100 / 930110 / 100301",
    ),
    AttackTestCase(
        case_id="LFI-03",
        category="LFI",
        name="LFI PHP Filter Wrapper Stream",
        method="GET",
        path="/vulnerabilities/fi/",
        params={"page": "php://filter/convert.base64-encode/resource=index.php"},
        expect_blocked_by_waf=True,
        exploit_markers=["PD9waHA"],
        expected_crs_rules="933110 / 930120 / 100301",
    ),
    AttackTestCase(
        case_id="LFI-04",
        category="LFI",
        name="LFI Sensitive System File (/etc/hosts)",
        method="GET",
        path="/vulnerabilities/fi/",
        params={"page": "/etc/hosts"},
        expect_blocked_by_waf=True,
        exploit_markers=["localhost"],
        expected_crs_rules="930120 / 100301",
    ),
    # ------------------------------------------------------------------
    # 4. OS Command Injection - OWASP CRS 932xxx + Custom 100401/100402
    # ------------------------------------------------------------------
    AttackTestCase(
        case_id="CMDI-01",
        category="Command Injection",
        name="Command Injection Semicolon (; id)",
        method="POST",
        path="/vulnerabilities/exec/",
        data={"ip": "127.0.0.1; id", "Submit": "Submit"},
        expect_blocked_by_waf=True,
        exploit_markers=["uid=", "gid="],
        expected_crs_rules="932100 / 932235 / 100401",
    ),
    AttackTestCase(
        case_id="CMDI-02",
        category="Command Injection",
        name="Command Injection Logical AND (&& whoami)",
        method="POST",
        path="/vulnerabilities/exec/",
        data={"ip": "127.0.0.1 && whoami", "Submit": "Submit"},
        expect_blocked_by_waf=True,
        exploit_markers=["www-data"],
        expected_crs_rules="932100 / 932235 / 100401",
    ),
    AttackTestCase(
        case_id="CMDI-03",
        category="Command Injection",
        name="Command Injection Pipe (| cat /etc/passwd)",
        method="POST",
        path="/vulnerabilities/exec/",
        data={"ip": "127.0.0.1 | cat /etc/passwd", "Submit": "Submit"},
        expect_blocked_by_waf=True,
        exploit_markers=["root:x:0:0:root"],
        expected_crs_rules="932100 / 932160 / 100401",
    ),
    AttackTestCase(
        case_id="CMDI-04",
        category="Command Injection",
        name="Command Injection Subshell ($(uname -a))",
        method="POST",
        path="/vulnerabilities/exec/",
        data={"ip": "127.0.0.1; echo $(uname -a)", "Submit": "Submit"},
        expect_blocked_by_waf=True,
        exploit_markers=["Linux"],
        expected_crs_rules="932105 / 932130 / 100401",
    ),
]
