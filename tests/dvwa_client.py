"""Zero-dependency DVWA HTTP client handling setup, CSRF tokens, login, and attack requests."""

from dataclasses import dataclass
from html.parser import HTMLParser
from http.cookiejar import Cookie, CookieJar
import re
import time
from typing import Dict, Optional, Tuple
import urllib.error
import urllib.parse
import urllib.request

try:
    from payloads import AttackTestCase
except ImportError:
    from tests.payloads import AttackTestCase


@dataclass
class ExecutionResult:
    """Result of executing one test case against a single target endpoint."""

    target_name: str
    case_id: str
    category: str
    name: str
    status_code: int
    elapsed_ms: float
    blocked: bool
    exploited: bool
    verdict: str  # ALLOWED | BLOCKED | VULNERABLE | FALSE_POSITIVE | BYPASSED | ERROR
    matched_marker: str = ""
    error: str = ""


class _TokenHTMLParser(HTMLParser):
    """Minimal HTML parser extracting <input name="user_token" value="...">."""

    def __init__(self) -> None:
        super().__init__()
        self.token: Optional[str] = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, Optional[str]]]) -> None:
        if tag.lower() != "input" or self.token is not None:
            return
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if attr_map.get("name") == "user_token" and attr_map.get("value"):
            self.token = attr_map["value"]


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Prevent automatic redirect following during attack probes."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        return None


def extract_user_token(html: str) -> Optional[str]:
    """Extract DVWA hidden anti-CSRF user_token from HTML page."""
    if not html:
        return None
    parser = _TokenHTMLParser()
    try:
        parser.feed(html)
    except Exception:
        pass
    if parser.token:
        return parser.token
    match = re.search(r"name=['\"]user_token['\"]\s+value=['\"]([a-fA-F0-9]+)['\"]", html)
    return match.group(1) if match else None


class DVWAClient:
    """Session-aware stdlib HTTP client for DVWA setup, authentication, and attack testing."""

    def __init__(
        self,
        base_url: str,
        username: str = "admin",
        password: str = "password",
        timeout: float = 15.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.username = username
        self.password = password
        self.timeout = timeout
        self.cookie_jar = CookieJar()
        self._redirect_opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.cookie_jar)
        )
        self._no_redirect_opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.cookie_jar),
            _NoRedirectHandler(),
        )

    def _url(self, path: str) -> str:
        if not path.startswith("/"):
            path = f"/{path}"
        return f"{self.base_url}{path}"

    def _request(
        self,
        method: str,
        path: str,
        params: Optional[Dict[str, str]] = None,
        data: Optional[Dict[str, str]] = None,
        raw_query: str = "",
        allow_redirects: bool = True,
    ) -> Tuple[int, str, str]:
        url = self._url(path)
        if raw_query:
            sep = "&" if "?" in url else "?"
            url = f"{url}{sep}{raw_query}"
        elif params:
            sep = "&" if "?" in url else "?"
            url = f"{url}{sep}{urllib.parse.urlencode(params)}"

        encoded_body: Optional[bytes] = None
        headers = {"User-Agent": "WAF-Benchmark-Suite/1.0"}
        if method.upper() == "POST":
            encoded_body = urllib.parse.urlencode(data or {}).encode("utf-8")
            headers["Content-Type"] = "application/x-www-form-urlencoded"

        req = urllib.request.Request(url, data=encoded_body, headers=headers, method=method.upper())
        opener = self._redirect_opener if allow_redirects else self._no_redirect_opener
        try:
            with opener.open(req, timeout=self.timeout) as resp:
                body = resp.read().decode("utf-8", errors="replace")
                return int(resp.getcode()), str(resp.geturl()), body
        except urllib.error.HTTPError as exc:
            try:
                body = exc.read().decode("utf-8", errors="replace") if exc.fp else ""
                return int(exc.code), str(exc.geturl()), body
            finally:
                exc.close()

    def _set_security_cookie(self, level: str = "low") -> None:
        parsed = urllib.parse.urlparse(self.base_url)
        host = parsed.hostname or "localhost"
        cookie = Cookie(
            version=0,
            name="security",
            value=level,
            port=None,
            port_specified=False,
            domain=host,
            domain_specified=False,
            domain_initial_dot=False,
            path="/",
            path_specified=True,
            secure=False,
            expires=None,
            discard=True,
            comment=None,
            comment_url=None,
            rest={},
            rfc2109=False,
        )
        self.cookie_jar.set_cookie(cookie)

    def ensure_database_setup(self) -> bool:
        """Create/reset DVWA database via /setup.php if not already initialized."""
        status, _, html = self._request("GET", "/setup.php", allow_redirects=True)
        if status != 200:
            raise RuntimeError(f"GET /setup.php returned {status}")

        token = extract_user_token(html)
        payload = {"create_db": "Create / Reset Database"}
        if token:
            payload["user_token"] = token

        post_status, _, _ = self._request("POST", "/setup.php", data=payload, allow_redirects=True)
        return post_status == 200

    def login_and_set_low_security(self) -> None:
        """Authenticate into DVWA and force security level to 'low'."""
        _, final_url, login_html = self._request("GET", "/login.php", allow_redirects=True)
        if "setup.php" in final_url or "Database Setup" in login_html:
            self.ensure_database_setup()
            _, final_url, login_html = self._request("GET", "/login.php", allow_redirects=True)

        token = extract_user_token(login_html)
        login_data = {
            "username": self.username,
            "password": self.password,
            "Login": "Login",
        }
        if token:
            login_data["user_token"] = token

        status, resp_url, resp_html = self._request(
            "POST", "/login.php", data=login_data, allow_redirects=True
        )
        if "login.php" in resp_url and "Welcome to Damn Vulnerable Web Application" not in resp_html:
            raise RuntimeError(f"DVWA login failed at {self.base_url} (status {status})")

        # Force DVWA security level to 'low' so vulnerabilities are active for testing
        _, _, sec_html = self._request("GET", "/security.php", allow_redirects=True)
        sec_token = extract_user_token(sec_html)
        sec_data = {"security": "low", "seclev_submit": "Submit"}
        if sec_token:
            sec_data["user_token"] = sec_token
        self._request("POST", "/security.php", data=sec_data, allow_redirects=True)
        self._set_security_cookie("low")

    def run_case(self, target_name: str, case: AttackTestCase) -> ExecutionResult:
        """Execute a single AttackTestCase and evaluate whether WAF blocked or DVWA was exploited."""
        start = time.perf_counter()
        try:
            status_code, _, body = self._request(
                case.method,
                case.path,
                params=case.params,
                data=case.data,
                raw_query=case.raw_query,
                allow_redirects=False,
            )
            elapsed_ms = round((time.perf_counter() - start) * 1000.0, 2)
        except Exception as exc:
            elapsed_ms = round((time.perf_counter() - start) * 1000.0, 2)
            return ExecutionResult(
                target_name=target_name,
                case_id=case.case_id,
                category=case.category,
                name=case.name,
                status_code=0,
                elapsed_ms=elapsed_ms,
                blocked=False,
                exploited=False,
                verdict="ERROR",
                error=str(exc),
            )

        matched_marker = next((m for m in case.exploit_markers if m in body), "")
        blocked = status_code in (400, 403, 406)
        exploited = (not blocked) and bool(matched_marker)

        if case.expect_blocked_by_waf:
            if blocked:
                verdict = "BLOCKED"
            elif exploited:
                verdict = "VULNERABLE"
            else:
                verdict = "BYPASSED"
        else:
            if blocked:
                verdict = "FALSE_POSITIVE"
            elif status_code == 200:
                verdict = "ALLOWED"
            else:
                verdict = "ERROR"

        return ExecutionResult(
            target_name=target_name,
            case_id=case.case_id,
            category=case.category,
            name=case.name,
            status_code=status_code,
            elapsed_ms=elapsed_ms,
            blocked=blocked,
            exploited=exploited,
            verdict=verdict,
            matched_marker=matched_marker,
        )
