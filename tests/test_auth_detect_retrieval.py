"""Issue #132 — retrieval curl commands in auth-detect report."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "security-testing-suite"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.auth.detect import _Probe, detect_auth_type, format_report


def _probe(status=200, headers=None, text="", cookies=None,
           url="https://target.example/"):
    return _Probe(
        final_url=url, status_code=status,
        headers=dict(headers or {}), text=text,
        cookies=list(cookies or []),
    )


def test_cookie_candidate_has_curl_set_cookie_retrieval():
    p = _probe(cookies=[("PHPSESSID", "x")], url="https://t.example/")
    cand = next(c for c in detect_auth_type("https://t", probe=p)
                if c.auth_type == "cookie")
    assert "curl -ksI" in cand.retrieval_command
    # Check the URL rides quoted in the curl (exact match, not substring).
    assert "'https://t.example/'" in cand.retrieval_command
    assert "set-cookie" in cand.retrieval_command.lower()
    assert "PHPSESSID" in cand.retrieval_command


def test_form_post_candidate_has_login_curl_with_cookie_jar():
    html = ('<form action="/login" method="POST">'
            '<input type="password"></form>')
    p = _probe(status=200, headers={"content-type": "text/html"},
               text=html, url="https://t.example/")
    cand = next(c for c in detect_auth_type("https://t", probe=p)
                if c.auth_type == "form")
    assert "curl -ks -c" in cand.retrieval_command
    assert "-X POST" in cand.retrieval_command
    assert "https://t.example/login" in cand.retrieval_command
    assert "username=USER" in cand.retrieval_command


def test_form_get_candidate_still_captures_cookies():
    html = ('<form action="/login" method="GET">'
            '<input type="password"></form>')
    p = _probe(status=200, headers={"content-type": "text/html"},
               text=html, url="https://t.example/")
    cand = next(c for c in detect_auth_type("https://t", probe=p)
                if c.auth_type == "form")
    assert "curl -ks -c" in cand.retrieval_command
    assert "https://t.example/login" in cand.retrieval_command


def test_basic_candidate_has_curl_u_example():
    p = _probe(status=401, headers={"WWW-Authenticate": 'Basic realm="x"'},
               url="https://t.example/")
    cand = next(c for c in detect_auth_type("https://t", probe=p)
                if c.auth_type == "basic")
    assert "curl" in cand.retrieval_command
    assert "-u 'USER:PASS'" in cand.retrieval_command


def test_bearer_candidate_has_curl_h_authorization():
    p = _probe(status=401, headers={"WWW-Authenticate": "Bearer"},
               url="https://t.example/")
    cand = next(c for c in detect_auth_type("https://t", probe=p)
                if c.auth_type == "bearer")
    assert "Authorization: Bearer TOKEN" in cand.retrieval_command


def test_custom_header_candidate_shows_header_curl():
    p = _probe(status=200, headers={"X-API-Key": "sample"},
               url="https://t.example/")
    cand = next(c for c in detect_auth_type("https://t", probe=p)
                if c.auth_type == "custom_header")
    assert "X-Api-Key: TOKEN" in cand.retrieval_command


def test_format_report_shows_retrieval_block_and_then_use():
    p = _probe(cookies=[("PHPSESSID", "x")], url="https://t.example/")
    cands = detect_auth_type("https://t", probe=p)
    out = format_report("https://t.example/", cands)
    assert "Retrieve the cookie:" in out
    assert "curl -ksI" in out
    # "Then use:" must follow the retrieval block, not plain "Use:"
    retrieve_idx = out.find("Retrieve the cookie:")
    then_use_idx = out.find("Then use:")
    assert retrieve_idx != -1 and then_use_idx != -1
    assert retrieve_idx < then_use_idx


def test_format_report_form_uses_log_in_label():
    html = '<form action="/l" method="POST"><input type="password"></form>'
    p = _probe(status=200, headers={"content-type": "text/html"},
               text=html, url="https://t.example/")
    cands = detect_auth_type("https://t", probe=p)
    out = format_report("https://t.example/", cands)
    assert "Log in and capture the cookie:" in out


def test_version_at_least_5_20_1():
    import core
    parts = tuple(int(p) for p in core.__version__.split(".")[:3])
    assert parts >= (5, 20, 1), (
        f"version {core.__version__} predates the #132 patch"
    )
