"""Issue #130 — auth-type auto-detection."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "security-testing-suite"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.auth.detect import (
    AuthCandidate,
    _Probe,
    detect_auth_type,
    format_report,
)


def _probe(status=200, headers=None, text="", cookies=None,
           url="https://target.example/"):
    return _Probe(
        final_url=url,
        status_code=status,
        headers=dict(headers or {}),
        text=text,
        cookies=list(cookies or []),
    )


# ─── WWW-Authenticate (basic / bearer / ntlm) ───────────────────────────────

def test_basic_auth_detected_on_401_with_basic_challenge():
    p = _probe(status=401, headers={"WWW-Authenticate": 'Basic realm="x"'})
    cands = detect_auth_type("https://x", probe=p)
    types = [c.auth_type for c in cands]
    assert "basic" in types
    basic = next(c for c in cands if c.auth_type == "basic")
    assert basic.confidence == 95
    assert "--auth-type basic" in basic.suggested_flags


def test_bearer_detected_on_401_with_bearer_challenge():
    p = _probe(status=401, headers={"WWW-Authenticate": 'Bearer realm="api"'})
    cands = detect_auth_type("https://x", probe=p)
    types = [c.auth_type for c in cands]
    assert "bearer" in types


def test_both_basic_and_bearer_reported_when_both_offered():
    p = _probe(status=401,
               headers={"WWW-Authenticate": 'Basic realm="x", Bearer realm="y"'})
    cands = detect_auth_type("https://x", probe=p)
    types = [c.auth_type for c in cands]
    assert "basic" in types and "bearer" in types


def test_ntlm_reported_as_custom_header_with_warning_note():
    p = _probe(status=401, headers={"WWW-Authenticate": "Negotiate, NTLM"})
    cands = detect_auth_type("https://x", probe=p)
    ntlm = next((c for c in cands if c.auth_type == "custom_header"), None)
    assert ntlm is not None
    assert "NTLM" in ntlm.notes or "Negotiate" in ntlm.notes


def test_no_challenge_no_basic_bearer_candidates():
    p = _probe(status=200, headers={"content-type": "text/plain"}, text="hello")
    cands = detect_auth_type("https://x", probe=p)
    assert not any(c.auth_type in ("basic", "bearer") for c in cands)


# ─── Login form detection ───────────────────────────────────────────────────

def test_login_form_detected_with_password_input():
    html = (
        '<html><body>'
        '<form action="/login" method="POST">'
        '  <input name="user">'
        '  <input type="password" name="pw">'
        '  <button>go</button>'
        '</form></body></html>'
    )
    p = _probe(status=200, headers={"content-type": "text/html"}, text=html,
               url="https://target.example/")
    cands = detect_auth_type("https://target.example/", probe=p)
    form = next((c for c in cands if c.auth_type == "form"), None)
    assert form is not None
    assert form.confidence == 90
    # action resolved against final_url
    assert "https://target.example/login" in " ".join(form.suggested_flags)


def test_form_without_password_input_is_not_login():
    html = '<form action="/search"><input name="q"><button>go</button></form>'
    p = _probe(status=200, headers={"content-type": "text/html"}, text=html)
    cands = detect_auth_type("https://x", probe=p)
    assert not any(c.auth_type == "form" for c in cands)


def test_form_with_absolute_action_preserved():
    html = ('<form action="https://sso.example/login" method="POST">'
            '<input type="password"></form>')
    p = _probe(status=200, headers={"content-type": "text/html"}, text=html)
    cands = detect_auth_type("https://x", probe=p)
    form = next(c for c in cands if c.auth_type == "form")
    assert "https://sso.example/login" in " ".join(form.suggested_flags)


# ─── Session cookies ────────────────────────────────────────────────────────

def test_phpsessid_cookie_proposes_cookie_auth():
    p = _probe(status=200, cookies=[("PHPSESSID", "abc123")])
    cands = detect_auth_type("https://x", probe=p)
    cookie = next((c for c in cands if c.auth_type == "cookie"), None)
    assert cookie is not None
    assert "PHPSESSID" in " ".join(cookie.suggested_flags)


def test_analytics_cookie_does_not_propose_cookie_auth():
    p = _probe(status=200, cookies=[("_ga", "GA1.1.x"), ("ab_test", "v2")])
    cands = detect_auth_type("https://x", probe=p)
    assert not any(c.auth_type == "cookie" for c in cands)


def test_jsessionid_treated_as_session_cookie():
    p = _probe(status=200, cookies=[("JSESSIONID", "xxx")])
    cands = detect_auth_type("https://x", probe=p)
    assert any(c.auth_type == "cookie" for c in cands)


# ─── Custom header hints ────────────────────────────────────────────────────

def test_x_api_key_response_header_hints_custom_header_auth():
    p = _probe(status=200, headers={"X-API-Key": "sample"})
    cands = detect_auth_type("https://x", probe=p)
    ch = next((c for c in cands if c.auth_type == "custom_header"), None)
    assert ch is not None
    assert ch.confidence == 40
    assert "X-Api-Key" in " ".join(ch.suggested_flags)


# ─── External IdP note ──────────────────────────────────────────────────────

def test_microsoftonline_redirect_adds_external_idp_note():
    p = _probe(status=200,
               url="https://login.microsoftonline.com/common/oauth2/authorize",
               text="<html>sign in</html>")
    cands = detect_auth_type("https://orig", probe=p)
    ext = [c for c in cands if c.auth_type == "external_idp"]
    assert ext, "microsoftonline.com must trip the external IdP check"


# ─── Ordering + report formatting ───────────────────────────────────────────

def test_candidates_sorted_by_confidence_descending():
    html = '<form action="/l"><input type="password"></form>'
    p = _probe(
        status=401,
        headers={"WWW-Authenticate": "Basic", "content-type": "text/html"},
        text=html,
        cookies=[("PHPSESSID", "x")],
    )
    cands = detect_auth_type("https://x", probe=p)
    confs = [c.confidence for c in cands if c.auth_type != "external_idp"]
    assert confs == sorted(confs, reverse=True)
    assert cands[0].auth_type == "basic"  # 95 wins over form 90 wins over cookie 60


def test_format_report_shows_best_and_also_plausible():
    html = '<form action="/login"><input type="password"></form>'
    p = _probe(status=200, headers={"content-type": "text/html"}, text=html,
               cookies=[("PHPSESSID", "x")])
    cands = detect_auth_type("https://x", probe=p)
    out = format_report("https://x", cands)
    assert "Best match: form" in out
    assert "Also plausible" in out
    assert "cookie" in out


def test_format_report_when_nothing_matched_explains_what_to_do():
    out = format_report("https://blank.example", [])
    assert "No auth mechanism matched" in out
    assert "sub-page" in out.lower() or "login surface" in out.lower()


def test_format_report_rules_out_basic_bearer_when_absent():
    html = '<form action="/l"><input type="password"></form>'
    p = _probe(status=200, headers={"content-type": "text/html"}, text=html)
    cands = detect_auth_type("https://x", probe=p)
    out = format_report("https://x", cands)
    assert "Ruled out: basic, bearer" in out
