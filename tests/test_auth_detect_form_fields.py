"""Issue #140 — per-site login curl: real field names + CSRF two-step."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "security-testing-suite"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.auth.detect import (
    _Probe,
    _build_login_curl,
    _parse_form_inputs,
    detect_auth_type,
    format_report,
)


def _probe(html: str, url: str = "https://target.example/signin",
           cookies=None):
    return _Probe(
        final_url=url, status_code=200,
        headers={"content-type": "text/html"},
        text=html, cookies=list(cookies or []),
    )


# ─── Input parsing ──────────────────────────────────────────────────────────

def test_parse_identifier_and_password_from_simple_form():
    body = (
        '<input name="email" type="text">'
        '<input name="password" type="password">'
        '<button>go</button>'
    )
    out = _parse_form_inputs(body)
    assert out["identifier"] == "email"
    assert out["password"] == "password"
    assert out["hidden"] == []
    assert out["token_field"] is None


def test_parse_form_with_username_user_login_variants():
    for id_name in ("username", "user", "login", "email", "userid"):
        body = f'<input name="{id_name}"><input name="pwd" type="password">'
        out = _parse_form_inputs(body)
        assert out["identifier"] == id_name
        assert out["password"] == "pwd"


def test_parse_ignores_submit_button_file_reset_inputs():
    body = (
        '<input type="submit" name="go">'
        '<input type="button" name="help">'
        '<input type="file" name="avatar">'
        '<input type="reset" name="clear">'
        '<input name="email">'
        '<input type="password" name="pw">'
    )
    out = _parse_form_inputs(body)
    assert out["identifier"] == "email", "non-interactive inputs must be skipped"


def test_parse_collects_hidden_inputs():
    body = (
        '<input type="hidden" name="return_url" value="/">'
        '<input type="hidden" name="state" value="xyz">'
        '<input name="email">'
        '<input type="password" name="pw">'
    )
    out = _parse_form_inputs(body)
    assert ("return_url", "/") in out["hidden"]
    assert ("state", "xyz") in out["hidden"]


def test_parse_detects_csrf_token_hint():
    cases = [
        "csrf_token", "_token", "authenticity_token",
        "csrfmiddlewaretoken", "requestverificationtoken",
        "xsrf", "nonce",
    ]
    for tok_name in cases:
        body = (
            f'<input type="hidden" name="{tok_name}" value="xyz">'
            '<input name="email">'
            '<input type="password" name="pw">'
        )
        out = _parse_form_inputs(body)
        assert out["token_field"] == tok_name, (
            f"token hint '{tok_name}' not detected"
        )


def test_parse_ignores_non_token_hidden_as_token():
    body = (
        '<input type="hidden" name="return_url" value="/">'
        '<input name="email"><input type="password" name="pw">'
    )
    out = _parse_form_inputs(body)
    assert out["token_field"] is None


# ─── Curl builder ──────────────────────────────────────────────────────────

def test_build_post_curl_without_csrf():
    curl = _build_login_curl(
        login_url="https://t/actSignin.php",
        form_page="https://t/signin.php",
        method="POST",
        identifier="email", password="password", token_field=None,
    )
    assert "-X POST 'https://t/actSignin.php'" in curl
    assert "--data-urlencode 'email=USER'" in curl
    assert "--data-urlencode 'password=PASS'" in curl
    # No two-step markers
    assert "/tmp/login_page.html" not in curl
    assert "TOKEN=" not in curl


def test_build_post_curl_with_csrf_is_two_step():
    curl = _build_login_curl(
        login_url="https://t/login",
        form_page="https://t/signin",
        method="POST",
        identifier="email", password="password",
        token_field="csrf_token",
    )
    # Step 1: GET the form page, dump to tmp, grep the token
    assert "curl -ks -c /tmp/auth_cookies.txt 'https://t/signin'" in curl
    assert "/tmp/login_page.html" in curl
    assert "TOKEN=" in curl
    assert "name=\"csrf_token\"" in curl
    # Step 2: POST with -b to reuse the cookie jar + token
    assert "-b /tmp/auth_cookies.txt" in curl
    assert "--data-urlencode \"csrf_token=$TOKEN\"" in curl


def test_build_get_method_uses_dash_g_and_data_urlencode():
    curl = _build_login_curl(
        login_url="https://t/login",
        form_page="https://t/login",
        method="GET",
        identifier="user", password="pass", token_field=None,
    )
    assert "-G 'https://t/login'" in curl
    assert "--data-urlencode 'user=USER'" in curl


def test_build_curl_falls_back_when_field_names_missing():
    curl = _build_login_curl(
        login_url="https://t/", form_page="https://t/",
        method="POST", identifier=None, password=None, token_field=None,
    )
    assert "username=USER" in curl
    assert "password=PASS" in curl


# ─── Integration: detect_auth_type returns the per-site curl ───────────────

def test_ticket_vulnapp_shape_uses_email_field():
    """Mirror ticket.vulnapp.id/signin.php structure."""
    html = (
        '<html><body>'
        '<form action="/function/actSignin.php" method="POST">'
        '  <input name="email" type="email">'
        '  <input name="password" type="password">'
        '  <button>Sign in</button>'
        '</form></body></html>'
    )
    cands = detect_auth_type(
        "https://ticket.vulnapp.id/signin.php",
        probe=_probe(html, url="https://ticket.vulnapp.id/signin.php"),
    )
    form = next(c for c in cands if c.auth_type == "form")
    assert "--data-urlencode 'email=USER'" in form.retrieval_command
    assert "--data-urlencode 'password=PASS'" in form.retrieval_command
    assert "https://ticket.vulnapp.id/function/actSignin.php" in form.retrieval_command
    # Evidence must announce the real field names
    assert "identifier='email'" in form.evidence
    assert "password='password'" in form.evidence


def test_form_with_csrf_emits_two_step_curl_in_report():
    html = (
        '<form action="/login" method="POST">'
        '  <input type="hidden" name="_token" value="abc123">'
        '  <input name="email">'
        '  <input type="password" name="password">'
        '</form>'
    )
    cands = detect_auth_type("https://t/", probe=_probe(html, url="https://t/signin"))
    form = next(c for c in cands if c.auth_type == "form")
    assert "name=\"_token\"" in form.retrieval_command
    assert "TOKEN=" in form.retrieval_command
    assert "csrf='_token'" in form.evidence
    # Report mentions the token-field in the notes
    out = format_report("https://t/", cands)
    assert "_token" in out


def test_cookie_authenticated_retrieval_inherits_real_fields():
    html = (
        '<form action="/function/actSignin.php" method="POST">'
        '  <input name="email" type="email">'
        '  <input name="password" type="password">'
        '</form>'
    )
    probe = _probe(html, url="https://t/signin",
                   cookies=[("PHPSESSID", "x")])
    cands = detect_auth_type("https://t/signin", probe=probe)
    cookie = next(c for c in cands if c.auth_type == "cookie")
    assert "--data-urlencode 'email=USER'" in cookie.authenticated_retrieval_command
    assert "grep PHPSESSID" in cookie.authenticated_retrieval_command
    # The anonymous retrieval still exists and is distinct
    assert cookie.retrieval_command
    assert cookie.retrieval_command != cookie.authenticated_retrieval_command
