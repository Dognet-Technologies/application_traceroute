"""Issue #138 — when form + cookie co-exist, add authenticated-cookie curl."""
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


def _form_probe(action="/login", cookie_name="PHPSESSID"):
    html = (
        f'<html><body>'
        f'<form action="{action}" method="POST">'
        f'  <input name="username">'
        f'  <input type="password" name="password">'
        f'</form></body></html>'
    )
    return _probe(
        status=200,
        headers={"content-type": "text/html"},
        text=html,
        cookies=[(cookie_name, "x")],
        url="https://target.example/signin",
    )


def test_form_plus_cookie_enriches_cookie_with_auth_retrieval():
    cands = detect_auth_type("https://target.example/signin",
                              probe=_form_probe())
    cookie = next(c for c in cands if c.auth_type == "cookie")
    assert cookie.authenticated_retrieval_command, (
        "with form+cookie, cookie candidate must carry the authenticated curl"
    )
    assert "curl -ks -c" in cookie.authenticated_retrieval_command
    assert "-X POST" in cookie.authenticated_retrieval_command
    # Login URL propagated from the form candidate (absolute form).
    assert "https://target.example/login" in cookie.authenticated_retrieval_command
    # Cookie name propagated into the final grep.
    assert "grep PHPSESSID" in cookie.authenticated_retrieval_command


def test_cookie_without_form_has_no_authenticated_retrieval():
    p = _probe(cookies=[("PHPSESSID", "x")])
    cands = detect_auth_type("https://t", probe=p)
    cookie = next(c for c in cands if c.auth_type == "cookie")
    assert cookie.authenticated_retrieval_command == "", (
        "without a form, the cookie candidate must NOT guess a login URL"
    )


def test_form_without_cookie_is_unchanged():
    html = '<form action="/l"><input type="password"></form>'
    p = _probe(status=200, headers={"content-type": "text/html"}, text=html)
    cands = detect_auth_type("https://t", probe=p)
    form = next(c for c in cands if c.auth_type == "form")
    # Form candidates never carry authenticated_retrieval_command — that
    # field is cookie-side only.
    assert form.authenticated_retrieval_command == ""


def test_cookie_name_with_underscore_propagates_to_grep():
    html = '<form action="/l"><input type="password"></form>'
    p = _probe(
        status=200,
        headers={"content-type": "text/html"},
        text=html,
        cookies=[("laravel_session", "x")],
    )
    cands = detect_auth_type("https://t", probe=p)
    cookie = next(c for c in cands if c.auth_type == "cookie")
    assert "grep laravel_session" in cookie.authenticated_retrieval_command


def test_relative_form_action_resolved_in_auth_curl():
    """Action='/x/y' must resolve against the final probe URL, not stay relative."""
    html = '<form action="/function/actSignin.php"><input type="password"></form>'
    p = _probe(
        status=200,
        headers={"content-type": "text/html"},
        text=html,
        cookies=[("PHPSESSID", "x")],
        url="https://ticket.vulnapp.id/signin.php",
    )
    cands = detect_auth_type("https://ticket.vulnapp.id/signin.php", probe=p)
    cookie = next(c for c in cands if c.auth_type == "cookie")
    assert "https://ticket.vulnapp.id/function/actSignin.php" in \
        cookie.authenticated_retrieval_command


# ─── Report rendering ──────────────────────────────────────────────────────

def test_format_report_shows_both_anonymous_and_authenticated_cookie_curls():
    cands = detect_auth_type("https://target.example/signin",
                              probe=_form_probe())
    out = format_report("https://target.example/signin", cands)
    assert "Retrieve the (guest) cookie:" in out, (
        "with authenticated variant present, the anonymous label must "
        "clarify it only yields a guest session"
    )
    assert "Or log in and capture an authenticated cookie:" in out
    assert "curl -ksI" in out              # anonymous retrieval
    assert "curl -ks -c" in out            # authenticated retrieval
    assert "-X POST" in out


def test_format_report_without_form_keeps_plain_cookie_label():
    p = _probe(cookies=[("PHPSESSID", "x")])
    cands = detect_auth_type("https://t", probe=p)
    out = format_report("https://t", cands)
    # Without a form the cookie label stays non-qualified.
    assert "Retrieve the cookie:" in out
    assert "(guest)" not in out
    assert "Or log in and capture an authenticated cookie:" not in out
