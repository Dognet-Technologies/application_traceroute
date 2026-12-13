"""Issue #142 — form-auth loop auto-detects field names + rejects failure URLs."""
import inspect
import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1] / "security-testing-suite"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.crawler import smart_vuln_crawler2 as swc
from core.fusion import orchestrator as fus_orch


# ─── Source-anchored tests for the re-auth parser ──────────────────────────

def test_form_parser_captures_text_and_password_field_names():
    src = inspect.getsource(swc.AuthenticationManager.setup_form_auth)
    assert "detected_user_field_name" in src, (
        "form auth must auto-detect the identifier input name (#142)"
    )
    assert "detected_secret_field_name" in src, (
        "form auth must auto-detect the password input name (#142)"
    )


def test_form_parser_recognizes_email_tel_url_as_identifier_candidates():
    src = inspect.getsource(swc.AuthenticationManager.setup_form_auth)
    assert "'text'" in src and "'email'" in src and "'tel'" in src, (
        "identifier candidates must include common HTML5 input types (#142)"
    )


def test_form_defaults_no_longer_hardcoded_at_arg_read():
    src = inspect.getsource(swc.AuthenticationManager.setup_form_auth)
    assert "config.get('username_field', 'username')" not in src
    assert "config.get('password_field', 'password')" not in src


def test_form_fallback_to_username_password_when_nothing_detected():
    src = inspect.getsource(swc.AuthenticationManager.setup_form_auth)
    assert "or 'username'" in src
    assert "or 'password'" in src


# ─── Login-success failure markers ──────────────────────────────────────────

def _stub_crawler():
    """Minimal AuthenticationManager that doesn't run __init__."""
    return swc.AuthenticationManager.__new__(swc.AuthenticationManager)


def _resp(url, text="", status=200):
    return SimpleNamespace(url=url, text=text, status_code=status)


def test_check_login_success_rejects_status_failed():
    c = _stub_crawler()
    resp = _resp("https://t/signin.php?status=failed")
    assert c._check_login_success(
        resp, {"login_url": "https://t/function/actSignin.php"}
    ) is False


def test_check_login_success_rejects_error_1():
    c = _stub_crawler()
    resp = _resp("https://t/login?error=1")
    assert c._check_login_success(
        resp, {"login_url": "https://t/login_action"}
    ) is False


def test_check_login_success_rejects_rails_error():
    c = _stub_crawler()
    resp = _resp("https://t/users/sign_in?error")
    assert c._check_login_success(
        resp, {"login_url": "https://t/users/sign_in"}
    ) is False


def test_check_login_success_rejects_signin_like_redirect():
    """Pre-#142 'signin.php' redirect false-positived because only 'login'
    was recognized as a login-page hint."""
    c = _stub_crawler()
    resp = _resp("https://t/signin.php?status=failed")
    config = {"login_url": "https://t/action/login.php"}
    assert c._check_login_success(resp, config) is False


def test_check_login_success_accepts_real_dashboard_redirect():
    c = _stub_crawler()
    resp = _resp("https://t/dashboard")
    assert c._check_login_success(
        resp, {"login_url": "https://t/signin"}
    ) is True


def test_check_login_success_accepts_bare_homepage_redirect():
    c = _stub_crawler()
    resp = _resp("https://t/")
    assert c._check_login_success(
        resp, {"login_url": "https://t/auth/session"}
    ) is True


# ─── CLI flag plumbing ─────────────────────────────────────────────────────

def test_fusion_cli_exposes_auth_username_and_password_field():
    src = inspect.getsource(fus_orch)
    assert "'--auth-username-field'" in src, (
        "fusion CLI must expose --auth-username-field (#142)"
    )
    assert "'--auth-password-field'" in src, (
        "fusion CLI must expose --auth-password-field (#142)"
    )


def test_build_auth_config_propagates_field_overrides():
    args = SimpleNamespace(
        auth_config=None, auth_type="form",
        auth_username="u", auth_password="p", auth_token=None,
        auth_login_url="https://t/login", auth_cookies=None, auth_headers=None,
        auth_username_field="user[email]",
        auth_password_field="user[password]",
    )
    cfg = fus_orch._build_auth_config(args)
    assert cfg is not None
    assert cfg["username_field"] == "user[email]"
    assert cfg["password_field"] == "user[password]"


def test_build_auth_config_omits_overrides_when_unset():
    args = SimpleNamespace(
        auth_config=None, auth_type="form",
        auth_username="u", auth_password="p", auth_token=None,
        auth_login_url="https://t/login", auth_cookies=None, auth_headers=None,
        auth_username_field=None, auth_password_field=None,
    )
    cfg = fus_orch._build_auth_config(args)
    assert "username_field" not in cfg
    assert "password_field" not in cfg


def test_version_at_least_5_20_6():
    import core
    parts = tuple(int(p) for p in core.__version__.split(".")[:3])
    assert parts >= (5, 20, 6), f"version {core.__version__} predates #142"
