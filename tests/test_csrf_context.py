"""Tests for behaviour-based CSRF confirmation (core.detection.csrf_context).

The confirmation is DIFFERENTIAL: a legit request must succeed and a forged
one (token stripped and/or cross-site Origin) must also succeed without being
rejected. The "not confirmed" cases are the guard against the legacy false
positive (a normal authenticated action is not, by itself, CSRF).

Plain-assert; runs under pytest and standalone.
"""

from core.detection.csrf_context import (
    CSRFTechnique,
    action_succeeded,
    request_rejected,
    strip_tokens,
    has_csrf_token,
    cross_site_headers,
    confirm_forgery,
    probe_and_confirm_csrf,
    EVIL_ORIGIN,
)

_OK = (200, '{"success": true, "id": 42}')
_OK_WORDS = (200, "<p>Your profile has been updated successfully.</p>")
_REJECT = (403, "CSRF token missing or invalid")
_LOGIN_REDIRECT = (302, "")          # redirect, no success body
_SERVER_ERR = (500, "Internal Server Error")


# ---- primitives -------------------------------------------------------------

def test_action_succeeded_needs_2xx_and_signal():
    assert action_succeeded(*_OK) is True
    assert action_succeeded(*_OK_WORDS) is True
    assert action_succeeded(200, "nothing interesting here") is False
    assert action_succeeded(302, '{"success": true}') is False  # not 2xx
    assert action_succeeded(None, '{"success": true}') is False


def test_request_rejected_detects_protection():
    assert request_rejected(*_REJECT) is True
    assert request_rejected(403, "Forbidden") is True
    assert request_rejected(400, "") is True                      # any 4xx
    assert request_rejected(200, "Origin not allowed") is True
    assert request_rejected(200, '{"success": true}') is False


def test_strip_and_detect_tokens():
    params = {"csrf_token": "abc", "name": "x", "_token": "y", "email": "e"}
    assert has_csrf_token(params) is True
    stripped = strip_tokens(params)
    assert "csrf_token" not in stripped and "_token" not in stripped
    assert stripped == {"name": "x", "email": "e"}
    assert has_csrf_token({"name": "x"}) is False
    assert has_csrf_token({}, {"X-CSRF-Token": "h"}) is True


def test_cross_site_headers():
    h = cross_site_headers()
    assert h["Origin"] == EVIL_ORIGIN
    assert h["Referer"].startswith(EVIL_ORIGIN)


# ---- confirm_forgery --------------------------------------------------------

def test_confirm_forgery_true_when_forged_also_succeeds():
    assert confirm_forgery(_OK, _OK) is True


def test_confirm_forgery_false_when_forged_rejected():
    assert confirm_forgery(_OK, _REJECT) is False


def test_confirm_forgery_false_when_legit_never_succeeded():
    # Can't establish the action even works -> never confirm.
    assert confirm_forgery((200, "nope"), _OK) is False


def test_confirm_forgery_false_when_forged_is_login_redirect():
    assert confirm_forgery(_OK, _LOGIN_REDIRECT) is False


# ---- driver -----------------------------------------------------------------

def test_driver_confirms_no_token_cross_origin_strongest():
    finding = probe_and_confirm_csrf(
        do_legit=lambda: _OK,
        do_forged_no_token=lambda: _OK,
        do_forged_no_token_cross_origin=lambda: _OK,
        token_present=True,
    )
    assert finding is not None
    assert finding.technique == CSRFTechnique.NO_TOKEN_CROSS_ORIGIN
    assert finding.confidence == 85


def test_driver_falls_back_to_no_token_when_cross_origin_blocked():
    finding = probe_and_confirm_csrf(
        do_legit=lambda: _OK,
        do_forged_no_token=lambda: _OK_WORDS,
        do_forged_no_token_cross_origin=lambda: _REJECT,  # origin check held
        token_present=True,
    )
    assert finding is not None
    assert finding.technique == CSRFTechnique.NO_TOKEN


def test_driver_no_confirm_when_protection_holds():
    finding = probe_and_confirm_csrf(
        do_legit=lambda: _OK,
        do_forged_no_token=lambda: _REJECT,
        do_forged_no_token_cross_origin=lambda: _REJECT,
        token_present=True,
    )
    assert finding is None


def test_driver_no_confirm_when_action_does_not_work():
    # legit itself never shows success -> confirm nothing (conservative).
    calls = {"forged": 0}

    def forged():
        calls["forged"] += 1
        return _OK

    finding = probe_and_confirm_csrf(
        do_legit=lambda: (200, "irrelevant page"),
        do_forged_no_token=forged,
        do_forged_no_token_cross_origin=forged,
        token_present=True,
    )
    assert finding is None
    assert calls["forged"] == 0  # forged requests never sent if action unproven


def test_driver_no_token_app_uses_cross_origin_variant():
    finding = probe_and_confirm_csrf(
        do_legit=lambda: _OK,
        do_forged_no_token=None,
        do_forged_no_token_cross_origin=None,
        do_forged_cross_origin=lambda: _OK,
        token_present=False,
    )
    assert finding is not None
    assert finding.technique == CSRFTechnique.CROSS_ORIGIN_NO_PROTECTION
