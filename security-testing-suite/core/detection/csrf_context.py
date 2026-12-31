"""Behaviour-based CSRF confirmation.

The legacy crawler path confirmed CSRF when a state-changing POST returned a
"success" word not present in the baseline. That request, however, was sent by
the authenticated session **carrying whatever anti-CSRF token the app issued**
and **from the same origin** -- i.e. exactly what a legitimate request looks
like. Proving that a legitimate request succeeds proves nothing about CSRF.

This module confirms CSRF the only way an HTTP client honestly can: by showing a
state-changing action STILL succeeds when the request is stripped of its
anti-CSRF token and/or sent from a cross-site ``Origin``/``Referer`` -- the
exact shape of the request a real attacker's page would issue. The confirmation
is differential:

    1. a LEGIT request (token present, same origin) must succeed -- this proves
       the action actually works, ruling out "it failed for unrelated reasons";
    2. a FORGED request must ALSO succeed and NOT be rejected -- this proves the
       protection (token and/or origin check) is absent or ineffective.

Variants, by how the app is protected:
    * token present -> strip the token (same origin) AND strip-token+cross-origin
    * no token at all -> cross-origin with no token (classic unprotected form)

If the legit request does not succeed, or the forged request is rejected
(an explicit CSRF/token error, a login redirect, a 4xx), nothing is confirmed --
the protection held. All helpers are pure and offline-testable; the driver
orchestrates them over caller-supplied ``send`` callables so the module owns no
network or session state.

SECURITY NOTE: a forged request that succeeds PERFORMS the state-changing action
(again). The caller must run this only on actions it is authorised to exercise,
as an isolated final phase, and should cap how many endpoints it forges.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum
from typing import Callable, Dict, List, Optional, Tuple


class CSRFTechnique(str, Enum):
    NO_TOKEN = "no-token"
    NO_TOKEN_CROSS_ORIGIN = "no-token-cross-origin"
    CROSS_ORIGIN_NO_PROTECTION = "cross-origin-no-protection"


# Anti-CSRF field/header names (lowercased) used to recognise and strip a token.
CSRF_TOKEN_NAMES = frozenset({
    "csrf_token", "csrftoken", "csrf", "_csrf", "csrfmiddlewaretoken",
    "authenticity_token", "__requestverificationtoken", "_token",
    "xsrf-token", "x-csrf-token", "x-xsrf-token", "x-csrftoken",
    "csrf-token", "antiforgery", "csrfkey", "nonce", "_wpnonce",
})

# Explicit success signals for a state-changing action. Curated to avoid
# ambient homepage words; confirmation still requires the LEGIT/FORGED
# differential on top of these, so a lone match is never enough by itself.
_SUCCESS_SIGNALS = [
    r'"success"\s*:\s*true',
    r'"status"\s*:\s*"?(ok|success|created|updated)"?',
    r'\b(successfully|succesfully)\b',
    r'\bhas been (created|updated|saved|deleted|added|changed|removed|sent)\b',
    r'\bwas (created|updated|saved|deleted|added|changed)\b',
    r'\b(created|updated|saved|deleted) successfully\b',
    r'\bthank you\b',
    r'"id"\s*:\s*\d+',  # a created-resource id echoed back
]

# Signals that the server REJECTED the forged request -> protection held.
_REJECTION_SIGNALS = [
    r'csrf', r'xsrf', r'\btoken\b.*\b(invalid|missing|mismatch|expired|required)\b',
    r'\b(invalid|missing|mismatch|expired)\b.*\btoken\b',
    r'forbidden', r'not\s+allowed', r'access\s+denied',
    r'invalid\s+request', r'bad\s+request', r'origin\s+not\s+allowed',
    r'referer\s+(check|mismatch|invalid)',
]

# Evil origin used for the cross-site variant. RFC 2606 reserved .example TLD,
# non-routable, unmistakable in logs.
EVIL_ORIGIN = "https://csrf-attacker.example"


@dataclass(frozen=True)
class CSRFFinding:
    technique: CSRFTechnique
    confidence: int
    evidence: str


def _search_any(patterns: List[str], text: str) -> bool:
    return any(re.search(p, text, re.I) for p in patterns)


def action_succeeded(status: Optional[int], body: Optional[str]) -> bool:
    """True if the response looks like a state-changing action that went
    through: a 2xx with an explicit success signal in the body. A redirect or a
    4xx/5xx is never a success here (a 3xx to a login page is the classic
    'session/protection kicked in' case)."""
    if status is None or not (200 <= int(status) < 300):
        return False
    return _search_any(_SUCCESS_SIGNALS, body or "")


def request_rejected(status: Optional[int], body: Optional[str]) -> bool:
    """True if the server explicitly rejected the request (CSRF/token error,
    403/forbidden, origin/referer check, or any 4xx)."""
    if status is not None and 400 <= int(status) < 500:
        return True
    return _search_any(_REJECTION_SIGNALS, body or "")


def strip_tokens(params: Dict[str, str]) -> Dict[str, str]:
    """Return a copy of ``params`` with every recognised anti-CSRF field removed."""
    return {k: v for k, v in (params or {}).items()
            if k.lower() not in CSRF_TOKEN_NAMES}


def has_csrf_token(params: Dict[str, str], headers: Optional[Dict[str, str]] = None) -> bool:
    """True if the request carries a recognised anti-CSRF token (field or header)."""
    for k in (params or {}):
        if k.lower() in CSRF_TOKEN_NAMES:
            return True
    for k in (headers or {}):
        if k.lower() in CSRF_TOKEN_NAMES:
            return True
    return False


def cross_site_headers() -> Dict[str, str]:
    """Headers a cross-site forged request carries."""
    return {"Origin": EVIL_ORIGIN, "Referer": EVIL_ORIGIN + "/"}


def confirm_forgery(legit: Tuple[Optional[int], Optional[str]],
                    forged: Tuple[Optional[int], Optional[str]]) -> bool:
    """Differential confirmation: the LEGIT request succeeded AND the FORGED
    request also succeeded and was not rejected."""
    legit_status, legit_body = legit
    forged_status, forged_body = forged
    if not action_succeeded(legit_status, legit_body):
        return False  # couldn't establish that the action works at all
    if request_rejected(forged_status, forged_body):
        return False  # protection held
    return action_succeeded(forged_status, forged_body)


# --------------------------------------------------------------------------- #
# Driver
# --------------------------------------------------------------------------- #

def probe_and_confirm_csrf(
    do_legit: Callable[[], Tuple[Optional[int], Optional[str]]],
    do_forged_no_token: Optional[Callable[[], Tuple[Optional[int], Optional[str]]]],
    do_forged_no_token_cross_origin: Optional[
        Callable[[], Tuple[Optional[int], Optional[str]]]],
    do_forged_cross_origin: Optional[
        Callable[[], Tuple[Optional[int], Optional[str]]]] = None,
    *,
    token_present: bool = True,
) -> Optional[CSRFFinding]:
    """Run the differential CSRF process over caller-supplied senders.

    ``do_legit`` performs the action as the app intends (token + same origin).
    The forged senders each perform the action in an attacker shape; pass
    ``None`` for any that does not apply. Returns the FIRST confirmed finding
    (strongest technique first), else ``None``.

    Each sender returns ``(status_code, response_body)``. The driver issues the
    legit request once and then at most one request per forged variant, so the
    number of state-changing requests is bounded and small.
    """
    legit = do_legit()
    if not action_succeeded(*legit):
        return None  # action doesn't demonstrably work -> confirm nothing

    if token_present:
        if do_forged_no_token_cross_origin is not None:
            if confirm_forgery(legit, do_forged_no_token_cross_origin()):
                return CSRFFinding(
                    CSRFTechnique.NO_TOKEN_CROSS_ORIGIN, 85,
                    "state-changing action succeeded with the CSRF token removed "
                    "AND a cross-site Origin/Referer (full forged request)")
        if do_forged_no_token is not None:
            if confirm_forgery(legit, do_forged_no_token()):
                return CSRFFinding(
                    CSRFTechnique.NO_TOKEN, 80,
                    "state-changing action succeeded with the CSRF token removed "
                    "(token not enforced server-side)")
    else:
        # No anti-CSRF token at all: the meaningful question is whether the app
        # accepts the state change from a foreign Origin (no origin/SameSite
        # defence) -- the classic unprotected-form CSRF.
        if do_forged_cross_origin is not None:
            if confirm_forgery(legit, do_forged_cross_origin()):
                return CSRFFinding(
                    CSRFTechnique.CROSS_ORIGIN_NO_PROTECTION, 75,
                    "state-changing action has no anti-CSRF token and succeeded "
                    "from a cross-site Origin/Referer")
    return None
