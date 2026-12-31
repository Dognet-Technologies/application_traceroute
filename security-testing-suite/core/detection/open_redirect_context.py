"""Technique-aware open-redirect detection.

Confirms that the application redirects to an attacker-chosen domain, never on a
mere reflection or a same-site redirect:

    header-redirect -- a 3xx Location points at our unique canary domain.
    meta-refresh    -- a <meta http-equiv=refresh> targets the canary.
    js-redirect     -- window.location / location.href / location.replace to the
                       canary.

The canary is a distinctive, non-routable ``.example`` host we inject; a
redirect target containing it cannot arise naturally, so confirmation needs no
baseline. Classic bypass forms (scheme-relative ``//``, missing slash
``https:/``, backslash, whitespace) are included. Operates over a
``send(value) -> response`` boundary (the engine needs the status + Location
header, so redirects must NOT be followed). Pure helpers are offline testable.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum
from typing import Callable, List, Optional, Tuple

# Distinctive canary host (RFC 2606 reserved .example TLD -> never routable, and
# will not collide with a legitimate same-site redirect target).
CANARY = "orcanary.example"

_REDIRECT_STATUSES = {301, 302, 303, 307, 308}
_META_RE = re.compile(
    r'<meta[^>]+http-equiv=["\']?refresh["\']?[^>]*content=["\']?\s*\d+\s*;\s*url=([^"\'>\s]+)',
    re.I)
_JS_RE = re.compile(
    r'(?:window\.location|location\.href|location\.replace\s*\(|location\.assign\s*\()\s*'
    r'=?\s*["\']([^"\']+)["\']', re.I)


class RedirectTechnique(str, Enum):
    HEADER = "header-redirect"
    META = "meta-refresh"
    JS = "js-redirect"


@dataclass(frozen=True)
class RedirectFinding:
    technique: RedirectTechnique
    payload: str
    confidence: int
    evidence: str


def redirect_payloads() -> List[str]:
    """Open-redirect payloads that target the canary, with common filter bypasses.

    Each form can pass a filter the canonical ``https://<canary>/`` cannot.
    Confirmation always runs on the Location/meta/JS target the server emits,
    not on the submitted payload, so any payload that makes the server redirect
    with the canary host in its emitted URL confirms.
    """
    c = CANARY
    return [
        # Canonical
        f"https://{c}/",
        f"http://{c}/",
        f"//{c}/",
        # Missing-slash / schema confusion (open-redirect.md "Path-Based Bypasses")
        f"https:/{c}",
        f"https;/{c}",          # semicolon-instead-of-colon (CDN/proxy quirk)
        f"////{c}",             # 4-slash authority
        f"/\\{c}",              # backslash
        f"\\/\\/{c}/",          # escaped slashes
        f"/\\/{c}",
        # Encoding bypasses (open-redirect.md "Encoding Bypass Techniques")
        f"https%3A%2F%2F{c}",   # URL-encoded scheme+slashes
        f"%2F%2F{c}%2F",        # URL-encoded leading //
        # User-info parser confusion (special-character abuse)
        f"https://target.example@{c}/",
        # Trailing-junk bypasses
        f"https://{c}%2f..",
        f"https://{c}/%2e%2e",
        f"/%0a/{c}",            # newline-split
    ]


def _target_has_canary(url_value: str) -> bool:
    """True if a redirect target resolves to the canary HOST (not merely contains
    the string somewhere, which could be a reflected query param)."""
    if not url_value:
        return False
    v = url_value.strip().replace("\\", "/")
    # strip scheme
    v = re.sub(r'^[a-zA-Z][a-zA-Z0-9+.-]*:', '', v)
    m = re.match(r'/*([^/?#]+)', v)   # authority after optional leading slashes
    host = (m.group(1).lower() if m else "")
    # drop userinfo and port
    host = host.split('@')[-1].split(':')[0]
    return host == CANARY or host.endswith("." + CANARY)


def confirm_header_redirect(status_code: int, headers) -> Tuple[bool, str]:
    if status_code not in _REDIRECT_STATUSES:
        return False, ""
    loc = ""
    try:
        loc = headers.get("Location", headers.get("location", "")) or ""
    except AttributeError:
        loc = ""
    if _target_has_canary(loc):
        return True, f"{status_code} Location -> canary ({loc[:80]})"
    return False, ""


def confirm_body_redirect(body: str) -> Tuple[Optional[RedirectTechnique], str]:
    if not body:
        return None, ""
    m = _META_RE.search(body)
    if m and _target_has_canary(m.group(1)):
        return RedirectTechnique.META, f"meta-refresh -> canary ({m.group(1)[:80]})"
    for m in _JS_RE.finditer(body):
        if _target_has_canary(m.group(1)):
            return RedirectTechnique.JS, f"JS redirect -> canary ({m.group(1)[:80]})"
    return None, ""


def probe_and_confirm_open_redirect(
    send: Callable[[str], object],
    *,
    original_value: str = "",
) -> Optional[RedirectFinding]:
    """Run the open-redirect process against a ``send(value) -> response`` boundary.

    ``response`` must expose ``.status_code`` (int), ``.headers`` (mapping) and
    ``.text`` (str); redirects must NOT be followed so the 3xx Location is
    visible. Returns the FIRST confirmed :class:`RedirectFinding`, else None.
    """
    for payload in redirect_payloads():
        resp = send(payload)
        if resp is None:
            continue
        status = getattr(resp, "status_code", 0) or 0
        ok, evidence = confirm_header_redirect(status, getattr(resp, "headers", {}) or {})
        if ok:
            return RedirectFinding(RedirectTechnique.HEADER, payload, 90, evidence)
        technique, evidence = confirm_body_redirect(getattr(resp, "text", "") or "")
        if technique:
            return RedirectFinding(technique, payload, 85, evidence)
    return None
