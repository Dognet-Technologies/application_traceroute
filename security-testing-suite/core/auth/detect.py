"""Issue #130 — auth-type auto-detection.

Takes a target URL, does one unauthenticated GET, and ranks the plausible
authentication mechanisms with evidence + ready-to-use CLI flags.

Pure-ish: the HTTP fetch is isolated in :func:`_probe`, which the tests
replace with a fake response object. Everything downstream (scoring,
formatting) is a plain function over dataclasses.

Ordering of signals matters: a target with BOTH a 401 Basic challenge AND an
HTML login form reports both, highest-confidence first. The caller picks.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Iterable, List, Optional
from urllib.parse import urljoin, urlparse

# TLS verification: default False (misconfigured targets are in-scope for a
# security scanner — a self-signed or expired cert must not block the probe).
# Set SECSUITE_VERIFY_TLS=1 to turn verification on for scans against a
# properly-provisioned staging environment. Pattern shared with the crawler
# and the rest of the fusion layer.
_VERIFY_TLS = os.environ.get("SECSUITE_VERIFY_TLS", "").strip().lower() in (
    "1", "true", "yes", "on",
)

# Cookie name patterns that typically carry a session (post-login) rather than
# a mere analytics identifier. Order-independent, case-insensitive match.
_SESSION_COOKIE_PATTERNS = (
    "phpsessid", "jsessionid", "aspsessionid", "asp.net_sessionid",
    "session", "sessionid", "sess_id", "sess", "sid",
    "auth", "authtoken", "auth_token", "token", "access_token",
    "connect.sid", "laravel_session", "ci_session",
    "remember_token",  # Laravel / Rails "remember me"
    "_rails_session",
    "flask-session", "flask_session",
)

# Response headers that hint at an API-key / custom-header auth model.
_CUSTOM_HEADER_HINTS = (
    "x-api-key", "x-auth-token", "x-access-token", "x-csrf-token",
    "x-amz-security-token", "x-subject-token",
)


@dataclass
class AuthCandidate:
    """One plausible authentication mechanism for the target."""
    auth_type: str                 # one of: basic, bearer, form, cookie, custom_header
    confidence: int                # 0–100
    evidence: str                  # what triggered the match
    suggested_flags: List[str] = field(default_factory=list)
    notes: str = ""
    # Issue #132: a ready-to-paste curl command that actually *obtains* the
    # value the `--auth-*` flag needs (cookie, token, etc.). Not every type
    # has one — e.g. basic/bearer, where the user already holds the secret.
    retrieval_command: str = ""
    # Issue #138: for the `cookie` type, the anonymous retrieval above only
    # captures a GUEST session, which the target discards on protected
    # endpoints. When a login form is also detected, this field carries the
    # curl that POSTs credentials and captures the AUTHENTICATED session
    # cookie — the value the scanner actually needs for deep coverage.
    authenticated_retrieval_command: str = ""


@dataclass
class _Probe:
    """Minimal abstraction over a requests response + fetched URL."""
    final_url: str
    status_code: int
    headers: dict
    text: str
    cookies: list   # list of (name, value) pairs
    # Issue #147: when the probe couldn't reach the target or the server
    # returned a body we can't classify (5xx), carry a human-readable
    # diagnosis so format_report can surface it instead of saying
    # "no auth matched" — which pins the blame on the probe, not the target.
    error: Optional[str] = None

    @property
    def content_type(self) -> str:
        return (self.headers.get("content-type") or "").lower()

    @property
    def is_server_error(self) -> bool:
        return 500 <= self.status_code < 600


def _unreachable(url: str, error: str) -> _Probe:
    """Factory for a probe that never completed a round-trip."""
    return _Probe(
        final_url=url, status_code=0, headers={},
        text="", cookies=[], error=error,
    )


def _probe(url: str, session=None, timeout: float = 10.0) -> _Probe:
    """Do one unauthenticated GET and return a normalized probe record.

    The scanner session's auth config, if any, is *bypassed* here: we want to
    see how the target reacts to an anonymous client. TLS verification follows
    the suite-wide SECSUITE_VERIFY_TLS env (default off, on for staging).
    Network-level failures are not raised — they end up in :attr:`_Probe.error`
    so the diagnostic layer can report them honestly (issue #147).
    """
    import requests
    s = session or requests.Session()
    try:
        r = s.get(url, timeout=timeout, verify=_VERIFY_TLS, allow_redirects=True)
    except requests.exceptions.SSLError as e:
        return _unreachable(url, f"TLS handshake failed: {e.__class__.__name__}")
    except requests.exceptions.ConnectTimeout:
        return _unreachable(url, f"target connect-timed out after {timeout}s")
    except requests.exceptions.ReadTimeout:
        return _unreachable(url, f"target read-timed out after {timeout}s")
    except requests.exceptions.ConnectionError:
        return _unreachable(
            url, "connection refused / DNS failure / network unreachable"
        )
    except requests.exceptions.RequestException as e:
        return _unreachable(url, f"request error: {e.__class__.__name__}")
    return _Probe(
        final_url=str(r.url),
        status_code=r.status_code,
        headers={k: v for k, v in r.headers.items()},
        text=r.text or "",
        cookies=[(c.name, c.value) for c in (r.cookies or [])],
    )


# ─── scoring helpers ────────────────────────────────────────────────────────

def _check_www_authenticate(probe: _Probe) -> List[AuthCandidate]:
    """Extract Basic / Bearer / NTLM / Negotiate candidates from a 401."""
    out: List[AuthCandidate] = []
    if probe.status_code not in (401, 407):
        return out
    wwa = (probe.headers.get("www-authenticate")
           or probe.headers.get("WWW-Authenticate") or "").lower()
    if not wwa:
        return out

    if "basic" in wwa:
        out.append(AuthCandidate(
            auth_type="basic", confidence=95,
            evidence=f"WWW-Authenticate: {wwa!r} on {probe.status_code}",
            suggested_flags=["--auth-type basic", "--auth-username USER",
                             "--auth-password PASS"],
            # You already hold USER/PASS — curl just shows how they ride.
            retrieval_command=(
                f"curl -ksI -u 'USER:PASS' {probe.final_url!r}"
            ),
        ))
    if "bearer" in wwa:
        out.append(AuthCandidate(
            auth_type="bearer", confidence=95,
            evidence=f"WWW-Authenticate: {wwa!r} on {probe.status_code}",
            suggested_flags=["--auth-type bearer", "--auth-token TOKEN"],
            retrieval_command=(
                f"curl -ksI -H 'Authorization: Bearer TOKEN' {probe.final_url!r}"
            ),
        ))
    if "ntlm" in wwa or "negotiate" in wwa:
        out.append(AuthCandidate(
            auth_type="custom_header", confidence=50,
            evidence=f"WWW-Authenticate: {wwa!r} on {probe.status_code}",
            suggested_flags=["# NTLM/Negotiate: no native support — pass an "
                             "already-negotiated token via custom_header, or "
                             "front the target with a proxy that handles it"],
            notes="NTLM/Negotiate requires a stateful handshake not covered by "
                  "the suite's native auth types.",
        ))
    return out


_FORM_INPUT_PASSWORD_RE = re.compile(
    r'<input\b[^>]*\btype\s*=\s*["\']?password["\']?',
    re.IGNORECASE | re.DOTALL,
)
_FORM_TAG_RE = re.compile(
    r'<form\b[^>]*>(.*?)</form>',
    re.IGNORECASE | re.DOTALL,
)
_FORM_ACTION_RE = re.compile(
    r'\baction\s*=\s*["\']([^"\']*)["\']',
    re.IGNORECASE,
)
_FORM_METHOD_RE = re.compile(
    r'\bmethod\s*=\s*["\']([^"\']*)["\']',
    re.IGNORECASE,
)
# Issue #140: extract every <input> tag so we can propose a login curl
# with the REAL field names (not the generic username/password placeholders).
_FORM_INPUT_TAG_RE = re.compile(r'<input\b([^>]*?)/?>', re.IGNORECASE | re.DOTALL)
_TOKEN_FIELD_HINTS = (
    "csrf", "token", "_token", "authenticity_token", "xsrf", "nonce",
    "requestverificationtoken",
)


def _attr(attrs: str, key: str) -> Optional[str]:
    """Return the value of HTML attribute ``key`` from a raw attribute string."""
    m = re.search(
        rf'\b{re.escape(key)}\s*=\s*(?:"([^"]*)"|\'([^\']*)\'|(\S+))',
        attrs, re.IGNORECASE,
    )
    if not m:
        return None
    return m.group(1) if m.group(1) is not None \
        else m.group(2) if m.group(2) is not None \
        else m.group(3)


def _parse_form_inputs(form_body: str) -> dict:
    """Extract the input shape of the matched login form.

    Returns ``{identifier, password, hidden, token_field}``:

    - ``identifier``: name of the first non-password / non-hidden /
      non-submit input, treated as the login identifier (e.g. ``email``,
      ``username``, ``login``). ``None`` if no obvious candidate.
    - ``password``: name of the password input. ``None`` if missing
      (shouldn't happen — the caller already matched one).
    - ``hidden``: list of ``(name, value)`` pairs from hidden inputs.
    - ``token_field``: the hidden input whose name looks like a CSRF
      token, or ``None``.
    """
    identifier = password_field = token_field = None
    hidden: list = []
    for m in _FORM_INPUT_TAG_RE.finditer(form_body):
        attrs = m.group(1) or ""
        itype = (_attr(attrs, "type") or "text").lower()
        iname = _attr(attrs, "name")
        ivalue = _attr(attrs, "value") or ""
        if not iname:
            continue
        if itype == "password":
            if password_field is None:
                password_field = iname
        elif itype == "hidden":
            hidden.append((iname, ivalue))
            if token_field is None and any(
                hint in iname.lower() for hint in _TOKEN_FIELD_HINTS
            ):
                token_field = iname
        elif itype in ("submit", "button", "image", "reset", "file"):
            continue
        else:
            if identifier is None:
                identifier = iname
    return {
        "identifier": identifier,
        "password": password_field,
        "hidden": hidden,
        "token_field": token_field,
    }


def _build_login_curl(*, login_url: str, form_page: str, method: str,
                      identifier: str, password: str,
                      token_field: Optional[str]) -> str:
    """Render the per-site login curl.

    Three shapes:

    - method=POST without CSRF: single curl with ``--data-urlencode``
    - method=POST with CSRF: GET the form page first (captures session
      cookie + lets ``grep`` extract the token), then POST with the token
    - method=GET: single curl with URL-encoded query params
    """
    id_field = identifier or "username"
    pw_field = password or "password"
    if method == "GET":
        return (
            f"curl -ks -c /tmp/auth_cookies.txt -G {login_url!r} "
            f"--data-urlencode '{id_field}=USER' "
            f"--data-urlencode '{pw_field}=PASS' "
            f"-o /dev/null && cat /tmp/auth_cookies.txt"
        )
    if token_field:
        return (
            # 1) Fetch the form page: captures session cookie into the jar
            #    and gives us the HTML to grep the CSRF token from.
            f"curl -ks -c /tmp/auth_cookies.txt {form_page!r} "
            f"-o /tmp/login_page.html && \\\n"
            f"TOKEN=$(grep -oE 'name=\"{token_field}\"[^>]*value=\"[^\"]+\"' "
            f"/tmp/login_page.html | sed -E 's/.*value=\"([^\"]+)\".*/\\1/') "
            f"&& \\\n"
            # 2) POST with credentials + the just-captured token, reusing
            #    the same cookie jar so the session cookie is sent back.
            f"curl -ks -b /tmp/auth_cookies.txt -c /tmp/auth_cookies.txt "
            f"-X POST {login_url!r} "
            f"--data-urlencode '{id_field}=USER' "
            f"--data-urlencode '{pw_field}=PASS' "
            f"--data-urlencode \"{token_field}=$TOKEN\" "
            f"-o /dev/null && cat /tmp/auth_cookies.txt"
        )
    return (
        f"curl -ks -c /tmp/auth_cookies.txt -X POST {login_url!r} "
        f"--data-urlencode '{id_field}=USER' "
        f"--data-urlencode '{pw_field}=PASS' "
        f"-o /dev/null && cat /tmp/auth_cookies.txt"
    )


def _check_login_form(probe: _Probe) -> List[AuthCandidate]:
    """Look for a <form> containing <input type=password>."""
    if "html" not in probe.content_type and not probe.text.lstrip().startswith(
            ("<!DOCTYPE", "<html", "<HTML")):
        return []
    # Use a regex-only scan (no new dep) because the suite can't assume
    # BeautifulSoup is installed on every host.
    for match in _FORM_TAG_RE.finditer(probe.text):
        # The match includes the opening <form …> + the body up to </form>.
        full = probe.text[match.start():match.end()]
        if not _FORM_INPUT_PASSWORD_RE.search(full):
            continue
        # Extract action/method from the opening tag only.
        open_tag_end = full.find(">")
        open_tag = full[:open_tag_end + 1]
        body = full[open_tag_end + 1:]
        action_m = _FORM_ACTION_RE.search(open_tag)
        method_m = _FORM_METHOD_RE.search(open_tag)
        action = action_m.group(1) if action_m else ""
        method = (method_m.group(1).upper() if method_m else "GET")
        login_url = urljoin(probe.final_url, action) if action else probe.final_url
        inputs = _parse_form_inputs(body)
        # Issue #140: build a site-specific curl using the real field names
        # read from the form (no more generic username/password). If a hidden
        # input looks like a CSRF token, emit a two-step curl that first
        # GETs the form page to capture the token + session cookie.
        retrieval = _build_login_curl(
            login_url=login_url,
            form_page=probe.final_url,
            method=method,
            identifier=inputs["identifier"],
            password=inputs["password"],
            token_field=inputs["token_field"],
        )
        id_field = inputs["identifier"] or "username"
        pw_field = inputs["password"] or "password"
        note_bits = [
            f"Login form uses fields '{id_field}' + '{pw_field}' "
            "(extracted from the HTML — use these exact names)."
        ]
        if inputs["token_field"]:
            note_bits.append(
                f"CSRF token field '{inputs['token_field']}' detected — the "
                "curl is a two-step flow: GET the form page to capture the "
                "token into a variable, then POST credentials + token."
            )
        return [AuthCandidate(
            auth_type="form", confidence=90,
            evidence=f"<form action={login_url!r} method={method!r}> "
                     f"with identifier='{id_field}', password='{pw_field}'"
                     + (f", csrf='{inputs['token_field']}'"
                        if inputs['token_field'] else ""),
            suggested_flags=[
                "--auth-type form",
                f"--auth-login-url {login_url!r}",
                "--auth-username USER",
                "--auth-password PASS",
            ],
            notes=" ".join(note_bits),
            retrieval_command=retrieval,
        )]
    return []


def _looks_like_session_cookie(name: str) -> bool:
    n = name.lower()
    return any(p in n for p in _SESSION_COOKIE_PATTERNS)


def _check_session_cookie(probe: _Probe) -> List[AuthCandidate]:
    session_cookies = [n for n, _v in probe.cookies if _looks_like_session_cookie(n)]
    if not session_cookies:
        return []
    names = ", ".join(sorted(set(session_cookies)))
    cookie_name = session_cookies[0]
    return [AuthCandidate(
        auth_type="cookie", confidence=60,
        evidence=f"session-like cookie set anonymously: {names}",
        suggested_flags=[
            "--auth-type cookie",
            f"--auth-cookies '{cookie_name}=<value-from-curl-below>'",
        ],
        notes="A session cookie doesn't mean login already happened — use "
              "--auth-type cookie only when you already have a valid "
              "authenticated cookie to inject.",
        # Issue #132: HEAD request captures the Set-Cookie without downloading
        # the body. The grep handles multi-line Set-Cookie headers and keeps
        # only the one matching the detected session cookie name.
        retrieval_command=(
            f"curl -ksI {probe.final_url!r} "
            f"| grep -i '^set-cookie:.*{cookie_name}'"
        ),
    )]


def _check_custom_header_hint(probe: _Probe) -> List[AuthCandidate]:
    header_names_lc = {k.lower() for k in probe.headers}
    hits = sorted(header_names_lc & set(_CUSTOM_HEADER_HINTS))
    if not hits:
        return []
    header = hits[0].title()
    return [AuthCandidate(
        auth_type="custom_header", confidence=40,
        evidence=f"response carries header(s): {', '.join(hits)}",
        suggested_flags=[
            "--auth-type custom_header",
            f"--auth-headers '{header}: <token>'",
        ],
        notes="The target echoes/sets an API-key-ish header. Confirm it is "
              "actually REQUIRED for access before relying on it.",
        # Issue #132: show how the header rides on a real request.
        retrieval_command=(
            f"curl -ksI -H '{header}: TOKEN' {probe.final_url!r}"
        ),
    )]


def _check_external_idp_redirect(probe: _Probe) -> Optional[AuthCandidate]:
    """OAuth / OIDC / SAML redirects to an external IdP — noted, not matched."""
    final = urlparse(probe.final_url)
    text_lower = probe.text.lower() if probe.text else ""
    hints = []
    if "openid-configuration" in text_lower or "openid connect" in text_lower:
        hints.append("OpenID Connect")
    if "/oauth/authorize" in text_lower or "oauth2" in text_lower:
        hints.append("OAuth 2")
    if "samlresponse" in text_lower or "saml2" in text_lower:
        hints.append("SAML 2")
    # Also check if the final URL is a well-known IdP host.
    for idp in ("login.microsoftonline.com", "accounts.google.com",
                "okta.com", "auth0.com", "login.salesforce.com"):
        if idp in final.netloc:
            hints.append(f"IdP: {idp}")
    if not hints:
        return None
    return AuthCandidate(
        auth_type="external_idp",
        confidence=0,  # informative, not a scanner-usable type
        evidence="; ".join(hints),
        suggested_flags=[
            "# External identity provider — the suite's native types won't "
            "complete this flow. Grab a valid session cookie or bearer "
            "token out-of-band and inject it via --auth-type cookie "
            "or --auth-type bearer."
        ],
        notes="External IdP flows (OAuth/OIDC/SAML) are out of scope for "
              "credential-based native auth.",
    )


# ─── public API ─────────────────────────────────────────────────────────────

def detect_auth_type(url: str, *, session=None, probe=None) -> List[AuthCandidate]:
    """Probe ``url`` and return the ranked list of auth-type candidates.

    ``probe`` can be injected (a pre-built :class:`_Probe`) to make the
    function deterministic in tests. When the probe carries an ``error`` or
    a 5xx status the function returns ``[]`` — ``format_report`` renders the
    diagnosis instead of the useless "no auth matched" fallback (#147).
    """
    p = probe if probe is not None else _probe(url, session=session)
    if p.error or p.is_server_error:
        return []
    candidates: List[AuthCandidate] = []
    candidates.extend(_check_www_authenticate(p))
    candidates.extend(_check_login_form(p))
    candidates.extend(_check_session_cookie(p))
    candidates.extend(_check_custom_header_hint(p))
    ext = _check_external_idp_redirect(p)
    if ext is not None:
        candidates.append(ext)
    # Issue #138: if both `form` and `cookie` are detected, enrich the
    # cookie candidate with an authenticated-retrieval curl that POSTs to
    # the detected login URL. Without this, the anonymous retrieval only
    # yields a guest session that protected endpoints will refuse.
    _link_authenticated_retrieval(candidates)
    candidates.sort(key=lambda c: -c.confidence)
    return candidates


def _link_authenticated_retrieval(candidates: List[AuthCandidate]) -> None:
    """Enrich the cookie candidate with an authenticated retrieval curl
    when a login form is also present (issue #138 + #140).

    The cookie's authenticated curl now reuses the same per-site curl the
    form candidate already built (real field names + optional CSRF
    two-step), with a final ``grep <COOKIE>`` to isolate the session.

    Without a detected form we don't have a login URL, and a curl with
    ``<LOGIN_URL>`` placeholder is less helpful than the existing note
    that already tells the user to probe the login page directly.
    """
    cookie_cands = [c for c in candidates if c.auth_type == "cookie"]
    form_cands = [c for c in candidates if c.auth_type == "form"]
    if not cookie_cands or not form_cands:
        return
    form_curl = form_cands[0].retrieval_command
    if not form_curl:
        return
    # Rewrite the form curl's tail so the user sees exactly the cookie line
    # they need to copy, not the whole jar contents.
    for c in cookie_cands:
        cookie_name = "SESSION"
        for flag in c.suggested_flags:
            if flag.startswith("--auth-cookies"):
                payload = flag.split(" ", 1)[1].strip().strip("'\"")
                if "=" in payload:
                    cookie_name = payload.split("=", 1)[0]
                break
        c.authenticated_retrieval_command = form_curl.replace(
            "&& cat /tmp/auth_cookies.txt",
            f"&& grep {cookie_name} /tmp/auth_cookies.txt",
        )


def _retrieval_label(auth_type: str, has_authenticated: bool = False) -> str:
    """Per-type header for the retrieval curl block in the report.

    When a ``cookie`` candidate carries both the anonymous AND the
    authenticated retrieval, the anonymous label clarifies that the
    first curl only yields a guest session (issue #138).
    """
    if auth_type == "cookie":
        return "Retrieve the (guest) cookie:" if has_authenticated \
            else "Retrieve the cookie:"
    return {
        "form": "Log in and capture the cookie:",
        "basic": "Example request:",
        "bearer": "Example request:",
        "custom_header": "Example request:",
    }.get(auth_type, "Example request:")


def format_report(url: str, candidates: Iterable[AuthCandidate],
                  *, probe: Optional[_Probe] = None) -> str:
    """Render the human-readable auth-detect report.

    ``probe`` lets the report surface network / server-side failures
    (issue #147). Pre-#147 the report would say "no auth matched" on a
    502 — misleading. With the probe attached the report prints the real
    diagnosis and lets the operator retry or pick another URL.
    """
    candidates = list(candidates)
    lines = [f"\n🔍 Auth type detection for {url}"]
    # Diagnostic short-circuit: the target didn't give us anything to
    # classify. Say so, don't pretend "no auth matched".
    if probe is not None and probe.error:
        lines.append(f"   Target unreachable: {probe.error}")
        lines.append(
            "   The probe never saw a response body — nothing to classify.\n"
            "   Retry when the target is up, or probe a different host/path."
        )
        return "\n".join(lines)
    if probe is not None and probe.is_server_error:
        lines.append(
            f"   Target returned {probe.status_code} (server error). "
            "Response body is an error page, not a login surface."
        )
        lines.append(
            "   This is a target-side problem, not a probe-side one.\n"
            "   Retry when the upstream recovers, or probe a different path."
        )
        return "\n".join(lines)
    if not candidates:
        lines.append(
            "   No auth mechanism matched on the anonymous probe.\n"
            "   The target may serve public content, or the login surface\n"
            "   lives on a specific sub-page. Try probing that page directly."
        )
        return "\n".join(lines)

    scanner_usable = [c for c in candidates if c.auth_type != "external_idp"]
    best = scanner_usable[0] if scanner_usable else None
    if best:
        lines.append(f"   Best match: {best.auth_type} ({best.confidence}%)")
        lines.append(f"     Evidence: {best.evidence}")
        if best.retrieval_command:
            lines.append(
                "     " + _retrieval_label(
                    best.auth_type,
                    has_authenticated=bool(best.authenticated_retrieval_command),
                )
            )
            lines.append(f"       {best.retrieval_command}")
            if best.authenticated_retrieval_command:
                lines.append("     Or log in and capture an authenticated cookie:")
                lines.append(f"       {best.authenticated_retrieval_command}")
            lines.append("     Then use:")
        else:
            lines.append("     Use:")
        lines.append("       " + " \\\n       ".join(best.suggested_flags))
        if best.notes:
            lines.append(f"     Note: {best.notes}")

    others = [c for c in scanner_usable[1:] if c.confidence > 0]
    if others:
        lines.append("\n   Also plausible:")
        for c in others:
            lines.append(f"     • {c.auth_type} ({c.confidence}%) — {c.evidence}")
            if c.retrieval_command:
                lines.append(
                    "       " + _retrieval_label(
                        c.auth_type,
                        has_authenticated=bool(c.authenticated_retrieval_command),
                    )
                )
                lines.append(f"         {c.retrieval_command}")
                if c.authenticated_retrieval_command:
                    lines.append(
                        "       Or log in and capture an authenticated cookie:"
                    )
                    lines.append(f"         {c.authenticated_retrieval_command}")
                lines.append("       Then use:")
            else:
                lines.append("       Use:")
            lines.append("         " + " \\\n         ".join(c.suggested_flags))
            if c.notes:
                lines.append(f"       Note: {c.notes}")

    ext = [c for c in candidates if c.auth_type == "external_idp"]
    for c in ext:
        lines.append("\n   External identity provider detected:")
        lines.append(f"     Evidence: {c.evidence}")
        if c.notes:
            lines.append(f"     Note: {c.notes}")

    # Explicit "ruled out" block when common types didn't match.
    seen_types = {c.auth_type for c in candidates}
    missed = [t for t in ("basic", "bearer") if t not in seen_types]
    if missed:
        lines.append(f"\n   Ruled out: {', '.join(missed)} "
                     "(no WWW-Authenticate challenge)")
    return "\n".join(lines)
