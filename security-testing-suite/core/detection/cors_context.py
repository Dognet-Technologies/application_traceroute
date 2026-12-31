"""Technique-aware CORS misconfiguration detection.

Translation of offensive-checklist/cors.md. CORS is a header-layer policy;
the detection is whether the server's ``Access-Control-Allow-Origin``
(ACAO) + ``Access-Control-Allow-Credentials`` (ACAC) pair accepts an
attacker-controlled origin. The confirmation is entirely in response
headers — no body parsing, no reflection stripping.

Techniques:

    ORIGIN_REFLECT  -- Server reflects any ``Origin:`` header back as
                       ``ACAO: <value>``. With ``ACAC: true`` this is a
                       cross-site read with credentials.
    ORIGIN_NULL     -- Server accepts ``Origin: null``. Easily forced by
                       any sandboxed iframe or ``data:`` navigation.
    SUFFIX_TRUST    -- Server trusts origins ending in the victim's
                       domain: ``https://victim.com.attacker.example``
                       or ``https://evilvictim.com``. Classic sloppy
                       regex (endswith / substring match).
    PREFIX_TRUST    -- Server trusts origins starting with the victim's
                       domain: ``https://victim.com.evil.example``. Same
                       class as SUFFIX_TRUST but the prefix regex form.
    SUBDOMAIN_WILD  -- Server trusts any subdomain of the victim, taking
                       an untrusted subdomain of a known XSS'able host
                       (useful on multi-tenant platforms); no probe
                       distinguishes this from ORIGIN_REFLECT without
                       an out-of-corpus origin list, so it is reported
                       when the subdomain variant is accepted but a
                       random attacker origin is not.
    PRE_FLIGHT_OPEN -- OPTIONS preflight returns ``ACAO: *`` together
                       with ``ACAC: true``. The browser will not actually
                       honour both together, but some servers emit the
                       pair and the misconfig is reportable.

Every confirmation reads only response headers: no body shape, no
reflection stripping, no baseline comparison. Pure helpers are offline
testable; the driver orchestrates them over a caller-supplied
``send(origin, method)`` boundary.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Callable, List, Optional, Tuple


class CORSTechnique(str, Enum):
    ORIGIN_REFLECT = "origin-reflect"
    ORIGIN_NULL = "origin-null"
    SUFFIX_TRUST = "suffix-trust"
    PREFIX_TRUST = "prefix-trust"
    SUBDOMAIN_WILD = "subdomain-wild"
    PROTOCOL_DOWNGRADE = "protocol-downgrade"
    NULL_BYTE_BYPASS = "null-byte-bypass"
    BACKSLASH_BYPASS = "backslash-bypass"
    PRE_FLIGHT_OPEN = "preflight-open"


@dataclass(frozen=True)
class CORSFinding:
    technique: CORSTechnique
    sent_origin: str
    acao_value: str
    credentials: bool
    confidence: int
    evidence: str


@dataclass(frozen=True)
class ResponseHeaders:
    """What the driver needs from a response: headers only."""
    status: int
    acao: Optional[str]
    acac: Optional[str]
    acam: Optional[str]      # Access-Control-Allow-Methods (preflight)
    vary: Optional[str]      # presence of "Origin" in Vary reduces cacheability risk

    @classmethod
    def from_headers(cls, status: int, headers) -> "ResponseHeaders":
        """Build from a requests.Response-style ``.headers`` mapping (case-
        insensitive). Returns ``acao=None`` when the server did not emit
        the header at all (which is the correct, safe state)."""
        def _get(name):
            try:
                v = headers.get(name)
                return v if v is not None else None
            except Exception:
                return None
        return cls(
            status=status,
            acao=_get('Access-Control-Allow-Origin'),
            acac=_get('Access-Control-Allow-Credentials'),
            acam=_get('Access-Control-Allow-Methods'),
            vary=_get('Vary'),
        )


# --------------------------------------------------------------------------- #
# Origin builders
# --------------------------------------------------------------------------- #

_ATTACKER_HOST = "evil.example"      # RFC 2606 reserved — no collateral


def _host_of(url: str) -> str:
    """Pull host out of a URL without importing urllib at module top (keeps
    the helper offline-testable without network stubs). IPv6 brackets are
    preserved verbatim so the caller can embed them as origin host. Scheme
    matching is case-insensitive (``HTTPS://`` is a valid URL)."""
    s = url or ""
    s_lower = s.lower()
    for proto in ("https://", "http://", "//"):
        if s_lower.startswith(proto):
            s = s[len(proto):]
            break
    s = s.split('/', 1)[0]
    s = s.split('@', 1)[-1]  # strip userinfo
    if s.startswith('['):
        # IPv6: host is inside brackets, port (if any) follows the closing ']'.
        end = s.find(']')
        if end > 0:
            return s[:end + 1].lower()
        # Malformed bracket — drop it and continue the normal split.
        s = s[1:]
    s = s.split(':', 1)[0]   # strip port
    return s.lower()


def origin_reflect() -> str:
    return f"https://{_ATTACKER_HOST}"


def origin_null() -> str:
    return "null"


def origin_suffix_trust(victim_url: str) -> str:
    """``https://victim.com.evil.example`` — matches endswith("victim.com")."""
    return f"https://{_host_of(victim_url)}.{_ATTACKER_HOST}"


def origin_prefix_trust(victim_url: str) -> str:
    """``https://victim.com-evil.example`` — matches startswith("victim.com")."""
    return f"https://{_host_of(victim_url)}-{_ATTACKER_HOST}"


def origin_subdomain_wild(victim_url: str) -> str:
    """``https://<attacker-sub>.victim.com`` — matches any-subdomain regex."""
    return f"https://{_ATTACKER_HOST.split('.')[0]}.{_host_of(victim_url)}"


def origin_protocol_downgrade(victim_url: str) -> str:
    """``http://victim.com`` — tests whether an HTTPS site accepts its own
    plaintext origin. Confirmed reflect here enables cookie theft via a
    passive MITM on any insecure network segment (airport Wi-Fi, ISP box).
    Only interesting when the target is itself HTTPS; harmless duplicate
    of ORIGIN_REFLECT for HTTP-only targets, but the extra request is cheap
    and the ACL mistake is common enough to justify the probe."""
    return f"http://{_host_of(victim_url)}"


def origin_null_byte_bypass(victim_url: str) -> str:
    """``https://victim.com%00.evil.example`` — some URL parsers truncate at
    the percent-encoded NUL and compare only ``victim.com``, while the
    browser sends the full origin. Strict parsers either reject the origin
    or echo it verbatim (harmless); a lax parser produces an attacker-origin
    reflect."""
    return f"https://{_host_of(victim_url)}%00.{_ATTACKER_HOST}"


def origin_backslash_bypass(victim_url: str) -> str:
    """``https://victim.com\\.evil.example`` — some URL parsers treat the
    backslash as a path separator (per WHATWG), so the authority ends at
    ``victim.com`` on the server while the browser keeps the full origin.
    Same bypass shape as the null-byte case."""
    return f"https://{_host_of(victim_url)}\\.{_ATTACKER_HOST}"


# --------------------------------------------------------------------------- #
# Confirmation helpers
# --------------------------------------------------------------------------- #

def _is_credentialed(acac: Optional[str]) -> bool:
    return (acac or '').strip().lower() == 'true'


def confirm_reflect(sent_origin: str, resp: ResponseHeaders) -> Tuple[bool, str]:
    """Server echoed the attacker-controlled origin verbatim in ACAO."""
    if not resp.acao:
        return False, ""
    if resp.acao.strip() == sent_origin:
        creds = "with credentials" if _is_credentialed(resp.acac) else "credentials off"
        return True, f"ACAO reflects '{sent_origin}' ({creds})"
    return False, ""


def confirm_wildcard_with_credentials(resp: ResponseHeaders) -> Tuple[bool, str]:
    """``ACAO: *`` AND ``ACAC: true`` — browser rejects the combo but the
    misconfig is reportable (shows the server is not aware of the rule)."""
    if (resp.acao or '').strip() == '*' and _is_credentialed(resp.acac):
        return True, "ACAO: * together with ACAC: true (inconsistent policy)"
    return False, ""


# --------------------------------------------------------------------------- #
# Driver
# --------------------------------------------------------------------------- #

def probe_and_confirm_cors(
    send: Callable[[str, str], Optional[ResponseHeaders]],
    victim_url: str,
) -> List[CORSFinding]:
    """Run the CORS misconfiguration probes.

    ``send(origin, method)`` must issue a request to the target URL with
    ``Origin: <origin>`` header set and return the response headers view
    (or None on transport error). ``method`` is ``GET`` for the direct
    probes and ``OPTIONS`` for the preflight probe; the caller sets
    ``Access-Control-Request-Method: GET`` when method is OPTIONS.

    Returns ALL confirmed findings (cumulative, like graphql_context) --
    reflect + null + suffix-trust may all be present on a lax server.
    """
    findings: List[CORSFinding] = []
    attempts: List[Tuple[CORSTechnique, str]] = [
        (CORSTechnique.ORIGIN_REFLECT, origin_reflect()),
        (CORSTechnique.ORIGIN_NULL, origin_null()),
        (CORSTechnique.SUFFIX_TRUST, origin_suffix_trust(victim_url)),
        (CORSTechnique.PREFIX_TRUST, origin_prefix_trust(victim_url)),
        (CORSTechnique.SUBDOMAIN_WILD, origin_subdomain_wild(victim_url)),
        (CORSTechnique.PROTOCOL_DOWNGRADE, origin_protocol_downgrade(victim_url)),
        (CORSTechnique.NULL_BYTE_BYPASS, origin_null_byte_bypass(victim_url)),
        (CORSTechnique.BACKSLASH_BYPASS, origin_backslash_bypass(victim_url)),
    ]

    reflect_accepts = False
    for technique, origin in attempts:
        resp = None
        try:
            resp = send(origin, 'GET')
        except Exception:
            resp = None
        if resp is None:
            continue
        ok, evidence = confirm_reflect(origin, resp)
        if not ok:
            continue
        creds = _is_credentialed(resp.acac)
        # Scoring: reflect-with-credentials is the real impact.
        confidence = 90 if creds else 70
        if technique == CORSTechnique.ORIGIN_REFLECT:
            reflect_accepts = True
        # SUBDOMAIN_WILD is interesting only if plain reflect did NOT also
        # accept — otherwise the server is just reflecting any origin.
        if technique == CORSTechnique.SUBDOMAIN_WILD and reflect_accepts:
            continue
        findings.append(CORSFinding(
            technique=technique,
            sent_origin=origin,
            acao_value=resp.acao or '',
            credentials=creds,
            confidence=confidence,
            evidence=evidence,
        ))

    # Preflight: a server sometimes responds strict to GET but lax to
    # OPTIONS. Check two separate preflight failure modes:
    #   - wildcard-with-credentials (inconsistent policy)
    #   - origin reflection in OPTIONS when the GET branch did not reflect
    preflight_origin = origin_reflect()
    try:
        pre = send(preflight_origin, 'OPTIONS')
    except Exception:
        pre = None
    if pre is not None:
        ok, evidence = confirm_wildcard_with_credentials(pre)
        if ok:
            findings.append(CORSFinding(
                technique=CORSTechnique.PRE_FLIGHT_OPEN,
                sent_origin=preflight_origin,
                acao_value=pre.acao or '',
                credentials=True,
                confidence=80,
                evidence=evidence,
            ))
        elif not reflect_accepts:
            ok, evidence = confirm_reflect(preflight_origin, pre)
            if ok:
                findings.append(CORSFinding(
                    technique=CORSTechnique.PRE_FLIGHT_OPEN,
                    sent_origin=preflight_origin,
                    acao_value=pre.acao or '',
                    credentials=_is_credentialed(pre.acac),
                    confidence=80,
                    evidence=f"OPTIONS preflight reflects origin: {evidence}",
                ))
    return findings
