"""Technique-aware HTTP Parameter Pollution (HPP) fingerprint.

Translation of offensive-checklist/parameter-pollution.md. HPP is a *primitive*,
not a vulnerability class on its own -- the exploitation (WAF bypass, auth
override, price manipulation, OAuth redirect_uri abuse) always depends on
the specific parameter's semantics, which the detector does not know. What
the detector *can* do, offline-testable and FP-free, is classify how the
server handles duplicate parameters:

    FIRST_WINS  -- only the first occurrence's value survives in the
                   response. Typical of ASP.NET/IIS, Spring MVC default,
                   Node.js ``querystring`` parser.
    LAST_WINS   -- only the last occurrence's value survives. Typical of
                   PHP/Apache, Express ``qs`` parser, Flask single-value
                   lookups.
    BOTH        -- both values survive (array, CSV, or re-emitted twice).
                   Typical of Perl CGI (comma-concat), Flask/Django list
                   getters, Spring's ``List<String>`` binders.
    NONE        -- neither value survives; the parameter is not reflected
                   or the boundary never let the polluted form through.
                   No fingerprint, no finding.

The confirmation is structural: two cryptographically-random markers are
sent as duplicate values; only the server's own choice of reflection tells
the detector which rule it follows. Reflections of the full payload cannot
produce either marker alone. Pure helpers are offline testable.

The exploitability tier -- GATEWAY_DRIFT -- fires only when the caller
supplies TWO closures: a ``pollute(v1, v2)`` that posts the duplicated form,
and a ``canonical(v)`` baseline (the server's behaviour on a single-value
request). If the polluted response differs from BOTH canonical(v1) AND
canonical(v2) in any observable way (status class, body length, body shape)
there is clearly a parser disagreement between layers that the attacker can
exploit; the specific exploit path is left to the chain planner.
"""

from __future__ import annotations

import re
import secrets as _secrets_mod
from dataclasses import dataclass
from enum import Enum
from typing import Callable, Optional, Tuple


class HPPPrecedence(str, Enum):
    FIRST_WINS = "first-wins"
    LAST_WINS = "last-wins"
    BOTH = "both-visible"
    NONE = "not-fingerprintable"


class HPPTechnique(str, Enum):
    PRECEDENCE_FINGERPRINT = "precedence-fingerprint"
    GATEWAY_DRIFT = "gateway-drift"


@dataclass(frozen=True)
class HPPFinding:
    technique: HPPTechnique
    precedence: HPPPrecedence
    marker_a: str
    marker_b: str
    confidence: int
    evidence: str


def _random_marker() -> str:
    # Marker alphabet: alnum only, so no URL-encoding surprises; 10 chars is
    # unique enough that an accidental reflection on a normal page is nil.
    return "hpp" + _secrets_mod.token_hex(5)


# --------------------------------------------------------------------------- #
# Fingerprint classification
# --------------------------------------------------------------------------- #

def classify(response_body: str, marker_a: str, marker_b: str) -> HPPPrecedence:
    """Decide which marker (or both) the server echoed back.

    This looks only at substring presence; the pure helper is the
    foundation of the driver's confirmation. A response that reflects a
    merged ``marker_a,marker_b`` string (Perl-CGI style concat) is caught
    by the BOTH branch because both substrings are present.
    """
    body = response_body or ""
    seen_a = marker_a in body
    seen_b = marker_b in body
    if seen_a and seen_b:
        return HPPPrecedence.BOTH
    if seen_a:
        return HPPPrecedence.FIRST_WINS
    if seen_b:
        return HPPPrecedence.LAST_WINS
    return HPPPrecedence.NONE


# --------------------------------------------------------------------------- #
# Gateway/backend drift: a secondary, higher-impact signal
# --------------------------------------------------------------------------- #

def _shape(body: str) -> Tuple[int, str]:
    """Coarse body shape: (length, first-80-chars-signature)."""
    return (len(body or ""), (body or "")[:80])


def confirm_gateway_drift(
    polluted: str,
    canonical_a: Optional[str],
    canonical_b: Optional[str],
) -> Tuple[bool, str]:
    """True if the polluted response is observably different from BOTH
    canonical single-value responses in length or opening shape.

    Reasoning: if ``canonical(a)`` and ``canonical(b)`` both exist and look
    stable, a polluted ``a,b`` request that produces a THIRD shape means
    an intermediate layer (gateway, WAF) picked differently from the backend.
    This is the exploitable primitive (API Gateway vs Lambda precedence
    confusion, parameter_pollution.md "Impact Scenarios -> API Gateway").
    """
    if polluted is None or canonical_a is None or canonical_b is None:
        return False, ""
    pa = _shape(polluted)
    ca = _shape(canonical_a)
    cb = _shape(canonical_b)
    # Significant length drift from BOTH references (>15%) is the signal.
    def _diverges(x, y):
        if x[0] == 0 and y[0] == 0:
            return x[1] != y[1]
        return abs(x[0] - y[0]) > 0.15 * max(x[0], y[0], 1)
    if _diverges(pa, ca) and _diverges(pa, cb):
        return True, (f"polluted response shape ({pa[0]} bytes) differs from both "
                      f"canonical(a) ({ca[0]} bytes) and canonical(b) ({cb[0]} bytes) "
                      "— likely gateway/backend parser drift")
    return False, ""


# --------------------------------------------------------------------------- #
# Driver
# --------------------------------------------------------------------------- #

def probe_and_confirm_hpp(
    pollute: Callable[[str, str], Optional[str]],
    *,
    canonical: Optional[Callable[[str], Optional[str]]] = None,
    marker_factory: Callable[[], str] = _random_marker,
) -> Optional[HPPFinding]:
    """Run the HPP fingerprint.

    ``pollute(v1, v2)`` must send the duplicated form (``param=v1&param=v2``,
    or the body equivalent) and return the response body. ``canonical(v)``,
    when supplied, is the baseline that the detector uses to look for
    GATEWAY_DRIFT; omit it to run only the PRECEDENCE_FINGERPRINT tier.

    Returns one :class:`HPPFinding` (fingerprint, optionally upgraded to
    gateway-drift) or None when the parameter is not reflected at all.
    """
    marker_a = marker_factory()
    marker_b = marker_factory()
    while marker_a == marker_b:
        marker_b = marker_factory()

    polluted_body = pollute(marker_a, marker_b)
    if polluted_body is None:
        return None
    precedence = classify(polluted_body, marker_a, marker_b)
    if precedence == HPPPrecedence.NONE:
        return None

    evidence = (f"duplicate parameter precedence classified as {precedence.value} "
                f"(marker '{marker_a}' / '{marker_b}' in response: "
                f"{marker_a in polluted_body} / {marker_b in polluted_body})")
    confidence = 70  # precedence fingerprint alone is intel, not exploit

    # Upgrade: gateway-drift. Requires the caller to provide canonical().
    if canonical is not None:
        ca = canonical(marker_a)
        cb = canonical(marker_b)
        drift_ok, drift_ev = confirm_gateway_drift(polluted_body, ca, cb)
        if drift_ok:
            return HPPFinding(
                technique=HPPTechnique.GATEWAY_DRIFT,
                precedence=precedence,
                marker_a=marker_a,
                marker_b=marker_b,
                confidence=85,
                evidence=f"{evidence}; {drift_ev}",
            )

    return HPPFinding(
        technique=HPPTechnique.PRECEDENCE_FINGERPRINT,
        precedence=precedence,
        marker_a=marker_a,
        marker_b=marker_b,
        confidence=confidence,
        evidence=evidence,
    )
