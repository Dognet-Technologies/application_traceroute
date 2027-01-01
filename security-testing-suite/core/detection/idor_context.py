"""Technique-aware Insecure Direct Object Reference (IDOR) detection.

Translation of offensive-checklist/idor.md. The detector swaps the ID in a
single request for a short list of candidate values (adjacent numeric,
boundary, canonical privileged IDs) and compares every response to the
authenticated baseline. The confirmation is deliberately conservative: any
"different content for a different id" is not IDOR by itself — a normal
multi-user app serves different content per id by design. Only the pairing

    (a) the response is 2xx, NOT an error / deny / not-found page
    (b) the response diverges from the baseline AND does NOT match it
    (c) the response does not match the invalid-baseline (a known-bad id)

is reported as IDOR. The caller supplies (b) and (c) baselines so the
driver can require BOTH signals: "different from legitimate" plus "not
the same as the invalid guard rail".

Techniques:

    ID_SWAP            -- a neighbour / lower / known-id candidate returns
                          2xx with content distinct from both baselines.
                          The dominant IDOR primitive; horizontal access
                          control bypass.
    ID_REMOVAL         -- the id parameter removed entirely, or set to an
                          empty / wildcard value, returns a list / another
                          user's resource. idor.md "Add missing IDs".
    ARRAY_WRAPPING     -- idor.md "Array-based Access": wrapping the id
                          in [] or {} changes the parser path and skips
                          the auth check. The driver just emits the
                          wrapped forms; confirmation is the same divergence
                          signal.

No FP guard reuses reflection-stripping: the baselines themselves are the
guards, and the fetch_with_id boundary does not echo payload shape (it's
just a string substitution). Pure helpers are offline testable.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Callable, List, Optional, Tuple
from urllib.parse import urlparse


class IDORTechnique(str, Enum):
    ID_SWAP = "id-swap"
    ID_REMOVAL = "id-removal"
    ARRAY_WRAPPING = "array-wrapping"


@dataclass(frozen=True)
class ResponseView:
    status: int
    body: str
    # Optional URL trace. When both are populated we can detect a redirect
    # that landed on a different canonical path — the classic e-commerce
    # FP pattern where ``/g/1/<slug-A>`` redirects to ``/g/1/<slug-B>``
    # because id=1 is itself a valid public resource with its own slug.
    # Left empty for existing callers to preserve backward compatibility.
    request_url: str = ""
    final_url: str = ""


@dataclass(frozen=True)
class IDORFinding:
    technique: IDORTechnique
    tried_id: str
    confidence: int
    evidence: str


# Deny / error signatures — a candidate response that matches any of these is
# NOT an IDOR confirmation, it is the server rejecting the swap correctly.
_DENY_RE = re.compile(
    r"\b(?:forbidden|unauthori[sz]ed|access\s+denied|permission\s+denied|"
    r"not\s+allowed|not\s+found|does\s+not\s+exist|invalid\s+(?:id|identifier|user)|"
    r"you\s+don'?t\s+have\s+(?:access|permission))\b",
    re.I,
)


# --------------------------------------------------------------------------- #
# Candidate ID enumeration
# --------------------------------------------------------------------------- #

def numeric_candidates(original: str) -> List[str]:
    """Derive adjacent / boundary numeric guesses from a numeric baseline id.
    Returns strings (keeps the original representation for printing)."""
    try:
        n = int(original)
    except (TypeError, ValueError):
        return []
    out = []
    for delta in (-1, 1, -2, 2):
        v = n + delta
        if v >= 0:
            out.append(str(v))
    # Canonical "first record" probes.
    for canonical in ("0", "1", "2"):
        if canonical != str(n):
            out.append(canonical)
    # Deduplicate while preserving order.
    seen = set()
    uniq = []
    for v in out:
        if v in seen:
            continue
        seen.add(v)
        uniq.append(v)
    return uniq


def array_wrapped(original: str) -> List[str]:
    """idor.md "Array/Object Manipulation" + "Array-based Access"."""
    return [
        f"[{original}]",         # JSON array literal
        f'{{"id":{original}}}',  # nested JSON object
        original + ",",          # trailing comma (framework-dependent)
    ]


def removal_values() -> List[str]:
    return ["", "*", "null", "0"]


# --------------------------------------------------------------------------- #
# Confirmation
# --------------------------------------------------------------------------- #

def _body_shape(resp: ResponseView) -> Tuple[int, str]:
    body = resp.body or ""
    return (len(body), body[:120])


def _diverges(a: ResponseView, b: ResponseView, threshold: float = 0.15) -> bool:
    """True if the two responses differ in length by >threshold or in
    the opening 120-char shape."""
    if (a.status // 100) != (b.status // 100):
        return True
    (la, pa), (lb, pb) = _body_shape(a), _body_shape(b)
    if la == 0 and lb == 0:
        return False
    if abs(la - lb) > threshold * max(la, lb, 1):
        return True
    return pa != pb


def is_denied(resp: ResponseView) -> bool:
    """Server-side denial signatures: these mean the app correctly rejected
    the ID swap, so the candidate is NOT a confirmation."""
    if resp.status in (401, 403, 404, 410, 451):
        return True
    if _DENY_RE.search(resp.body or ""):
        return True
    return False


def _redirected_to_different_resource(resp: ResponseView) -> bool:
    """True when ``resp`` was served after a redirect to a DIFFERENT
    canonical path than the one requested. That is the signature of a
    public-catalog / alias-lookup swap, not an IDOR: the backend
    recognised the swapped id as its own valid resource and rewrote the
    URL to that resource's canonical slug (vidaxl e-commerce: ``/g/1/
    <requested-slug>`` → ``/g/1/<real-slug-for-id-1>``).

    A real IDOR serves the victim's content under the ATTACKER's URL
    (no redirect, or a redirect that keeps the same canonical path
    with only normalisation differences — trailing slash, query).
    """
    req = (resp.request_url or "").strip()
    fin = (resp.final_url or "").strip()
    if not req or not fin or req == fin:
        return False
    try:
        rp = urlparse(req)
        fp = urlparse(fin)
    except Exception:
        return False
    # Normalise: drop trailing slash + query + fragment — they don't
    # indicate a different resource, they indicate canonicalisation.
    req_path = (rp.path or "").rstrip("/")
    fin_path = (fp.path or "").rstrip("/")
    # Also tolerate a scheme/host flip (http→https, www added) as
    # pure canonicalisation, not a resource change.
    if req_path == fin_path:
        return False
    return True


def confirm_candidate(
    cand: ResponseView,
    legit_baseline: ResponseView,
    invalid_baseline: Optional[ResponseView],
) -> Tuple[bool, str]:
    """Decide if a candidate response is a confirmed IDOR.

    Rules:
      1. cand must be 2xx AND not match a deny/not-found signature;
      2. cand must diverge from the legit baseline (otherwise we got
         the same user's data, no crossing);
      3. cand must NOT match the invalid baseline (if supplied) — that
         is the known-bad id the server rightly rejected, so a match
         means "server treated our swap as rejected" too.
    """
    if cand.status // 100 != 2:
        return False, ""
    if is_denied(cand):
        return False, ""
    # Redirect-to-different-canonical-path is the e-commerce-catalog FP
    # pattern: the swapped id is itself a valid public resource with
    # its own slug, and the app rewrites the URL to that slug. Not IDOR.
    if _redirected_to_different_resource(cand):
        return False, ""
    if not _diverges(cand, legit_baseline):
        return False, ""
    if invalid_baseline is not None and not _diverges(cand, invalid_baseline):
        return False, ""
    return True, (f"candidate 2xx response diverges from legitimate baseline "
                  f"({_body_shape(legit_baseline)[0]} vs {_body_shape(cand)[0]} bytes)"
                  f" and does not match the invalid-id guard rail")


# --------------------------------------------------------------------------- #
# Driver
# --------------------------------------------------------------------------- #

def probe_and_confirm_idor(
    fetch_with_id: Callable[[str], Optional[ResponseView]],
    original_id: str,
    *,
    legit_baseline: Optional[ResponseView] = None,
    invalid_baseline: Optional[ResponseView] = None,
    extra_candidates: Optional[List[str]] = None,
) -> Optional[IDORFinding]:
    """Run the ID-swap process against a ``fetch_with_id`` boundary.

    ``fetch_with_id(id_value)`` must substitute ``id_value`` into the path
    / parameter / body position the caller wants to probe (the detector
    does not know the URL shape) and return the response. Returns the
    FIRST confirmed :class:`IDORFinding`, else None.
    """
    if legit_baseline is None:
        legit_baseline = fetch_with_id(original_id)
    if legit_baseline is None:
        return None
    if invalid_baseline is None:
        # Use a very implausible id as the known-bad reference.
        invalid_baseline = fetch_with_id("99999999999999")

    candidates: List[Tuple[IDORTechnique, str]] = []
    for v in numeric_candidates(original_id):
        candidates.append((IDORTechnique.ID_SWAP, v))
    for v in (extra_candidates or []):
        candidates.append((IDORTechnique.ID_SWAP, v))
    for v in removal_values():
        candidates.append((IDORTechnique.ID_REMOVAL, v))
    for v in array_wrapped(original_id):
        candidates.append((IDORTechnique.ARRAY_WRAPPING, v))

    for technique, cand_id in candidates:
        resp = fetch_with_id(cand_id)
        if resp is None:
            continue
        ok, evidence = confirm_candidate(resp, legit_baseline, invalid_baseline)
        if ok:
            return IDORFinding(technique=technique, tried_id=cand_id,
                               confidence=80, evidence=evidence)
    return None
