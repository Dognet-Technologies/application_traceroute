"""Technique-aware NoSQL injection detection.

The NoSQL sibling of :mod:`core.detection.sqli_context`. The legacy nosqli path
is error-based only (its own comment notes a sound boolean test needs a TRUE vs
FALSE pair, not one response vs baseline). This adds that oracle:

    error-based   -- a NoSQL engine error (MongoError, SearchParseException,
                     Neo.ClientError, WRONGTYPE, ...) appears, NOT a substring of
                     the payload and NOT in the baseline.
    boolean-blind -- a string-context TRUE condition (``' || '1'=='1``) reproduces
                     the baseline while the FALSE condition (``' || '1'=='2``)
                     diverges, stable across a repeat. Reuses the SQLi oracle.

Note: operator injection where the operator rides in the KEY / a JSON object
(``{"$ne": null}``, ``param[$ne]=``) does not fit the value-only ``inject(str)``
boundary and is left to a future pass; the string/`$where` contexts covered here
confirm by computation, not reflection or size. Reflection-stripped and
baseline-gated throughout. Pure helpers are offline testable.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum
from typing import Callable, List, Optional, Tuple

try:  # reuse canonical helpers; fall back across the crawler's import paths
    from vulnerability_verifier import _strip_reflection
except ImportError:  # pragma: no cover
    try:
        from core.vulnerability_verifier import _strip_reflection
    except ImportError:
        def _strip_reflection(response_text: str, payload: str) -> str:
            if not response_text or not payload:
                return response_text or ""
            import html as _html
            import urllib.parse as _url
            out = response_text
            for variant in {payload, _html.escape(payload), _url.quote(payload)}:
                if variant:
                    out = re.sub(re.escape(variant), ' ', out, flags=re.IGNORECASE)
            return out

try:
    from sqli_context import confirm_boolean
except ImportError:  # pragma: no cover
    from core.detection.sqli_context import confirm_boolean


class NoSQLTechnique(str, Enum):
    ERROR_BASED = "error-based"
    BOOLEAN_BLIND = "boolean-blind"


# NoSQL engine error signatures (curated; aligned with the legacy nosqli list).
_NOSQL_ERRORS = [
    r'MongoError|MongoServerError|BSONObj|MongoParseError',
    r'not\s+authorized.*collection|\$\w+\s+is\s+not\s+allowed',
    r'SearchParseException|QueryParsingException|search_phase_execution_exception',
    r'SyntaxError.*Cypher|Neo\.ClientError|org\.neo4j',
    r'WRONGTYPE|NOAUTH\s+Authentication|ERR\s+unknown\s+command',
    r'bad_request.*selector|couchdb',
    r'CastError:.*Cast to|ValidationError:.*mongoose',
    r'illegal_argument_exception|ValidationException.*dynamodb',
]


@dataclass(frozen=True)
class NoSQLFinding:
    technique: NoSQLTechnique
    payload: str
    confidence: int
    evidence: str


def confirm_error_based(payload: str, response_text: str,
                        baseline_text: Optional[str] = None) -> Tuple[bool, str]:
    if not response_text:
        return False, ""
    stripped = _strip_reflection(response_text, payload)
    for pattern in _NOSQL_ERRORS:
        if re.search(pattern, stripped, re.I):
            if baseline_text and re.search(pattern, baseline_text, re.I):
                continue
            return True, f"NoSQL error not in payload/baseline: {pattern}"
    return False, ""


def boolean_payloads(original_value: str) -> List[Tuple[str, str]]:
    """(true_payload, false_payload) pairs for string / $where JS contexts."""
    ov = original_value
    return [
        (f"{ov}' || '1'=='1", f"{ov}' || '1'=='2"),
        (f"{ov}' || 'a'=='a", f"{ov}' || 'a'=='b"),
        (f"{ov}\" || \"1\"==\"1", f"{ov}\" || \"1\"==\"2"),
        (f"{ov}'; return true; var _='", f"{ov}'; return false; var _='"),
    ]


def error_payloads(original_value: str) -> List[str]:
    ov = original_value
    return [f"{ov}'", f"{ov}\"", f"{ov}'\"", "{\"$gt\":\"\"}", f"{ov}')"]


def probe_and_confirm_nosqli(
    inject: Callable[[str], Optional[str]],
    *,
    original_value: str = "1",
    baseline_text: Optional[str] = None,
) -> Optional[NoSQLFinding]:
    """Run the technique-typing NoSQL process against an ``inject`` boundary."""
    if baseline_text is None:
        baseline_text = inject(original_value)

    # 1) error-based
    for payload in error_payloads(original_value):
        resp = inject(payload)
        if not resp:
            continue
        ok, evidence = confirm_error_based(payload, resp, baseline_text)
        if ok:
            return NoSQLFinding(NoSQLTechnique.ERROR_BASED, payload, 90, evidence)

    # 2) boolean-blind (string / $where context)
    for true_p, false_p in boolean_payloads(original_value):
        t = inject(true_p)
        f = inject(false_p)
        if confirm_boolean(baseline_text, t, f):
            t2 = inject(true_p)
            f2 = inject(false_p)
            if confirm_boolean(baseline_text, t2, f2):
                return NoSQLFinding(NoSQLTechnique.BOOLEAN_BLIND, true_p, 80,
                                    "Boolean differential stable (TRUE==baseline, FALSE diverges)")
    return None
