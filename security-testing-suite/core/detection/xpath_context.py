"""Technique-aware XPath injection detection.

The XPath sibling of :mod:`core.detection.sqli_context`. Instead of flagging on a
reflected payload or a "response is bigger than baseline" heuristic (the legacy
FP sources), it TYPES the technique and confirms EXECUTION:

    error-based   -- a genuine XPath/XML error appears that is NOT a substring of
                     the payload (reflection) and NOT already in the baseline.
    boolean-blind -- a TRUE condition (``' or '1'='1``) reproduces the baseline
                     while a FALSE condition (``' or '1'='2``) diverges, stable
                     across a repeat. Reuses the SQLi boolean oracle, which needs
                     a TRUE vs FALSE pair — not one response vs baseline.

Every confirmation is reflection-stripped and baseline-gated. Pure helpers are
offline testable; the driver orchestrates them over an ``inject(value)``
boundary, exactly like probe_and_confirm_sqli.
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


class XPathTechnique(str, Enum):
    ERROR_BASED = "error-based"
    BOOLEAN_BLIND = "boolean-blind"


# XPath / XML parser error signatures. None is a substring of the probes below.
_XPATH_ERRORS = [
    r'XPathException', r'javax\.xml\.xpath', r'org\.apache\.xpath',
    r'System\.Xml\.XPath', r'MS\.Internal\.Xml',
    r'xmlXPathEval|xmlXPathCompOpEval', r'SimpleXMLElement::xpath',
    r'Expression must evaluate to a node-set',
    r'(Invalid|malformed|unterminated) .{0,20}XPath',
    r'XPath syntax error', r'Error parsing XPath',
    r'A closing (quotation|bracket) .{0,30}expected',
    r'xmlsec|lxml\.etree\.XPathEvalError',
]


@dataclass(frozen=True)
class XPathFinding:
    technique: XPathTechnique
    payload: str
    confidence: int
    evidence: str


def confirm_error_based(payload: str, response_text: str,
                        baseline_text: Optional[str] = None) -> Tuple[bool, str]:
    if not response_text:
        return False, ""
    stripped = _strip_reflection(response_text, payload)
    for pattern in _XPATH_ERRORS:
        if re.search(pattern, stripped, re.I):
            if baseline_text and re.search(pattern, baseline_text, re.I):
                continue
            return True, f"XPath/XML error not in payload/baseline: {pattern}"
    return False, ""


def boolean_payloads(original_value: str) -> List[Tuple[str, str]]:
    """(true_payload, false_payload) pairs for single/double-quote XPath contexts."""
    ov = original_value
    return [
        (f"{ov}' or '1'='1", f"{ov}' or '1'='2"),
        (f"{ov}\" or \"1\"=\"1", f"{ov}\" or \"1\"=\"2"),
        (f"{ov}' and '1'='1", f"{ov}' and '1'='2"),
    ]


def error_payloads(original_value: str) -> List[str]:
    ov = original_value
    return [f"{ov}'", f"{ov}\"", f"{ov}']", f"{ov}'] | //*['"]


def probe_and_confirm_xpath(
    inject: Callable[[str], Optional[str]],
    *,
    original_value: str = "1",
    baseline_text: Optional[str] = None,
) -> Optional[XPathFinding]:
    """Run the technique-typing XPath process against an ``inject`` boundary."""
    if baseline_text is None:
        baseline_text = inject(original_value)

    # 1) error-based
    for payload in error_payloads(original_value):
        resp = inject(payload)
        if not resp:
            continue
        ok, evidence = confirm_error_based(payload, resp, baseline_text)
        if ok:
            return XPathFinding(XPathTechnique.ERROR_BASED, payload, 90, evidence)

    # 2) boolean-blind (TRUE==baseline, FALSE diverges, stable on repeat)
    for true_p, false_p in boolean_payloads(original_value):
        t = inject(true_p)
        f = inject(false_p)
        if confirm_boolean(baseline_text, t, f):
            t2 = inject(true_p)
            f2 = inject(false_p)
            if confirm_boolean(baseline_text, t2, f2):
                return XPathFinding(XPathTechnique.BOOLEAN_BLIND, true_p, 80,
                                    "Boolean differential stable (TRUE==baseline, FALSE diverges)")
    return None
