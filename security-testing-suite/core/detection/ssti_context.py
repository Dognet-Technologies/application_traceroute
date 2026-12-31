"""Engine-aware Server-Side Template Injection detection.

The SSTI sibling of :mod:`core.detection.sqli_context` /
:mod:`core.detection.xss_context`. Instead of flagging on a reflected brace, a
server 500, or an engine *name* appearing in the body (the legacy FP sources),
it proves the template engine EVALUATED our expression and, when it can,
identifies the engine:

    arithmetic-eval -- a per-engine syntax carries a multiplication the engine
                       must COMPUTE (49163*49163 -> 2417000569). The payload
                       only ever contains the expression, never the product, so
                       the product appearing proves evaluation. The syntax that
                       worked ({{..}} / ${..} / <%= .. %> / @(..) / #set..)
                       classifies the engine; a string-multiplication probe
                       ({{7*'7'}} -> 7777777) then splits Jinja2 from Twig.

    engine-error    -- a broken-template probe yields a template-engine error
                       (jinja2.exceptions, freemarker.template, Smarty error,
                       ...) that is NOT a substring of the payload and NOT in the
                       baseline. Secondary signal for blind sinks; lower weight.

Every confirmation is reflection-stripped and baseline-gated, so a page that
merely echoes "{{49163*49163}}" (or already shows the product) cannot confirm.
A bare HTTP 500 is never, on its own, a confirmation. Pure helpers are offline
testable; the driver orchestrates them over an ``inject(value)`` boundary,
exactly like probe_and_confirm_sqli / probe_and_confirm_xss.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum
from typing import Callable, List, Optional, Tuple

try:  # reuse the canonical reflection stripper; fall back if unavailable
    from vulnerability_verifier import _strip_reflection
except ImportError:  # pragma: no cover - exercised via crawler import paths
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


class SSTITechnique(str, Enum):
    ARITHMETIC_EVAL = "arithmetic-eval"
    ENGINE_ERROR = "engine-error"


# Distinctive multiplication: the product 2417000569 never occurs naturally and
# does NOT contain the operand "49163" as a substring, so reflection-stripping
# the operand cannot accidentally hide the product. (Shared value with the
# existing SSTIVerifier, for consistency.)
_ARITH_EXPR = "49163*49163"
_ARITH_RESULT = "2417000569"

# Placeholder char swapped for the arithmetic expression (kept out of normal
# template syntax so .replace is unambiguous).
_SLOT = "§"

# Per-engine evaluation syntaxes. Order matters only for engine attribution when
# several could render (rare). The label names the engine FAMILY the syntax
# implies; Jinja2-vs-Twig is split further by the string-mult probe below.
_ENGINE_PROBES: List[Tuple[str, str]] = [
    (f"{{{{{_SLOT}}}}}", "jinja2/twig/nunjucks/tornado"),  # {{ EXPR }}
    (f"${{{_SLOT}}}", "freemarker/mako/thymeleaf/jsp-el"),  # ${ EXPR }
    (f"${{{{{_SLOT}}}}}", "spring-el"),                     # ${{ EXPR }}
    (f"#{{{_SLOT}}}", "jsf/spring-el/ruby"),                # #{ EXPR }
    (f"<%= {_SLOT} %>", "erb/ejs"),                         # <%= EXPR %>
    (f"@({_SLOT})", "razor-dotnet"),                        # @( EXPR )
    (f"#set($c={_SLOT})${{c}}", "velocity"),                # Velocity #set
]

# String-multiplication discriminator: Jinja2/Nunjucks repeat the string
# ("7"*7 -> 7777777); Twig coerces and multiplies numerically (-> 49).
_STR_MULT_PAYLOAD = "{{7*'7'}}"
_STR_MULT_JINJA = "7777777"

# Template-engine error signatures (NOT substrings of the probes above, so they
# are sound on the reflection-stripped, baseline-diffed body). Only used as the
# weaker ENGINE_ERROR signal.
_ENGINE_ERRORS: List[Tuple[str, str]] = [
    (r"jinja2\.exceptions\.\w+", "jinja2"),
    (r"django\.template\.\w*(Error|Exception)", "django"),
    (r"TemplateSyntaxError", "jinja2/django"),
    (r"UndefinedError", "jinja2"),
    (r"freemarker\.core\.\w+", "freemarker"),
    (r"freemarker\.template\.\w+", "freemarker"),
    (r"org\.apache\.velocity", "velocity"),
    (r"Smarty_?Compiler|Smarty error|SmartyException", "smarty"),
    (r"Twig\\?Error\\?\w+|Twig_Error", "twig"),
    (r"mako\.exceptions\.\w+", "mako"),
    (r"groovy\.lang\.\w+Exception", "groovy"),
    # ssti.md engines missing from the original curated list.
    (r"tornado\.template\.\w+(Error|Exception)", "tornado"),
    (r"com\.mitchellbosecke\.pebble\.\w+", "pebble"),
    (r"Handlebars\.\w*(Error|Exception)", "handlebars"),
    (r"Liquid::\w*Error|Liquid syntax error", "liquid"),
    (r"nunjucks\.\w+(Error|Exception)", "nunjucks"),
    (r"org\.thymeleaf\.exceptions\.\w+", "thymeleaf"),
]


@dataclass(frozen=True)
class SSTIFinding:
    technique: SSTITechnique
    payload: str
    confidence: int
    evidence: str
    engine: str = ""


# --------------------------------------------------------------------------- #
# Arithmetic evaluation (primary, high-signal)
# --------------------------------------------------------------------------- #

def engine_probes() -> List[Tuple[str, str]]:
    """(payload, engine_family) pairs that carry the arithmetic marker."""
    return [(tpl.replace(_SLOT, _ARITH_EXPR), engine) for tpl, engine in _ENGINE_PROBES]


def confirm_arithmetic(response_text: str, payload: str,
                       baseline_text: Optional[str] = None) -> bool:
    """The computed product appears in the (stripped, baseline-new) response.

    Stripping removes the echoed expression (which contains "49163", never the
    product), so only a genuine evaluation makes 2417000569 appear. Gating NEW
    vs baseline rules out a page that already shows the number.
    """
    if not response_text:
        return False
    stripped = _strip_reflection(response_text, payload)
    if _ARITH_RESULT not in stripped:
        return False
    if baseline_text and _ARITH_RESULT in baseline_text:
        return False
    return True


def classify_string_mult(response_text: str, baseline_text: Optional[str] = None) -> Optional[str]:
    """Return 'jinja2/nunjucks' if the string-mult probe repeated the string,
    else None (Twig and friends evaluate it numerically)."""
    if not response_text:
        return None
    stripped = _strip_reflection(response_text, _STR_MULT_PAYLOAD)
    if _STR_MULT_JINJA in stripped and not (baseline_text and _STR_MULT_JINJA in baseline_text):
        return "jinja2/nunjucks"
    return None


# --------------------------------------------------------------------------- #
# Engine error (secondary, blind sinks)
# --------------------------------------------------------------------------- #

# Broken-template probes: each is syntactically invalid for its engine family so
# a processing engine raises, but the strings carry no arithmetic/HTML payload.
# The leading polyglot `${{<%[%'"}}%\` is the ssti.md "Initial Fuzzing" probe —
# every mainstream engine chokes on at least one of its delimiters, so it is
# the highest-coverage error probe for an unknown stack (verified not a
# substring of any _ENGINE_ERRORS pattern, so baseline-gating stays sound).
_ERROR_PROBES = [
    "${{<%[%'\"}}%\\",
    "{{", "${", "<%=", "#{", "{{7*7}", "${7*7",
]


def confirm_engine_error(payload: str, response_text: str,
                         baseline_text: Optional[str] = None) -> Tuple[Optional[str], str]:
    """Return (engine, evidence) if a template-engine error is present that is
    NEW vs baseline and not a reflection of the payload, else (None, "")."""
    if not response_text:
        return None, ""
    stripped = _strip_reflection(response_text, payload)
    for pattern, engine in _ENGINE_ERRORS:
        if re.search(pattern, stripped, re.I):
            if baseline_text and re.search(pattern, baseline_text, re.I):
                continue
            return engine, f"template-engine error ({engine}) new vs baseline: {pattern}"
    return None, ""


# --------------------------------------------------------------------------- #
# Driver: probe -> evaluate per engine -> confirm computation
# --------------------------------------------------------------------------- #

def probe_and_confirm_ssti(
    inject: Callable[[str], Optional[str]],
    *,
    original_value: str = "",
    baseline_text: Optional[str] = None,
) -> Optional[SSTIFinding]:
    """Run the engine-typing SSTI process against an ``inject`` boundary.

    ``inject(value)`` sends ``value`` as the parameter and returns the response
    body (or None). Tries each engine's arithmetic syntax (the gold-standard
    computed-result proof), classifies Jinja2 vs Twig, and only falls back to
    the weaker engine-error signal. Returns the FIRST confirmed
    :class:`SSTIFinding`, else None. SSTI payloads REPLACE the value (the whole
    parameter reaches the template), unlike SQLi which appends.
    """
    if baseline_text is None:
        baseline_text = inject(original_value or "ssti")

    # 1) arithmetic evaluation (strongest) ------------------------------------
    for payload, engine in engine_probes():
        resp = inject(payload)
        if not resp or not confirm_arithmetic(resp, payload, baseline_text):
            continue
        # Disambiguate Jinja2 vs Twig when the {{..}} family evaluated.
        if engine.startswith("jinja2/twig"):
            disc = classify_string_mult(inject(_STR_MULT_PAYLOAD), baseline_text)
            engine = disc or "twig"
        return SSTIFinding(
            SSTITechnique.ARITHMETIC_EVAL, payload, 95,
            f"template evaluated {_ARITH_EXPR} -> {_ARITH_RESULT} (engine: {engine})",
            engine,
        )

    # 2) engine error (weaker; for blind sinks that don't echo the result) ----
    for payload in _ERROR_PROBES:
        resp = inject(payload)
        if not resp:
            continue
        engine, evidence = confirm_engine_error(payload, resp, baseline_text)
        if engine:
            return SSTIFinding(SSTITechnique.ENGINE_ERROR, payload, 70, evidence, engine)
    return None
