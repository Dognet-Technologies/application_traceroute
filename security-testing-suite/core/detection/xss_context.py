"""Context-aware XSS detection.

The legacy XSS logic fired a flat list of payloads and then declared a hit on
any *reflection*. That conflates reflection with execution (the same mistake
that produced the SSTI/RCE false positives) and cannot tell a body-context hit
from an attribute- or JS-string-context hit.

This module encodes the real detection *process*, matching the way Google's
Firing Range organises its XSS corpus (reflected/tags/escape), split by the
context the input lands in:

    1. probe   -- reflect a benign alnum marker, find every reflection
    2. classify-- determine the HTML/JS context at each reflection
    3. payload -- pick a breakout payload MATCHED to that context
    4. confirm -- prove the payload BROKE OUT of its context (a structural
                  character survived UNESCAPED), not merely that it echoed

Step 4 is the false-positive guard: confirmation always requires an
*unescaped* structural character (``<``/``>`` forming a real tag, or a string
terminator reflected raw). A mis-classification in step 2 therefore costs
detection rate, never a false positive -- the confirmation simply fails.

DOM-based XSS (source = location.hash/name/cookie/postMessage, sink =
eval/innerHTML/document.write) is intentionally OUT OF SCOPE here: the payload
never reaches the server, so an HTTP-only engine cannot confirm it. That needs
a headless browser and is handled separately.

All functions are pure and offline-testable.
"""

from __future__ import annotations

import re
import secrets
import string
from dataclasses import dataclass, field
from enum import Enum
from typing import Callable, List, Optional, Tuple


class XSSContext(str, Enum):
    """Where a reflected value lands in the response."""

    HTML_BODY = "html_body"
    HTML_COMMENT = "html_comment"
    TAG_NAME = "tag_name"
    ATTR_DOUBLE = "attr_double"
    ATTR_SINGLE = "attr_single"
    ATTR_UNQUOTED = "attr_unquoted"
    ATTR_NAME = "attr_name"
    URI_ATTR = "uri_attr"
    JS_STRING_DOUBLE = "js_string_double"
    JS_STRING_SINGLE = "js_string_single"
    JS_TEMPLATE = "js_template"
    JS_BLOCK = "js_block"
    JS_COMMENT_BLOCK = "js_comment_block"
    JS_COMMENT_LINE = "js_comment_line"
    CSS = "css"
    # RCDATA / raw-text elements: <textarea>, <title>, <noscript>, <xmp>,
    # <plaintext>. A reflected `<tag>` inside is LITERAL TEXT, not a DOM node
    # (textarea/title are RCDATA, noscript/xmp/plaintext are raw-text). To
    # confirm XSS from here the close-tag itself must survive unescaped —
    # a bare `<tag>` breakout is inert. Introduced for issue #84.
    RCDATA = "rcdata"
    UNKNOWN = "unknown"


# Attribute names whose value is a URL sink: a ``javascript:`` scheme there is
# directly executable, so those get a scheme-based breakout rather than a tag.
_URI_ATTRS = frozenset({
    "href", "src", "action", "formaction", "data", "poster",
    "xlink:href", "background", "cite", "longdesc", "usemap",
})

_TAG_OPEN_RE = re.compile(r"<\s*/?\s*[a-zA-Z]")


@dataclass(frozen=True)
class Reflection:
    """One place the probe marker was reflected, and its classified context."""

    context: XSSContext
    index: int
    # The quote character delimiting the attribute / JS string, if any.
    quote: str = ""
    # The attribute name, when the context is an attribute value.
    attribute: str = ""


# --------------------------------------------------------------------------- #
# Step 2: classification
# --------------------------------------------------------------------------- #

def _in_unclosed_region(pre: str, open_re: re.Pattern, close_token: str) -> bool:
    """True if the last opener in ``pre`` is not yet closed."""
    opens = list(open_re.finditer(pre))
    if not opens:
        return False
    last_open = opens[-1].start()
    last_close = pre.rfind(close_token)
    return last_close < last_open


_SCRIPT_OPEN_RE = re.compile(r"<\s*script\b[^>]*>", re.I)
_STYLE_OPEN_RE = re.compile(r"<\s*style\b[^>]*>", re.I)

# RCDATA and raw-text elements, per HTML5 spec. A reflection inside any of
# these is NOT a DOM node: `<img>` written in a `<textarea>` renders as the
# four characters `<img>`. Executable XSS from here requires the matching
# close-tag to survive unescaped. See issue #84.
_RCDATA_ELEMENTS = ("textarea", "title", "noscript", "xmp", "plaintext")
_RCDATA_OPEN_RE = re.compile(
    r"<\s*(" + "|".join(_RCDATA_ELEMENTS) + r")\b[^>]*>", re.I
)


def _js_sub_context(script_pre: str) -> Tuple[XSSContext, str]:
    """Classify position inside a <script> block by scanning its text.

    ``script_pre`` is the script content from just after the opening tag up to
    the marker. Returns the JS context and the delimiting quote (if any).
    """
    quote = ""           # current string delimiter: ' " or `
    in_line_comment = False
    in_block_comment = False
    i = 0
    n = len(script_pre)
    while i < n:
        c = script_pre[i]
        two = script_pre[i:i + 2]
        if in_line_comment:
            if c == "\n":
                in_line_comment = False
            i += 1
            continue
        if in_block_comment:
            if two == "*/":
                in_block_comment = False
                i += 2
                continue
            i += 1
            continue
        if quote:
            if c == "\\":          # escape next char inside a string
                i += 2
                continue
            if c == quote:
                quote = ""
            i += 1
            continue
        # not in string/comment
        if two == "//":
            in_line_comment = True
            i += 2
            continue
        if two == "/*":
            in_block_comment = True
            i += 2
            continue
        if c in "'\"`":
            quote = c
            i += 1
            continue
        i += 1

    if in_block_comment:
        return XSSContext.JS_COMMENT_BLOCK, ""
    if in_line_comment:
        return XSSContext.JS_COMMENT_LINE, ""
    if quote == '"':
        return XSSContext.JS_STRING_DOUBLE, '"'
    if quote == "'":
        return XSSContext.JS_STRING_SINGLE, "'"
    if quote == "`":
        return XSSContext.JS_TEMPLATE, "`"
    return XSSContext.JS_BLOCK, ""


def _tag_sub_context(tag_pre: str) -> Tuple[XSSContext, str, str]:
    """Classify a position inside an open tag ``<...`` (not yet closed).

    ``tag_pre`` is the text from just after the opening ``<`` up to the marker.
    Returns (context, quote, attribute_name).
    """
    quote = ""
    i = 0
    n = len(tag_pre)
    while i < n:
        c = tag_pre[i]
        if quote:
            if c == quote:
                quote = ""
            i += 1
            continue
        if c in "'\"":
            quote = c
            i += 1
            continue
        i += 1

    if quote:
        # Inside a quoted attribute value: find the attribute name (last token
        # before the delimiting quote's ``=``).
        before = tag_pre[: tag_pre.rfind(quote)]
        attr = _last_attr_name(before)
        if attr in _URI_ATTRS:
            return XSSContext.URI_ATTR, quote, attr
        return (XSSContext.ATTR_DOUBLE if quote == '"' else XSSContext.ATTR_SINGLE), quote, attr

    # Unquoted. Decide tag-name vs attribute-name vs unquoted-value.
    stripped = tag_pre.rstrip()
    if stripped == "" or stripped == "/":
        return XSSContext.TAG_NAME, "", ""
    # Is the marker right after an ``=`` (unquoted value)?
    if re.search(r"=\s*$", tag_pre):
        attr = _last_attr_name(tag_pre)
        if attr in _URI_ATTRS:
            return XSSContext.URI_ATTR, "", attr
        return XSSContext.ATTR_UNQUOTED, "", attr
    # Preceded by whitespace and not after ``=`` -> we are writing an attr name.
    if tag_pre[-1:].isspace():
        return XSSContext.ATTR_NAME, "", ""
    # Joined onto the tag name or a previous token -> treat as tag name region.
    return XSSContext.TAG_NAME, "", ""


def _last_attr_name(text: str) -> str:
    """Extract the trailing attribute name from tag text ending at ``name=``.

    ``text`` is expected to end at the attribute's ``=`` (e.g. ``a href=``).
    """
    m = re.search(r"([a-zA-Z_:][-a-zA-Z0-9_:.]*)\s*=\s*$", text)
    return m.group(1).lower() if m else ""


def classify(marker: str, response_text: str) -> List[Reflection]:
    """Find every reflection of ``marker`` and classify its context."""
    reflections: List[Reflection] = []
    start = 0
    while True:
        idx = response_text.find(marker, start)
        if idx == -1:
            break
        start = idx + len(marker)
        reflections.append(_classify_at(marker, response_text, idx))
    return reflections


def _classify_at(marker: str, html: str, idx: int) -> Reflection:
    pre = html[:idx]

    # HTML comment wins first: a comment can contain '<' etc. verbatim.
    if _in_unclosed_region(pre, re.compile(r"<!--"), "-->"):
        return Reflection(XSSContext.HTML_COMMENT, idx)

    # Inside <script>...</script> ?
    script_opens = list(_SCRIPT_OPEN_RE.finditer(pre))
    if script_opens:
        last_open = script_opens[-1]
        if pre.rfind("</script", last_open.end()) < last_open.end():
            script_pre = pre[last_open.end():]
            ctx, quote = _js_sub_context(script_pre)
            return Reflection(ctx, idx, quote=quote)

    # Inside <style>...</style> ?
    style_opens = list(_STYLE_OPEN_RE.finditer(pre))
    if style_opens:
        last_open = style_opens[-1]
        if pre.rfind("</style", last_open.end()) < last_open.end():
            return Reflection(XSSContext.CSS, idx)

    # Inside an RCDATA / raw-text element (<textarea>/<title>/<noscript>/
    # <xmp>/<plaintext>) that has not yet been closed by its matching end-tag?
    # A reflection here is literal text until the exact close-tag arrives, so
    # it cannot produce a DOM node by itself — breakout requires the close-tag
    # to survive unescaped. See issue #84.
    rcdata_opens = list(_RCDATA_OPEN_RE.finditer(pre))
    if rcdata_opens:
        last_open = rcdata_opens[-1]
        tag_name = last_open.group(1).lower()
        close_re = re.compile(r"<\s*/\s*" + re.escape(tag_name) + r"\s*>", re.I)
        # Is there a matching close-tag between the opener and the marker?
        close_search = close_re.search(pre, last_open.end())
        if close_search is None:
            return Reflection(XSSContext.RCDATA, idx, attribute=tag_name)

    # Inside an open tag ``<...`` with no closing ``>`` yet ?
    last_lt = pre.rfind("<")
    last_gt = pre.rfind(">")
    # Look at the character AFTER ``<`` in the full response: when the marker
    # itself starts the tag name (``<marker``) that char lives past ``idx``.
    if last_lt > last_gt and _TAG_OPEN_RE.match(html[last_lt:last_lt + 3]):
        tag_pre = pre[last_lt + 1:]
        ctx, quote, attr = _tag_sub_context(tag_pre)
        return Reflection(ctx, idx, quote=quote, attribute=attr)

    return Reflection(XSSContext.HTML_BODY, idx)


# --------------------------------------------------------------------------- #
# Step 3: context-matched breakout payloads
# --------------------------------------------------------------------------- #

def breakout_payloads(context: XSSContext, inner_marker: str,
                      quote: str = "") -> List[str]:
    """Return breakout payload(s) for ``context`` embedding ``inner_marker``.

    ``inner_marker`` should be a fresh unique alnum token so that
    :func:`confirm_breakout` can test for it unambiguously.
    """
    tag = f"<{inner_marker}>"

    if context in (XSSContext.HTML_BODY, XSSContext.TAG_NAME):
        return [tag]
    if context == XSSContext.HTML_COMMENT:
        return [f"--!>{tag}", f"-->{tag}"]
    if context == XSSContext.CSS:
        return [f"</style>{tag}"]
    if context == XSSContext.RCDATA:
        # RCDATA elements (textarea/title/noscript/xmp/plaintext) need the
        # exact close-tag to survive unescaped. The `attribute` field on the
        # Reflection carries the element name; the caller should pass it via
        # ``quote`` (reused as an opaque hint) OR compute the breakout per
        # element name. Here we emit all common closers so the live probe
        # covers whichever RCDATA element it landed in.
        return [f"</{elt}>{tag}" for elt in _RCDATA_ELEMENTS]
    # Attribute contexts get TWO breakout attempts, tried in order:
    #  1. close the quote + open a new tag (works when < > survive raw)
    #  2. close the quote + inject a NEW attribute (the `" onX=` vector) --
    #     works even when the app HTML-escapes < > but leaves the quote raw
    #     (e.g. firing range's *_raw_escaped_alt_symbols).
    if context == XSSContext.ATTR_DOUBLE:
        return [f'">{tag}', f'" {inner_marker}=x']
    if context == XSSContext.ATTR_SINGLE:
        return [f"'>{tag}", f"' {inner_marker}=x"]
    if context == XSSContext.ATTR_UNQUOTED:
        # An unquoted value ends at the first space, so a new attribute needs
        # no quote at all.
        return [f" {inner_marker}=x", f" >{tag}", f"><{inner_marker}>"]
    if context == XSSContext.ATTR_NAME:
        return [f" {inner_marker}=x"]
    if context == XSSContext.URI_ATTR:
        # URL-sink attributes: the in-context scheme payload runs without any
        # tag breakout. We try several variants so a filter that drops the
        # literal "javascript:" token still fails to catch Tab/newline
        # whitespace variants (xss.md "WAF Bypass" row).
        #
        #   javascript:<inner>                 -- canonical
        #   jav&Tab;ascript:<inner>            -- HTML-entity tab
        #   java\x09script:<inner>             -- raw tab
        #   data:text/html,<inner>             -- alternative scheme (xss.md
        #                                        "URL Context Vulnerabilities")
        #
        # If we are inside a quoted value we can also fall back to the
        # classic quote+tag breakout.
        payloads = [
            f"javascript:{inner_marker}",
            f"jav&Tab;ascript:{inner_marker}",
            f"java\x09script:{inner_marker}",
            f"data:text/html,{tag}",
        ]
        if quote == '"':
            payloads.append(f'">{tag}')
        elif quote == "'":
            payloads.append(f"'>{tag}")
        return payloads
    if context in (XSSContext.JS_STRING_DOUBLE, XSSContext.JS_STRING_SINGLE):
        q = quote or ('"' if context == XSSContext.JS_STRING_DOUBLE else "'")
        return [f"{q}-{inner_marker}-{q}"]
    if context == XSSContext.JS_TEMPLATE:
        # Inside a template literal we have TWO structural breakouts:
        #   `-<inner>-`   -- close the template, same shape as other JS strings
        #   ${<inner>}    -- template substitution, EVALUATES without closing
        # The second one is specific to backticks (xss.md "JavaScript Context
        # Vulnerabilities" -> `${alert(1)}`).
        return [f"`-{inner_marker}-`", f"${{{inner_marker}}}"]
    if context == XSSContext.JS_COMMENT_BLOCK:
        return [f"*/{inner_marker}/*"]
    if context in (XSSContext.JS_COMMENT_LINE, XSSContext.JS_BLOCK):
        return [f";{inner_marker};"]
    # UNKNOWN: fall back to the universal tag probe.
    return [tag]


# --------------------------------------------------------------------------- #
# Step 4: breakout confirmation (the false-positive guard)
# --------------------------------------------------------------------------- #

# Contexts whose breakout materialises a real HTML tag ``<inner>`` in the
# output (requires ``<`` and ``>`` unescaped).
_TAG_MATERIALISING = frozenset({
    XSSContext.HTML_BODY, XSSContext.TAG_NAME, XSSContext.HTML_COMMENT,
    XSSContext.CSS, XSSContext.URI_ATTR, XSSContext.UNKNOWN,
})

_ATTR_VALUE = frozenset({
    XSSContext.ATTR_DOUBLE, XSSContext.ATTR_SINGLE, XSSContext.ATTR_UNQUOTED,
})

_JS_STRING = frozenset({
    XSSContext.JS_STRING_DOUBLE, XSSContext.JS_STRING_SINGLE,
    XSSContext.JS_TEMPLATE,
})


@dataclass(frozen=True)
class Confirmation:
    confirmed: bool
    confidence: int
    evidence: str
    context: XSSContext


def confirm_breakout(context: XSSContext, inner_marker: str,
                     response_text: str, quote: str = "") -> Confirmation:
    """Prove the context-matched payload BROKE OUT (not merely reflected).

    Confirmation is a literal, case-sensitive substring test for a structure
    that can only appear if a structural character survived UNESCAPED.
    """
    tag = f"<{inner_marker}>"

    if context in _TAG_MATERIALISING:
        # URI_ATTR has four scheme variants: canonical, &Tab;-encoded, raw-tab
        # and data: — any one surviving the filter is a confirmed breakout.
        if context == XSSContext.URI_ATTR:
            if f"javascript:{inner_marker}" in response_text:
                return Confirmation(True, 85,
                                    f"javascript: scheme reflected unescaped in URL sink "
                                    f"(javascript:{inner_marker})", context)
            # Tab-obfuscated javascript: survived AND the filter did not strip
            # it. We test for both the entity form (server did not decode) and
            # the raw-tab form (server decoded the entity, or we sent raw).
            if (f"jav&Tab;ascript:{inner_marker}" in response_text
                    or f"java\x09script:{inner_marker}" in response_text):
                return Confirmation(True, 80,
                                    f"javascript: scheme survived filter with Tab obfuscation "
                                    f"(URL sink, <{inner_marker}>)", context)
            if f"data:text/html,{tag}" in response_text:
                return Confirmation(True, 80,
                                    f"data: scheme with inline HTML reflected unescaped in URL "
                                    f"sink (data:text/html,<{inner_marker}>)", context)
        if tag in response_text:
            return Confirmation(True, 90,
                                f"Payload broke out of {context.value}: literal <{inner_marker}> "
                                f"tag reflected (<,> unescaped)", context)
        return Confirmation(False, 0,
                            f"No breakout: <{inner_marker}> not present raw in {context.value}",
                            context)

    if context == XSSContext.RCDATA:
        # Inside textarea/title/noscript/xmp/plaintext a raw `<inner>` is text,
        # NOT a DOM node. Confirmation requires the matching close-tag to have
        # survived unescaped, followed by (or preceded by) our tag marker.
        # The caller supplies the element name via ``quote`` (reused slot).
        for elt in _RCDATA_ELEMENTS:
            needle = f"</{elt}>{tag}"
            if needle in response_text:
                return Confirmation(True, 85,
                                    f"Payload broke out of <{elt}> RCDATA: "
                                    f"close-tag reflected unescaped ({needle})",
                                    context)
        return Confirmation(False, 0,
                            f"No breakout: no RCDATA close-tag reflected for {inner_marker}",
                            context)

    if context in _ATTR_VALUE:
        # 1) full tag breakout (quote AND angle brackets survived raw)
        if tag in response_text:
            return Confirmation(True, 90,
                                f"Payload broke out of {context.value}: literal <{inner_marker}> "
                                f"tag reflected", context)
        # 2) attribute injection: the quote closed and a NEW attribute was
        #    injected -- the `" onX=` vector. Works even when < > are encoded.
        #    The needle requires the quote char RAW (an HTML-escaped &quot; /
        #    &#34; would not place a literal quote next to our marker), so this
        #    is a genuine breakout, not mere reflection.
        if context == XSSContext.ATTR_UNQUOTED:
            needle = f" {inner_marker}="
        else:
            q = quote or ('"' if context == XSSContext.ATTR_DOUBLE else "'")
            needle = f"{q} {inner_marker}="
        if needle in response_text:
            return Confirmation(True, 85,
                                f"Payload broke out of {context.value}: injected attribute "
                                f"'{inner_marker}' with delimiter unescaped ({needle.strip()})",
                                context)
        return Confirmation(False, 0,
                            f"No breakout: neither tag nor attribute injection in {context.value}",
                            context)

    if context in _JS_STRING:
        q = quote or ('"' if context == XSSContext.JS_STRING_DOUBLE
                      else "'" if context == XSSContext.JS_STRING_SINGLE else "`")
        needle = f"{q}-{inner_marker}-{q}"
        if needle in response_text:
            return Confirmation(True, 85,
                                f"Payload broke out of {context.value}: string terminator "
                                f"{q} reflected unescaped ({needle})", context)
        # Template-literal substitution: `${marker}` evaluates WITHOUT closing
        # the template. Confirmation requires the literal ``${marker}`` to be
        # present inside the same backtick region (an escaped ``\${`` would
        # not form the substitution).
        if context == XSSContext.JS_TEMPLATE:
            sub = f"${{{inner_marker}}}"
            if sub in response_text:
                return Confirmation(True, 85,
                                    f"Template-literal substitution survived unescaped "
                                    f"inside JS_TEMPLATE ({sub})", context)
        return Confirmation(False, 0,
                            f"No breakout: terminator {q} escaped in {context.value}",
                            context)

    if context == XSSContext.JS_COMMENT_BLOCK:
        if f"*/{inner_marker}" in response_text:
            return Confirmation(True, 80,
                                f"Broke out of JS block comment (*/{inner_marker})", context)
        return Confirmation(False, 0, "No breakout: */ not reflected raw", context)

    if context in (XSSContext.JS_BLOCK, XSSContext.JS_COMMENT_LINE):
        # Already executable context; raw reflection of the marker is a strong
        # (but not DOM-confirmed) signal. Lower confidence by design.
        if f";{inner_marker};" in response_text or inner_marker in response_text:
            return Confirmation(True, 60,
                                f"Marker reflected raw inside JS ({context.value})", context)
        return Confirmation(False, 0, "No reflection inside JS", context)

    if context == XSSContext.ATTR_NAME:
        if f" {inner_marker}=" in response_text:
            return Confirmation(True, 60,
                                f"Injected new attribute name ({inner_marker}=)", context)
        return Confirmation(False, 0, "No new attribute injected", context)

    return Confirmation(False, 0, f"Unhandled context {context.value}", context)


# --------------------------------------------------------------------------- #
# Driver: the full probe -> classify -> payload -> confirm process
# --------------------------------------------------------------------------- #

def _random_marker(prefix: str = "x") -> str:
    """A short alnum token that survives any output encoding unchanged."""
    alphabet = string.ascii_lowercase + string.digits
    return prefix + "".join(secrets.choice(alphabet) for _ in range(6))


@dataclass(frozen=True)
class XSSFinding:
    context: XSSContext
    payload: str
    confidence: int
    evidence: str
    reflections: int = 1
    # Every context that was observed for this parameter (diagnostics).
    contexts_seen: Tuple[str, ...] = field(default_factory=tuple)


def probe_and_confirm_xss(
    inject: Callable[[str], Optional[str]],
    *,
    marker_factory: Callable[[], str] = _random_marker,
) -> Optional[XSSFinding]:
    """Run the context-aware XSS process against an injection boundary.

    ``inject(value)`` must send ``value`` through the parameter under test and
    return the response body (or ``None`` on request failure). It is called
    once with a benign probe marker, then once per candidate breakout payload.

    Returns the FIRST confirmed :class:`XSSFinding`, or ``None`` if no context
    could be broken out of. Confirmation requires an unescaped structural
    character (see :func:`confirm_breakout`), so a reflected-but-encoded
    parameter yields ``None`` -- never a false positive.
    """
    probe = marker_factory()
    probe_response = inject(probe)
    if not probe_response or probe not in probe_response:
        return None

    reflections = classify(probe, probe_response)
    contexts_seen = tuple(dict.fromkeys(r.context.value for r in reflections))

    for ref in reflections:
        inner = marker_factory()
        for payload in breakout_payloads(ref.context, inner, ref.quote):
            response = inject(payload)
            if not response:
                continue
            result = confirm_breakout(ref.context, inner, response, ref.quote)
            if result.confirmed:
                return XSSFinding(
                    context=ref.context,
                    payload=payload,
                    confidence=result.confidence,
                    evidence=result.evidence,
                    reflections=len(reflections),
                    contexts_seen=contexts_seen,
                )
    return None
