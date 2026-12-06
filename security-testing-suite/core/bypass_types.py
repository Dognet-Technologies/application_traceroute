"""
Shared canonical vocabulary for bypass / discrepancy types.

Decouples the human-readable ``type`` label (which drifts as discrepancy tests
are added or renamed) from the canonical *category* used to dispatch bypass
generation (traceroute ``BypassGenerator``) and bypass application (crawler
``BypassManager``).

See ``docs/CODE-REVIEW-4.1.0.md`` findings D1-D4: previously both sides matched
on an exact ``type`` string, so a label such as ``'Header Confusion Bypass'``
never matched the ``'Header Confusion'`` branch and the (often CONFIRMED) bypass
was silently dropped. Both sides should resolve a label to a category via
``resolve_category`` and dispatch on that.
"""

# ---------------------------------------------------------------------------
# Canonical categories
# ---------------------------------------------------------------------------
HEADER_CONFUSION = "header_confusion"
METHOD_CONFUSION = "method_confusion"
PATH = "path"
PROTOCOL_CONFUSION = "protocol_confusion"
ENCODING_CONFUSION = "encoding_confusion"
NESTED_ENCODING = "nested_encoding"
ANCHOR_TAG = "anchor_tag"
ADVANCED_STATISTICAL = "advanced_statistical"
SEMANTIC_EVOLUTIONARY = "semantic_evolutionary"
GRAPH_OPTIMIZED = "graph_optimized"
BUFFER = "buffer"
TCP_FRAGMENTATION = "tcp_fragmentation"
ML_WAF_EVASION = "ml_waf_evasion"
GRAPHQL_REST = "graphql_rest"
UNICODE = "unicode"
ENCODING = "encoding"
CONTENT_TYPE = "content_type"

# ---------------------------------------------------------------------------
# Explicit label -> category map.
# Keys are the exact ``type`` labels emitted by the producers (traceroute
# DiscrepancyTester / engines) and the aliases consumed by the crawler.
# Keys are matched case-insensitively (see ``resolve_category``).
# ---------------------------------------------------------------------------
_LABEL_MAP = {
    # Header confusion (producer drift: Bypass / Discrepancy suffixes)
    "header confusion": HEADER_CONFUSION,
    "header confusion bypass": HEADER_CONFUSION,
    "header confusion discrepancy": HEADER_CONFUSION,
    # Method confusion (producer drift: '... - OPTIONS')
    "method confusion": METHOD_CONFUSION,
    "method confusion - options": METHOD_CONFUSION,
    # Path (producer: 'Path Normalization'; crawler alias: 'Path Bypass')
    "path normalization": PATH,
    "path bypass": PATH,
    # Protocol
    "protocol confusion": PROTOCOL_CONFUSION,
    # Encoding
    "encoding confusion": ENCODING_CONFUSION,
    "encoding bypass": ENCODING,
    "nested encoding": NESTED_ENCODING,
    # Anchor tag
    "anchor tag mutation": ANCHOR_TAG,
    # Advanced engines
    "advanced statistical bypass": ADVANCED_STATISTICAL,
    "semantic evolutionary bypass": SEMANTIC_EVOLUTIONARY,
    "graph optimized bypass": GRAPH_OPTIMIZED,
    # Buffer (producer: 'Buffer Boundary'; crawler alias: 'Buffer Overflow Bypass')
    "buffer boundary": BUFFER,
    "buffer overflow bypass": BUFFER,
    # Low-level / ML
    "tcp fragmentation": TCP_FRAGMENTATION,
    "ml waf evasion": ML_WAF_EVASION,
    "graphql-rest confusion": GRAPHQL_REST,
    # Unicode
    "unicode bypass": UNICODE,
    "unicode confusion": UNICODE,
    # Content-Type confusion (access bypass via Content-Type header)
    "content-type confusion": CONTENT_TYPE,
    "content type confusion": CONTENT_TYPE,
}

# Prefix rules applied when no exact match is found, so future variants of a
# known family (e.g. 'Method Confusion - PATCH') still resolve correctly.
_PREFIX_RULES = (
    ("header confusion", HEADER_CONFUSION),
    ("method confusion", METHOD_CONFUSION),
)


def resolve_category(type_label: str | None) -> str | None:
    """Resolve a human-readable bypass/discrepancy ``type`` label to a canonical
    category, or ``None`` when the label is unknown.

    Matching is case-insensitive and whitespace-trimmed. Exact matches win over
    prefix rules.
    """
    if not type_label:
        return None
    norm = type_label.strip().lower()
    if norm in _LABEL_MAP:
        return _LABEL_MAP[norm]
    for prefix, category in _PREFIX_RULES:
        if norm.startswith(prefix):
            return category
    return None
