"""Issue #134 — payload loader filters markdown-noise and template placeholders.

Reference case: PayloadsAllTheThings/XPATH Injection/README.md. Before #134,
the loader extracted 28 "payloads" from it, 12 of which were pure README
prose / markdown structure / unsubstituted templates. After #134, the loader
keeps the 16 real XPath payloads and drops the 12 non-payloads.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "security-testing-suite"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.crawler.smart_vuln_crawler2 import WordlistMapper


# ─── Noise patterns that MUST be filtered ──────────────────────────────────

NOISE_LINES = [
    # Link-list items with descriptive suffix (4)
    '* [orf/xcat](https://github.com/orf/xcat) - Automate XPath injection attacks',
    '- [feakk/xxxpwn](https://github.com/feakk/xxxpwn) - Advanced XPath Injection Tool',
    '+ [some](https://example.com) - trailing description',
    '* [aayla-secura/xxxpwn_smart](https://github.com/aayla-secura/xxxpwn_smart) - fork',

    # Numbered list items (2)
    '1. Size of a string',
    '2. Access a character with `substring`, and verify its value',

    # Blockquote (1)
    '> XPath Injection is an attack technique used to exploit applications',

    # Template-only pseudo-payloads (4)
    'and string-length(account)=SIZE_INT',
    'substring(//user[userid=5]/username,2,1)=CHAR_HERE',
    'substring(//user[userid=5]/username,2,1)=codepoints-to-string(INT_ORD_CHAR_HERE)',
    'string(//user[name/text()=\'" +vuln_var1+ "\' and password/text()=\'" +vuln_var1+ "\'])',

    # Previously-covered (regression)
    '## XPath Injection',
    '```python',
    'https://owasp.org/testing-for-xpath-injection',
]


# ─── Real payloads that MUST survive ───────────────────────────────────────

REAL_XPATH_PAYLOADS = [
    "' or '1'='1",
    "' or ''='",
    "x' or 1=1 or 'x'='y",
    "/",
    "//",
    "//*",
    "*/*",
    "@*",
    "count(/child::node())",
    "x' or name()='username' or 'x'='y",
    "' and count(/*)=1 and '1'='1",
    "' and count(/@*)=1 and '1'='1",
    "' and count(/comment())=1 and '1'='1",
    "')] | //user/*[contains(*,'",
    "') and contains(../password,'c",
    "') and starts-with(../password,'c",
]


# ─── Noise tests (parameterized via loop) ──────────────────────────────────

def test_every_noise_line_is_filtered():
    m = WordlistMapper()
    for line in NOISE_LINES:
        assert m._looks_like_markdown_noise(line), (
            f"noise line not filtered: {line!r}"
        )


def test_every_real_payload_survives():
    m = WordlistMapper()
    for line in REAL_XPATH_PAYLOADS:
        assert not m._looks_like_markdown_noise(line), (
            f"real payload wrongly filtered: {line!r}"
        )


# ─── Pattern-focused tests (make intent explicit) ──────────────────────────

def test_link_list_with_trailing_description_is_filtered():
    m = WordlistMapper()
    assert m._looks_like_markdown_noise(
        '* [Tool](https://example.com) - this breaks the old `$`-anchored regex'
    )


def test_bare_link_list_still_filtered():
    """The pre-#134 case must still match after the end-anchor removal."""
    m = WordlistMapper()
    assert m._looks_like_markdown_noise('- [Label](https://example.com)')


def test_numbered_list_filtered_but_not_sqli_starting_with_digit():
    m = WordlistMapper()
    assert m._looks_like_markdown_noise('1. Size of a string')
    # SQLi/XPath payload that happens to start with a digit MUST survive —
    # the digit is followed by a quote/operator, not by '. letter'.
    assert not m._looks_like_markdown_noise("1' OR 1=1--")
    assert not m._looks_like_markdown_noise("1 AND 2=2")


def test_blockquote_filtered_but_not_gt_in_xss_payload():
    m = WordlistMapper()
    assert m._looks_like_markdown_noise('> XPath Injection is an attack')
    # XSS payloads with > don't start with "> space" — they're embedded.
    assert not m._looks_like_markdown_noise('<script>alert(1)</script>')
    assert not m._looks_like_markdown_noise('><svg onload=alert(1)>')


def test_template_placeholders_filtered():
    m = WordlistMapper()
    cases = [
        'SELECT * FROM users WHERE id=SIZE_INT',
        'substring(username,2,1)=CHAR_HERE',
        'substring(username,2,1)=codepoints-to-string(INT_ORD_CHAR_HERE)',
        "' OR sleep(__TIME__)--",
        "SELECT * FROM __TABLE__",
        "WHERE __COLUMN__ = 1",
    ]
    for c in cases:
        assert m._looks_like_markdown_noise(c), (
            f"template placeholder not caught: {c!r}"
        )


def test_concatenation_variable_pattern_filtered():
    m = WordlistMapper()
    assert m._looks_like_markdown_noise(
        'string(//user[name/text()=\'" +vuln_var1+ "\'])'
    )


def test_placeholder_substrings_in_real_words_do_not_false_positive():
    """Word-boundary guard: `SIZE_INTEGER` shouldn't match `SIZE_INT`."""
    m = WordlistMapper()
    assert not m._looks_like_markdown_noise('ArbitrarySIZE_INTEGERvalue')


def test_prose_sentences_are_filtered():
    m = WordlistMapper()
    cases = [
        'Similar to SQL injection, you want to terminate the query properly',
        'This is a simple descriptive sentence about XPath',
        'See the methodology section for blind extraction notes',
    ]
    for c in cases:
        assert m._looks_like_markdown_noise(c), (
            f"prose line not filtered: {c!r}"
        )


def test_prose_filter_does_not_eat_real_payloads():
    """Any real payload carries an injection-syntax glyph → survives prose gate."""
    m = WordlistMapper()
    # All actual XPath payloads used earlier
    for p in REAL_XPATH_PAYLOADS:
        assert not m._looks_like_markdown_noise(p), (
            f"prose filter false-positive on {p!r}"
        )


def test_prose_filter_short_or_sparse_lines_not_filtered():
    """Short lines or lines with <3 words must not match prose heuristic."""
    m = WordlistMapper()
    # Short — under the 15-char floor
    assert not m._looks_like_markdown_noise('short word x')
    # Long but 2 words only
    assert not m._looks_like_markdown_noise('verylongword verylongword')


# ─── Integration: load_payloads_from_files on the real README ──────────────

def test_xpath_readme_extraction_count_drops_to_real_payloads(tmp_path):
    """Feed a synthetic README mirroring the XPath one; expect only real payloads."""
    readme = tmp_path / "XPATH-README.md"
    content = "\n".join([
        "# XPATH Injection",
        "",
        "> Attack technique used to exploit XPath queries.",
        "",
        "## Tools",
        "",
        "* [orf/xcat](https://github.com/orf/xcat) - Automate XPath",
        "* [feakk/xxxpwn](https://github.com/feakk/xxxpwn) - Advanced",
        "",
        "## Methodology",
        "",
        "Similar to SQL injection:",
        "",
        "```sql",
        "' or '1'='1",
        "' or ''='",
        "//",
        "//*",
        "@*",
        "count(/child::node())",
        "```",
        "",
        "### Blind",
        "",
        "1. Size of a string",
        "2. Access a character",
        "",
        "```sql",
        "and string-length(account)=SIZE_INT",
        "substring(//user[userid=5]/username,2,1)=CHAR_HERE",
        "```",
    ])
    readme.write_text(content)

    m = WordlistMapper()
    payloads = m.load_payloads_from_files([str(readme)], max_payloads=200)

    # Real XPath payloads survive
    real = {"' or '1'='1", "' or ''='", "//", "//*", "@*",
            "count(/child::node())"}
    assert real.issubset(set(payloads)), (
        f"missing real payloads. Got: {payloads}"
    )

    # Noise is gone
    noise_substrings = [
        "orf/xcat", "feakk/xxxpwn",         # link-list items
        "Size of a string", "Access a",     # numbered list
        "Attack technique",                  # blockquote
        "Similar to SQL",                    # prose
        "SIZE_INT", "CHAR_HERE",             # placeholders
        "```", "# XPATH", "## Tools",        # fences / headings
    ]
    extracted = "\n".join(payloads)
    for ns in noise_substrings:
        assert ns not in extracted, (
            f"noise substring {ns!r} leaked into payloads:\n{extracted}"
        )
