"""
Issue #104 — wordlist loader must not emit markdown prose as payloads.

Live scan on ticket.vulnapp.id (5.18.5) showed PayloadsAllTheThings README.md
being loaded as XPath payloads, injecting things like
    * [Blind Exploitation](#blind-exploitation)
    * [aayla-secura/xxxpwn_smart](...)
as live HTTP requests against the target.

Two layers of fix:
1. `.md` removed from `_is_wordlist_file` allow-list, added to ignore-list
2. `load_payloads_from_files` runs `_looks_like_markdown_noise` on each line

Plain-assert style.
"""

import os
import tempfile

from core.crawler.smart_vuln_crawler2 import WordlistMapper


def _mapper():
    return WordlistMapper.__new__(WordlistMapper)


# ---------- _is_wordlist_file: extension gate --------------------------- #

def test_md_files_rejected_as_wordlist():
    m = _mapper()
    assert m._is_wordlist_file('README.md') is False
    assert m._is_wordlist_file('/path/XPATH Injection/README.md') is False


def test_real_wordlist_extensions_still_accepted():
    m = _mapper()
    assert m._is_wordlist_file('xss-payloads.txt') is True
    assert m._is_wordlist_file('sqli.fuzz') is True
    assert m._is_wordlist_file('big.wordlist') is True
    assert m._is_wordlist_file('bypass.list') is True
    assert m._is_wordlist_file('payloads.payloads') is True
    # No extension still accepted (legacy)
    assert m._is_wordlist_file('rockyou') is True


def test_binary_extensions_still_rejected():
    m = _mapper()
    assert m._is_wordlist_file('image.png') is False
    assert m._is_wordlist_file('script.py') is False
    assert m._is_wordlist_file('archive.zip') is False


# ---------- _looks_like_markdown_noise: line filter --------------------- #

def test_markdown_toc_lines_filtered():
    m = _mapper()
    # Real examples captured from ticket.vulnapp.id scan output
    assert m._looks_like_markdown_noise('* [Blind Exploitation](#blind-exploitation)')
    assert m._looks_like_markdown_noise('* [Labs](#labs)')
    assert m._looks_like_markdown_noise('* [References](#references)')
    assert m._looks_like_markdown_noise('- [Methodology](#methodology)')
    assert m._looks_like_markdown_noise('* [Harshal35/XmlChor](https://github.com/x/y)')


def test_markdown_headings_filtered():
    m = _mapper()
    assert m._looks_like_markdown_noise('## XPath Injection')
    assert m._looks_like_markdown_noise('### Payloads')
    assert m._looks_like_markdown_noise('#### Blind')


def test_markdown_code_fences_filtered():
    m = _mapper()
    assert m._looks_like_markdown_noise('```')
    assert m._looks_like_markdown_noise('```python')
    assert m._looks_like_markdown_noise('```xml')


def test_bare_url_lines_filtered():
    m = _mapper()
    assert m._looks_like_markdown_noise('https://github.com/swisskyrepo/PayloadsAllTheThings')
    assert m._looks_like_markdown_noise('[OWASP](https://owasp.org/XPath)')


def test_genuine_payloads_pass_through():
    """Conservative gate: real payloads with brackets or odd chars must NOT
    be dropped. Regression catch — the filter must not over-fire."""
    m = _mapper()
    # Classic XPath
    assert not m._looks_like_markdown_noise("' or '1'='1")
    assert not m._looks_like_markdown_noise("' or 1=1 or ''='")
    # XPath with brackets / parens
    assert not m._looks_like_markdown_noise("' and count(/*)=1 and '1'='1")
    assert not m._looks_like_markdown_noise("') and contains(../password,'c")
    # Complex XPath with single bracket (looks a bit markdown-ish, must pass)
    assert not m._looks_like_markdown_noise("')] | //user/*[contains(*,'")
    # SQLi
    assert not m._looks_like_markdown_noise("'; exec master..xp_cmdshell 'ping';--")
    # XSS
    assert not m._looks_like_markdown_noise('<script>alert(1)</script>')
    assert not m._looks_like_markdown_noise('<img src=x onerror=alert(1)>')
    # Simple XPath axes
    assert not m._looks_like_markdown_noise('*/*')
    assert not m._looks_like_markdown_noise('//')
    assert not m._looks_like_markdown_noise('/')


# ---------- End-to-end: load_payloads_from_files ----------------------- #

def test_load_payloads_from_file_strips_markdown_but_keeps_real_payloads():
    m = _mapper()

    # Build a fixture that mixes real payloads with the TOC noise observed
    # on the live scan.
    fixture = """\
# Classic XPath injection payloads
' or '1'='1
' or 1=1 or ''='
x' or 1=1 or 'x'='y

## Methodology
* [Blind Exploitation](#blind-exploitation)
* [Harshal35/XmlChor](https://github.com/x/y)
* [References](#references)

### Payloads
' and count(/*)=1 and '1'='1
```xml
<foo></foo>
```

https://owasp.org/XPath
"""
    with tempfile.NamedTemporaryFile(
            mode='w', suffix='.payloads', delete=False) as f:
        f.write(fixture)
        path = f.name
    try:
        payloads = m.load_payloads_from_files([path])
    finally:
        os.unlink(path)

    # All five real payloads survived
    assert "' or '1'='1" in payloads
    assert "' or 1=1 or ''='" in payloads
    assert "x' or 1=1 or 'x'='y" in payloads
    assert "' and count(/*)=1 and '1'='1" in payloads
    # Everything markdown dropped
    for noise in (
        '## Methodology', '### Payloads',
        '* [Blind Exploitation](#blind-exploitation)',
        '* [Harshal35/XmlChor](https://github.com/x/y)',
        '* [References](#references)',
        '```xml', '```',
        'https://owasp.org/XPath',
    ):
        assert noise not in payloads, f"leaked markdown line into payloads: {noise!r}"
