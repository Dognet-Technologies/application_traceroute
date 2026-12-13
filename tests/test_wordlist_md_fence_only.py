"""Issue #136 — `.md` files extract ONLY fenced code-block content.

Convention in PayloadsAllTheThings: real payloads live inside ```…``` blocks;
prose, tables, images, shell-prompt examples live outside. Treating the
whole file as a payload stream leaked ~30% noise (469/1585 across 30 READMEs).

Non-`.md` files (fuzzdb/seclists .txt) stay unchanged.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "security-testing-suite"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.crawler.smart_vuln_crawler2 import WordlistMapper


def _write(tmp_path, name, content):
    f = tmp_path / name
    f.write_text(content)
    return str(f)


# ─── .md: only fenced content survives ──────────────────────────────────────

def test_md_prose_outside_fence_is_ignored(tmp_path):
    md = _write(tmp_path, "prose.md", "\n".join([
        "# Title",
        "This is prose that must not be a payload.",
        "## Section",
        "",
        "Another prose paragraph before the first fence.",
        "",
        "```sql",
        "' OR 1=1--",
        "```",
        "",
        "More prose after the fence.",
    ]))
    m = WordlistMapper()
    out = m.load_payloads_from_files([md])
    assert out == ["' OR 1=1--"]


def test_md_multiple_fences_collected(tmp_path):
    md = _write(tmp_path, "many.md", "\n".join([
        "# T",
        "```sql",
        "' OR 1=1--",
        "```",
        "prose",
        "```java",
        "deserialize(payload)",
        "```",
    ]))
    out = WordlistMapper().load_payloads_from_files([md])
    assert set(out) == {"' OR 1=1--", "deserialize(payload)"}


def test_md_fence_with_language_tag_handled(tmp_path):
    md = _write(tmp_path, "lang.md", "\n".join([
        "```python",
        "import os; os.system('id')",
        "```",
    ]))
    out = WordlistMapper().load_payloads_from_files([md])
    assert out == ["import os; os.system('id')"]


def test_md_image_and_table_outside_fence_ignored(tmp_path):
    md = _write(tmp_path, "mixed.md", "\n".join([
        "![pic](https://example.com/a.png)",
        "| h1 | h2 | h3 |",
        "|---|---|---|",
        "| a  | b  | c  |",
        "",
        "```",
        "real_payload",
        "```",
    ]))
    out = WordlistMapper().load_payloads_from_files([md])
    assert out == ["real_payload"]


def test_md_nothing_fenced_returns_nothing(tmp_path):
    md = _write(tmp_path, "empty.md", "\n".join([
        "# Title",
        "Just prose.",
        "- bullet one",
        "- bullet two",
    ]))
    out = WordlistMapper().load_payloads_from_files([md])
    assert out == []


def test_md_fence_still_runs_filters_on_fence_content(tmp_path):
    """Placeholders / variable concat inside fences must still be dropped."""
    md = _write(tmp_path, "placeholders.md", "\n".join([
        "```sql",
        "' OR 1=1--",
        "SELECT * FROM users WHERE id=SIZE_INT",
        "substring(x,2,1)=CHAR_HERE",
        "string(//user[name='\" +vuln_var1+ \"'])",
        "```",
    ]))
    out = WordlistMapper().load_payloads_from_files([md])
    assert out == ["' OR 1=1--"], (
        f"placeholders must still be filtered inside fences, got {out}"
    )


# ─── Non-.md: behaviour unchanged ──────────────────────────────────────────

def test_txt_file_extraction_unchanged(tmp_path):
    """Non-.md files parse the whole file (no fence gate)."""
    txt = _write(tmp_path, "fuzzdb.txt", "\n".join([
        "' OR 1=1--",
        "admin",
        "test",
        "# this is a comment and must be skipped",
        "",
        "/etc/passwd",
    ]))
    out = WordlistMapper().load_payloads_from_files([txt])
    assert set(out) == {"' OR 1=1--", "admin", "test", "/etc/passwd"}


def test_txt_file_without_fence_still_yields_payloads(tmp_path):
    """A .txt wordlist without fences must NOT return [] (regression guard)."""
    txt = _write(tmp_path, "flat.txt", "p1\np2\np3\n")
    out = WordlistMapper().load_payloads_from_files([txt])
    assert set(out) == {"p1", "p2", "p3"}


# ─── Integration: the real XPath README stays at 16 payloads ───────────────

def test_xpath_readme_still_yields_16_real_payloads(tmp_path):
    md = _write(tmp_path, "XPATH-Injection-README.md", "\n".join([
        "# XPATH Injection",
        "",
        "> Attack technique used to exploit XPath queries.",
        "",
        "## Tools",
        "* [orf/xcat](https://github.com/orf/xcat) - Automate XPath",
        "",
        "## Methodology",
        "",
        "Similar to SQL injection:",
        "",
        "```ps1",
        "string(//user[name/text()='\" +vuln_var1+ \"' and password/text()='\" +vuln_var1+ \"'])",
        "```",
        "",
        "```sql",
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
        "```",
        "",
        "### Blind",
        "",
        "1. Size of a string",
        "",
        "    ```sql",
        "    and string-length(account)=SIZE_INT",
        "    ```",
    ]))
    out = WordlistMapper().load_payloads_from_files([md])
    # Exactly the 16 real XPath payloads survive; template-placeholder + prose
    # + numbered-list + links + headings all vanish.
    expected = {
        "' or '1'='1", "' or ''='", "x' or 1=1 or 'x'='y",
        "/", "//", "//*", "*/*", "@*", "count(/child::node())",
        "x' or name()='username' or 'x'='y",
        "' and count(/*)=1 and '1'='1",
        "' and count(/@*)=1 and '1'='1",
        "' and count(/comment())=1 and '1'='1",
        "')] | //user/*[contains(*,'",
        "') and contains(../password,'c",
        "') and starts-with(../password,'c",
    }
    assert set(out) == expected, f"unexpected payload set: {sorted(set(out) ^ expected)}"
