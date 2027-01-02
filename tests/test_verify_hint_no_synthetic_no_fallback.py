"""Regression coverage for ``generate_verification_hint``:

1. The synthetic path-segment labels the crawler mints internally
   (``path_id_N`` / ``path_uuid_N`` / ``path_b64_N`` / ``path_token_N`` /
   ``path_file_N``) MUST NEVER appear verbatim in an emitted hint — they
   are dedup bookkeeping the backend never reads, so quoting them would
   point the operator at a URL the server ignores.

2. No dedicated recipe → no hint. The generic ``curl -v '...?<p>=<pl>'``
   fallback proved nothing (one GET with one arbitrary param) and made
   every HPP / open-redirect / info-leak banner carry a misleading
   "run this to confirm" line. The function now returns ``None`` in that
   case and the banner callers skip the ``Verify:`` line.
"""
from __future__ import annotations

import os
import sys
import re
import importlib.util
from pathlib import Path


def _load_crawler():
    root = Path(__file__).resolve().parents[1] / 'security-testing-suite'
    sys.path.insert(0, str(root))
    spec = importlib.util.spec_from_file_location(
        'smart_vuln_crawler2',
        root / 'core' / 'crawler' / 'smart_vuln_crawler2.py',
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_M = _load_crawler()
VL = _M.VulnerabilityLogger
_gen = VL.generate_verification_hint

EP = 'https://www.vidaxl.it/g/499844/sport-e-attivita-invernali'


# ---------- synthetic-label guard ----------

def test_synthetic_label_never_leaks_in_idor_verify():
    hint = _gen('idor', EP, 'path_id_1', 'GET', '1',
                param_location='path', path_index=1)
    assert hint is not None
    assert 'path_id_1' not in hint, hint
    # Real segment value should appear as baseline in the comment.
    assert '499844' in hint
    # Swap URL must target the path segment, not a query string.
    assert "/g/1/sport-e-attivita-invernali" in hint


def test_synthetic_label_never_leaks_in_sqli_verify():
    hint = _gen('sqli', EP, 'path_id_1', 'GET', '1',
                param_location='path', path_index=1)
    assert hint is not None
    assert 'path_id_1' not in hint
    # sqlmap ``*`` marker sits in the path, not as a query param.
    assert "/g/*/sport-e-attivita-invernali" in hint


def test_synthetic_label_never_leaks_in_xss_verify():
    hint = _gen('xss', EP, 'path_id_1', 'GET', 'x',
                param_location='path', path_index=1)
    assert hint is not None
    assert 'path_id_1' not in hint
    # payload encoded into the segment, not appended as ``?path_id_1=...``.
    assert 'onload' in hint.lower()


def test_synthetic_label_stale_index_returns_none():
    # path_index points past the end of the path.
    hint = _gen('sqli', EP, 'path_id_9', 'GET', '1',
                param_location='path', path_index=9)
    assert hint is None


def test_synthetic_label_without_path_metadata_returns_none():
    # Caller forgot param_location='path'. Previous behaviour quoted
    # ``?path_id_1=1`` — the exact FP pattern reported on vidaxl.
    hint = _gen('idor', EP, 'path_id_1', 'GET', '1')
    assert hint is None


def test_all_synthetic_prefixes_guarded():
    for pname in (
        'path_id_1', 'path_uuid_1', 'path_b64_1',
        'path_token_1', 'path_file_1',
    ):
        hint = _gen('sqli', EP, pname, 'GET', '1')  # no path_index
        assert hint is None, (pname, hint)


# ---------- generic fallback removed ----------

def test_generic_fallback_returns_none_for_unknown_vuln_type():
    # HPP / open-redirect / generic CORS / info-leak — no dedicated recipe.
    for vt in ('hpp', 'open_redirect', 'info_leak', 'cors', 'unknown'):
        hint = _gen(vt, 'https://example.com/x', 'q', 'GET', 'payload')
        assert hint is None, (vt, hint)


def test_dedicated_recipes_still_emit_hints():
    # SQLi / XSS / RCE / SSTI / LFI / IDOR / CSRF / XXE — all keep their
    # dedicated hints for real (non-synthetic) query params.
    for vt, needle in (
        ('sqli', 'sqlmap'),
        ('xss', 'dalfox'),
        ('rce', 'commix'),
        ('ssti', 'tplmap'),
        ('lfi', 'etc/passwd'),
        ('csrf', 'Origin:'),
        ('xxe', 'application/xml'),
    ):
        hint = _gen(vt, 'https://example.com/x', 'q', 'GET', 'payload')
        assert hint is not None and needle in hint, (vt, hint)

    # IDOR with a real query param still produces the 3-way diff.
    idor_hint = _gen('idor', 'https://example.com/profile', 'user_id', 'GET', '2')
    assert idor_hint is not None
    assert 'for u in' in idor_hint
    assert 'user_id=2' in idor_hint
    assert 'user_id=999999999' in idor_hint


# ---------- _is_synthetic_path_param predicate ----------

def test_is_synthetic_predicate_positive_and_negative():
    for name in ('path_id_0', 'path_id_12', 'path_uuid_3',
                 'path_b64_7', 'path_token_1', 'path_file_9'):
        assert VL._is_synthetic_path_param(name) is True, name
    for name in ('id', 'user_id', 'path_id', 'path_id_',
                 'path_weird_1', 'path_id_1x', '', None, 42):
        assert VL._is_synthetic_path_param(name) is False, name


# ---------- banner callers skip the line when hint is None ----------

def test_print_vuln_box_skips_verify_line_when_hint_is_none():
    """The HPP path (unknown-to-recipe vuln) used to print a misleading
    ``Verify: curl -v '...'`` line. With the fallback removed the banner
    must not print a ``Verify:`` row at all."""
    import io
    import unittest.mock as mock
    from contextlib import redirect_stdout
    SC = _M.SmartCrawler

    c = SC.__new__(SC)
    c.verbose = True
    c.debug = False
    c.vuln_logger = mock.MagicMock()
    c.vuln_logger.get_output_dir.return_value = '/tmp/out'
    c.vuln_logger.compute_effective_findings.return_value = (
        'LOW', 3.0, 75, 'confirmed', [],
    )

    buf = io.StringIO()
    with redirect_stdout(buf):
        c._print_vuln_box(
            'hpp', 'https://example.com/x', 'q', 'GET',
            'hppabc&hppdef', 200, 500, 75,
            verification_status_override='confirmed',
        )
    out = buf.getvalue()
    assert 'Verify:' not in out, out
    # Banner itself must still render (sanity).
    assert 'VULNERABILITY DETECTED' in out


def test_print_vuln_box_keeps_verify_line_for_sqli_with_real_param():
    """Negative control: a dedicated-recipe vuln on a real query param
    still prints the ``Verify:`` line, so the skip is conditional."""
    import io
    import unittest.mock as mock
    from contextlib import redirect_stdout
    SC = _M.SmartCrawler

    c = SC.__new__(SC)
    c.verbose = True
    c.debug = False
    c.vuln_logger = mock.MagicMock()
    c.vuln_logger.get_output_dir.return_value = '/tmp/out'
    c.vuln_logger.compute_effective_findings.return_value = (
        'HIGH', 8.5, 90, 'confirmed', [],
    )

    buf = io.StringIO()
    with redirect_stdout(buf):
        c._print_vuln_box(
            'sqli', 'https://example.com/x', 'id', 'GET',
            "1' OR '1'='1", 200, 1234, 90,
            verification_status_override='confirmed',
        )
    out = buf.getvalue()
    assert 'Verify:' in out
    assert 'sqlmap' in out
    # And synthetic labels never sneak in anyway.
    assert 'path_id_' not in out
