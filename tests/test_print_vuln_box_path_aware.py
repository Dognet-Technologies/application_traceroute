"""Regression test for the IDOR verify-hint bug observed on vidaxl.

After PR #178 made ``generate_verification_hint`` path-aware, the JSON
record written by ``log_vulnerability`` already used the correct path
shape (sqlmap ``*`` for SQLI/RCE, path-embedded payload for XSS/LFI/
SSTI). But the CONSOLE box printed during the scan kept the legacy
query-string shape: ``_print_vuln_box`` called
``generate_verification_hint`` without the new kwargs and fell through
to ``curl -v '{endpoint}?{parameter}={payload}'``.

Vidaxl reproducer (IDOR on ``/g/499915/...`` with ``path_id_1=1``):
    Verify:     curl -v '.../pattinaggio-di-figura-e-hockey?path_id_1=1'

After this fix the same box prints the path-aware shape for every vuln
type, matching the JSON record.
"""

from __future__ import annotations

import io
import sys
import unittest.mock as mock
from contextlib import redirect_stdout
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "security-testing-suite"))

from core.crawler.smart_vuln_crawler2 import SmartCrawler, VulnerabilityLogger  # noqa: E402


def _bare_crawler_with_logger():
    c = SmartCrawler.__new__(SmartCrawler)
    c.verbose = True
    c.debug = False
    c.vuln_logger = mock.MagicMock()
    c.vuln_logger.get_output_dir.return_value = "/tmp/out"

    # compute_effective_findings must return a believable 5-tuple.
    c.vuln_logger.compute_effective_findings.return_value = (
        "HIGH", 7.0, 80, "confirmed", [],
    )
    return c


def _capture_box(crawler, **kwargs):
    buf = io.StringIO()
    with redirect_stdout(buf):
        crawler._print_vuln_box(
            kwargs.pop("vuln_type", "idor"),
            kwargs.pop("endpoint_url", "https://www.vidaxl.it/g/499915/pattinaggio-di-figura-e-hockey"),
            kwargs.pop("param_name", "path_id_1"),
            kwargs.pop("method", "GET"),
            kwargs.pop("payload", "1"),
            kwargs.pop("status_code", 200),
            kwargs.pop("content_len", 804971),
            kwargs.pop("confidence", 80),
            **kwargs,
        )
    return buf.getvalue()


def _verify_line(output):
    for line in output.splitlines():
        if "Verify:" in line:
            return line
    return ""


# ---------------------------------------------------------------------------
# The exact vidaxl reproducer
# ---------------------------------------------------------------------------


def test_idor_box_verify_is_path_aware_when_param_is_path_segment():
    c = _bare_crawler_with_logger()
    out = _capture_box(c, param_location="path", path_index=1,
                       verification_status_override="confirmed",
                       evidence="id-swap — diverges")
    v = _verify_line(out)
    # The buggy shape is gone.
    assert "?path_id_1=" not in v, v
    # IDOR verify is a 3-way diff (baseline / swap / invalid-id guard rail),
    # not a single ``curl -v``. The baseline URL keeps the original segment
    # (``499915``), the swap URL shows the payload (``1``), and the guard-rail
    # URL uses a clearly invalid id.
    assert "/g/499915/pattinaggio-di-figura-e-hockey" in v, v   # baseline
    assert "/g/1/pattinaggio-di-figura-e-hockey" in v, v        # swap
    assert "/g/999999999/pattinaggio-di-figura-e-hockey" in v, v  # guard
    assert "for u in" in v and "curl -so" in v, v


def test_sqli_box_verify_uses_sqlmap_star_when_path_segment():
    c = _bare_crawler_with_logger()
    out = _capture_box(c, vuln_type="sqli",
                       payload="1' AND SLEEP(5)-- -",
                       param_location="path", path_index=1,
                       verification_status_override="confirmed")
    v = _verify_line(out)
    assert "sqlmap -u" in v, v
    assert "/g/*/pattinaggio-di-figura-e-hockey" in v, v
    assert "?path_id_1=" not in v, v


def test_rce_box_verify_uses_commix_star_when_path_segment():
    c = _bare_crawler_with_logger()
    out = _capture_box(c, vuln_type="rce", payload="; sleep 5",
                       param_location="path", path_index=1,
                       verification_status_override="confirmed")
    v = _verify_line(out)
    assert "commix -u" in v, v
    assert "/g/*/pattinaggio-di-figura-e-hockey" in v, v
    assert "?path_id_1=" not in v, v


# ---------------------------------------------------------------------------
# Regression: query param case unchanged
# ---------------------------------------------------------------------------


def test_query_param_verify_still_uses_legacy_shape():
    """No regression for standard findings on ``?id=`` query params."""
    c = _bare_crawler_with_logger()
    out = _capture_box(c, vuln_type="sqli",
                       endpoint_url="https://target/search",
                       param_name="id", payload="1'",
                       param_location=None, path_index=None,
                       verification_status_override="confirmed")
    v = _verify_line(out)
    assert "?id=test" in v, v
    assert "-p id" in v, v


def test_box_omits_kwargs_keeps_legacy_shape_for_back_compat():
    """Older call sites (if any) that don't pass the new kwargs must
    still get a legacy query-string hint — no exception, no surprise."""
    c = _bare_crawler_with_logger()
    out = _capture_box(c, vuln_type="idor",
                       endpoint_url="https://target/item/view",
                       param_name="id", payload="42",
                       verification_status_override="confirmed")
    v = _verify_line(out)
    assert "Verify:" in v
    # Legacy shape when kwargs are absent.
    assert "?id=" in v, v


# ---------------------------------------------------------------------------
# End-of-scan summary uses the stored param_location / path_index
# ---------------------------------------------------------------------------


def test_summary_verify_uses_stored_path_metadata():
    """The end-of-scan summary reads its Verify hint from the result
    dict. After this fix the dict carries param_location + path_index
    so the summary emits the same path-aware shape as the inline box."""
    hint = VulnerabilityLogger.generate_verification_hint(
        "sqli",
        "https://www.vidaxl.it/g/499915/pattinaggio",
        "path_id_1",
        "GET",
        "1' AND SLEEP(5)-- -",
        param_location="path",
        path_index=1,
    )
    assert "/g/*/pattinaggio" in hint
    assert "?path_id_1=" not in hint


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
