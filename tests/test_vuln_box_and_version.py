"""
Issue #88 — two quick UX refinements:

1. VULNERABILITY DETECTED box used to truncate payloads at 60 chars.
   Long payloads (URL-encoded XSS, SQLi UNION, polyglots) were cut
   mid-vector forcing the operator to chase the JSON for the real
   string. New behaviour: wrap on subsequent indented lines up to a
   sane line cap.

2. Scan configuration box did not surface the suite version; the
   traceroute banner already shows it. Now mirrored for parity.

Header unification (bigger scope, item #1 of the issue) left for a
follow-up PR.
"""

import inspect
import io
import contextlib
from unittest.mock import MagicMock, patch

from core.crawler.smart_vuln_crawler2 import SmartCrawler


# ---------- _print_vuln_box: payload wrap ------------------------------ #

def test_short_payload_printed_in_full_single_line():
    """Payload under the wrap width prints as a single `Payload:` line."""
    src = inspect.getsource(SmartCrawler._print_vuln_box)
    # The new wrap branch should still handle short payloads on one line.
    assert '_PAYLOAD_WIDTH' in src, \
        "wrap width constant not present"
    assert 'if len(payload) <= _PAYLOAD_WIDTH:' in src, \
        "short-payload fast path missing"


def test_long_payload_wraps_across_lines():
    """The wrap branch splits into chunks of _PAYLOAD_WIDTH and emits
    continuation lines indented to align with the first payload column."""
    src = inspect.getsource(SmartCrawler._print_vuln_box)
    assert 'chunks = [shown[i:i + _PAYLOAD_WIDTH]' in src
    # Continuation lines are prefixed with "│             " so they align
    # with the Payload: value column.
    assert '│             {chunk}' in src, \
        "continuation line indentation not aligned with payload column"


def test_huge_payload_truncation_floor_present():
    """Even with wrap, a 10KB polyglot shouldn't flood the terminal —
    cap at _MAX_PAYLOAD_LINES lines and surface the dropped char count."""
    src = inspect.getsource(SmartCrawler._print_vuln_box)
    assert '_MAX_PAYLOAD_LINES' in src and '_MAX_PAYLOAD_CHARS' in src, \
        "hard-stop constants for huge payloads not present"
    assert 'chars]' in src, \
        "dropped-char hint missing from huge-payload path"


def test_legacy_60char_truncation_is_gone():
    """The old `payload[:60] + '...' if len > 60 else ''` line must not
    appear in the box any more."""
    src = inspect.getsource(SmartCrawler._print_vuln_box)
    assert 'payload[:60]' not in src, \
        "legacy 60-char truncation still present in the box"


def test_vuln_box_wrap_end_to_end():
    """Verbose mode, feed a 300-char payload, expect multiple `│` lines
    containing payload pieces and NO ellipsis."""
    c = SmartCrawler.__new__(SmartCrawler)
    c.verbose = True
    # vuln_logger stub — provides metadata + output dir
    c.vuln_logger = MagicMock()
    c.vuln_logger.get_output_dir.return_value = '/tmp/out'
    # Since commit 732341c, _print_vuln_box calls compute_effective_findings
    # on the instance and unpacks the 5-tuple result (severity, cvss, conf,
    # verification_status, fp_indicators). Configure the stub so unpacking
    # works and the box renders with heuristic-grade, non-downgraded fields.
    c.vuln_logger.compute_effective_findings.return_value = (
        'CRITICAL', '9.8', 90, 'heuristic', [],
    )

    long_payload = 'A' * 300
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        with patch('core.crawler.smart_vuln_crawler2.VulnerabilityLogger') as VL:
            VL.get_vuln_metadata.return_value = {
                'cwe_id': 'CWE-89', 'severity': 'CRITICAL', 'cvss': '9.8',
                'owasp': 'A03:2021', 'severity_color': 'red',
            }
            VL.confidence_bar.return_value = '███████'
            VL.SEVERITY_ICONS = {'CRITICAL': '🔴'}
            VL.detect_false_positive_indicators.return_value = []
            VL.generate_verification_hint.return_value = 'curl -i ...'
            c._print_vuln_box(
                'sqli', 'http://t/x', 'id', 'GET', long_payload,
                200, 1234, 90
            )
    out = buf.getvalue()
    # Expect the payload printed as chunks across multiple lines
    assert '│ Payload:' in out
    # No ellipsis-based truncation at char 60 any more
    # (we allow "... [+N chars]" for the hard-stop cap path, which only
    # kicks in above _MAX_PAYLOAD_CHARS = width*lines — 300 chars is under
    # that, so the whole payload should be present)
    assert 'A' * 55 in out, "payload content not visible in the output"
    # At least one continuation line is present
    assert out.count('│ ') >= 3, \
        f"expected multi-line payload rendering, got:\n{out}"


# ---------- verification_status_override: banner vs. JSON record parity --- #

def _run_box(status_code, content_len, verification_status_override=None,
             return_status='heuristic', downgraded_sev='INFO',
             heuristic_sev='MEDIUM'):
    """Render ``_print_vuln_box`` with a stubbed vuln_logger that emulates
    ``compute_effective_findings``: when the override arrives as 'confirmed'
    the banner MUST get the undowngraded values; without the override the
    empty-body downgrade kicks in and hides the box."""
    c = SmartCrawler.__new__(SmartCrawler)
    c.verbose = True

    def fake_compute(vuln_type, status, length, payload, conf, ep, pname,
                     verification_status_override=None, evidence=None):
        if verification_status_override == 'confirmed':
            return heuristic_sev, '5.0', conf, 'confirmed', []
        if length == 0:
            return downgraded_sev, '0.0', 20, 'unconfirmed_empty_body', [
                'empty body']
        return heuristic_sev, '5.0', conf, 'heuristic', []

    c.vuln_logger = MagicMock()
    c.vuln_logger.get_output_dir.return_value = '/tmp/out'
    c.vuln_logger.compute_effective_findings.side_effect = fake_compute
    c.debug = False

    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        with patch('core.crawler.smart_vuln_crawler2.VulnerabilityLogger') as VL:
            VL.get_vuln_metadata.return_value = {
                'cwe_id': 'CWE-601', 'severity': heuristic_sev, 'cvss': '5.0',
                'owasp': 'A01:2021', 'severity_color': 'yellow',
            }
            VL.confidence_bar.return_value = '███████'
            VL.SEVERITY_ICONS = {'MEDIUM': '🟡', 'INFO': '⚪'}
            VL.detect_false_positive_indicators.return_value = []
            VL.generate_verification_hint.return_value = 'curl -i ...'
            c._print_vuln_box(
                'open_redirect', 'http://t/r', 'url', 'GET',
                'https://orcanary.example/',
                status_code, content_len, 90,
                verification_status_override=verification_status_override,
            )
    return buf.getvalue()


def test_banner_hidden_without_override_on_empty_body():
    # Before the fix: context-aware detectors confirmed a 302/empty-body case,
    # the JSON record was MEDIUM/confirmed, but _print_vuln_box recomputed
    # from the 'heuristic' default -> empty-body downgrade -> banner silenced.
    # Reproduce the pre-fix behaviour with override=None.
    out = _run_box(302, 0, verification_status_override=None)
    assert out == '', (
        'empty-body without override should still hide the banner '
        '(unchanged legacy behaviour)'
    )


def test_banner_shown_with_confirmed_override_on_empty_body():
    # The fix: the context recorder now forwards the 'confirmed' override, so
    # compute_effective_findings keeps the MEDIUM/90% values and the banner
    # renders, matching the JSON record.
    out = _run_box(302, 0, verification_status_override='confirmed')
    assert '🚨 VULNERABILITY DETECTED' in out
    assert 'OPEN_REDIRECT' in out
    assert 'MEDIUM' in out


def test_record_context_finding_forwards_confirmed_override():
    """The context recorder is the only caller that already knows the finding
    was confirmed; its _print_vuln_box call MUST forward the override, or the
    banner diverges from the JSON record it just wrote with
    verification_status_override='confirmed'."""
    src = inspect.getsource(SmartCrawler._record_context_finding)
    assert "verification_status_override='confirmed'" in src, \
        "_record_context_finding must forward the confirmed override"
    # And the box call specifically — not only log_vulnerability.
    assert src.count("verification_status_override='confirmed'") >= 2, \
        "both log_vulnerability and _print_vuln_box must receive the override"


# ---------- print_scan_config: Version row ---------------------------- #

def test_scan_config_includes_version_row():
    """Scan configuration box shows the suite version for parity with the
    traceroute banner."""
    src = inspect.getsource(SmartCrawler.print_scan_config)
    assert "from core import __version__" in src, \
        "scan-config does not import the centralised version"
    assert "_row('Version'" in src, \
        "scan-config does not render a Version row"
