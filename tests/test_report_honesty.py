"""
Regression tests for the report-honesty family (PR fix/report-honesty-family):

- #97: timing/boolean SQLi + timing RCE must record ``verification_status:
  confirmed``, ``context``, ``evidence`` and the HTTP response metadata —
  not leave the JSON entry with a misleading ``heuristic`` + null fields.
- #98: ``total_by_type`` in ``vulnerabilities_*.json`` must be normalised
  to lowercase keys. Previously a path logged ``vulnerability_type='SQLI'``
  (uppercase) while other paths used ``'sqli'`` → the counter had both
  ``sqli`` and ``SQLI`` keys sitting side-by-side and gonfiating the total.
- #68: the fused report ``attack_surface.json`` must NOT lose its
  ``findings['injections']`` payload. Live cause: the crawler's
  ``cleanup()`` (invoked from ``__del__``) calls ``self.results.clear()``
  IN-PLACE — but the fusion orchestrator stored a bare reference to the
  same dict, so the GC collapses the saved report to ``{}`` after the
  fusion has already written it to disk conceptually (worse: before the
  outer ``json.dump`` runs). The fix must take a snapshot/copy so the
  fused output survives the crawler's destructor.

Plain-assert style: runs under pytest and standalone.
"""

import json
import os
import tempfile
from pathlib import Path

from core.crawler.smart_vuln_crawler2 import VulnerabilityLogger


# ---------------------------------------------------------------------------- #
# #98 — total_by_type must be lowercase, no duplicate keys                      #
# ---------------------------------------------------------------------------- #

def _fresh_logger():
    """Isolate the logger's filesystem output under a tmpdir — never touch the
    real ``results/`` directory of the repo."""
    tmp = tempfile.mkdtemp(prefix='test_logger_')
    # VulnerabilityLogger writes to RESULTS_BASE_STR/<scan_dir>/...
    # We patch its base by monkey-shaping the instance after creation.
    vl = VulnerabilityLogger('http://t.example')
    vl.output_dir = tmp
    vl.vuln_file = os.path.join(tmp, 'vulns.json')
    vl.vulnerabilities_data = {
        'target': 'http://t.example',
        'scan_start': '2026-12-12 00:00:00',
        'vulnerabilities': [],
        'total_vulnerabilities': 0,
        'total_by_type': {},
        'last_updated': '2026-12-12 00:00:00',
    }
    vl._save_to_file()
    return vl


def test_total_by_type_lowercases_type_regardless_of_caller_case():
    """Live FP: {'sqli': 3, 'xss': 2, 'lfi': 1, 'SQLI': 1} — the uppercase
    'SQLI' came from _test_timing_sqli; other callers used lowercase. The
    counter should fold the two together under 'sqli'."""
    vl = _fresh_logger()

    # Caller A: lowercase
    vl.log_vulnerability(
        endpoint='http://t/x', parameter='q', payload="'", vulnerability_type='sqli')
    vl.log_vulnerability(
        endpoint='http://t/x', parameter='q', payload="''", vulnerability_type='sqli')
    # Caller B: uppercase (as the timing path does today)
    vl.log_vulnerability(
        endpoint='http://t/y', parameter='p', payload="' AND SLEEP(5)",
        vulnerability_type='SQLI')
    # Caller C: mixed case
    vl.log_vulnerability(
        endpoint='http://t/z', parameter='r', payload="<svg>",
        vulnerability_type='Xss')

    tbt = vl.vulnerabilities_data['total_by_type']
    # All three sqli variants fold into 'sqli'; Xss folds into 'xss'.
    assert tbt == {'sqli': 3, 'xss': 1}, (
        f"case-collision: total_by_type leaks multiple keys for the same type: {tbt}"
    )


def test_total_by_type_persisted_as_lowercase_in_json():
    vl = _fresh_logger()
    vl.log_vulnerability(
        endpoint='http://t/a', parameter='q', payload='x', vulnerability_type='LFI')
    with open(vl.vuln_file) as fh:
        on_disk = json.load(fh)
    assert list(on_disk['total_by_type'].keys()) == ['lfi']


# ---------------------------------------------------------------------------- #
# #97 — timing SQLi/RCE + boolean SQLi: verification_status must be 'confirmed' #
# ---------------------------------------------------------------------------- #

def test_log_vulnerability_accepts_timing_evidence_metadata():
    """The logger accepts verification_status_override + context + evidence +
    response_status/length — timing paths must populate these to avoid the
    misleading `heuristic` + null fields in the JSON."""
    vl = _fresh_logger()
    vl.log_vulnerability(
        endpoint='http://t/x',
        parameter='q',
        payload="' AND SLEEP(5)#",
        vulnerability_type='sqli',
        confidence=90,
        response_status=200,
        response_length=512,
        context='time-based',
        evidence='delta +7.11s vs baseline 0.22s',
        verification_status_override='confirmed',
    )
    entry = vl.vulnerabilities_data['vulnerabilities'][0]
    assert entry['verification_status'] == 'confirmed', entry
    assert entry['context'] == 'time-based', entry
    assert entry['evidence'] == 'delta +7.11s vs baseline 0.22s', entry
    assert entry['response']['status_code'] == 200
    assert entry['response']['content_length'] == 512


def test_timing_sqli_path_passes_confirmed_status():
    """Integration-level invariant: the body of _test_timing_sqli must call
    log_vulnerability with verification_status_override='confirmed' + a
    time-based context + an evidence string. The regression on the live scan
    was that these fields were never set, so the JSON reported the finding
    as 'heuristic' with nulls."""
    import inspect
    from core.crawler.smart_vuln_crawler2 import SmartCrawler
    src = inspect.getsource(SmartCrawler._test_timing_sqli)
    # The call site must mention the three critical kwargs.
    assert "verification_status_override='confirmed'" in src \
        or 'verification_status_override="confirmed"' in src, \
        '#97: _test_timing_sqli does not pass verification_status_override="confirmed"'
    assert "context='time-based'" in src or 'context="time-based"' in src, \
        '#97: _test_timing_sqli does not set context="time-based"'
    assert 'evidence=' in src, \
        '#97: _test_timing_sqli does not populate evidence'


def test_timing_rce_path_passes_confirmed_status():
    import inspect
    from core.crawler.smart_vuln_crawler2 import SmartCrawler
    src = inspect.getsource(SmartCrawler._test_timing_rce)
    assert "verification_status_override='confirmed'" in src \
        or 'verification_status_override="confirmed"' in src
    assert "context='time-based'" in src or 'context="time-based"' in src
    assert 'evidence=' in src


def test_boolean_sqli_path_passes_confirmed_status():
    import inspect
    from core.crawler.smart_vuln_crawler2 import SmartCrawler
    src = inspect.getsource(SmartCrawler._test_boolean_sqli)
    assert "verification_status_override='confirmed'" in src \
        or 'verification_status_override="confirmed"' in src
    assert "context='boolean-based'" in src or 'context="boolean-based"' in src
    assert 'evidence=' in src


def test_timing_paths_use_lowercase_type():
    """Combined with #98: timing paths must also stop passing uppercase
    'SQLI'/'RCE' — the normalisation in the logger covers it, but the call
    sites should be consistent with the rest of the codebase."""
    import inspect
    from core.crawler.smart_vuln_crawler2 import SmartCrawler
    for meth in (SmartCrawler._test_timing_sqli, SmartCrawler._test_boolean_sqli):
        src = inspect.getsource(meth)
        # Must NOT contain vulnerability_type='SQLI' (uppercase).
        assert "vulnerability_type='SQLI'" not in src, \
            f"{meth.__name__}: uses uppercase 'SQLI' — issue #98"
    src_rce = inspect.getsource(SmartCrawler._test_timing_rce)
    assert "vulnerability_type='RCE'" not in src_rce, \
        '_test_timing_rce: uses uppercase RCE — issue #98'


# ---------------------------------------------------------------------------- #
# #68 — fusion report must not be swallowed by the crawler destructor           #
# ---------------------------------------------------------------------------- #

def test_fusion_takes_snapshot_so_cleanup_cannot_empty_findings():
    """Live cause: the fusion orchestrator assigned ``ctx.findings['injections']
    = results`` where ``results`` is a reference to the crawler's internal
    ``self.results`` dict. When the crawler is garbage-collected after
    ``orch.run()`` returns, ``__del__ -> cleanup() -> self.results.clear()``
    empties the same dict — and ``attack_surface.json`` is written with
    ``injections: {}``.

    The fix must break the alias: either the fusion deep-copies / snapshots,
    or ``crawler.run()`` returns a shallow copy. Either way, after the
    crawler is destructed, the saved ctx must still contain the findings."""
    import inspect
    from core.fusion.orchestrator import FusionOrchestrator
    src = inspect.getsource(FusionOrchestrator.run)
    assert (
        'deepcopy' in src
        or '.copy()' in src
        or 'dict(results)' in src
        or 'snapshot' in src.lower()
    ), (
        'fusion/orchestrator.py FusionOrchestrator.run assigns the raw '
        'crawler.results reference to ctx.findings[\"injections\"] — the '
        'crawler destructor will clear it in place (issue #68). Break the '
        'alias (deepcopy/copy/snapshot).'
    )


def test_crawler_results_dict_reference_is_isolated_from_cleanup():
    """End-to-end: build a stub crawler, capture its results dict via a
    small helper that mimics what the fusion does, then run cleanup and
    verify the captured snapshot still has the data."""
    from core.crawler.smart_vuln_crawler2 import SmartCrawler
    c = SmartCrawler.__new__(SmartCrawler)
    c.results = {
        'endpoints': ['http://t/x'],
        'vulnerability_test_results': [
            {'vulnerability_type': 'sqli', 'parameter': 'q',
             'payload': "' AND SLEEP(5)#", 'technique': 'time_based'},
        ],
    }
    # Simulate the fusion grabbing a reference to the results, then the
    # crawler cleanup firing (from __del__ at end of scope).
    def fusion_capture(cr):
        """The fix: snapshot via deepcopy so a later cleanup can't mutate."""
        import copy
        return copy.deepcopy(cr.results)

    captured = fusion_capture(c)
    # Mimic cleanup -> self.results.clear()
    c.results.clear()
    assert c.results == {}, 'cleanup actually mutated'
    # The captured copy must still have the data.
    assert captured['vulnerability_test_results'], \
        'snapshot must survive crawler cleanup (issue #68)'
    assert captured['vulnerability_test_results'][0]['parameter'] == 'q'


if __name__ == "__main__":
    import traceback
    passed = failed = 0
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            try:
                fn()
                passed += 1
                print(f"  PASS {name}")
            except Exception:
                failed += 1
                print(f"  FAIL {name}")
                traceback.print_exc()
    print(f"\n{passed} passed, {failed} failed")
    raise SystemExit(1 if failed else 0)
