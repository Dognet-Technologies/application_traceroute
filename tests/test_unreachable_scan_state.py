"""
Issue #79-B — distinguish UNREACHABLE from "0 vulnerabilities".

Live on www.amministrazionicomunali.it: recon degraded (TCP RST),
crawler could not resolve initial URL, scan ended with
    Found 0 endpoints …
and attack_surface.json carried the same shape as a clean scan on a
target with no vulnerabilities. The operator could not tell "target
blocked us" from "0 vulns found".

Fix: when `resolve_initial_redirects` returns False, stamp
`scan_info.status = 'UNREACHABLE'` with a human-readable reason and a
short duration. When the run completes normally, stamp either
`'ABORTED'` (if the WAF-abort branch fired) or `'COMPLETED'`.

Source-anchored tests.
"""

import inspect

from core.crawler.smart_vuln_crawler2 import SmartCrawler


def test_unreachable_branch_sets_status_and_reason():
    src = inspect.getsource(SmartCrawler.run)
    # The early-return branch sets a specific status
    assert "'status': 'UNREACHABLE'" in src, \
        "unreachable branch does not stamp status=UNREACHABLE"
    assert 'unreachable_reason' in src, \
        "unreachable branch does not record a reason field"


def test_unreachable_branch_notifies_operator_on_stdout():
    """Operator must see WHY the scan ended, not just a silent return."""
    src = inspect.getsource(SmartCrawler.run)
    assert 'Scan aborted: target UNREACHABLE' in src, \
        "no stdout banner for the unreachable case"


def test_final_status_defaults_to_completed_when_not_set():
    src = inspect.getsource(SmartCrawler.run)
    # The merge-at-end block must set status to COMPLETED when none of
    # the earlier branches did.
    assert "scan_info['status'] = 'ABORTED' if scan_info.get('was_aborted')" in src, \
        "end-of-run merge does not pick ABORTED vs COMPLETED"
    assert "'COMPLETED'" in src, \
        "COMPLETED status not present as the default"


def test_unreachable_runs_do_not_overwrite_status_in_merge():
    """The end-of-run merge must preserve a pre-existing UNREACHABLE
    status (the early-return branch runs BEFORE the merge path would
    normally fire — but if any future refactor reorders them, the
    guard `if 'status' not in scan_info` keeps the invariant intact)."""
    src = inspect.getsource(SmartCrawler.run)
    assert "if 'status' not in scan_info:" in src, \
        "merge path overwrites status unconditionally"
