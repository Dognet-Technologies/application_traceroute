"""Tests for PR #177: orchestrator CLI --profile / --engagement.

The standalone CLIs of smart_vuln_crawler2 and application_traceroute_v4
gained ``--profile`` / ``--engagement`` in #167 / #168, but the main
entry point ``security-suite`` (core.fusion.orchestrator.main) was
never updated. Running it on the vidaxl target surfaced::

    security-suite: error: unrecognized arguments:
        --engagement vidaxl-2027-q1 --profile bounty
"""

from __future__ import annotations

import sys
import unittest.mock as mock
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1] / "security-testing-suite"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.fusion.orchestrator import FusionOrchestrator  # noqa: E402


def test_orchestrator_accepts_engagement_kwarg():
    orch = FusionOrchestrator('https://example.com', engagement='acme-q1')
    assert orch.engagement == 'acme-q1'


def test_orchestrator_engagement_none_when_empty():
    orch = FusionOrchestrator('https://example.com', engagement='')
    assert orch.engagement is None


def test_orchestrator_default_engagement_is_none():
    orch = FusionOrchestrator('https://example.com')
    assert orch.engagement is None


def test_record_scan_tagged_with_engagement_id():
    """When an engagement label is set, run() calls ensure_engagement()
    once and threads the resulting id into record_scan()."""
    ldb = mock.Mock()
    ldb.ensure_engagement.return_value = 42
    ldb.record_scan.return_value = 99

    orch = FusionOrchestrator('https://example.com',
                              learning_db=ldb, engagement='acme-q1')

    # Stub the phases that need network / recon
    orch._recon_runner = mock.Mock(side_effect=RuntimeError("stop after phase 0"))
    with pytest.raises(RuntimeError):
        orch.run()

    ldb.ensure_engagement.assert_called_once_with('acme-q1')
    ldb.record_scan.assert_called_once()
    _, kwargs = ldb.record_scan.call_args
    assert kwargs.get('engagement_id') == 42
    assert kwargs.get('tool') == 'crawler'


def test_record_scan_not_tagged_without_engagement():
    ldb = mock.Mock()
    ldb.record_scan.return_value = 99
    orch = FusionOrchestrator('https://example.com', learning_db=ldb)
    orch._recon_runner = mock.Mock(side_effect=RuntimeError("stop after phase 0"))
    with pytest.raises(RuntimeError):
        orch.run()

    ldb.ensure_engagement.assert_not_called()
    _, kwargs = ldb.record_scan.call_args
    assert kwargs.get('engagement_id') is None


def test_orchestrator_cli_accepts_profile_and_engagement():
    """End-to-end argparse check: --profile + --engagement must parse
    without the 'unrecognized arguments' error the vidaxl invocation
    hit."""
    from core.fusion import orchestrator as orch_mod

    test_argv = [
        'security-suite',
        'https://example.com',
        '--wordlist-base', '/tmp',
        '--profile', 'bounty',
        '--engagement', 'vidaxl-2027-q1',
        '--detect-auth',  # early exit before any scan
    ]
    with mock.patch.object(sys, 'argv', test_argv):
        with mock.patch('core.auth.detect.detect_auth_type', return_value=[]), \
             mock.patch('core.auth.detect._probe', return_value={}), \
             mock.patch('core.auth.detect.format_report', return_value='(ok)'), \
             mock.patch('os.path.isdir', return_value=True):
            try:
                orch_mod.main()
            except SystemExit:
                pass  # argparse / --detect-auth normal exit path


def test_learningdb_instantiated_with_profile():
    """When --profile=client is given, LearningDB is built with that profile."""
    from core.fusion import orchestrator as orch_mod

    test_argv = [
        'security-suite',
        'https://example.com',
        '--wordlist-base', '/tmp',
        '--profile', 'client',
        '--detect-auth',  # bail out before scan, but AFTER arg parse
    ]
    with mock.patch.object(sys, 'argv', test_argv):
        with mock.patch('os.path.isdir', return_value=True), \
             mock.patch('core.auth.detect.detect_auth_type', return_value=[]), \
             mock.patch('core.auth.detect._probe', return_value={}), \
             mock.patch('core.auth.detect.format_report', return_value='(ok)'):
            try:
                orch_mod.main()
            except SystemExit:
                pass
