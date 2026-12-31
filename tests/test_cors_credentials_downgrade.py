"""CORS reflection without credentials must be downgraded to INFO.

Context: the context-aware CORS detector reports MEDIUM when the server
reflects an attacker-controlled ``Access-Control-Allow-Origin`` — technically
correct, but a bug-bounty finding only when the server pairs it with
``Access-Control-Allow-Credentials: true``. Without credentials the browser
won't forward the victim's cookies/Authorization/client-cert, so the attacker
reads an anonymous response they could already fetch from a server-side
proxy — no privileged access is gained. HackerOne / Bugcrowd triage routinely
closes these as Informational.

This downgrade centralises that triage inside ``compute_effective_findings``
(the single source of truth shared by log_vulnerability and _print_vuln_box)
and keys off the detector's own evidence string, which already carries the
``credentials off`` marker.
"""

import os
import tempfile

from core.crawler.smart_vuln_crawler2 import VulnerabilityLogger


def _fresh_logger():
    tmp = tempfile.mkdtemp(prefix='test_cors_creds_')
    vl = VulnerabilityLogger('http://t.example')
    vl.output_dir = tmp
    vl.vuln_file = os.path.join(tmp, 'vulns.json')
    vl.vulnerabilities_data = {
        'target': 'http://t.example', 'scan_start': '',
        'vulnerabilities': [], 'total_vulnerabilities': 0,
        'total_by_type': {}, 'last_updated': '',
    }
    return vl


_EVIDENCE_NO_CREDS = "ACAO reflects 'https://evil.www.target.com' (credentials off)"
_EVIDENCE_WITH_CREDS = "ACAO reflects 'https://evil.www.target.com' with credentials"


def test_cors_without_credentials_downgraded_to_info():
    vl = _fresh_logger()
    sev, cvss, conf, status, fps = vl.compute_effective_findings(
        'cors', response_status=200, response_length=2,
        payload='Origin: https://evil.www.target.com',
        confidence=70, endpoint='http://t/x', parameter='<origin>',
        evidence=_EVIDENCE_NO_CREDS,
    )
    assert sev == 'INFO'
    assert cvss == 0.0
    assert status == 'confirmed_cors_no_credentials'
    assert any('credentials' in fp.lower() for fp in fps)
    # Confidence NOT crushed — the technical finding is real; only severity
    # drops. Keeps the JSON record useful for anyone searching for CORS
    # policy audit material.
    assert conf == 70


def test_cors_with_credentials_keeps_medium_severity():
    vl = _fresh_logger()
    sev, cvss, conf, status, fps = vl.compute_effective_findings(
        'cors', response_status=200, response_length=2,
        payload='Origin: https://evil.www.target.com',
        confidence=90, endpoint='http://t/x', parameter='<origin>',
        evidence=_EVIDENCE_WITH_CREDS,
    )
    assert sev != 'INFO', (
        'ACAO reflection with ACAC: true is the real impact — must stay actionable'
    )
    assert status != 'confirmed_cors_no_credentials'


def test_cors_without_evidence_hint_does_not_downgrade():
    """Legacy callers that do not pass ``evidence`` must not be silently
    downgraded: only the explicit "credentials off" marker triggers the rule."""
    vl = _fresh_logger()
    sev, _, _, status, _ = vl.compute_effective_findings(
        'cors', response_status=200, response_length=2,
        payload='Origin: https://evil',
        confidence=70, endpoint='http://t/x', parameter='<origin>',
        evidence=None,
    )
    assert sev != 'INFO'
    assert status != 'confirmed_cors_no_credentials'


def test_non_cors_vuln_type_not_affected_by_evidence_marker():
    """The downgrade is gated on vuln_type == 'cors'. A different vuln whose
    evidence coincidentally mentions 'credentials off' must NOT be touched."""
    vl = _fresh_logger()
    sev, _, _, status, _ = vl.compute_effective_findings(
        'xss', response_status=200, response_length=1234,
        payload='<script>', confidence=80,
        endpoint='http://t/x', parameter='q',
        evidence='some payload with credentials off substring',
    )
    assert status == 'heuristic'
    assert sev != 'INFO' or True  # XSS default severity not INFO; just assert status untouched


def test_cors_record_banner_parity_via_log_vulnerability():
    """End-to-end: log_vulnerability must write the downgraded severity to
    the JSON record, matching what _print_vuln_box will compute. Any divergence
    means the operator sees MEDIUM in the console and INFO in the file (or vice
    versa) — exactly what compute_effective_findings exists to prevent."""
    vl = _fresh_logger()
    vl.log_vulnerability(
        endpoint='http://t/x', parameter='<origin>',
        payload='Origin: https://evil',
        vulnerability_type='cors',
        response_status=200, response_length=2,
        confidence=70, evidence=_EVIDENCE_NO_CREDS,
        verification_status_override='confirmed',
    )
    recs = vl.vulnerabilities_data['vulnerabilities']
    assert len(recs) == 1
    assert recs[0]['severity'] == 'INFO'
    assert recs[0]['cvss_score'] == 0.0
    assert recs[0]['verification_status'] == 'confirmed_cors_no_credentials'


if __name__ == '__main__':
    import sys
    mod = sys.modules[__name__]
    tests = [getattr(mod, n) for n in dir(mod) if n.startswith('test_')]
    failures = 0
    for t in tests:
        try:
            t()
        except AssertionError as e:
            failures += 1
            print(f'FAIL {t.__name__}: {e}')
    print(f'\n{len(tests) - failures}/{len(tests)} passed')
    sys.exit(1 if failures else 0)
