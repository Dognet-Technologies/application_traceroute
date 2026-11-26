"""
Regression tests for the bypass dispatch drift (code review findings D1-D4).

A discrepancy that is a CONFIRMED bypass must always produce at least one
bypass entry, regardless of small drift in its human-readable ``type`` label.
Before the fix, ``BypassGenerator.generate_all_bypasses`` dispatched on an
exact ``type`` string, so:
  - 'Header Confusion Bypass' never matched the 'Header Confusion' branch (D1)
  - 'Method Confusion - OPTIONS' never matched the 'Method Confusion' branch (D1)
  - ~17 produced discrepancy types had no branch at all (D2)
and every one of those confirmed bypasses was silently dropped.

These tests are plain-assert based so they run both under pytest (CI) and
standalone via ``python -m tests.test_bypass_dispatch`` (local, no pytest).
"""

import requests as _requests

from core.traceroute.application_traceroute_v4 import (
    BypassGenerator,
    ForbiddenEndpointFinder,
    ReportGenerator,
)
from core.crawler.smart_vuln_crawler2 import (
    BypassManager,
    BehavioralContextEngine,
    parse_query_params,
    bounded_text_sample,
    effective_param_value,
    path_segment_template,
)
from core import bypass_types
from core.http_session import TimeoutSession, DEFAULT_TIMEOUT
from core.learning.learning_db import LearningDB
from core.traceroute.application_traceroute_v4 import DiscrepancyTester
from core.tools.oob import build_ssrf_payloads, InteractshProvider, OOBInteraction


class _DummyRateLimiter:
    def wait(self):
        pass


class _ErrorSession:
    """Session stub whose every request raises a network error."""
    def get(self, *args, **kwargs):
        raise _requests.exceptions.ConnectionError("connection refused")


class _CodeSession:
    """Session stub returning a fixed status code."""
    def __init__(self, code):
        self.code = code

    def get(self, *args, **kwargs):
        resp = _requests.models.Response()
        resp.status_code = self.code
        return resp


_STACK = {'layers': [{'type': 'WAF', 'component': 'generic'}]}
_URL = 'https://target.example/admin'


def _run(discrepancy):
    gen = BypassGenerator([discrepancy], _STACK, _URL)
    return gen.generate_all_bypasses()


def test_header_confusion_bypass_label_generates_bypass():
    # D1: drifted label 'Header Confusion Bypass' (not the plain 'Header Confusion')
    disc = {
        'type': 'Header Confusion Bypass',
        'test_name': 'X-Original-URL',
        'forbidden_url': _URL,
        'headers': {'X-Original-URL': '/admin'},
        'response_code': 200,
        'severity': 'CRITICAL',
        'is_confirmed_bypass': True,
    }
    bypasses = _run(disc)
    assert len(bypasses) >= 1, "confirmed Header Confusion bypass was dropped"


def test_method_confusion_options_label_generates_bypass():
    # D1: drifted label 'Method Confusion - OPTIONS'
    disc = {
        'type': 'Method Confusion - OPTIONS',
        'method': 'OPTIONS',
        'forbidden_url': _URL,
        'response_code': 200,
        'severity': 'HIGH',
        'is_confirmed_bypass': True,
    }
    bypasses = _run(disc)
    assert len(bypasses) >= 1, "confirmed Method Confusion (OPTIONS) bypass was dropped"


def test_unhandled_confirmed_type_generates_generic_bypass():
    # D2: a produced type with no dedicated generator must not be silently dropped
    disc = {
        'type': 'HTTP Smuggling',
        'forbidden_url': _URL,
        'headers': {},
        'response_code': 200,
        'severity': 'HIGH',
        'is_confirmed_bypass': True,
    }
    bypasses = _run(disc)
    assert len(bypasses) >= 1, "confirmed but unhandled bypass type was dropped (D2)"


def test_unconfirmed_unhandled_type_is_not_forced():
    # A non-confirmed, unhandled discrepancy should NOT be turned into a bypass
    disc = {
        'type': 'Parser Complexity',
        'forbidden_url': _URL,
        'response_code': 403,
        'severity': 'LOW',
        'is_confirmed_bypass': False,
    }
    bypasses = _run(disc)
    assert len(bypasses) == 0, "unconfirmed discrepancy must not generate a bypass"


def test_resolve_category_maps_drifted_labels():
    assert bypass_types.resolve_category('Header Confusion Bypass') == bypass_types.HEADER_CONFUSION
    assert bypass_types.resolve_category('Header Confusion') == bypass_types.HEADER_CONFUSION
    assert bypass_types.resolve_category('Method Confusion - OPTIONS') == bypass_types.METHOD_CONFUSION
    # crawler-side aliases (D3) resolve to the same category as the producer label
    assert bypass_types.resolve_category('Path Bypass') == bypass_types.resolve_category('Path Normalization')
    assert bypass_types.resolve_category('Buffer Overflow Bypass') == bypass_types.resolve_category('Buffer Boundary')
    assert bypass_types.resolve_category('No Such Type 123') is None


class _StubStackAnalyzer:
    stack = {'layers': []}


def test_cache_deception_urls_target_the_forbidden_path():
    urls = DiscrepancyTester._cache_deception_urls('https://t.example/admin')
    assert urls, "no cache-deception variants generated"
    assert all('admin' in u for u in urls)
    assert any(u.endswith('.css') for u in urls)


def test_protocol_downgrade_probes_cover_scheme_and_headers():
    probes = DiscrepancyTester._protocol_downgrade_probes('https://t.example/admin')
    assert probes
    assert any(p['url'].startswith('http://') for p in probes), "missing scheme downgrade"
    assert any(p['headers'].get('X-Forwarded-Proto') == 'http' for p in probes)


def test_build_ssrf_payloads_point_at_oob_domain():
    # SSRF executor: every probe must reference the OOB domain, covering both
    # URL-parameter and header vectors.
    payloads = build_ssrf_payloads('https://t.example/admin', 'abc123.oast.pro')
    assert payloads, "no SSRF payloads generated"
    for p in payloads:
        in_url = 'abc123.oast.pro' in p['url']
        in_hdr = any('abc123.oast.pro' in str(v) for v in p.get('headers', {}).values())
        assert in_url or in_hdr, f"payload does not reference the OOB domain: {p}"
    labels = {p['label'] for p in payloads}
    assert any(l.startswith('param:') for l in labels)
    assert any(l.startswith('header:') for l in labels)


def test_interactsh_parse_interaction_and_domain():
    # Pure parsing helpers (validated without the binary).
    line = ('{"protocol":"dns","full-id":"c1234abcd.oast.pro",'
            '"remote-address":"9.9.9.9","timestamp":"2026-01-01T00:00:00Z"}')
    inter = InteractshProvider._parse_interaction(line)
    assert inter is not None
    assert inter.protocol == 'dns'
    assert inter.full_id == 'c1234abcd.oast.pro'
    assert inter.remote_address == '9.9.9.9'
    # non-JSON / banner lines are ignored
    assert InteractshProvider._parse_interaction('[INF] starting client') is None
    # domain extraction from a startup/banner line (real ids are long)
    dom = 'cabcdef1234567890abcdef.oast.pro'
    assert InteractshProvider._match_domain(f'payload: {dom} ready') == dom
    assert InteractshProvider._match_domain('[INF] no domain here') is None


def test_execute_ssrf_confirms_via_fake_provider():
    # SSRF executor confirms the vuln when the OOB provider reports a callback
    # whose domain matches the registered correlation id. No network/binary.
    from types import SimpleNamespace

    domain = 'abcd1234efgh5678.oast.pro'

    class _FakeProvider:
        available = True

        def __init__(self):
            self.closed = False

        def register(self):
            return domain

        def poll(self, wait=0.0):
            return [OOBInteraction(protocol='dns', full_id=domain,
                                   remote_address='9.9.9.9', timestamp='t')]

        def close(self):
            self.closed = True

    sent = []
    fake = _FakeProvider()
    stub = SimpleNamespace(
        forbidden_endpoint='https://t.example/admin',
        target_url='https://t.example/admin',
        oob_provider=fake,
        ssrf_enabled=True,
        SSRF_OOB_WAIT=0,
        rate_limiter=SimpleNamespace(wait=lambda: None),
        session=SimpleNamespace(get=lambda url, **kw: sent.append(url)),
    )
    stub._get_oob_provider = lambda: fake

    result = DiscrepancyTester._execute_ssrf(stub)
    assert result['success'] is True
    assert result['ssrf'] is True
    assert result['oob_domain'] == domain
    assert sent, "no SSRF payloads were sent"
    assert fake.closed is True, "provider was not closed"


def test_execute_ssrf_unavailable_provider_is_reported():
    from types import SimpleNamespace

    class _Unavailable:
        available = False
        def register(self): return None
        def poll(self, wait=0.0): return []
        def close(self): pass

    unavail = _Unavailable()
    stub = SimpleNamespace(forbidden_endpoint='https://t.example/admin',
                           target_url='https://t.example/admin',
                           ssrf_enabled=True)
    stub._get_oob_provider = lambda: unavail
    result = DiscrepancyTester._execute_ssrf(stub)
    assert result['success'] is False
    assert 'unavailable' in result.get('reason', '').lower()


def test_differential_requires_access_gained_for_bypass():
    # C: a high Bayesian posterior means "the response differs", not "bypass". A
    # bypass must GAIN access: blocked baseline (403) -> success (2xx). A response
    # that stays blocked (406) with big size/entropy differences is NOT a bypass,
    # which stops "LIKELY BYPASS: CERTAIN" on every header.
    from core.engines.advanced_bypass_engine import ResponseDifferentialAnalyzer
    from requests.structures import CaseInsensitiveDict
    import requests as _rq

    def mkresp(status, body=''):
        r = _rq.models.Response()
        r.status_code = status
        r.headers = CaseInsensitiveDict({'Content-Type': 'text/html', 'X-A': 'b'})
        r._content = body.encode()
        return r

    a = ResponseDifferentialAnalyzer.__new__(ResponseDifferentialAnalyzer)
    a.forbidden_endpoint = 'https://t.example/admin'
    a.session = None
    a.baseline_fingerprints = [
        a._create_fingerprint(mkresp(403, 'Forbidden')),
        a._create_fingerprint(mkresp(403, 'Forbidden!!')),
    ]

    still_blocked = a.analyze_response_differential(mkresp(406, 'Z' * 5000), 'hdr', {})
    assert still_blocked['access_gained'] is False
    assert still_blocked['is_bypass'] is False

    unblocked = a.analyze_response_differential(mkresp(200, 'Z' * 5000), 'hdr', {})
    assert unblocked['access_gained'] is True


def test_execute_ssrf_disabled_by_default_is_skipped():
    # B: SSRF OOB testing is opt-in; disabled, it must skip immediately (no probes,
    # no OOB provider), so it no longer fires ~30 requests on every scan.
    from types import SimpleNamespace
    probed = []
    stub = SimpleNamespace(
        forbidden_endpoint='https://t.example/admin',
        target_url='https://t.example/admin',
        # no ssrf_enabled attribute -> defaults to disabled
        _get_oob_provider=lambda: (_ for _ in ()).throw(AssertionError("provider touched")),
    )
    result = DiscrepancyTester._execute_ssrf(stub)
    assert result['success'] is False
    assert result.get('skipped') is True
    assert 'disabled' in result.get('reason', '').lower()


def test_parse_query_params_keeps_blank_values():
    # A8: blank-valued params must still be discovered (?id=&Submit=Submit must
    # yield 'id'); parse_qs drops them by default.
    pairs = dict(parse_query_params('id=&Submit=Submit&q=x'))
    assert 'id' in pairs, "blank-valued param 'id' was lost"
    assert pairs['id'] == ''
    assert pairs['Submit'] == 'Submit'
    assert pairs['q'] == 'x'


def test_effective_param_value_prefers_value_then_sample():
    # A8 (part 2): discovery stores the observed value under 'value_sample', so
    # consumers reading only 'value' fell back to a dummy. Priority must be
    # value -> value_sample -> fallback.
    assert effective_param_value({'value': 'x', 'value_sample': 'y'}) == 'x'
    assert effective_param_value({'value_sample': 'y'}) == 'y'
    assert effective_param_value({}, fallback='1') == '1'
    assert effective_param_value({'value': ''}, fallback='z') == 'z'


def test_path_segment_template_distinguishes_endpoints():
    # A10 (part 1): dedup keyed on (index, value) made /users/123 and /orders/123
    # collide. A templated path must keep them distinct while deduping the same
    # slot across different values.
    k_users = path_segment_template(['users', '123'], 1)
    k_orders = path_segment_template(['orders', '123'], 1)
    k_users2 = path_segment_template(['users', '456'], 1)
    assert k_users != k_orders, "different endpoints must not collide"
    assert k_users == k_users2, "same slot should dedup regardless of value"


def test_path_probe_plan_file_ops_has_original_baseline():
    # A10 (part 2): the file_operations analysis reads results['original'], but
    # that probe only existed in static_serving -> static_file / dynamic_file
    # detection was dead. The file_operations plan must include an 'original'.
    plan = BehavioralContextEngine._path_probe_plan('seg')
    fo_keys = [p['response_key'] for p in plan['file_operations']]
    assert 'original' in fo_keys, "file_operations lacks the 'original' baseline (A10)"


def test_text_sample_keeps_content_beyond_500_chars():
    # A2: the response sample used for reflection / SQL-error / SSTI detection was
    # truncated to 500 chars, so a marker/number past char 500 was missed.
    long_body = 'x' * 600 + 'MARKER_49'
    sample = bounded_text_sample(long_body)
    assert 'MARKER_49' in sample, "content beyond char 500 was dropped (A2)"
    # empty / None bodies are handled
    assert bounded_text_sample('') == ''
    assert bounded_text_sample(None) == ''


def test_update_priors_blocking_waits_for_completion():
    # L1: the learning update was launched as a daemon thread with no join, so it
    # was killed on process exit and rarely persisted. update_priors_blocking must
    # wait (up to timeout) for the update to finish.
    import time as _t

    class _FakeDB:
        def __init__(self):
            self.done = False

        def update_priors(self, tool, target_hash):
            _t.sleep(0.05)
            self.done = True

    fake = _FakeDB()
    completed = LearningDB.update_priors_blocking(fake, 'traceroute', 'hash', timeout=5)
    assert fake.done is True, "update_priors did not complete before returning"
    assert completed is True


def test_learning_db_concurrent_writes_are_serialized():
    # L3: a single shared sqlite connection is used from the main thread and
    # from worker/daemon threads; without a lock, concurrent writes race.
    import threading
    import tempfile
    import shutil
    from pathlib import Path

    tmpdir = tempfile.mkdtemp()
    orig_path = LearningDB.DB_PATH
    LearningDB.DB_PATH = Path(tmpdir) / 'learning_test.db'
    try:
        db = LearningDB()
        assert hasattr(db, '_lock'), "LearningDB must guard its connection with a lock (L3)"
        errors = []

        def worker():
            try:
                for _ in range(20):
                    db.record_evidence_weight(
                        scan_id=None, evidence_type='t.concurrent',
                        tool='traceroute', lr=0.0, true_positive=True,
                    )
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=worker) for _ in range(5)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        assert not errors, f"concurrent writes raised: {errors[:1]}"
        rows = db._conn.execute(
            "SELECT COUNT(*) AS c FROM evidence_weights WHERE evidence_type='t.concurrent'"
        ).fetchone()
        assert rows['c'] == 100, f"expected 100 rows, got {rows['c']}"
    finally:
        LearningDB.DB_PATH = orig_path
        shutil.rmtree(tmpdir, ignore_errors=True)


def test_report_counts_bypasses_by_validation_status():
    # R3: the report must surface CONFIRMED / DISCREPANCY / UNCONFIRMED bypasses
    # instead of only a single "generated" count (which also mismatched the
    # console). DISCREPANCY bypasses must no longer be invisible.
    bypasses = [
        {'type': 'Header Confusion', 'id': 'bypass_1', 'description': 'a',
         'curl_command': 'curl a', 'validation': {'status': 'CONFIRMED'}},
        {'type': 'HTTP Smuggling', 'id': 'bypass_2', 'description': 'b',
         'curl_command': 'curl b', 'validation': {'status': 'DISCREPANCY'}},
        {'type': 'Method Confusion', 'id': 'bypass_3', 'description': 'c',
         'curl_command': 'curl c'},  # unconfirmed (no validation key)
    ]
    rg = ReportGenerator('https://t.example', _StubStackAnalyzer(), [], bypasses)
    text = rg.generate_text_report()
    assert 'CONFIRMED: 1' in text
    assert 'DISCREPANCY: 1' in text
    assert 'UNCONFIRMED: 1' in text
    # the DISCREPANCY bypass must appear in the listing
    assert 'bypass_2' in text


def test_forbidden_finder_detects_network_degradation():
    # R2: repeated network errors must be surfaced (network_degraded) and abort
    # Phase 0, instead of silently concluding "no forbidden endpoint".
    finder = ForbiddenEndpointFinder('https://t.example', _ErrorSession(),
                                     rate_limiter=_DummyRateLimiter())
    result = finder.find()
    assert result is None
    assert finder.network_degraded is True, "mass network failure was not detected"


def test_is_truly_forbidden_status_logic():
    # R2: fix dead code (status != 302 on a 401/403 branch). 401/403 -> True,
    # anything else (incl. 302, 200) -> False.
    rl = _DummyRateLimiter()
    assert ForbiddenEndpointFinder('https://t.example', _CodeSession(403),
                                   rate_limiter=rl)._is_truly_forbidden('https://t.example/x') is True
    assert ForbiddenEndpointFinder('https://t.example', _CodeSession(401),
                                   rate_limiter=rl)._is_truly_forbidden('https://t.example/x') is True
    assert ForbiddenEndpointFinder('https://t.example', _CodeSession(302),
                                   rate_limiter=rl)._is_truly_forbidden('https://t.example/x') is False
    assert ForbiddenEndpointFinder('https://t.example', _CodeSession(200),
                                   rate_limiter=rl)._is_truly_forbidden('https://t.example/x') is False


def test_timeout_session_injects_default_timeout():
    # R1: a request issued without an explicit timeout must get a bounded default,
    # so a tarpit target cannot hang the scan forever. An explicit timeout wins.
    import requests
    captured = {}

    def fake(self, method, url, **kwargs):
        captured.clear()
        captured.update(kwargs)
        return 'dummy'

    orig = requests.Session.request
    requests.Session.request = fake
    try:
        s = TimeoutSession(default_timeout=7)
        s.get('http://example.invalid')
        assert captured.get('timeout') == 7, "default timeout was not injected"
        s.get('http://example.invalid', timeout=3)
        assert captured.get('timeout') == 3, "explicit timeout must not be overridden"
    finally:
        requests.Session.request = orig

    assert isinstance(DEFAULT_TIMEOUT, (int, float)) and DEFAULT_TIMEOUT > 0


def test_malformed_discrepancy_does_not_kill_the_batch():
    # R4: one discrepancy missing required keys must not abort the whole phase;
    # the other, valid, confirmed bypasses in the same batch must still be produced.
    malformed = {
        'type': 'Header Confusion Bypass',  # generator reads 'headers'/'test_name'
        'is_confirmed_bypass': True,
        # intentionally missing 'forbidden_url', 'headers', 'test_name'
    }
    good = {
        'type': 'Method Confusion',
        'method': 'OPTIONS',
        'forbidden_url': _URL,
        'response_code': 200,
        'severity': 'HIGH',
        'is_confirmed_bypass': True,
    }
    gen = BypassGenerator([malformed, good], _STACK, _URL)
    bypasses = gen.generate_all_bypasses()  # must not raise
    assert len(bypasses) >= 1, "a malformed discrepancy aborted the whole batch (R4)"


def test_crawler_path_normalization_applies_path_transform():
    # D3: crawler must apply the path transform for the producer label
    # 'Path Normalization' (previously only 'Path Bypass' was handled -> generic).
    mgr = BypassManager()
    bypass = {'type': 'Path Normalization', 'curl_data': {'path': '/./admin'}}
    params = mgr.apply_bypass_to_request(_URL, bypass, payload='')
    assert params is not None
    assert params['url'].endswith('/./admin'), (
        f"path transform not applied, got {params['url']!r}"
    )


def test_crawler_buffer_boundary_applies_headers():
    # D3: crawler must apply the buffer-header transform for 'Buffer Boundary'
    # (previously only 'Buffer Overflow Bypass' was handled -> generic).
    mgr = BypassManager()
    bypass = {'type': 'Buffer Boundary', 'curl_data': {'headers': {'X-Big': 'A' * 10}}}
    params = mgr.apply_bypass_to_request(_URL, bypass, payload='')
    assert params is not None
    assert params.get('headers', {}).get('X-Big') == 'A' * 10, (
        "buffer-boundary headers were not applied"
    )


_TESTS = [
    test_header_confusion_bypass_label_generates_bypass,
    test_method_confusion_options_label_generates_bypass,
    test_unhandled_confirmed_type_generates_generic_bypass,
    test_unconfirmed_unhandled_type_is_not_forced,
    test_resolve_category_maps_drifted_labels,
    test_cache_deception_urls_target_the_forbidden_path,
    test_protocol_downgrade_probes_cover_scheme_and_headers,
    test_build_ssrf_payloads_point_at_oob_domain,
    test_interactsh_parse_interaction_and_domain,
    test_execute_ssrf_confirms_via_fake_provider,
    test_execute_ssrf_unavailable_provider_is_reported,
    test_differential_requires_access_gained_for_bypass,
    test_execute_ssrf_disabled_by_default_is_skipped,
    test_parse_query_params_keeps_blank_values,
    test_effective_param_value_prefers_value_then_sample,
    test_path_segment_template_distinguishes_endpoints,
    test_path_probe_plan_file_ops_has_original_baseline,
    test_text_sample_keeps_content_beyond_500_chars,
    test_update_priors_blocking_waits_for_completion,
    test_learning_db_concurrent_writes_are_serialized,
    test_report_counts_bypasses_by_validation_status,
    test_forbidden_finder_detects_network_degradation,
    test_is_truly_forbidden_status_logic,
    test_timeout_session_injects_default_timeout,
    test_malformed_discrepancy_does_not_kill_the_batch,
    test_crawler_path_normalization_applies_path_transform,
    test_crawler_buffer_boundary_applies_headers,
]


if __name__ == '__main__':
    import sys
    failed = 0
    for t in _TESTS:
        try:
            t()
            print(f"PASS  {t.__name__}")
        except Exception as exc:  # noqa: BLE001 - standalone harness
            failed += 1
            print(f"FAIL  {t.__name__}: {exc}")
    print(f"\n{len(_TESTS) - failed}/{len(_TESTS)} passed")
    sys.exit(1 if failed else 0)
