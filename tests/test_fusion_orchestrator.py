"""Tests for core.fusion.orchestrator.FusionOrchestrator — wiring recon→crawler.

Offline: stub recon_runner + fake crawler + fake learning_db. Verify the phase
order, that the recon's stack is mapped into the crawler's technologies, that a
single shared scan_id is injected (no double record_scan), that validated
bypasses reach the crawler's bypass_manager in-memory, and graceful degradation
on an empty stack.
"""

from core.fusion.orchestrator import FusionOrchestrator

_STACK = {'layers': [
    {'type': 'WAF', 'component': 'cloudflare_waf'},
    {'type': 'BACKEND', 'component': 'nginx'},
]}
_BYPASSES = [{'type': 'nested-encoding', 'target': 'http://t/%2e', 'validated': True, 'method': 'GET'}]


class _FakeBypassMgr:
    def __init__(self):
        self.validated_bypasses = []


class _FakeCrawler:
    def __init__(self):
        self.results = {'technologies': {}}
        self.scan_id = None
        self.bypass_manager = None
        # Issue #69: `evasion_provider` removed — kept here as None only to
        # keep this stub a drop-in for any legacy test harness; no live code
        # reads it any more.
        self.evasion_provider = None
        self.session = None
        self.order = []

        class _RL:
            def set_rate(s, r): pass
        self.rate_limiter = _RL()

    def set_bypass_manager(self, bm):
        self.bypass_manager = bm

    def print_scan_config(self, **kwargs):
        self.scan_config_kwargs = kwargs    # registra, non stampa

    def run(self, **kwargs):
        self.order.append('run')
        self.run_kwargs = kwargs
        return {'vulnerability_test_results': []}


class _FakeLDB:
    def __init__(self):
        self.record_scan_calls = 0

    def record_scan(self, tool, target, engagement_id=None):
        self.record_scan_calls += 1
        return 42


def _orch(stack=_STACK, bypasses=_BYPASSES, ldb=None, crawler=None, recon_order=None,
          header_fetcher=None, origin_discoverer=None):
    crawler = crawler or _FakeCrawler()

    def recon(target, verbose=False):
        if recon_order is not None:
            recon_order.append('recon')
        return (stack, bypasses)

    def factory(target, **kw):
        if recon_order is not None:
            recon_order.append('factory')
        return crawler

    # stub seam → niente rete/DNS reali nei test
    return FusionOrchestrator(
        "http://t", recon_runner=recon, crawler_factory=factory, learning_db=ldb,
        header_fetcher=header_fetcher or (lambda t: {}),
        origin_discoverer=origin_discoverer or (lambda t: {'host': 't', 'candidates': [], 'origin': None})), crawler


def test_recon_stack_mapped_into_crawler_technologies():
    orch, crawler = _orch()
    ctx = orch.run()
    assert 'nginx' in crawler.results['technologies']
    assert 'cloudflare_waf' in crawler.results['technologies']
    assert ctx.waf_present == 'cloudflare_waf'


def test_validated_bypasses_reach_crawler_in_memory():
    orch, crawler = _orch()
    orch.run()
    assert crawler.bypass_manager is not None
    assert crawler.bypass_manager.validated_bypasses == _BYPASSES


def test_single_shared_scan_id_injected():
    ldb = _FakeLDB()
    orch, crawler = _orch(ldb=ldb)
    ctx = orch.run()
    assert ldb.record_scan_calls == 1          # one record_scan for the session
    assert ctx.scan_id == 42
    assert crawler.scan_id == 42               # injected, crawler won't re-register


def test_phase_order_recon_then_factory_then_run():
    order = []
    orch, crawler = _orch(recon_order=order)
    orch.run()
    assert order == ['recon', 'factory']       # recon before crawler built
    assert crawler.order == ['run']            # run happens after config


def test_graceful_degradation_empty_stack():
    orch, crawler = _orch(stack={'layers': []}, bypasses=[])
    ctx = orch.run()
    assert ctx.technologies == {}
    assert ctx.waf_present is None
    assert crawler.results['technologies'] == {}   # nothing injected
    assert crawler.bypass_manager is None
    assert crawler.order == ['run']                # still runs


# Issue #69: `test_orchestrator_injects_evasion_provider_when_stack` and
# `test_no_evasion_provider_on_empty_stack` deleted. The orchestrator no
# longer injects an EvasionProvider — that scaffolding for #49 had zero
# production callers and is gone. The companion
# `tests/test_evasion_bridge.py` was removed in the same PR.


def test_security_header_findings_in_context():
    # una risposta senza security header → finding nel ScanContext (F4)
    orch, crawler = _orch(header_fetcher=lambda t: {'Content-Type': 'text/html'})
    ctx = orch.run()
    sh = ctx.findings.get('security_headers')
    assert sh and any(f['header'] == 'content-security-policy' for f in sh)


def test_header_fetch_failure_is_graceful():
    def boom(t):
        raise ConnectionError("no net")
    orch, crawler = _orch(header_fetcher=boom)
    ctx = orch.run()
    assert ctx.findings['security_headers'] == []     # nessun crash, lista vuota
    assert crawler.order == ['run']                   # il crawl parte comunque


def test_origin_bypass_runs_on_cdn_waf():
    # _STACK ha waf=cloudflare_waf (CDN) → scoperta origin invocata, risultato in ctx
    def disc(t):
        return {'host': 't', 'candidates': ['1.2.3.4'],
                'origin': {'ip': '1.2.3.4', 'via': 'origin.t', 'status': 200}}
    orch, crawler = _orch(origin_discoverer=disc)
    ctx = orch.run()
    assert ctx.findings['origin_bypass']['origin']['ip'] == '1.2.3.4'


def test_origin_bypass_skipped_on_non_cdn_waf():
    nonc = {'layers': [{'type': 'WAF', 'component': 'modsecurity'},
                       {'type': 'BACKEND', 'component': 'nginx'}]}
    called = {'n': 0}

    def disc(t):
        called['n'] += 1
        return {}
    orch, crawler = _orch(stack=nonc, origin_discoverer=disc)
    orch.run()
    assert called['n'] == 0                 # ModSecurity non è CDN-fronted → skip


def test_findings_captured_from_crawler():
    orch, crawler = _orch()
    ctx = orch.run(run_kwargs={'skip_discovery': True})
    assert 'injections' in ctx.findings
    assert crawler.run_kwargs == {'skip_discovery': True}


def test_extra_bypasses_from_file_reach_crawler():
    # --bypass-file → extra_bypasses uniti e passati al bypass_manager
    crawler = _FakeCrawler()
    bp = [{'type': 'nested-encoding', 'target': 'http://t/x', 'validated': True, 'method': 'GET'}]
    orch = FusionOrchestrator(
        "http://t",
        recon_runner=lambda t, verbose=False, **kw: (_STACK, []),
        crawler_factory=lambda t, **kw: crawler,
        header_fetcher=lambda t: {},
        origin_discoverer=lambda t: {'origin': None},
        extra_bypasses=bp)
    orch.run()
    assert crawler.bypass_manager is not None
    assert any(b.get('target') == 'http://t/x'
               for b in crawler.bypass_manager.validated_bypasses)


def test_scan_config_box_printed_with_recon_rows():
    # parità: la fusione stampa lo specchietto 'Scan configuration' e vi aggiunge
    # le righe del recon (Stack/WAF)
    orch, crawler = _orch()
    orch.run()
    kw = getattr(crawler, 'scan_config_kwargs', None)
    assert kw is not None                      # print_scan_config chiamato
    labels = {lbl for lbl, _ in kw.get('extra_rows', [])}
    assert 'Stack' in labels and 'WAF' in labels


def test_traceroute_bypass_serialized_url_to_target():
    # BUG di flusso: i bypass in-memory del traceroute usano 'url', il crawler
    # vuole 'target'. _tr_bypass_to_crawler fa la mappatura (come l'export).
    from core.fusion.orchestrator import _tr_bypass_to_crawler
    raw = {'url': 'https://t/%2e/admin', 'type': 'Path Normalization',
           'method': 'POST', 'curl_data': {'path': '/x'}}
    out = _tr_bypass_to_crawler(raw, 'https://t')
    assert out['target'] == 'https://t/%2e/admin'     # url → target (il fix)
    assert out['validated'] is True                    # viene da validator.validated
    assert out['method'] == 'POST'
    assert out['type'] == 'Path Normalization'
    assert out['curl_data'] == {'path': '/x'}
    # e il crawler lo tiene: validated + target presenti → ScanContext.add_bypasses
    from core.fusion.scan_context import ScanContext
    ctx = ScanContext.from_stack("https://t", _STACK)
    assert ctx.add_bypasses([out]) == 1


def test_recon_opts_forwarded_to_recon():
    # le opzioni traceroute (forbidden-endpoint/ssrf) arrivano al recon runner
    seen = {}

    def recon(t, verbose=False, **kw):
        seen.update(kw)
        return (_STACK, [])
    orch = FusionOrchestrator(
        "http://t", recon_runner=recon,
        crawler_factory=lambda t, **kw: _FakeCrawler(),
        header_fetcher=lambda t: {},
        origin_discoverer=lambda t: {'origin': None},
        recon_opts={'forbidden_endpoint': 'http://t/admin', 'enable_ssrf': True})
    orch.run()
    assert seen.get('forbidden_endpoint') == 'http://t/admin'
    assert seen.get('enable_ssrf') is True


if __name__ == "__main__":
    import sys
    mod = sys.modules[__name__]
    tests = [getattr(mod, n) for n in dir(mod) if n.startswith("test_")]
    failures = 0
    for t in tests:
        try:
            t()
        except AssertionError as e:
            failures += 1
            print(f"FAIL {t.__name__}: {e}")
    print(f"\n{len(tests) - failures}/{len(tests)} passed")
    sys.exit(1 if failures else 0)
