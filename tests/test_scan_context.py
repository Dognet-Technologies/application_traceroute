"""Tests for core.fusion.scan_context — stato condiviso della pipeline fusa.

Pure/offline: mapping stack->technologies, firma stack, cache bypass per
stack_signature, budget evasion, degradazione graceful con stack vuoto.
"""

from core.fusion.scan_context import ScanContext, technologies_from_stack

_STACK = {
    'layers': [
        {'type': 'CDN', 'component': 'cloudflare', 'name': 'cloudflare'},
        {'type': 'WAF', 'component': 'cloudflare_waf', 'name': 'cloudflare_waf'},
        {'type': 'BACKEND', 'component': 'nginx', 'name': 'nginx'},
        {'type': 'tracking', 'component': 'request_tracking', 'name': 'x-request-id'},
        {'type': 'proxy', 'component': None, 'name': 'forwarding_layer'},
    ]
}


# ---- technologies_from_stack -----------------------------------------------

def test_technologies_mapped_and_noise_filtered():
    tech = technologies_from_stack(_STACK['layers'])
    assert 'cloudflare' in tech and 'nginx' in tech and 'cloudflare_waf' in tech
    # noise tokens dropped
    assert 'request_tracking' not in tech
    assert 'forwarding_layer' not in tech
    assert 'none' not in tech


def test_technologies_empty_on_empty_layers():
    assert technologies_from_stack([]) == {}
    assert technologies_from_stack(None) == {}


# ---- from_stack -------------------------------------------------------------

def test_from_stack_signature_and_waf():
    ctx = ScanContext.from_stack("http://t", _STACK, scan_id=7)
    assert ctx.scan_id == 7
    assert ctx.waf_present == 'cloudflare_waf'
    assert '"waf": "cloudflare_waf"' in ctx.stack_signature
    assert '"cdn": "cloudflare"' in ctx.stack_signature
    assert 'nginx' in ctx.technologies


def test_from_stack_graceful_on_empty():
    ctx = ScanContext.from_stack("http://t", None)
    assert ctx.waf_present is None
    assert ctx.technologies == {}
    assert ctx.stack == {'layers': []}
    # signature is the all-null stack, not a crash
    assert 'null' in ctx.stack_signature


# ---- bypass cache -----------------------------------------------------------

def _bp(t, target, validated=True):
    return {'type': t, 'target': target, 'validated': validated, 'method': 'GET'}


def test_add_bypasses_only_validated_and_dedup():
    ctx = ScanContext.from_stack("http://t", _STACK)
    added = ctx.add_bypasses([
        _bp('nested-encoding', 'http://t/%2e'),
        _bp('nested-encoding', 'http://t/%2e'),          # dup -> skip
        _bp('path-norm', 'http://t/..;/', validated=False),  # not validated -> skip
        _bp('path-norm', 'http://t/..;/'),
    ])
    assert added == 2
    cached = ctx.cached_bypasses()
    assert len(cached) == 2
    assert {b['type'] for b in cached} == {'nested-encoding', 'path-norm'}


def test_cached_bypasses_keyed_by_signature():
    ctx = ScanContext.from_stack("http://t", _STACK)
    ctx.add_bypasses([_bp('x', 'http://t/a')])
    # a different signature bucket is empty
    ctx.stack_signature = '{"backend": null, "cdn": null, "waf": null}'
    assert ctx.cached_bypasses() == []


def test_evasion_budget():
    ctx = ScanContext.from_stack("http://t", _STACK, evasion_budget=2)
    assert ctx.spend_evasion_budget() is True
    assert ctx.spend_evasion_budget() is True
    assert ctx.spend_evasion_budget() is False  # esaurito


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
