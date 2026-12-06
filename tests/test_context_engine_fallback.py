"""Hardening: un'eccezione in un motore context NON deve saltare il vuln —
deve ricadere sulla detection legacy del crawler (_run_context_scan → False)."""

from core.crawler.smart_vuln_crawler2 import SmartCrawler


def _c():
    return SmartCrawler.__new__(SmartCrawler)


def test_exception_is_swallowed_and_returns_false():
    # era il bug: KeyError del context engine → vuln saltato senza legacy.
    # Ora: eccezione assorbita → False → il dispatch ricade sul legacy.
    def boom(endpoint, param, baseline_text):
        raise KeyError('api_key')
    assert _c()._run_context_scan(boom, {'url': 'x'}, 'p', 'baseline') is False


def test_confirmed_passes_through_true():
    assert _c()._run_context_scan(lambda e, p, b: True, {}, 'p', 'b') is True


def test_not_confirmed_passes_through_false():
    assert _c()._run_context_scan(lambda e, p, b: False, {}, 'p', 'b') is False


def test_truthy_result_coerced_to_bool():
    assert _c()._run_context_scan(lambda e, p, b: {'finding': 1}, {}, 'p', 'b') is True


if __name__ == "__main__":
    import sys
    mod = sys.modules[__name__]
    tests = [getattr(mod, n) for n in dir(mod) if n.startswith("test_")]
    fails = 0
    for t in tests:
        try:
            t()
        except AssertionError as e:
            fails += 1
            print(f"FAIL {t.__name__}: {e}")
    print(f"\n{len(tests) - fails}/{len(tests)} passed")
    sys.exit(1 if fails else 0)
