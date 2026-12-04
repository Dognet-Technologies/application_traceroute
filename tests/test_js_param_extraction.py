"""Tests for analyze_dynamic_js_parameters_immediately param extraction.

Regression for the live www.sony.com case: a Swiper.js options object named
`params` made the `params.<name>` extractor harvest 81 config keys / method
calls (prototype, forEach, set, slidesPerView, ...) and fuzz each as a bogus
parameter. The extractor must drop JS members and discard an implausibly large
generic batch, while keeping genuine SPA route params.

Offline (SmartCrawler.__new__), no network.
"""

from core.crawler.smart_vuln_crawler2 import SmartCrawler, _MAX_GENERIC_ROUTE_PARAMS


class _PA:
    def analyze_parameter(self, *a, **k):
        return []


class _WM:
    def get_wordlists_for_vulnerability(self, *a, **k):
        return []


def _crawler():
    c = SmartCrawler.__new__(SmartCrawler)
    c.verbose = False
    c.tested_dynamic_params = set()
    c.param_analyzer = _PA()
    c.wordlist_mapper = _WM()
    c.results = {"technologies": {}}
    c.endpoints = []
    c._tested_names = []
    # capture which parameter names reach the tester
    c.test_vulnerability_immediately = lambda endpoint, param, vulns: c._tested_names.append(param["name"])
    return c


def _tested(js):
    c = _crawler()
    c.analyze_dynamic_js_parameters_immediately("http://t/app.js", js, "<html></html>")
    return set(c._tested_names)


def test_swiper_options_object_is_dropped():
    # >12 distinct params.<key> reads => library options object => discard batch.
    keys = ["slidesPerView", "loop", "autoplay", "pagination", "navigation",
            "speed", "direction", "effect", "breakpoints", "zoom", "keyboard",
            "mousewheel", "parallax", "thumbs", "grabCursor"]
    js = ";".join(f"x=params.{k}" for k in keys)
    assert _tested(js) == set()


def test_js_builtins_and_method_calls_excluded():
    js = """
      params.forEach(function(v){});
      var a = params.set; params.get(1); params.has('x'); params.delete(y);
      z = params.prototype; w = params.includes; q = params.replace;
    """
    assert _tested(js) == set()


def test_genuine_spa_route_params_kept():
    js = """
      const id = $routeParams.userId;
      const s = useParams().slug;
      const t = this.$route.params.token;
      const m = match.params.productId;
    """
    got = _tested(js)
    assert {"userId", "slug", "token", "productId"} <= got


def test_small_generic_params_batch_kept():
    # A handful of real-looking params.<name> reads (<= cap) are still tested.
    js = "a=params.userId; b=params.orderId; c=params.lang"
    got = _tested(js)
    assert {"userId", "orderId", "lang"} <= got


def test_cap_boundary():
    # Exactly the cap is kept; one over is dropped.
    at_cap = ";".join(f"x=params.p{i}" for i in range(_MAX_GENERIC_ROUTE_PARAMS))
    over = ";".join(f"x=params.q{i}" for i in range(_MAX_GENERIC_ROUTE_PARAMS + 1))
    assert len(_tested(at_cap)) == _MAX_GENERIC_ROUTE_PARAMS
    assert _tested(over) == set()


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
