"""Tests for API endpoint discovery from JS bundles (extract_urls_from_js).

SPA bundles (Angular/React) hold the REST API surface. We extract ABSOLUTE API
paths and query-param endpoints, neutralise JS template interpolation, and skip
relative paths (which would resolve wrongly against a dynamically-built API
base) and other hosts. Uses SmartCrawler.__new__ (no network).
"""

from urllib.parse import urlparse

from core.crawler.smart_vuln_crawler2 import SmartCrawler


def _crawler(host="http://localhost:3000", path_scope=False):
    c = SmartCrawler.__new__(SmartCrawler)
    c.parsed_url = urlparse(host)
    c.path_scope = path_scope
    return c


_JS = r"""
  const a='/rest/products/search?q='+term;
  this.http.get(`/rest/user/whoami`);
  fetch('/api/Feedbacks');
  axios.post('/rest/user/login', body);
  const t='/rest/track-order?id=${orderId}';
  var rel='products/search?q=${t}';       // relative -> skipped
  var ext='https://evil.example/leak';     // other host -> skipped
  img.src='/assets/logo.png';              // static -> skipped
  // Angular template/concat: API path preceded by a ${host} interpolation
  this.http.get(`${this.hostServer}/rest/basket?id=${bid}`);
  host=this.hostServer+`/api/Challenges/?key=nftMintChallenge`;
"""


def test_extracts_absolute_rest_and_api_paths():
    got = _crawler().extract_urls_from_js(_JS, "http://localhost:3000/main.js")
    assert "http://localhost:3000/rest/user/whoami" in got
    assert "http://localhost:3000/rest/user/login" in got
    assert "http://localhost:3000/api/Feedbacks" in got


def test_extracts_query_param_endpoint():
    got = _crawler().extract_urls_from_js(_JS, "http://localhost:3000/main.js")
    assert "http://localhost:3000/rest/products/search?q=" in got


def test_extracts_interpolation_prefixed_api_path():
    # The real Juice Shop shape: `${this.hostServer}/rest/..?..=${x}`. The API
    # path is a template fragment after a ${host} interpolation, so it is NOT
    # immediately after the opening quote — must still be captured and resolved
    # against the target origin (${host} == same origin).
    got = _crawler().extract_urls_from_js(_JS, "http://localhost:3000/main.js")
    assert "http://localhost:3000/rest/basket?id=test" in got
    assert "http://localhost:3000/api/Challenges/?key=nftMintChallenge" in got


def test_interpolation_prefixed_bare_relative_still_skipped():
    # A leaf with NO /rest|/api literal (bare `products/search`) stays skipped:
    # we only resolve absolute API fragments, never guess a dynamic base.
    got = _crawler().extract_urls_from_js(_JS, "http://localhost:3000/main.js")
    assert "http://localhost:3000/products/search?q=test" not in got


def test_neutralises_js_template_interpolation():
    got = _crawler().extract_urls_from_js(_JS, "http://localhost:3000/main.js")
    # /rest/track-order?id=${orderId} -> ?id=test (a testable value, no ${})
    assert "http://localhost:3000/rest/track-order?id=test" in got
    assert not any("${" in u for u in got)


def test_skips_relative_and_other_host_and_static():
    got = _crawler().extract_urls_from_js(_JS, "http://localhost:3000/main.js")
    assert not any("evil.example" in u for u in got)          # other host
    # the RELATIVE form would wrongly resolve to /products/search (no /rest/)
    assert "http://localhost:3000/products/search?q=test" not in got
    assert not any(u.endswith(".png") for u in got)           # static asset


def test_path_scope_filters_discovered_endpoints():
    c = _crawler(host="http://localhost:3000/rest/", path_scope=True)
    got = c.extract_urls_from_js(_JS, "http://localhost:3000/main.js")
    # Under path-scope /rest/, the /api/Feedbacks endpoint is out of scope.
    assert all("/rest/" in u for u in got)
    assert not any("/api/" in u for u in got)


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
