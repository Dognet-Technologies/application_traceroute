"""Auto-discovery SPA/API: extract_urls_from_js deve estrarre le rotte REST/API
reali dai bundle JS (incl. interpolazione ${host} e HttpClient) e SCARTARE il
rumore 'dato' (URL social incapsulati come /api/"https://twitter.com/..") che
nei run IKEA/Juice Shop generava crawl 500 a raffica."""

from core.crawler.smart_vuln_crawler2 import SmartCrawler


def _crawler():
    c = SmartCrawler.__new__(SmartCrawler)
    c.is_valid_url = lambda u: u.startswith('http://localhost:3000')  # single-target stub
    return c


BASE = 'http://localhost:3000/main.js'


def test_extracts_angular_interpolated_rest_route():
    js = 'return this.http.get(`${this.hostServer}/rest/products/search?q=${term}`);'
    urls = _crawler().extract_urls_from_js(js, BASE)
    assert 'http://localhost:3000/rest/products/search?q=test' in urls


def test_extracts_httpclient_literal_api_path():
    js = 'this.http.get("/api/Products"); this.http.post("/rest/user/login", body);'
    urls = _crawler().extract_urls_from_js(js, BASE)
    assert 'http://localhost:3000/api/Products' in urls
    assert 'http://localhost:3000/rest/user/login' in urls


def test_rejects_embedded_social_url_noise():
    # Il rumore reale dai bundle Juice Shop: un URL social dentro una stringa.
    js = 'links = ["https://twitter.com/owasp_juiceshop", "/api/\\"https://twitter.com/x\\""];'
    urls = _crawler().extract_urls_from_js(js, BASE)
    assert not any('twitter' in u for u in urls), f"rumore non filtrato: {urls}"
    assert not any('.com' in u for u in urls)


def test_rejects_absolute_external_and_keeps_only_target_host():
    js = 'fetch("https://evil.example.com/api/steal"); fetch("/rest/feedback");'
    urls = _crawler().extract_urls_from_js(js, BASE)
    assert 'http://localhost:3000/rest/feedback' in urls
    assert not any('evil' in u for u in urls)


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
