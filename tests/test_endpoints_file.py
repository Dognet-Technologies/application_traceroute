"""Tests for --endpoints-file: seeding precise API endpoints (incl. JSON body).

Covers the loader/normaliser (schema flexibility + validation) and the
scan_seeded_endpoints wiring (drives test_vulnerability_immediately per
parameter, respecting --xss/-X and per-endpoint vuln_types). Offline:
SmartCrawler.__new__, no network.
"""

import json
import os
import tempfile
from urllib.parse import urlparse

from core.crawler.smart_vuln_crawler2 import SmartCrawler


def _crawler(host="http://target.test", enabled=None):
    c = SmartCrawler.__new__(SmartCrawler)
    c.parsed_url = urlparse(host)
    c.enabled_vuln_types = enabled
    c.endpoints = []
    return c


# ---- normalisation ----------------------------------------------------------

def test_get_query_params_folded_and_query_stripped():
    c = _crawler()
    ep = c._normalize_seed_endpoint(
        {"url": "http://target.test/rest/products/search?q=apple"}, 0)
    assert ep is not None
    assert ep["url"] == "http://target.test/rest/products/search"  # query removed
    assert ep["method"] == "GET"
    assert {"name": "q", "value": "apple"} in ep["parameters"]


def test_post_json_endpoint_preserves_body_type_and_params():
    c = _crawler()
    ep = c._normalize_seed_endpoint({
        "url": "http://target.test/rest/user/login", "method": "POST",
        "body_type": "json",
        "parameters": [{"name": "email", "value": "a@b.c"},
                       {"name": "password", "value": "x"}],
    }, 0)
    assert ep["method"] == "POST"
    assert ep["body_type"] == "json"
    assert [p["name"] for p in ep["parameters"]] == ["email", "password"]


def test_params_accepts_list_of_names_and_dict_forms():
    c = _crawler()
    ep_names = c._normalize_seed_endpoint(
        {"url": "http://target.test/api/x", "parameters": ["id", "cat"]}, 0)
    assert {p["name"] for p in ep_names["parameters"]} == {"id", "cat"}
    ep_dict = c._normalize_seed_endpoint(
        {"url": "http://target.test/api/y", "parameters": {"id": "7"}}, 0)
    assert ep_dict["parameters"] == [{"name": "id", "value": "7"}]


def test_reject_other_host():
    c = _crawler(host="http://target.test")
    assert c._normalize_seed_endpoint(
        {"url": "http://evil.test/api/x?id=1"}, 0) is None


def test_reject_non_http_scheme_and_relative():
    c = _crawler()
    assert c._normalize_seed_endpoint({"url": "ftp://target.test/x?a=1"}, 0) is None
    assert c._normalize_seed_endpoint({"url": "/rest/x?a=1"}, 0) is None


def test_reject_missing_url_and_no_params():
    c = _crawler()
    assert c._normalize_seed_endpoint({"method": "GET"}, 0) is None
    # absolute, same host, but nothing to inject (no query, no parameters)
    assert c._normalize_seed_endpoint({"url": "http://target.test/about"}, 0) is None


def test_vuln_types_override_is_carried():
    c = _crawler()
    ep = c._normalize_seed_endpoint(
        {"url": "http://target.test/api/x", "parameters": ["id"],
         "vuln_types": ["SQLI"]}, 0)
    assert ep["_vuln_types"] == ["sqli"]


# ---- loader -----------------------------------------------------------------

def _write(tmp, obj):
    p = os.path.join(tmp, "eps.json")
    with open(p, "w", encoding="utf-8") as f:
        json.dump(obj, f)
    return p


def test_loader_array_and_wrapper_forms():
    c = _crawler()
    with tempfile.TemporaryDirectory() as tmp:
        arr = _write(tmp, [{"url": "http://target.test/a?x=1"}])
        wrap = _write(tmp, {"endpoints": [{"url": "http://target.test/b?y=2"}]})
        assert len(c.load_endpoints_file(arr)) == 1
        assert len(c.load_endpoints_file(wrap)) == 1


def test_loader_skips_invalid_keeps_valid():
    c = _crawler()
    with tempfile.TemporaryDirectory() as tmp:
        p = _write(tmp, [
            {"url": "http://target.test/ok?id=1"},   # valid
            {"url": "http://evil.test/x?id=1"},       # other host -> skip
            {"method": "GET"},                         # no url -> skip
            "not-an-object",                           # skip
        ])
        eps = c.load_endpoints_file(p)
        assert len(eps) == 1 and eps[0]["url"] == "http://target.test/ok"


def test_loader_missing_file_returns_empty():
    c = _crawler()
    assert c.load_endpoints_file("/no/such/file.json") == []


# ---- scan wiring ------------------------------------------------------------

def _scan_crawler(enabled=None):
    c = _crawler(enabled=enabled)
    c._calls = []
    c.test_vulnerability_immediately = lambda ep, param, vulns: c._calls.append(
        (ep["url"], param["name"], tuple(v["type"] for v in vulns)))
    return c


def test_scan_drives_every_param_with_all_enabled_types():
    c = _scan_crawler(enabled=None)  # all types
    ep = {"url": "http://target.test/login", "method": "POST", "body_type": "json",
          "parameters": [{"name": "email", "value": "a"}, {"name": "password", "value": "b"}]}
    c.scan_seeded_endpoints([ep])
    names = {name for _, name, _ in c._calls}
    assert names == {"email", "password"}
    # each call offers the full enabled injection set (xss+sqli among them)
    for _, _, types in c._calls:
        assert "sqli" in types and "xss" in types
    assert ep in c.endpoints  # recorded in results


def test_scan_respects_global_flag_selection():
    c = _scan_crawler(enabled={"sqli"})  # only --sqli
    ep = {"url": "http://target.test/s", "method": "GET",
          "parameters": [{"name": "q", "value": "1"}]}
    c.scan_seeded_endpoints([ep])
    assert c._calls == [("http://target.test/s", "q", ("sqli",))]


def test_scan_respects_per_endpoint_vuln_types():
    c = _scan_crawler(enabled=None)
    ep = {"url": "http://target.test/s", "method": "GET",
          "parameters": [{"name": "q", "value": "1"}], "_vuln_types": ["xss"]}
    c.scan_seeded_endpoints([ep])
    assert c._calls == [("http://target.test/s", "q", ("xss",))]


def test_scan_empty_is_noop():
    c = _scan_crawler()
    c.scan_seeded_endpoints([])
    assert c._calls == []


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
