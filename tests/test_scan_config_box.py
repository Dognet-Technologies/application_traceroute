"""Specchietto 'Scan configuration' (print_scan_config) — parità col crawler
standalone, riusato dalla fusione. Test diretti del rendering."""

import contextlib
import io

from core.crawler.smart_vuln_crawler2 import SmartCrawler


def _mini_crawler():
    c = SmartCrawler.__new__(SmartCrawler)
    c.target_url = "https://t"
    c.results_dir = "/tmp/res"
    c._oob_available = False
    c.enabled_vuln_types = {'xss', 'sqli'}
    c.path_scope = False
    c._probe_workers = 5
    c.debug_logger = None
    c.auth_manager = type('A', (), {'auth_config': None})()
    c._vuln_type_enabled = lambda vt: vt in c.enabled_vuln_types
    return c


def _render(c, **kw):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        c.print_scan_config(**kw)
    return buf.getvalue()


def test_box_core_rows_and_recon_extra_rows():
    out = _render(_mini_crawler(), rps=3, wordlist_base='/wl',
                  found_dirs=['xss', 'sqli'],
                  extra_rows=[('Stack', 'sig123'), ('WAF', 'cloudflare_waf')])
    assert 'Scan configuration' in out
    assert 'Target' in out and 'https://t' in out
    assert 'Results' in out and '/tmp/res' in out
    assert 'Stack' in out and 'sig123' in out          # riga extra del recon (fusione)
    assert 'WAF' in out and 'cloudflare_waf' in out
    assert 'Testing' in out and 'xss' in out
    assert 'Throughput' in out and '3 req/s' in out and '5 workers' in out
    assert 'Wordlists' in out


def test_box_auth_and_unlimited_rps():
    c = _mini_crawler()
    c.auth_manager = type('A', (), {'auth_config': {'type': 'form', 'username': 'u'}})()
    out = _render(c, rps=0)
    assert 'Auth' in out and 'form' in out and 'user: u' in out
    assert 'unlimited' in out                           # rps=0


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
