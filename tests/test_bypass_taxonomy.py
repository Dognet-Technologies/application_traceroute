"""Due tassonomie di bypass (2026-12-06).

I bypass del traceroute sono di PATH/ACCESSO: scavalcano un 403 su una path,
NON riscrivono un payload. La WAF-evasion dei punti di iniezione è payload-level
(vendor packs + mutation engine), un meccanismo separato. Quindi NESSUN bypass di
path deve entrare nel loop di iniezione del vuln scanner (prima producevano no-op
o dirottavano la richiesta su /api/users — provato live su Juice Shop)."""

from core.crawler.smart_vuln_crawler2 import SmartCrawler


class _FakeBypassManager:
    def __init__(self, bypasses):
        self.validated_bypasses = bypasses


def _crawler(bypasses):
    c = SmartCrawler.__new__(SmartCrawler)
    c.bypass_manager = _FakeBypassManager(bypasses)
    return c


# Tutti i tipi prodotti dal discrepancy engine del traceroute, con target
# endpoint-bound (come esportati live: /api/users).
_PATH_BYPASSES = [
    {'type': 'Method Confusion', 'method': 'POST', 'target': 'http://h/api/users'},
    {'type': 'Nested Encoding', 'method': 'GET', 'target': 'http://h/%u0061pi/users'},
    {'type': 'Encoding Confusion', 'method': 'GET', 'target': 'http://h/%2e%2e/api/users'},
    {'type': 'Path Normalization', 'method': 'GET', 'target': 'http://h/api/..//users'},
    {'type': 'Header Confusion', 'method': 'GET', 'target': 'http://h/api/users'},
    {'type': 'Anchor Tag Mutation', 'method': 'POST', 'target': 'http://h/api/users'},
    {'type': 'Advanced Statistical Bypass', 'method': 'GET', 'target': 'http://h/api/users'},
]

# I punti di iniezione: nessuno deve ricevere i bypass di path.
_INJECTION_VULNS = ['xss', 'sqli', 'lfi', 'rfi', 'rce', 'ssti', 'ssrf',
                    'crlf', 'open_redirect', 'xpath', 'nosqli', 'ldapi',
                    'path_traversal', 'idor']


def test_no_path_bypass_is_an_injection_vehicle():
    c = _crawler(_PATH_BYPASSES)
    for vuln in _INJECTION_VULNS:
        assert c._unique_bypasses_for_vuln(vuln) == [], (
            f"bypass di path non devono entrare nel loop di iniezione per {vuln}")


def test_each_path_type_is_access_only():
    c = _crawler([])
    for b in _PATH_BYPASSES:
        for vuln in _INJECTION_VULNS:
            assert c._bypass_compatible_with_vuln(b, vuln) is False


def test_unknown_bypass_type_defaults_to_access_only():
    # Un tipo nuovo (es. derivato on-demand) non deve rientrare per sbaglio.
    c = _crawler([])
    assert c._bypass_compatible_with_vuln({'type': 'Brand New Technique'}, 'xss') is False


def test_explicit_none_still_means_all():
    # Retrocompatibilità: una entry mappata esplicitamente a None resta 'tutti'.
    c = _crawler([])
    c._BYPASS_VULN_COMPAT = dict(c._BYPASS_VULN_COMPAT)
    c._BYPASS_VULN_COMPAT['Legacy Universal'] = None
    assert c._bypass_compatible_with_vuln({'type': 'Legacy Universal'}, 'sqli') is True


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
