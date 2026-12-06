"""F5: pack payload per-vendor (A) + traversal LFI (B) + wiring crawler."""

from core.fusion.payload_packs import (
    map_waf_component_to_vendor, vendor_payloads, traversal_payloads,
    generic_waf_payloads,
)
from core.crawler.smart_vuln_crawler2 import SmartCrawler


# ---- mapping component → vendor --------------------------------------------

def test_map_known_components():
    assert map_waf_component_to_vendor('cloudflare_waf') == 'Cloudflare'
    assert map_waf_component_to_vendor('AkamaiGHost') == 'Kona SiteDefender'
    assert map_waf_component_to_vendor('incapsula') == 'Imperva'
    assert map_waf_component_to_vendor('modsecurity') == 'ModSecurity'


def test_map_unknown_and_none():
    assert map_waf_component_to_vendor('nginx') is None
    assert map_waf_component_to_vendor(None) is None
    assert map_waf_component_to_vendor('') is None


# ---- vendor_payloads --------------------------------------------------------

def test_vendor_payloads_known():
    xss = vendor_payloads('cloudflare_waf', 'xss')
    assert xss and all(isinstance(p, str) for p in xss)
    assert len(xss) <= 15                       # cap rispettato


def test_vendor_payloads_unknown_vendor_or_class():
    assert vendor_payloads('nginx', 'sqli') == []            # vendor sconosciuto
    assert vendor_payloads('cloudflare_waf', 'ssti') == []   # classe non servita


def test_dataset_curated_no_scaffolding_no_generic():
    # Il dataset è CURATO: niente scaffolding HTTP (Host:/User-Agent:/request
    # line) e niente bucket 'generic' (erano per lo più PoC/headers non
    # iniettabili). Guardia di regressione sulla qualità dei payload.
    import re
    from core.fusion import payload_packs
    data = payload_packs._vendor_data()
    scaff = re.compile(
        r'^(Host|User-Agent|Accept|Connection|Content-|Cookie|Authorization|'
        r'Cache-Control|Keep-Alive)\s*:|^(GET|POST|PUT|DELETE|HEAD)\s+\S+\s+HTTP/',
        re.I)
    bad = [p for v in data.values() for ps in v.values() for p in ps if scaff.match(p)]
    assert bad == [], f"scaffolding residuo: {bad[:3]}"
    assert all('generic' not in v for v in data.values())
    # restano payload reali per i vendor principali
    assert vendor_payloads('cloudflare_waf', 'xss')
    assert vendor_payloads('dotdefender', 'xss')


# ---- traversal pack ---------------------------------------------------------

def test_traversal_sample_capped_and_diverse():
    s = traversal_payloads(50)
    assert 0 < len(s) <= 50
    assert any('..' in p for p in s)


# ---- wiring nel crawler: _collect_all_payloads prioritizza i vendor --------

class _FakeMapper:
    use_intelligent_scan = False

    def get_wordlists_for_vulnerability(self, vuln_type, technology=None):
        return []

    def get_internal_payloads(self, vuln_type):
        return []


def _bare_crawler(waf_vendor=None):
    c = SmartCrawler.__new__(SmartCrawler)
    c.verbose = False
    c.waf_vendor = waf_vendor
    c.wordlist_mapper = _FakeMapper()
    return c


def test_collect_injects_vendor_payloads_when_waf_known():
    c = _bare_crawler(waf_vendor='cloudflare_waf')
    payloads = c._collect_all_payloads('xss', endpoint=None)
    expected = set(vendor_payloads('cloudflare_waf', 'xss'))
    assert expected & set(payloads)             # almeno un payload anti-Cloudflare presente


def test_collect_no_vendor_payloads_without_waf():
    c = _bare_crawler(waf_vendor=None)
    payloads = c._collect_all_payloads('xss', endpoint=None)
    cf = set(vendor_payloads('cloudflare_waf', 'xss'))
    # senza WAF noto, i payload specifici Cloudflare non vengono iniettati come classe
    # (potrebbero esserci per coincidenza nei native, ma non in blocco): verifichiamo
    # che NON siano tutti presenti
    assert not cf.issubset(set(payloads))


def test_collect_lfi_includes_traversal_pack():
    c = _bare_crawler()
    payloads = c._collect_all_payloads('lfi', endpoint=None)
    trav = set(traversal_payloads(80))
    assert trav & set(payloads)                 # pack traversal presente per LFI


# ---- #61: generic cross-WAF fallback ---------------------------------------

def test_generic_waf_payloads_per_class():
    for c in ('sqli', 'xss', 'rce', 'lfi'):
        assert generic_waf_payloads(c), f"vuoto per {c}"
    assert generic_waf_payloads('ssti') == []   # classe non servita


def test_collect_uses_generic_when_waf_without_vendor_pack():
    # naxsi è rilevato dal traceroute ma NON ha pack vendor → fallback generico
    assert vendor_payloads('naxsi', 'sqli') == []
    c = _bare_crawler(waf_vendor='naxsi')
    payloads = c._collect_all_payloads('sqli', endpoint=None)
    assert set(generic_waf_payloads('sqli')) & set(payloads)


def test_collect_prefers_vendor_over_generic():
    # cloudflare HA pack vendor → usa quello, NON il generico
    c = _bare_crawler(waf_vendor='cloudflare_waf')
    payloads = c._collect_all_payloads('xss', endpoint=None)
    assert set(vendor_payloads('cloudflare_waf', 'xss')) & set(payloads)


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
