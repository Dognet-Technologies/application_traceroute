"""Profili di evasione per-vendor: prior derivato dai payload anti-WAF."""

from core.fusion.vendor_evasion_profiles import (
    evasion_profile,
    VENDOR_EVASION_PROFILES,
    MIN_ROBUST_N,
)


def test_cloudflare_xss_profile_robust_and_has_expected_primitives():
    p = evasion_profile("cloudflare_waf", "xss")   # component → vendor
    assert p is not None
    assert p["vendor"] == "Cloudflare"
    assert p["confidence"] == "robust"            # n≥7
    # Cloudflare XSS: case-swap dominante + backtick/paren-less noti dal corpus.
    assert p["primitives"][0] == "case-swap"
    assert "backtick" in p["primitives"]


def test_modsecurity_sqli_prioritises_ws_and_comments():
    p = evasion_profile("modsecurity", "sqli")
    assert p is not None and p["vendor"] == "ModSecurity"
    assert "case-swap" in p["primitives"]
    assert "ws-alt" in p["primitives"] and "comment" in p["primitives"]


def test_small_sample_is_flagged_anecdotal():
    p = evasion_profile("AWS WAF", "xss")
    assert p is not None
    assert p["n"] < MIN_ROBUST_N and p["confidence"] == "anecdotal"


def test_unknown_vendor_or_class_returns_none():
    assert evasion_profile("nonexistent_waf", "xss") is None
    assert evasion_profile("Cloudflare", "xxe") is None     # classe non nel pack
    assert evasion_profile(None, "xss") is None


def test_profiles_cover_all_pack_vendors():
    assert len(VENDOR_EVASION_PROFILES) >= 19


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
