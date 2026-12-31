"""Tests for CORS misconfiguration detection (core.detection.cors_context).

Fixtures are in-memory servers that mirror common lax patterns: full
reflection, null-origin trust, endswith()/startswith() regex trust, any-
subdomain trust, and strict (default-safe). The confirmation is entirely
in response headers, so every test boils down to building a crafted
ResponseHeaders view and asserting the driver's output.

Plain-assert; runs under pytest and standalone.
"""

from __future__ import annotations

from typing import Optional

from core.detection.cors_context import (
    CORSTechnique,
    ResponseHeaders,
    _host_of,
    _is_credentialed,
    confirm_reflect,
    confirm_wildcard_with_credentials,
    origin_backslash_bypass,
    origin_null,
    origin_null_byte_bypass,
    origin_prefix_trust,
    origin_protocol_downgrade,
    origin_reflect,
    origin_subdomain_wild,
    origin_suffix_trust,
    probe_and_confirm_cors,
)


VICTIM = 'https://api.victim.com/me'


# --------------------------------------------------------------------------- #
# Host extraction helper
# --------------------------------------------------------------------------- #

def test_host_of_plain():
    assert _host_of('https://victim.com/x') == 'victim.com'


def test_host_of_with_port():
    assert _host_of('https://victim.com:8443/x') == 'victim.com'


def test_host_of_with_userinfo():
    assert _host_of('http://user:pass@victim.com:8080/x') == 'victim.com'


def test_host_of_scheme_relative():
    assert _host_of('//victim.com/path') == 'victim.com'


def test_host_of_lowercases():
    assert _host_of('HTTPS://API.Victim.COM/') == 'api.victim.com'


def test_host_of_ipv6_loopback():
    assert _host_of('http://[::1]:8080/') == '[::1]'


def test_host_of_ipv6_link_local():
    assert _host_of('https://[fe80::1]/') == '[fe80::1]'


def test_host_of_empty():
    assert _host_of('') == ''


# --------------------------------------------------------------------------- #
# Origin builders
# --------------------------------------------------------------------------- #

def test_origin_null_is_literal():
    assert origin_null() == 'null'


def test_origin_reflect_uses_rfc_reserved_tld():
    o = origin_reflect()
    assert o.startswith('https://')
    # RFC 2606 .example is reserved: safe canary host.
    assert '.example' in o


def test_origin_suffix_trust_appends_attacker_tld():
    o = origin_suffix_trust(VICTIM)
    assert o == 'https://api.victim.com.evil.example'


def test_origin_prefix_trust_dashes_attacker_host():
    o = origin_prefix_trust(VICTIM)
    assert o == 'https://api.victim.com-evil.example'


def test_origin_subdomain_wild_is_sub_of_victim():
    o = origin_subdomain_wild(VICTIM)
    assert o.endswith('.api.victim.com')


def test_origin_protocol_downgrade_uses_plain_http():
    o = origin_protocol_downgrade(VICTIM)
    assert o == 'http://api.victim.com'


def test_origin_null_byte_bypass_encodes_nul():
    o = origin_null_byte_bypass(VICTIM)
    assert o == 'https://api.victim.com%00.evil.example'


def test_origin_backslash_bypass_contains_backslash():
    o = origin_backslash_bypass(VICTIM)
    assert o == 'https://api.victim.com\\.evil.example'


# --------------------------------------------------------------------------- #
# Confirmation helpers
# --------------------------------------------------------------------------- #

def _rh(acao: Optional[str] = None, acac: Optional[str] = None,
        status: int = 200) -> ResponseHeaders:
    return ResponseHeaders(status=status, acao=acao, acac=acac, acam=None, vary=None)


def test_is_credentialed_true():
    assert _is_credentialed('true')
    assert _is_credentialed('TRUE')
    assert _is_credentialed(' true ')


def test_is_credentialed_false_or_missing():
    assert not _is_credentialed('false')
    assert not _is_credentialed(None)
    assert not _is_credentialed('')


def test_confirm_reflect_matches_echoed_origin():
    ok, ev = confirm_reflect('https://evil.example', _rh('https://evil.example', 'true'))
    assert ok
    assert 'with credentials' in ev


def test_confirm_reflect_notes_credentials_off_when_acac_false():
    ok, ev = confirm_reflect('https://evil.example', _rh('https://evil.example', 'false'))
    assert ok
    assert 'credentials off' in ev


def test_confirm_reflect_rejects_different_origin():
    ok, _ = confirm_reflect('https://evil.example',
                            _rh('https://trusted.example', 'true'))
    assert not ok


def test_confirm_reflect_rejects_wildcard():
    """ACAO: * is not a reflection — handled by the separate wildcard check."""
    ok, _ = confirm_reflect('https://evil.example', _rh('*', 'true'))
    assert not ok


def test_confirm_reflect_rejects_missing_acao():
    ok, _ = confirm_reflect('https://evil.example', _rh(None, 'true'))
    assert not ok


def test_confirm_wildcard_with_credentials_true():
    ok, _ = confirm_wildcard_with_credentials(_rh('*', 'true'))
    assert ok


def test_confirm_wildcard_without_credentials_is_safe():
    ok, _ = confirm_wildcard_with_credentials(_rh('*', 'false'))
    assert not ok
    ok, _ = confirm_wildcard_with_credentials(_rh('*', None))
    assert not ok


def test_confirm_wildcard_rejects_non_wildcard_acao():
    ok, _ = confirm_wildcard_with_credentials(_rh('https://trusted.example', 'true'))
    assert not ok


# --------------------------------------------------------------------------- #
# Fixtures: simulated CORS backends
# --------------------------------------------------------------------------- #

def _send_fully_lax(origin, method):
    """Server reflects any origin and announces credentials."""
    return _rh(origin, 'true')


def _send_strict(origin, method):
    """Server emits no CORS headers at all."""
    return _rh(None, None)


def _send_null_only(origin, method):
    """Server hardcodes ACAO: null (accidentally)."""
    return _rh('null', 'true') if origin == 'null' else _rh(None, None)


def _send_endswith(origin, method):
    """Sloppy endswith(victim.com) regex."""
    if origin.endswith('victim.com') or 'victim.com' in origin:
        return _rh(origin, 'true')
    return _rh(None, None)


def _send_subdomain_only(origin, method):
    """Trusts *.victim.com only — not evil.example and not the suffix trick."""
    host = origin.split('//', 1)[-1]
    if host.endswith('.api.victim.com'):
        return _rh(origin, 'true')
    return _rh(None, None)


def _send_wildcard_with_credentials(origin, method):
    return _rh('*', 'true')


def _send_preflight_lax_get_strict(origin, method):
    """Server is strict on GET, lax on OPTIONS (reflects origin)."""
    if method == 'OPTIONS':
        return _rh(origin, 'true')
    return _rh(None, None)


# --------------------------------------------------------------------------- #
# Driver tests
# --------------------------------------------------------------------------- #

def test_driver_reports_cumulative_findings_on_lax_server():
    findings = probe_and_confirm_cors(_send_fully_lax, VICTIM)
    techs = {f.technique for f in findings}
    assert CORSTechnique.ORIGIN_REFLECT in techs
    assert CORSTechnique.ORIGIN_NULL in techs
    # SUBDOMAIN_WILD must be suppressed when plain reflect already matched.
    assert CORSTechnique.SUBDOMAIN_WILD not in techs
    # All findings on a credentialed server should carry credentials=True.
    assert all(f.credentials for f in findings if f.technique != CORSTechnique.PRE_FLIGHT_OPEN)


def test_driver_no_findings_on_strict_server():
    assert probe_and_confirm_cors(_send_strict, VICTIM) == []


def test_driver_detects_null_only():
    findings = probe_and_confirm_cors(_send_null_only, VICTIM)
    techs = {f.technique for f in findings}
    assert techs == {CORSTechnique.ORIGIN_NULL}


def test_driver_detects_suffix_or_prefix_regex():
    findings = probe_and_confirm_cors(_send_endswith, VICTIM)
    techs = {f.technique for f in findings}
    # At least suffix must trip (contains check in the fixture also catches
    # the prefix variant); both are legitimate CORS misconfig patterns.
    assert CORSTechnique.SUFFIX_TRUST in techs


def test_driver_detects_subdomain_trust_only():
    findings = probe_and_confirm_cors(_send_subdomain_only, VICTIM)
    techs = {f.technique for f in findings}
    assert CORSTechnique.SUBDOMAIN_WILD in techs
    assert CORSTechnique.ORIGIN_REFLECT not in techs


def test_driver_confidence_is_higher_when_credentialed():
    findings = probe_and_confirm_cors(_send_fully_lax, VICTIM)
    reflect = next(f for f in findings if f.technique == CORSTechnique.ORIGIN_REFLECT)
    assert reflect.confidence == 90


def test_driver_confidence_lower_without_credentials():
    def _send(origin, method):
        return _rh(origin, 'false')
    findings = probe_and_confirm_cors(_send, VICTIM)
    reflect = next(f for f in findings if f.technique == CORSTechnique.ORIGIN_REFLECT)
    assert reflect.confidence == 70


def test_driver_preflight_wildcard_with_credentials_fires():
    findings = probe_and_confirm_cors(_send_wildcard_with_credentials, VICTIM)
    techs = {f.technique for f in findings}
    assert CORSTechnique.PRE_FLIGHT_OPEN in techs


def test_driver_preflight_reflect_fires_when_get_is_strict():
    findings = probe_and_confirm_cors(_send_preflight_lax_get_strict, VICTIM)
    techs = {f.technique for f in findings}
    assert CORSTechnique.PRE_FLIGHT_OPEN in techs
    assert CORSTechnique.ORIGIN_REFLECT not in techs


def test_driver_fires_protocol_downgrade_on_fully_lax():
    findings = probe_and_confirm_cors(_send_fully_lax, VICTIM)
    techs = {f.technique for f in findings}
    assert CORSTechnique.PROTOCOL_DOWNGRADE in techs


def test_driver_fires_null_byte_bypass_on_fully_lax():
    findings = probe_and_confirm_cors(_send_fully_lax, VICTIM)
    techs = {f.technique for f in findings}
    assert CORSTechnique.NULL_BYTE_BYPASS in techs


def test_driver_fires_backslash_bypass_on_fully_lax():
    findings = probe_and_confirm_cors(_send_fully_lax, VICTIM)
    techs = {f.technique for f in findings}
    assert CORSTechnique.BACKSLASH_BYPASS in techs


def test_protocol_downgrade_strict_server_no_finding():
    """Strict server must not trip the protocol-downgrade probe."""
    findings = probe_and_confirm_cors(_send_strict, VICTIM)
    techs = {f.technique for f in findings}
    assert CORSTechnique.PROTOCOL_DOWNGRADE not in techs


def test_driver_tolerates_send_exception():
    def _send(origin, method):
        raise RuntimeError('boom')
    assert probe_and_confirm_cors(_send, VICTIM) == []


def test_driver_tolerates_none_responses():
    assert probe_and_confirm_cors(lambda o, m: None, VICTIM) == []


# --------------------------------------------------------------------------- #
# Standalone runner
# --------------------------------------------------------------------------- #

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
        except Exception as e:  # pragma: no cover
            failures += 1
            print(f"ERROR {t.__name__}: {type(e).__name__}: {e}")
    print(f"\n{len(tests) - failures}/{len(tests)} passed")
    sys.exit(1 if failures else 0)
