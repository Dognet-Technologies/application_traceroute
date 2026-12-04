"""Tests for technique-aware CRLF / response-header injection detection.

Confirmation requires the injected marker to land in the RESPONSE headers;
a body reflection or a sanitised CR/LF never confirms.

Plain-assert; runs under pytest and standalone.
"""

from core.detection.crlf_context import (
    MARKER,
    CRLFTechnique,
    crlf_payloads,
    confirm_crlf,
    probe_and_confirm_crlf,
)


class _R:
    def __init__(self, headers=None):
        self.headers = headers or {}


# ---- confirm_crlf -----------------------------------------------------------

def test_injected_header_confirmed():
    t, ev = confirm_crlf({f"X-{MARKER}": "injected", "Content-Type": "text/html"})
    assert t == CRLFTechnique.HEADER


def test_injected_cookie_confirmed():
    t, ev = confirm_crlf({"Set-Cookie": f"{MARKER}=injected; Path=/"})
    assert t == CRLFTechnique.COOKIE


def test_not_confirmed_on_normal_headers():
    t, ev = confirm_crlf({"Content-Type": "text/html", "Set-Cookie": "session=abc123"})
    assert t is None


def test_not_confirmed_on_empty_headers():
    assert confirm_crlf({})[0] is None


# ---- driver -----------------------------------------------------------------

def test_driver_header_injection_app():
    # Vulnerable: reflects the injected header name into the response.
    def send(v):
        if f"x-{MARKER}" in v.lower():
            return _R({f"X-{MARKER}": "injected"})
        return _R({"Content-Type": "text/html"})
    f = probe_and_confirm_crlf(send)
    assert f is not None and f.technique == CRLFTechnique.HEADER


def test_driver_cookie_injection_app():
    def send(v):
        if "set-cookie" in v.lower():
            return _R({"Set-Cookie": f"{MARKER}=injected"})
        return _R({})
    f = probe_and_confirm_crlf(send)
    assert f is not None and f.technique == CRLFTechnique.COOKIE


def test_driver_no_fp_when_sanitised():
    # Server strips CR/LF -> marker never reaches the headers.
    def send(v):
        return _R({"Content-Type": "text/html", "Set-Cookie": "session=xyz"})
    assert probe_and_confirm_crlf(send) is None


def test_driver_no_fp_on_body_reflection_only():
    # Marker only in body (not modelled here as a header) -> no header finding.
    def send(v):
        return _R({"Content-Type": "text/html"})
    assert probe_and_confirm_crlf(send) is None


def test_payloads_carry_marker():
    assert all(MARKER in p for p in crlf_payloads())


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
