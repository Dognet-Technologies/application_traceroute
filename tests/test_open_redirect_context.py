"""Tests for technique-aware open-redirect detection.

Confirmation needs the app to actually redirect to our canary host (3xx
Location / meta-refresh / JS), never a mere reflection or a same-site redirect.

Plain-assert; runs under pytest and standalone.
"""

from core.detection.open_redirect_context import (
    CANARY,
    RedirectTechnique,
    redirect_payloads,
    confirm_header_redirect,
    confirm_body_redirect,
    probe_and_confirm_open_redirect,
    _target_has_canary,
)


class _R:
    def __init__(self, status=200, headers=None, text=""):
        self.status_code = status
        self.headers = headers or {}
        self.text = text


# ---- host extraction (the core FP guard) -----------------------------------

def test_canary_recognised_in_redirect_forms():
    assert _target_has_canary(f"https://{CANARY}/")
    assert _target_has_canary(f"//{CANARY}/path")
    assert _target_has_canary(f"https:/{CANARY}")
    assert _target_has_canary(f"/\\{CANARY}")
    assert _target_has_canary(f"https://user@{CANARY}:8080/x")


def test_canary_in_path_or_query_is_not_a_redirect_target():
    # Reflected in the path/query of a SAME-SITE url -> NOT an open redirect.
    assert _target_has_canary(f"https://victim.test/go?u={CANARY}") is False
    assert _target_has_canary(f"https://victim.test/{CANARY}") is False
    assert _target_has_canary(f"https://not{CANARY}.test/") is False  # suffix trick


# ---- header redirect --------------------------------------------------------

def test_header_redirect_confirmed():
    ok, ev = confirm_header_redirect(302, {"Location": f"https://{CANARY}/"})
    assert ok and ev


def test_header_redirect_not_confirmed_on_200():
    assert confirm_header_redirect(200, {"Location": f"https://{CANARY}/"})[0] is False


def test_header_redirect_not_confirmed_same_site():
    assert confirm_header_redirect(302, {"Location": "https://victim.test/home"})[0] is False


# ---- body redirect ----------------------------------------------------------

def test_meta_refresh_confirmed():
    body = f'<meta http-equiv="refresh" content="0; url=https://{CANARY}/">'
    t, ev = confirm_body_redirect(body)
    assert t == RedirectTechnique.META


def test_js_redirect_confirmed():
    body = f'<script>window.location = "https://{CANARY}/x"</script>'
    t, ev = confirm_body_redirect(body)
    assert t == RedirectTechnique.JS


def test_body_reflection_without_redirect_is_not_confirmed():
    # Canary echoed as text, but no meta/JS redirect to it.
    body = f"<p>You entered https://{CANARY}/ — invalid</p>"
    assert confirm_body_redirect(body)[0] is None


# ---- driver -----------------------------------------------------------------

def test_driver_header_redirect_app():
    def send(v):
        return _R(302, {"Location": v}) if CANARY in v else _R(200)
    f = probe_and_confirm_open_redirect(send)
    assert f is not None and f.technique == RedirectTechnique.HEADER


def test_driver_js_redirect_app():
    def send(v):
        return _R(200, {}, f'<script>location.href="https://{CANARY}/"</script>')
    f = probe_and_confirm_open_redirect(send)
    assert f is not None and f.technique == RedirectTechnique.JS


def test_driver_no_fp_same_site_redirect():
    def send(v):
        return _R(302, {"Location": "/dashboard"})   # same-site, ignores payload
    assert probe_and_confirm_open_redirect(send) is None


def test_driver_no_fp_reflecting_app():
    def send(v):
        return _R(200, {}, f"<p>requested {v}</p>")
    assert probe_and_confirm_open_redirect(send) is None


def test_payloads_all_target_canary():
    assert all(CANARY in p for p in redirect_payloads())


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
