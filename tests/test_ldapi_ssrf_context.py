"""Tests for technique-aware LDAP and in-band SSRF detection.

Both confirm by EXECUTION (engine error / boolean oracle / auth marker for LDAP;
cloud-metadata or internal-service content for SSRF), reflection-stripped and
baseline-gated. The "not confirmed" cases are the FP guard.

Plain-assert; runs under pytest and standalone.
"""

from core.detection.ldapi_context import (
    LDAPTechnique, probe_and_confirm_ldapi,
    confirm_error_based as ld_err, confirm_auth_bypass as ld_auth,
)
from core.detection.ssrf_context import (
    SSRFTechnique, probe_and_confirm_ssrf, confirm_ssrf, ssrf_payloads,
)

_BASE = "A" * 1000


# ---- LDAP -------------------------------------------------------------------

def test_ldap_error_confirmed_new_vs_baseline():
    ok, ev = ld_err("x)", "javax.naming.directory.InvalidSearchFilterException", "ok")
    assert ok and ev


def test_ldap_error_reflected_not_confirmed():
    payload = "LDAP error"
    assert ld_err(payload, f"<p>{payload}</p>", "ok")[0] is False


def test_ldap_auth_bypass_only_real_markers():
    # Loose words do NOT confirm (the removed FP class).
    assert ld_auth('{"status":"error"}',
                   "<html>Welcome! dashboard logout</html>")[0] is False
    # A JWT appearing after injection does.
    ok, ev = ld_auth('{"status":"error"}',
                     '{"authentication":{"token":"eyJ0eXAiOiJKV1QiLCJhbGci"}}')
    assert ok and ev


def test_ldap_driver_error_app():
    def app(v):
        return "Bad search filter" if (")" in v or "(" in v) else _BASE
    f = probe_and_confirm_ldapi(app, original_value="admin", baseline_text=_BASE)
    assert f is not None and f.technique == LDAPTechnique.ERROR_BASED


def test_ldap_driver_boolean_app():
    def app(v):
        if "objectClass=*)" in v or "cn=*)" in v:
            return _BASE                          # always-true filter -> baseline
        if "nonexistentXYZ" in v:
            return "A" * 200                      # always-false -> diverges
        return _BASE
    f = probe_and_confirm_ldapi(app, original_value="admin", baseline_text=_BASE)
    assert f is not None and f.technique == LDAPTechnique.BOOLEAN_BLIND


def test_ldap_driver_no_fp_reflecting():
    f = probe_and_confirm_ldapi(lambda v: f"searched {v} " + "p" * 1000,
                                original_value="admin", baseline_text=_BASE)
    assert f is None


# ---- SSRF -------------------------------------------------------------------

def test_ssrf_aws_metadata_confirmed():
    page = '{"AccessKeyId":"ASIAEXAMPLE1234","InstanceProfileArn":"arn:aws:iam::x"}'
    t, ev = confirm_ssrf("http://169.254.169.254/latest/meta-data/", page, baseline_text=_BASE)
    assert t == SSRFTechnique.CLOUD_METADATA


def test_ssrf_gcp_metadata_confirmed():
    page = 'Metadata-Flavor: Google\n{"instance":{"serviceAccounts":{}}}'
    t, ev = confirm_ssrf("http://metadata.google.internal/computeMetadata/v1/", page, _BASE)
    assert t == SSRFTechnique.CLOUD_METADATA


def test_ssrf_not_confirmed_on_reflected_url():
    # The internal URL echoed in the body is not disclosure of metadata.
    url = "http://169.254.169.254/latest/meta-data/"
    assert confirm_ssrf(url, f"<p>could not fetch {url}</p>", _BASE)[0] is None


def test_ssrf_not_confirmed_when_signature_in_baseline():
    page = "ami-0123456789abcdef0"
    assert confirm_ssrf("http://169.254.169.254/", page, baseline_text=page)[0] is None


def test_ssrf_driver_metadata_app():
    def app(v):
        if "169.254.169.254" in v:
            return "instance-id: i-0abc123def4567890 ami-0123456789abcdef0"
        return _BASE
    f = probe_and_confirm_ssrf(app, baseline_text=_BASE)
    assert f is not None and f.technique == SSRFTechnique.CLOUD_METADATA


def test_ssrf_driver_no_fp_clean():
    assert probe_and_confirm_ssrf(lambda v: _BASE, baseline_text=_BASE) is None


def test_ssrf_payloads_target_internal():
    assert any("169.254.169.254" in p for p in ssrf_payloads())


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
