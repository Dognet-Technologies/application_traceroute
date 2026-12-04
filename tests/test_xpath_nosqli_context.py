"""Tests for technique-aware XPath and NoSQL detection.

Both confirm by EXECUTION (an engine error NEW vs baseline, or a stable
TRUE==baseline / FALSE-diverges boolean oracle), reflection-stripped and
baseline-gated. The "not confirmed" cases are the false-positive guard
(reflected payload, size change alone, static page).

Plain-assert; runs under pytest and standalone.
"""

from core.detection.xpath_context import (
    XPathTechnique, probe_and_confirm_xpath, confirm_error_based as xp_err,
)
from core.detection.nosqli_context import (
    NoSQLTechnique, probe_and_confirm_nosqli, confirm_error_based as nq_err,
)

_BASE = "A" * 1000


# ---- XPath error-based ------------------------------------------------------

def test_xpath_error_confirmed():
    ok, ev = xp_err("x'", "javax.xml.xpath.XPathExpressionException: eof", "ok")
    assert ok and ev


def test_xpath_error_reflected_payload_not_confirmed():
    # Payload literally contains the error phrase -> stripped -> no confirm.
    payload = "XPath syntax error"
    assert xp_err(payload, f"<p>you typed {payload}</p>", "ok")[0] is False


def test_xpath_error_in_baseline_not_confirmed():
    page = "XPathException: bad"
    assert xp_err("x'", page, baseline_text=page)[0] is False


# ---- XPath driver -----------------------------------------------------------

def test_xpath_driver_error_based_app():
    def app(v):
        return "org.apache.xpath.XPathException: invalid" if v.count("'") % 2 == 1 else _BASE
    f = probe_and_confirm_xpath(app, original_value="1", baseline_text=_BASE)
    assert f is not None and f.technique == XPathTechnique.ERROR_BASED


def test_xpath_driver_boolean_app():
    def app(v):
        if "'1'='1" in v:
            return _BASE                       # TRUE -> baseline
        if "'1'='2" in v:
            return "A" * 200                   # FALSE -> diverges
        return _BASE
    f = probe_and_confirm_xpath(app, original_value="1", baseline_text=_BASE)
    assert f is not None and f.technique == XPathTechnique.BOOLEAN_BLIND


def test_xpath_driver_no_fp_reflecting_app():
    f = probe_and_confirm_xpath(lambda v: f"searched: {v} " + "p" * 1000,
                                original_value="1", baseline_text=_BASE)
    assert f is None


def test_xpath_driver_no_fp_clean_app():
    assert probe_and_confirm_xpath(lambda v: _BASE, original_value="1", baseline_text=_BASE) is None


# ---- NoSQL error-based ------------------------------------------------------

def test_nosql_error_confirmed():
    ok, ev = nq_err("x'", "MongoServerError: unknown operator", "ok")
    assert ok and ev


def test_nosql_error_in_baseline_not_confirmed():
    page = "Neo.ClientError.Statement.SyntaxError"
    assert nq_err("x'", page, baseline_text=page)[0] is False


# ---- NoSQL driver -----------------------------------------------------------

def test_nosql_driver_error_based_app():
    def app(v):
        return "MongoError: bad query" if "'" in v or '"' in v else _BASE
    f = probe_and_confirm_nosqli(app, original_value="1", baseline_text=_BASE)
    assert f is not None and f.technique == NoSQLTechnique.ERROR_BASED


def test_nosql_driver_boolean_app():
    def app(v):
        if "'1'=='1" in v or "'a'=='a" in v or "return true" in v:
            return _BASE
        if "'1'=='2" in v or "'a'=='b" in v or "return false" in v:
            return "A" * 150
        return _BASE
    f = probe_and_confirm_nosqli(app, original_value="1", baseline_text=_BASE)
    assert f is not None and f.technique == NoSQLTechnique.BOOLEAN_BLIND


def test_nosql_driver_no_fp_reflecting_app():
    f = probe_and_confirm_nosqli(lambda v: f"q={v} " + "p" * 1000,
                                 original_value="1", baseline_text=_BASE)
    assert f is None


def test_nosql_driver_no_fp_clean_app():
    assert probe_and_confirm_nosqli(lambda v: _BASE, original_value="1", baseline_text=_BASE) is None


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
