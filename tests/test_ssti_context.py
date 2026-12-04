"""Tests for engine-aware SSTI detection (core.detection.ssti_context).

Confirmation is execution-proof (the engine must COMPUTE 49163*49163 ->
2417000569), reflection-stripped and baseline-gated — same discipline as
test_sqli_context. The "not confirmed" cases are the false-positive guard
(reflected payload, a bare SQL 500, static page).

Plain-assert; runs under pytest and standalone.
"""

from core.detection.ssti_context import (
    SSTITechnique,
    confirm_arithmetic,
    classify_string_mult,
    confirm_engine_error,
    engine_probes,
    probe_and_confirm_ssti,
    _ARITH_EXPR,
    _ARITH_RESULT,
)

_ARITH = "{{49163*49163}}"


# ---- unit: arithmetic confirmation -----------------------------------------

def test_arithmetic_confirmed_when_product_computed():
    assert confirm_arithmetic("<p>2417000569</p>", _ARITH, baseline_text="home") is True


def test_arithmetic_not_confirmed_reflection_only():
    # The expression echoes but the product never appears.
    page = f"<p>you typed: {_ARITH}</p>"
    assert confirm_arithmetic(page, _ARITH, baseline_text="home") is False


def test_arithmetic_not_confirmed_product_in_baseline():
    # Product already on the page -> not caused by our injection.
    assert confirm_arithmetic("order 2417000569", _ARITH, baseline_text="order 2417000569") is False


def test_string_mult_splits_jinja_from_twig():
    assert classify_string_mult("<p>7777777</p>") == "jinja2/nunjucks"
    assert classify_string_mult("<p>49</p>") is None          # Twig numeric
    assert classify_string_mult("7777777", baseline_text="7777777") is None  # pre-existing


# ---- unit: engine error -----------------------------------------------------

def test_engine_error_confirmed_new_vs_baseline():
    eng, ev = confirm_engine_error("{{", "jinja2.exceptions.TemplateSyntaxError: eof", "ok")
    assert eng == "jinja2" and ev


def test_engine_error_not_confirmed_when_in_baseline():
    page = "freemarker.core.ParseException: x"
    assert confirm_engine_error("${", page, baseline_text=page)[0] is None


def test_engine_error_sql_500_is_not_template_error():
    # The Juice Shop FP: a SQLITE_ERROR 500 is NOT a template-engine error.
    page = '<title>Error: SQLITE_ERROR: near "{": syntax error</title>'
    assert confirm_engine_error("{{", page, baseline_text="ok")[0] is None


# ---- driver: simulated template engines ------------------------------------

_BASE = "<html>" + "content " * 30 + "</html>"


def test_driver_jinja2_app():
    def app(v):
        if v == "{{49163*49163}}":
            return "<p>2417000569</p>"
        if v == "{{7*'7'}}":
            return "<p>7777777</p>"
        return f"<p>{v}</p>"
    f = probe_and_confirm_ssti(app, original_value="x", baseline_text=_BASE)
    assert f is not None and f.technique == SSTITechnique.ARITHMETIC_EVAL
    assert f.engine == "jinja2/nunjucks"


def test_driver_twig_app():
    def app(v):
        if v == "{{49163*49163}}":
            return "2417000569"
        if v == "{{7*'7'}}":
            return "49"            # Twig multiplies numerically
        return v
    f = probe_and_confirm_ssti(app, original_value="x", baseline_text=_BASE)
    assert f is not None and f.engine == "twig"


def test_driver_freemarker_app():
    def app(v):
        return "2417000569" if v == "${49163*49163}" else v
    f = probe_and_confirm_ssti(app, original_value="x", baseline_text=_BASE)
    assert f is not None and f.technique == SSTITechnique.ARITHMETIC_EVAL
    assert "freemarker" in f.engine


def test_driver_erb_app():
    def app(v):
        return "2417000569" if v == "<%= 49163*49163 %>" else v
    f = probe_and_confirm_ssti(app, original_value="x", baseline_text=_BASE)
    assert f is not None and "erb" in f.engine


def test_driver_blind_engine_error_app():
    # Does not echo the product, but broken probes raise a jinja2 error.
    err_tokens = {"{{", "${", "<%=", "#{", "{{7*7}", "${7*7"}
    def app(v):
        if v in err_tokens:
            return "jinja2.exceptions.TemplateSyntaxError: unexpected 'end of template'"
        return _BASE
    f = probe_and_confirm_ssti(app, original_value="x", baseline_text=_BASE)
    assert f is not None and f.technique == SSTITechnique.ENGINE_ERROR
    assert f.engine == "jinja2"


# ---- driver: no false positives --------------------------------------------

def test_driver_no_fp_static_reflecting_app():
    # Echoes the payload, never evaluates, never errors -> NO finding.
    f = probe_and_confirm_ssti(lambda v: f"you searched: {v} " + "pad " * 30,
                               original_value="x", baseline_text=_BASE)
    assert f is None


def test_driver_no_fp_sql_500_app():
    # The live Juice Shop case: {{7*'7'}} broke the SQL query -> 500 SQLITE_ERROR.
    # No computed product and no template-engine error -> NOT SSTI.
    def app(v):
        return '<title>Error: SQLITE_ERROR: near "x": syntax error</title>'
    assert probe_and_confirm_ssti(app, original_value="apple", baseline_text=_BASE) is None


def test_driver_no_fp_clean_app():
    assert probe_and_confirm_ssti(lambda v: _BASE, original_value="x", baseline_text=_BASE) is None


def test_probes_carry_expr_not_result():
    # Guard: no probe payload must contain the product (that would self-confirm).
    for payload, _ in engine_probes():
        assert _ARITH_EXPR in payload
        assert _ARITH_RESULT not in payload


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
