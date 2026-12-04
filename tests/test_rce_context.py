"""Tests for technique-aware RCE detection (core.detection.rce_context).

Confirmation requires the shell to COMPUTE 1337*31337 -> 41897569 (inside a
unique marker) or real `id` output, reflection-stripped and baseline-gated —
same discipline as the sibling engines. The "not confirmed" cases are the
false-positive guard (reflected payload, SQL 500, static page).

Plain-assert; runs under pytest and standalone.
"""

from core.detection.rce_context import (
    RCETechnique,
    confirm_command_exec,
    confirm_command_output,
    command_exec_payloads,
    probe_and_confirm_rce,
    _RESULT,
    _MARKED_RESULT,
)

_BASE = "<html>" + "content " * 30 + "</html>"
_EXEC_PAYLOAD = ";echo RCEz$((1337*31337))RCEz"


# ---- command-exec confirmation ---------------------------------------------

def test_exec_confirmed_marked_result():
    page = f"<pre>output: {_MARKED_RESULT} done</pre>"
    assert confirm_command_exec(_EXEC_PAYLOAD, page, baseline_text=_BASE) is True


def test_exec_confirmed_bare_product_windows():
    # Windows `set /a` emits the product with no marker.
    assert confirm_command_exec("& set /a 1337*31337", _RESULT, baseline_text=_BASE) is True


def test_exec_not_confirmed_reflection_only():
    page = f"<p>ran: {_EXEC_PAYLOAD}</p>"   # operands echoed, product never computed
    assert confirm_command_exec(_EXEC_PAYLOAD, page, baseline_text=_BASE) is False


def test_exec_not_confirmed_product_in_baseline():
    page = f"total {_RESULT}"
    assert confirm_command_exec("& set /a 1337*31337", page, baseline_text=page) is False


# ---- command-output (`id`) -------------------------------------------------

def test_output_confirmed_on_id():
    ok, ev = confirm_command_output(";id", "uid=0(root) gid=0(root) groups=0(root)", _BASE)
    assert ok and ev


def test_output_not_confirmed_when_id_in_baseline():
    page = "uid=33(www-data) gid=33(www-data)"
    assert confirm_command_output(";id", page, baseline_text=page)[0] is False


def test_output_not_confirmed_on_reflected_id_word():
    assert confirm_command_output(";id", "<p>your id: 42</p>", baseline_text=_BASE)[0] is False


# ---- driver: simulated vulnerable apps -------------------------------------

def test_driver_unix_echo_app():
    def app(v):
        if "echo" in v and "1337*31337" in v:
            return f"result {_MARKED_RESULT} ok"
        return _BASE
    f = probe_and_confirm_rce(app, original_value="x", baseline_text=_BASE)
    assert f is not None and f.technique == RCETechnique.COMMAND_EXEC


def test_driver_windows_seta_app():
    def app(v):
        return _RESULT if "set /a 1337*31337" in v else _BASE
    f = probe_and_confirm_rce(app, original_value="x", baseline_text=_BASE)
    assert f is not None and f.technique == RCETechnique.COMMAND_EXEC


def test_driver_id_output_app():
    def app(v):
        if v.endswith("id") or "`id`" in v or "$(id)" in v:
            return "uid=0(root) gid=0(root) groups=0(root)"
        return _BASE
    f = probe_and_confirm_rce(app, original_value="x", baseline_text=_BASE)
    assert f is not None and f.technique == RCETechnique.COMMAND_OUTPUT


def test_driver_no_fp_reflecting_app():
    f = probe_and_confirm_rce(lambda v: f"ran: {v}", original_value="x", baseline_text=_BASE)
    assert f is None


def test_driver_no_fp_sql_500_app():
    def app(v):
        return '<title>Error: SQLITE_ERROR: near "x": syntax error</title>'
    assert probe_and_confirm_rce(app, original_value="x", baseline_text=_BASE) is None


def test_driver_no_fp_clean_app():
    assert probe_and_confirm_rce(lambda v: _BASE, original_value="x", baseline_text=_BASE) is None


def test_payloads_carry_operands_not_product():
    for payload in command_exec_payloads("x"):
        assert _RESULT not in payload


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
