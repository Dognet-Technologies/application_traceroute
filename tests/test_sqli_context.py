"""Tests for technique-aware SQLi detection (core.detection.sqli_context).

Confirmation is execution-proof, reflection-stripped and baseline-gated — the
same discipline as test_xss_context. The "not confirmed" cases are the
false-positive guard (reflected payload, static error page, any-difference).

Plain-assert; runs under pytest and standalone.
"""

import re

from core.detection.sqli_context import (
    SQLiTechnique,
    confirm_error_based,
    confirm_union,
    confirm_boolean,
    confirm_auth_bypass,
    union_marker,
    boolean_payloads,
    probe_and_confirm_sqli,
)

_MYSQL_ERR = ("<b>Warning</b>: You have an error in your SQL syntax; check the "
              "manual that corresponds to your MySQL server version near ''' at line 1")
_PG_ERR = "ERROR: unterminated quoted string at or near \"'\" PG::SyntaxError:"
_MSSQL_ERR = "Unclosed quotation mark after the character string ''."
_ORA_ERR = "ORA-01756: quoted string not properly terminated"
_SQLITE_ERR = "SQLite3::SQLException: unrecognized token: \"'\""
# Real OWASP Juice Shop (/rest/products/search) error — node-sqlite3/Sequelize
# surface "SQLITE_ERROR:" WITHOUT brackets; the bracketed/`::` forms miss it.
_SQLITE_JUICESHOP_ERR = ('<title>Error: SQLITE_ERROR: near "\'))%\'": '
                         'syntax error</title>')


# ---- error-based ------------------------------------------------------------

def test_error_based_mysql_confirmed():
    dbms, ev = confirm_error_based("1'", _MYSQL_ERR, "normal page")
    assert dbms == "mysql" and ev


def test_error_based_juiceshop_sqlite_confirmed():
    # Live-validated: OWASP Juice Shop search returns this on `apple'`.
    dbms, ev = confirm_error_based("apple'", _SQLITE_JUICESHOP_ERR, '{"status":"success"}')
    assert dbms == "sqlite" and ev


def test_error_based_each_dbms():
    assert confirm_error_based("1'", _PG_ERR, "ok")[0] == "postgresql"
    assert confirm_error_based("1'", _MSSQL_ERR, "ok")[0] == "mssql"
    assert confirm_error_based("1'", _ORA_ERR, "ok")[0] == "oracle"
    assert confirm_error_based("1'", _SQLITE_ERR, "ok")[0] == "sqlite"


def test_error_based_reflected_payload_not_confirmed():
    # The payload itself contains the error phrase -> stripped away -> no confirm.
    payload = "SQL syntax error"
    page = f"<p>you searched for: {payload}</p>"
    assert confirm_error_based(payload, page, "ok")[0] is None


def test_error_based_preexisting_in_baseline_not_confirmed():
    # The page always shows this MySQL notice -> not caused by our injection.
    assert confirm_error_based("1'", _MYSQL_ERR, _MYSQL_ERR)[0] is None


def test_error_based_clean_page_not_confirmed():
    assert confirm_error_based("1'", "<html>product list, all good</html>", "ok")[0] is None


# ---- union-based ------------------------------------------------------------

def test_union_marker_product():
    expr, product = union_marker()
    assert expr == "613*827" and product == "506951"


def test_union_confirmed_when_product_computed():
    payload = "-1 UNION SELECT 613*827,NULL,NULL-- -"
    page = "<html>results: 506951 </html>"   # DB computed the product
    assert confirm_union(page, payload, baseline_text="no results") is True


def test_union_not_confirmed_reflection_only():
    # The expression echoes but the product (506951) never appears.
    payload = "-1 UNION SELECT 613*827,NULL-- -"
    page = f"<p>query was: {payload}</p>"
    assert confirm_union(page, payload, baseline_text="ok") is False


def test_union_not_confirmed_product_in_baseline():
    payload = "-1 UNION SELECT 613*827-- -"
    page = "price 506951"
    assert confirm_union(page, payload, baseline_text="price 506951") is False


# ---- boolean-blind ----------------------------------------------------------

def test_boolean_confirmed_true_matches_false_diverges():
    base = "A" * 1000
    true_resp = "A" * 1000      # TRUE reproduces baseline
    false_resp = "A" * 400      # FALSE diverges
    assert confirm_boolean(base, true_resp, false_resp) is True


def test_boolean_not_confirmed_all_same():
    base = "A" * 1000
    assert confirm_boolean(base, "A" * 1000, "A" * 1000) is False


def test_boolean_not_confirmed_true_differs_from_baseline():
    # TRUE condition already differs from baseline -> not a clean boolean oracle.
    assert confirm_boolean("A" * 1000, "A" * 500, "A" * 480) is False


def test_boolean_confirmed_equal_length_different_content():
    # The gap the content signal closes: TRUE reproduces the baseline, FALSE is
    # the SAME LENGTH but DIFFERENT TEXT (same template, different record set).
    # The length-only oracle missed this; the content-divergence signal catches
    # it.
    base = "row-" * 250          # 1000 chars
    true_resp = "row-" * 250     # TRUE reproduces baseline (length + content)
    false_resp = "zzz9" * 250    # same length, unrelated content
    assert len(true_resp) == len(false_resp)       # length signal cannot fire
    assert confirm_boolean(base, true_resp, false_resp) is True


def test_boolean_not_confirmed_equal_length_similar_content():
    # FP guard: TRUE==baseline and FALSE is the same length AND nearly identical
    # content (a volatile char or two). Neither length nor content diverges, so
    # this must NOT confirm.
    base = "row-" * 250
    true_resp = "row-" * 250
    false_resp = "row-" * 249 + "rox-"   # same length, 1-char difference
    assert len(true_resp) == len(false_resp)
    assert confirm_boolean(base, true_resp, false_resp) is False


# ---- auth-bypass (login/API tautology: fail -> success) ---------------------

_LOGIN_FAIL = '{"status":"error","error":"Invalid email or password."}'
_LOGIN_OK = ('{"authentication":{"token":"eyJ0eXAiOiJKV1QiLCJhbGci",'
             '"umail":"admin@juice-sh.op"}}')  # real Juice Shop shape


def test_auth_bypass_confirmed_fail_to_success():
    ok, ev = confirm_auth_bypass(_LOGIN_FAIL, _LOGIN_OK)
    assert ok and ev


def test_auth_bypass_not_confirmed_still_failing():
    assert confirm_auth_bypass(_LOGIN_FAIL, _LOGIN_FAIL)[0] is False


def test_driver_auth_bypass_login_app():
    # Live-validated shape: benign email fails (no marker); a tautology returns
    # an authentication token.
    def app(v):
        return _LOGIN_OK if ("OR 1=1" in v or "OR '1'='1" in v or "'--" in v) else _LOGIN_FAIL
    f = probe_and_confirm_sqli(app, original_value="nobody@test.invalid",
                               baseline_text=_LOGIN_FAIL)
    assert f is not None and f.technique == SQLiTechnique.AUTH_BYPASS


def test_auth_bypass_not_confirmed_by_incidental_english_words():
    # Regression (review-found FP): a boolean-SQLi search whose tautology returns
    # rows containing words like "Welcome"/"Logout" must NOT be reported as an
    # auth bypass. Only auth-specific markers (JWT/authentication/token/roles/
    # session cookie) count.
    base = '{"products":[]}'
    injected = '{"products":["Welcome Mat","Logout Timer T-Shirt","my account book"]}'
    assert confirm_auth_bypass(base, injected)[0] is False


def test_driver_no_auth_bypass_when_baseline_already_authed():
    # If the baseline already carries a success marker, the auth-bypass step is
    # skipped (no fail->success transition to prove) -> no AUTH_BYPASS finding.
    def app(v):
        return _LOGIN_OK  # always "authenticated"
    f = probe_and_confirm_sqli(app, original_value="x", baseline_text=_LOGIN_OK)
    assert f is None or f.technique != SQLiTechnique.AUTH_BYPASS


# ---- driver: end-to-end against simulated DB apps ---------------------------

_BASE = "<html>" + "product " * 40 + "</html>"


def test_driver_error_based_app():
    def app(v):
        if v.count("'") % 2 == 1:            # unbalanced quote -> MySQL error
            return _MYSQL_ERR
        return _BASE
    f = probe_and_confirm_sqli(app, original_value="1", baseline_text=_BASE)
    assert f is not None and f.technique == SQLiTechnique.ERROR_BASED
    assert f.dbms == "mysql"


def test_driver_union_app():
    # No DBMS syntax error on quotes (error-based skips); ORDER BY diverges past
    # 3 columns; UNION with the arithmetic marker in 3 columns computes 506951.
    def app(v):
        vu = v.upper()
        if "ORDER BY" in vu:
            n = int(re.search(r"ORDER BY (\d+)", vu).group(1))
            return _BASE if n <= 3 else "x"
        if "UNION SELECT" in vu and "613*827" in v and v.count(",") == 2:
            return _BASE + " 506951 "
        return _BASE
    f = probe_and_confirm_sqli(app, original_value="1", baseline_text=_BASE)
    assert f is not None and f.technique == SQLiTechnique.UNION_BASED


def test_driver_boolean_blind_app():
    def app(v):
        if "1=1" in v or "'1'='1" in v:
            return _BASE                      # TRUE -> baseline
        if "1=2" in v or "'1'='2" in v:
            return "<html>no rows</html>"     # FALSE -> diverges
        return _BASE
    f = probe_and_confirm_sqli(app, original_value="1", baseline_text=_BASE)
    assert f is not None and f.technique == SQLiTechnique.BOOLEAN_BLIND


def test_driver_no_fp_on_static_reflecting_app():
    # Reflects the payload, constant length, never errors -> NO finding.
    def app(v):
        return f"<html>you searched: {v} " + "pad " * 40 + "</html>"
    assert probe_and_confirm_sqli(app, original_value="1", baseline_text=_BASE) is None


def test_driver_no_fp_on_clean_app():
    assert probe_and_confirm_sqli(lambda v: _BASE, original_value="1", baseline_text=_BASE) is None


def test_detect_column_count_handles_braces_in_value():
    # Regressione (bug live): un valore con graffe letterali, es. '{api_key}' da
    # ?key={api_key}, mandava in KeyError str.format → SQLi silenziosamente fallita.
    from core.detection.sqli_context import _detect_column_count
    seen = []

    def inject(payload):
        seen.append(payload)
        return None                      # nessuna divergenza → ritorna None

    result = _detect_column_count(inject, '{api_key}', 'baseline body text')
    assert result is None                            # nessuna eccezione
    assert any('{api_key}' in p for p in seen)       # graffe passate letterali
    assert any('ORDER BY' in p for p in seen)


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
