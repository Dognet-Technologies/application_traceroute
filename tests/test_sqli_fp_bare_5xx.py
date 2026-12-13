"""
Issue #76 — bare 500/503 must NOT confirm SQLi at 90% confidence.

Live on Juice Shop /rest/products/reviews?id=' (MongoDB/NoSQL endpoint):
the probe 500'd → BehavioralContextEngine.analyze_behavior check #2
returned `sql_injection_confirmed` at 90 → reported 3× as SQLI CRITICAL.
Same bug applied to the 'sql' substring check #3 ('sql' in any body
text, e.g. a tutorial/docs page, misclassified as sql_error_in_body).

Fix:
- Check #2: only reports when the baseline (numeric probe) returned a
  DIFFERENT status than the quote probe (i.e. the quote actually
  perturbed the backend). New type `quote_perturbs_backend`, confidence
  dropped from 90 → 60 so downstream filters can treat it as weak.
- Check #3: require the word 'sql' to appear next to syntax|error|
  query|exception, not as a bare substring.
"""

from core.crawler.smart_vuln_crawler2 import BehavioralContextEngine


def _engine():
    return BehavioralContextEngine.__new__(BehavioralContextEngine)


def test_bare_500_quote_probe_no_longer_confirms_at_90():
    """The exact Juice Shop scenario: quote probe 500, baseline also 500
    (backend simply errors on almost anything). Must NOT confirm."""
    e = _engine()
    results = {
        'quote': {'status': 500, 'text_sample': 'Internal Server Error', 'length': 100},
        'numeric': {'status': 500, 'text_sample': '', 'length': 100},
        'alphanumeric': {'status': 500, 'text_sample': '', 'length': 100},
        'sql_and': {}, 'sql_or': {}, 'non_existent_id': {},
    }
    r = e.analyze_behavior('database_interaction', results)
    # The old branch would return detected=True confidence=90
    # sql_injection_confirmed. After fix, no SQL-injection-confirmed on
    # bare matched 5xx.
    assert r.get('type') != 'sql_injection_confirmed', \
        f"bare 5xx still confirms sqli: {r}"


def test_500_on_quote_with_200_baseline_reports_weak_perturbation():
    """Baseline numeric 200 but quote 500: the quote DID change backend
    behaviour — signal, but only weak. New type and 60% confidence."""
    e = _engine()
    results = {
        'quote': {'status': 500, 'text_sample': 'error', 'length': 100},
        'numeric': {'status': 200, 'text_sample': 'ok', 'length': 5000},
        'alphanumeric': {},
        'sql_and': {}, 'sql_or': {}, 'non_existent_id': {},
    }
    r = e.analyze_behavior('database_interaction', results)
    assert r.get('detected') is True
    assert r.get('type') == 'quote_perturbs_backend'
    assert r.get('confidence') == 60


def test_real_sql_error_still_confirms_at_95():
    """The real error-based signal (DBMS marker in body) was Check #1 at
    95% — must NOT have regressed."""
    e = _engine()
    results = {
        'quote': {'status': 200,
                  'text_sample': 'You have an error in your SQL syntax; near',
                  'length': 100},
        'numeric': {'status': 200, 'text_sample': '', 'length': 100},
        'alphanumeric': {},
        'sql_and': {}, 'sql_or': {}, 'non_existent_id': {},
    }
    r = e.analyze_behavior('database_interaction', results)
    assert r.get('detected') is True
    assert r.get('type') == 'sql_injection_confirmed'
    assert r.get('confidence') == 95


def test_generic_sql_word_in_body_no_longer_confirms():
    """A page containing the bare word 'sql' (tutorial, docs, blog)
    must NOT be classified as sql_error_in_body."""
    e = _engine()
    results = {
        'quote': {'status': 200,
                  'text_sample': 'Welcome to the SQL tutorial! Learn SQL here.',
                  'length': 100},
        'numeric': {'status': 200, 'text_sample': '', 'length': 100},
        'alphanumeric': {},
        'sql_and': {}, 'sql_or': {}, 'non_existent_id': {},
    }
    r = e.analyze_behavior('database_interaction', results)
    assert r.get('type') != 'sql_error_in_body', \
        f"bare 'sql' word still falsely confirms: {r}"


def test_sql_exception_token_confirms_via_check3():
    """When 'sql exception' appears (not in Check #1's keyword list but
    matches the new Check #3 regex), still confirm as sql_error_in_body.
    Uses 'sql exception' instead of 'sql syntax' so Check #1 doesn't
    short-circuit the test."""
    e = _engine()
    results = {
        'quote': {'status': 200,
                  'text_sample': 'Internal: SQL exception thrown',
                  'length': 100},
        'numeric': {'status': 200, 'text_sample': '', 'length': 100},
        'alphanumeric': {},
        'sql_and': {}, 'sql_or': {}, 'non_existent_id': {},
    }
    r = e.analyze_behavior('database_interaction', results)
    assert r.get('type') == 'sql_error_in_body'
    assert r.get('confidence') == 80
