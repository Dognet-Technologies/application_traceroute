"""IDOR id-swap guard: skip findings when the swapped URL redirects to a
DIFFERENT canonical path. That's the e-commerce-catalog FP pattern
(``/g/<id>/<slug>`` where ``id=1`` is itself a valid public category with
its own slug), not an IDOR."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "security-testing-suite"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.detection.idor_context import (
    ResponseView,
    confirm_candidate,
    _redirected_to_different_resource,
    probe_and_confirm_idor,
    IDORTechnique,
)


# ─── _redirected_to_different_resource ───────────────────────────────────────

def test_redirect_to_different_slug_is_flagged():
    r = ResponseView(
        status=200, body="pet products",
        request_url="https://www.vidaxl.it/g/1/baseball-e-softball",
        final_url="https://www.vidaxl.it/g/1/articoli-per-animali",
    )
    assert _redirected_to_different_resource(r) is True


def test_same_path_is_not_a_redirect_fp():
    r = ResponseView(
        status=200, body="",
        request_url="https://x.com/g/1070/baseball",
        final_url="https://x.com/g/1070/baseball",
    )
    assert _redirected_to_different_resource(r) is False


def test_trailing_slash_normalisation_is_not_a_redirect_fp():
    r = ResponseView(
        status=200, body="",
        request_url="https://x.com/g/1/baseball",
        final_url="https://x.com/g/1/baseball/",
    )
    assert _redirected_to_different_resource(r) is False


def test_query_string_change_alone_is_not_a_redirect_fp():
    r = ResponseView(
        status=200, body="",
        request_url="https://x.com/g/1/baseball",
        final_url="https://x.com/g/1/baseball?ref=redirect",
    )
    assert _redirected_to_different_resource(r) is False


def test_missing_urls_short_circuit_legacy_callers():
    """Existing callers that don't populate request/final URL must not be
    affected — the guard is opt-in via the new fields."""
    r = ResponseView(status=200, body="<page>")
    assert _redirected_to_different_resource(r) is False


def test_scheme_or_host_canonicalisation_alone_is_not_a_redirect_fp():
    r = ResponseView(
        status=200, body="",
        request_url="http://x.com/g/1/baseball",
        final_url="https://www.x.com/g/1/baseball",
    )
    # Path unchanged → canonicalisation, not a resource change.
    assert _redirected_to_different_resource(r) is False


# ─── confirm_candidate integration ───────────────────────────────────────────

def _legit():
    return ResponseView(status=200, body="baseline " * 1000)


def _cand_redirected_to_different_slug():
    # Body diverges from baseline (would normally pass _diverges).
    return ResponseView(
        status=200,
        body="pet products " * 2000,
        request_url="https://www.vidaxl.it/g/1/baseball-e-softball",
        final_url="https://www.vidaxl.it/g/1/articoli-per-animali",
    )


def _cand_no_redirect():
    return ResponseView(
        status=200,
        body="victim private data " * 2000,
        request_url="https://www.vidaxl.it/g/1/baseball-e-softball",
        final_url="https://www.vidaxl.it/g/1/baseball-e-softball",
    )


def test_confirm_candidate_skips_redirect_to_different_slug():
    """This is the vidaxl FP we validated by hand — catalog id=1 resolves
    to its own canonical slug via redirect. Must NOT be confirmed."""
    ok, ev = confirm_candidate(_cand_redirected_to_different_slug(), _legit(), None)
    assert ok is False, f"redirect-to-different-slug must not confirm IDOR; evidence={ev}"


def test_confirm_candidate_confirms_when_no_redirect():
    """Same divergence but no redirect → still a real IDOR candidate."""
    ok, ev = confirm_candidate(_cand_no_redirect(), _legit(), None)
    assert ok is True
    assert "diverges from legitimate baseline" in ev


def test_confirm_candidate_legacy_response_view_still_confirms():
    """A ResponseView without the new fields (old callers) must behave
    exactly as before — no silent suppression."""
    legit = ResponseView(status=200, body="X" * 1000)
    cand = ResponseView(status=200, body="Y" * 3000)  # diverges, no urls
    ok, ev = confirm_candidate(cand, legit, None)
    assert ok is True


# ─── probe_and_confirm_idor end-to-end ───────────────────────────────────────

def test_probe_skips_when_every_candidate_redirects_to_own_slug():
    """Simulate the vidaxl catalog: every swapped id is a valid public
    category with its own slug → every candidate redirects. No IDOR."""
    calls = {}

    def fetch(id_val):
        calls[id_val] = calls.get(id_val, 0) + 1
        if id_val == "1070":   # baseline
            return ResponseView(
                status=200, body="baseball " * 1000,
                request_url="https://x/g/1070/baseball",
                final_url="https://x/g/1070/baseball",
            )
        # Every swap lands on a different slug via redirect.
        return ResponseView(
            status=200, body=f"category {id_val} content " * 2000,
            request_url=f"https://x/g/{id_val}/baseball",
            final_url=f"https://x/g/{id_val}/real-slug-{id_val}",
        )

    finding = probe_and_confirm_idor(fetch, "1070")
    assert finding is None, "catalog redirect FP must not surface as IDOR"


def test_probe_confirms_when_swap_serves_different_content_no_redirect():
    """Real IDOR: swap keeps the same URL, serves someone else's data."""
    def fetch(id_val):
        if id_val == "500":  # baseline
            return ResponseView(
                status=200, body="user 500 profile",
                request_url="https://x/users/500",
                final_url="https://x/users/500",
            )
        if id_val == "99999999999999":  # invalid baseline
            return ResponseView(status=404, body="not found")
        # Swap: served at attacker's URL, different user's data → IDOR.
        return ResponseView(
            status=200, body=f"user {id_val} profile with PII " * 100,
            request_url=f"https://x/users/{id_val}",
            final_url=f"https://x/users/{id_val}",
        )

    finding = probe_and_confirm_idor(fetch, "500")
    assert finding is not None
    assert finding.technique == IDORTechnique.ID_SWAP
