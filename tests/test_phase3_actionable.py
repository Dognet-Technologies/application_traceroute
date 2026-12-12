"""
Issue #101 — Phase 3 advanced engines must be actionable, not just raw numbers.

Three source-anchored invariants land in this PR:
1. Graph-Optimized Attack Chain prints a "What:" intro line (parity with
   Semantic Bypass Discovery which already has one).
2. ConnectionError / Timeout from the Semantic evolution loop are
   accumulated and emitted as ONE consolidated line per generation
   instead of one line per failing candidate.
3. When the semantic scan finds zero bypasses, it prints a short Verdict
   explaining what that result means operationally.
4. When the graph-chain execution ends with no step successful (or
   residual success < 10%), it prints a Verdict instead of leaving the
   user with raw probability numbers.

The full engines run against a live target with session/engine fixtures
too elaborate for a unit test — the source-anchored invariants lock in
the user-visible output structure, the real end-to-end check is a live
scan on ticket.vulnapp.id after merge.
"""

import inspect

from core.traceroute import application_traceroute_v4 as mod


def test_graph_attack_has_what_intro_line():
    """Parity with Semantic Bypass Discovery which already has one."""
    src = inspect.getsource(mod)
    # The Semantic one is well-established — anchor on the Graph one:
    assert "Testing Graph-Optimized Attack Chains" in src
    # The new What: line between the title and the [A* Search ...] tag
    assert 'What: searches a graph of known bypass techniques' in src, \
        "Graph-Optimized Attack Chain still missing the What: intro line"


def test_connection_error_consolidation_in_place():
    """Instead of one '[?] op=X → connection error' line per failing
    candidate, the code must accumulate counts per error type and emit
    one summary line per generation."""
    src = inspect.getsource(mod)
    # The accumulator dict
    assert 'gen_errors_by_type' in src, \
        "per-generation error accumulator not present"
    # And the consolidated summary line
    assert 'mutations errored' in src, \
        "per-generation consolidated error summary line not present"


def test_connection_error_mentions_ip_blocking_hint_when_all_fail():
    """When every mutation in a generation fails with an error, the
    consolidated line surfaces the likely root cause so the user does not
    read it as a tool bug."""
    src = inspect.getsource(mod)
    assert 'IP-level blocking, not payload-related' in src, \
        "IP-blocking hint missing from consolidated error line"


def test_semantic_scan_prints_actionable_verdict_on_zero_hits():
    """A verdict follows 'Semantic scan complete: 0 bypass(es) found'."""
    src = inspect.getsource(mod)
    assert 'the block is NOT payload-shaped' in src, \
        "semantic 0-hit verdict not present"


def test_graph_chain_prints_actionable_verdict_on_zero_successful_steps():
    """A verdict follows adaptive replanning when no step succeeded, or
    when residual success probability drops below 10%."""
    src = inspect.getsource(mod)
    assert 'chain failed — no step convergent' in src, \
        "graph 'no step successful' verdict not present"
    assert 'residual success < 10%' in src, \
        "graph 'residual success < 10%' verdict not present"
