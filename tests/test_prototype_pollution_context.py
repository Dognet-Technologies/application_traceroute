"""Tests for Server-Side Prototype Pollution detection
(core.detection.prototype_pollution_context).

Fixtures are tiny in-memory servers whose behaviour mirrors the real
Node.js patterns: a lodash-merge-ish JSON sink, a qs-style deep-parser,
a constructor-chain bypass sink, a Fastify-dotted sink, and a strict
server that ignores __proto__ entirely. Every vulnerable fixture is
paired with an isolated-not-vulnerable twin so the detector's FP guard
is exercised explicitly.

Plain-assert; runs under pytest and standalone via
``python -m tests.test_prototype_pollution_context``.
"""

from __future__ import annotations

from typing import Dict, Optional

from core.detection.prototype_pollution_context import (
    PPTechnique,
    confirm_pollution_surfaced,
    json_payload,
    probe_and_confirm_pp,
    query_bracket,
    query_constructor,
    query_dot,
)


# --------------------------------------------------------------------------- #
# Pure-helper tests
# --------------------------------------------------------------------------- #

def test_json_payload_shape():
    assert json_payload('polluted', 'M1') == '{"__proto__":{"polluted":"M1"}}'


def test_query_bracket_shape():
    assert query_bracket('role', 'M2') == '__proto__[role]=M2'


def test_query_constructor_shape():
    assert query_constructor('isAdmin', 'M3') == 'constructor[prototype][isAdmin]=M3'


def test_query_dot_shape():
    assert query_dot('status', 'M4') == '__proto__.status=M4'


def test_confirm_surfaced_detects_marker():
    ok, ev = confirm_pollution_surfaced('<html>hi M-XYZ bye</html>', 'M-XYZ')
    assert ok
    assert 'M-XYZ' in ev


def test_confirm_surfaced_missing_marker_is_negative():
    ok, _ = confirm_pollution_surfaced('<html>clean</html>', 'M-XYZ')
    assert not ok


def test_confirm_surfaced_empty_body_is_negative():
    assert confirm_pollution_surfaced('', 'M')[0] is False
    assert confirm_pollution_surfaced(None, 'M')[0] is False


def test_confirm_surfaced_baseline_guard_suppresses():
    """Marker already present in the pre-attack baseline → treat as FP."""
    ok, _ = confirm_pollution_surfaced(
        probe_body='M present',
        marker='M',
        baseline_body='M also here',
    )
    assert not ok


# --------------------------------------------------------------------------- #
# Fixtures: minimal server shapes
# --------------------------------------------------------------------------- #

class _PolluteableServer:
    """In-memory server whose only state is a polluted dict representing
    Object.prototype. ``accepts`` says which techniques the parser
    understands; the vulnerable path always writes into the pollution
    state, the clean path ignores the payload.

    ``reads_keys`` names the subset of keys the response template reads
    back; keys outside this set may be polluted but never surface, so
    the detector should keep moving and (correctly) not claim pollution.
    """

    def __init__(self, accepts, reads_keys=('polluted', 'xPolluted', 'isAdmin', 'status')):
        self.accepts = set(accepts)
        self.reads_keys = set(reads_keys)
        self.prototype: Dict[str, str] = {}

    def pollute(self, technique: PPTechnique, key: str, marker: str, _fragment: str) -> str:
        if technique in self.accepts:
            self.prototype[key] = marker
        return 'ack'

    def probe(self) -> str:
        parts = ['<html>']
        for k in self.reads_keys:
            v = self.prototype.get(k, '')
            parts.append(f'<meta name="{k}" content="{v}">')
        parts.append('</html>')
        return ''.join(parts)


def _server_strict() -> _PolluteableServer:
    return _PolluteableServer(accepts=())


# --------------------------------------------------------------------------- #
# Driver tests — vulnerable path per technique
# --------------------------------------------------------------------------- #

def test_driver_confirms_proto_json_pollution():
    srv = _PolluteableServer(accepts=(PPTechnique.PROTO_JSON,))
    f = probe_and_confirm_pp(srv.pollute, srv.probe)
    assert f is not None
    assert f.technique == PPTechnique.PROTO_JSON
    assert f.marker.startswith('pp')
    assert f.polluted_key in {'polluted', 'xPolluted', 'isAdmin', 'status'}
    assert f.confidence == 90


def test_driver_confirms_proto_query_pollution_when_json_rejected():
    srv = _PolluteableServer(accepts=(PPTechnique.PROTO_QUERY,))
    f = probe_and_confirm_pp(srv.pollute, srv.probe)
    assert f is not None
    assert f.technique == PPTechnique.PROTO_QUERY


def test_driver_confirms_constructor_chain_when_proto_filter_blocks():
    srv = _PolluteableServer(accepts=(PPTechnique.CONSTRUCTOR_CHAIN,))
    f = probe_and_confirm_pp(srv.pollute, srv.probe)
    assert f is not None
    assert f.technique == PPTechnique.CONSTRUCTOR_CHAIN


def test_driver_confirms_proto_dot_fastify_shape():
    srv = _PolluteableServer(accepts=(PPTechnique.PROTO_DOT,))
    f = probe_and_confirm_pp(srv.pollute, srv.probe)
    assert f is not None
    assert f.technique == PPTechnique.PROTO_DOT


# --------------------------------------------------------------------------- #
# Driver tests — negative / FP guard
# --------------------------------------------------------------------------- #

def test_driver_no_fp_against_strict_server():
    srv = _server_strict()
    assert probe_and_confirm_pp(srv.pollute, srv.probe) is None


def test_driver_no_fp_when_pollute_raises():
    def _pollute(*_a, **_k):
        raise RuntimeError("boom")
    assert probe_and_confirm_pp(_pollute, lambda: '<html/>') is None


def test_driver_no_fp_when_probe_raises():
    def _probe():
        raise RuntimeError("boom")
    assert probe_and_confirm_pp(lambda *a: 'ok', _probe) is None


def test_driver_no_fp_when_probe_returns_none():
    assert probe_and_confirm_pp(lambda *a: 'ok', lambda: None) is None


def test_driver_no_fp_when_vulnerable_but_key_not_read():
    """Server accepts PROTO_JSON pollution but the response template only
    reads a key the detector never probes → no marker ever surfaces."""
    srv = _PolluteableServer(
        accepts=(PPTechnique.PROTO_JSON,),
        reads_keys=('_unlisted_key_',),
    )
    assert probe_and_confirm_pp(srv.pollute, srv.probe) is None


def test_driver_first_technique_wins_when_both_accepted():
    """Both techniques accepted → PROTO_JSON is tried first, so the first
    confirmed finding is PROTO_JSON (not PROTO_QUERY)."""
    srv = _PolluteableServer(accepts=(PPTechnique.PROTO_JSON, PPTechnique.PROTO_QUERY))
    f = probe_and_confirm_pp(srv.pollute, srv.probe)
    assert f is not None
    assert f.technique == PPTechnique.PROTO_JSON


def test_driver_uses_pollution_keys_override():
    captured = []
    srv = _PolluteableServer(accepts=(PPTechnique.PROTO_JSON,))
    def _pollute(tech, key, marker, fragment):
        captured.append(key)
        return srv.pollute(tech, key, marker, fragment)
    probe_and_confirm_pp(_pollute, srv.probe, pollution_keys=('customKey',))
    # First attempt (PROTO_JSON) uses the single override key once; the
    # driver then moves on through remaining techniques, again with that
    # single key. We don't fix iteration order beyond "customKey appears".
    assert 'customKey' in captured
    assert all(k == 'customKey' for k in captured)


def test_driver_passes_baseline_body_to_confirm():
    """If the baseline body happens to contain the marker, the detector
    must suppress — not emit a FP."""
    # Inject a marker factory that returns a fixed marker so we can preload it.
    srv = _PolluteableServer(accepts=(PPTechnique.PROTO_JSON,))
    fixed = 'ppfixedmarker'
    f = probe_and_confirm_pp(
        srv.pollute, srv.probe,
        baseline_body=f'<html>{fixed} was already here</html>',
        marker_factory=lambda: fixed,
    )
    # Server pollutes with that marker, probe would contain it, but the
    # baseline guard suppresses because the marker already existed.
    assert f is None


# --------------------------------------------------------------------------- #
# Standalone runner
# --------------------------------------------------------------------------- #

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
        except Exception as e:  # pragma: no cover
            failures += 1
            print(f"ERROR {t.__name__}: {type(e).__name__}: {e}")
    print(f"\n{len(tests) - failures}/{len(tests)} passed")
    sys.exit(1 if failures else 0)
