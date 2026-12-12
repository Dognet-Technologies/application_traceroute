"""
Issue #100-A — a deep-fingerprinting "no" must survive timeline promotion.

Live bug on ticket.vulnapp.id (5.18.5): deep CMS fingerprinting logged
"No CMS detected or confidence too low" but the CORRELATION chain printed
"CMS(drupal, 0ms)". Root cause: `_promote_timeline_hops_to_layers`
unconditionally promoted a header-timeline hint of `type=cms,
component=drupal` because deep fingerprinting had not added a CMS layer —
making "rejected" indistinguishable from "did not look".

Fix: track types the deep fingerprinter EXPLICITLY tested-and-rejected in
`self._deep_rejected_types`; the promotion step skips those.

Plain-assert style.
"""

from core.traceroute.application_traceroute_v4 import ProgressiveStackAnalyzer


def _stub_traceroute():
    t = ProgressiveStackAnalyzer.__new__(ProgressiveStackAnalyzer)
    t.stack = {'layers': [], 'timeline': [], 'confidence': {}, 'correlations': []}
    t._deep_rejected_types = set()
    return t


def test_cms_timeline_hop_promoted_when_deep_did_not_run():
    """Baseline: deep never ran for CMS (not in _deep_rejected_types),
    a CMS hop in the timeline SHOULD be promoted into layers. This preserves
    the pre-fix behaviour for types deep did not look at."""
    t = _stub_traceroute()
    t.stack['timeline'] = [
        {'type': 'cms', 'component': 'drupal', 'raw': 'X-Generator: Drupal 9'}
    ]
    t._promote_timeline_hops_to_layers(t.stack['timeline'])

    types = [l['type'] for l in t.stack['layers']]
    assert 'CMS' in types, "CMS must be promoted when deep did not reject it"
    cms = next(l for l in t.stack['layers'] if l['type'] == 'CMS')
    assert cms['component'] == 'drupal'


def test_cms_timeline_hop_skipped_when_deep_rejected():
    """The fix: deep ran, saw no evidence, logged 'No CMS detected', added
    'CMS' to _deep_rejected_types. Promotion must skip the timeline hint."""
    t = _stub_traceroute()
    t._deep_rejected_types.add('CMS')
    t.stack['timeline'] = [
        {'type': 'cms', 'component': 'drupal', 'raw': 'X-Generator: Drupal 9'}
    ]
    t._promote_timeline_hops_to_layers(t.stack['timeline'])

    types = [l['type'] for l in t.stack['layers']]
    assert 'CMS' not in types, (
        "CMS was deep-rejected — must NOT be promoted from timeline. "
        "This is the regression the ticket.vulnapp.id live scan exposed.")


def test_other_rejected_types_also_skipped():
    """The fix is a generic invariant, not CMS-specific. API_GATEWAY and
    SERVICE_MESH deep methods also feed _deep_rejected_types; promotion must
    honour them symmetrically."""
    t = _stub_traceroute()
    t._deep_rejected_types.update({'API_GATEWAY', 'SERVICE_MESH'})
    t.stack['timeline'] = [
        {'type': 'api_gateway', 'component': 'kong', 'raw': 'X-Kong: v2'},
        {'type': 'service_mesh', 'component': 'istio', 'raw': 'x-b3-traceid: abc'},
        {'type': 'backend', 'component': 'nginx', 'raw': 'Server: nginx'},  # not rejected
    ]
    t._promote_timeline_hops_to_layers(t.stack['timeline'])

    types = [l['type'] for l in t.stack['layers']]
    assert 'API_GATEWAY' not in types
    assert 'SERVICE_MESH' not in types
    # BACKEND was never rejected → still promoted
    assert 'BACKEND' in types


def test_rejected_types_set_defaults_to_empty_when_unset():
    """Defensive path: if `_promote_timeline_hops_to_layers` is called before
    `progressive_fingerprinting` initialised the attribute (older entry point
    or a partial run), the code must fall back to an empty set and NOT crash."""
    t = _stub_traceroute()
    # Deliberately strip the attribute
    del t._deep_rejected_types
    t.stack['timeline'] = [
        {'type': 'cms', 'component': 'drupal', 'raw': 'X-Generator: Drupal 9'}
    ]
    # Should not raise, and should promote (no rejection known → fall back to legacy behaviour)
    t._promote_timeline_hops_to_layers(t.stack['timeline'])
    types = [l['type'] for l in t.stack['layers']]
    assert 'CMS' in types
