"""Tests for Mass Assignment detection (core.detection.mass_assignment_context).

Fixtures are in-memory backend shapes:

  * ``_RailsIshBackend``   — echoes every submitted field in the POST response
                             (strongest tier, FIELD_REFLECTED)
  * ``_PersistOnlyBackend`` — echoes nothing on POST, exposes everything on GET
                             (FIELD_PERSISTED tier)
  * ``_AuthFlipBackend``   — refuses isAdmin=true with 403 (STATUS_FLIP tier)
  * ``_StrictBackend``     — silently drops unknown fields (no finding)

The FP guard pairs every positive test with a negative twin or a baseline
noise case.

Plain-assert; runs under pytest and standalone.
"""

from __future__ import annotations

import json
from typing import Any, Dict, Optional

from core.detection.mass_assignment_context import (
    MATechnique,
    SubmitResult,
    _field_present_in_body,
    confirm_field_persisted,
    confirm_field_reflected,
    confirm_status_flip,
    probe_and_confirm_mass_assignment,
)


BASELINE_FIELDS = {'email': 'alice@example.com', 'name': 'alice'}


# --------------------------------------------------------------------------- #
# Pure-helper tests
# --------------------------------------------------------------------------- #

def test_field_present_json_shape():
    assert _field_present_in_body('{"role":"admin"}', 'role', 'admin')


def test_field_present_form_shape():
    assert _field_present_in_body('role=admin&id=1', 'role', 'admin')


def test_field_present_html_input():
    body = '<input name="role" value="admin_m1">'
    assert _field_present_in_body(body, 'role', 'admin_m1')


def test_field_absent_when_value_missing():
    assert not _field_present_in_body('{"role":"user"}', 'role', 'admin')


def test_field_absent_when_body_empty():
    assert not _field_present_in_body('', 'role', 'admin')
    assert not _field_present_in_body(None, 'role', 'admin')


def test_field_absent_when_field_name_missing():
    assert not _field_present_in_body('{"status":"ok"}', 'role', 'admin')


def test_field_word_boundary_avoids_payroll_collision():
    """The field-name check must use word boundaries."""
    assert not _field_present_in_body('{"payroll":"admin"}', 'role', 'admin')


def test_field_word_boundary_avoids_dotted_name_collision():
    assert not _field_present_in_body('"console.role":"admin"', 'role', 'admin')


def test_field_value_must_follow_field_position():
    """Field name appears early, value appears >2048 chars later → miss."""
    body = '"role":"user",' + 'x' * 3000 + '"foo":"admin"'
    assert not _field_present_in_body(body, 'role', 'admin')


def test_confirm_reflected_baseline_guard():
    """Baseline already carrying field+value must suppress the finding."""
    ok, _ = confirm_field_reflected(
        submit_body='{"role":"admin"}',
        field='role', value='admin',
        baseline_submit_body='{"role":"admin"}',
    )
    assert not ok


def test_confirm_reflected_positive():
    ok, ev = confirm_field_reflected(
        '{"id":1,"role":"admin_m1"}', 'role', 'admin_m1',
        baseline_submit_body='{"id":1,"role":"user"}',
    )
    assert ok and 'admin_m1' in ev


def test_confirm_persisted_positive():
    ok, _ = confirm_field_persisted(
        read_body='{"id":1,"role":"admin_m1"}', field='role', value='admin_m1',
        baseline_read_body='{"id":1,"role":"user"}',
    )
    assert ok


def test_confirm_persisted_baseline_guard():
    ok, _ = confirm_field_persisted(
        read_body='{"role":"admin"}', field='role', value='admin',
        baseline_read_body='{"role":"admin"}',
    )
    assert not ok


def test_confirm_status_flip_class_change():
    # 2xx → 4xx is still a legitimate flip (authz-wall triggered by the
    # extra field). 2xx → 5xx moved out — see the vidaxl FP test below.
    assert confirm_status_flip(403, 200)[0]
    assert confirm_status_flip(302, 400)[0]   # 4xx → 3xx is also legitimate


def test_confirm_status_flip_same_class_is_silent():
    assert not confirm_status_flip(201, 200)[0]
    assert not confirm_status_flip(404, 403)[0]


def test_confirm_status_flip_requires_both_known():
    assert not confirm_status_flip(None, 200)[0]
    assert not confirm_status_flip(200, None)[0]


def test_confirm_status_flip_5xx_injected_is_never_evidence():
    """5xx on the injected request is a server crash, not mass assignment.

    Regression for the vidaxl.it live FP on the Demandware
    /Account-Login endpoint: payload 'isAdmin=true' as the value of
    'dwfrm_profile_customer_email' crashed the email validator and
    produced 500, which the old rule reported as evidence."""
    # The canonical FP case
    assert not confirm_status_flip(500, 200)[0]
    # Any 5xx is rejection, not success
    assert not confirm_status_flip(502, 200)[0]
    assert not confirm_status_flip(503, 302)[0]
    # Even flipping from 4xx to 5xx is not evidence — the server is
    # merely failing harder, it isn't accepting the extra field.
    assert not confirm_status_flip(500, 404)[0]


# --------------------------------------------------------------------------- #
# Fixtures: in-memory backends
# --------------------------------------------------------------------------- #

def _submit_rails_like(payload: Dict[str, Any]) -> SubmitResult:
    """Echo every submitted field in the POST response."""
    return SubmitResult(status=200, body=json.dumps(payload))


def _submit_strict(payload: Dict[str, Any]) -> SubmitResult:
    """Silently drop unknown fields: response only carries the whitelist."""
    allowed = {'email', 'name'}
    filtered = {k: v for k, v in payload.items() if k in allowed}
    return SubmitResult(status=200, body=json.dumps(filtered))


class _PersistOnlyBackend:
    """POST responds with a stub, GET exposes the persisted record."""

    def __init__(self):
        self.record: Dict[str, Any] = {}

    def submit(self, payload: Dict[str, Any]) -> SubmitResult:
        for k, v in payload.items():
            self.record[k] = v
        return SubmitResult(status=200, body='{"ok":true}')

    def read(self) -> Optional[str]:
        return json.dumps(self.record)


class _AuthFlipBackend:
    """Rejects isAdmin=true with 403; 200 otherwise. Does not echo."""

    def submit(self, payload: Dict[str, Any]) -> SubmitResult:
        if payload.get('isAdmin') == 'true':
            return SubmitResult(status=403, body='{"error":"forbidden"}')
        return SubmitResult(status=200, body='{"ok":true}')


# --------------------------------------------------------------------------- #
# Driver tests — one per tier + FP guard
# --------------------------------------------------------------------------- #

def test_driver_confirms_field_reflected_tier_on_rails_like():
    f = probe_and_confirm_mass_assignment(_submit_rails_like, BASELINE_FIELDS)
    assert f is not None
    assert f.technique == MATechnique.FIELD_REFLECTED
    assert f.injected_field == 'role'
    assert f.injected_value.startswith('admin_ma')
    assert f.confidence == 90


def test_driver_confirms_field_persisted_tier():
    backend = _PersistOnlyBackend()
    f = probe_and_confirm_mass_assignment(
        backend.submit, BASELINE_FIELDS, read=backend.read,
    )
    assert f is not None
    assert f.technique == MATechnique.FIELD_PERSISTED
    assert f.injected_field == 'role'
    assert f.confidence == 85


def test_driver_confirms_status_flip_tier_on_auth_flag():
    backend = _AuthFlipBackend()
    f = probe_and_confirm_mass_assignment(backend.submit, BASELINE_FIELDS)
    assert f is not None
    assert f.technique == MATechnique.STATUS_FLIP
    # isAdmin is the first boolean-shaped field in the default wordlist.
    assert f.injected_field in {'isAdmin', 'is_admin', 'admin'}
    assert f.confidence == 55


def test_driver_no_fp_against_strict_backend():
    assert probe_and_confirm_mass_assignment(_submit_strict, BASELINE_FIELDS) is None


def test_driver_no_fp_when_submit_returns_none():
    def _submit(_payload):
        return None
    assert probe_and_confirm_mass_assignment(_submit, BASELINE_FIELDS) is None


def test_driver_no_fp_when_submit_raises():
    def _submit(_payload):
        raise RuntimeError('boom')
    assert probe_and_confirm_mass_assignment(_submit, BASELINE_FIELDS) is None


def test_driver_no_fp_when_backend_echoes_role_user_everywhere():
    """A backend that includes role=user in every response (baseline too)
    must not produce a finding for the role=admin_<marker> attempt — the
    marker makes the value distinct, so baseline guard is not decisive
    here, but the reflection check still looks for the EXACT marker."""
    def _submit(payload):
        resp = dict(BASELINE_FIELDS)
        resp['role'] = 'user'  # server-chosen default
        return SubmitResult(status=200, body=json.dumps(resp))
    assert probe_and_confirm_mass_assignment(_submit, BASELINE_FIELDS) is None


def test_driver_no_fp_when_baseline_already_echoes_injected_pair():
    """Rails-ish server that preloads role=admin in the baseline response
    too → baseline guard must suppress the FIELD_REFLECTED tier."""
    def _submit(payload):
        resp = dict(BASELINE_FIELDS)
        resp['role'] = 'admin'  # server echoes this canonical value
        return SubmitResult(status=200, body=json.dumps(resp))
    # Note: marker suffix makes the probe value "admin_ma<hex>", which
    # does NOT appear in the baseline response. So this fixture actually
    # should NOT trip FIELD_REFLECTED (the marker is unique).
    assert probe_and_confirm_mass_assignment(_submit, BASELINE_FIELDS) is None


def test_driver_prefers_reflected_over_persisted_tier():
    """When both tiers would fire, the earliest-tried sensitive field
    (REFLECTED) short-circuits before PERSISTED is evaluated."""
    backend = _PersistOnlyBackend()

    def _submit_both(payload):
        for k, v in payload.items():
            backend.record[k] = v
        return SubmitResult(status=200, body=json.dumps(payload))  # echoes

    f = probe_and_confirm_mass_assignment(_submit_both, BASELINE_FIELDS,
                                           read=backend.read)
    assert f is not None
    assert f.technique == MATechnique.FIELD_REFLECTED


def test_driver_status_flip_requires_boolean_shaped_value():
    """Only boolean-shaped sensitive fields may trigger STATUS_FLIP; a
    status change on a non-boolean field is noise and must be ignored."""
    def _submit(payload):
        # Flip on 'role' which is NOT boolean-shaped: must be ignored.
        if 'role' in payload and payload['role'].startswith('admin_'):
            return SubmitResult(status=403, body='denied')
        return SubmitResult(status=200, body='ok')
    f = probe_and_confirm_mass_assignment(_submit, BASELINE_FIELDS)
    # 'role'=admin_<marker> is non-boolean-shaped → STATUS_FLIP suppressed.
    # The next iterations (isAdmin=true, is_admin=true, ...) return 200,
    # so no STATUS_FLIP fires either. Net: None.
    assert f is None


def test_driver_wordlist_override_narrows_scope():
    tried: list = []

    def _submit(payload):
        for k in payload:
            if k not in BASELINE_FIELDS:
                tried.append(k)
        return SubmitResult(status=200, body=json.dumps(payload))

    probe_and_confirm_mass_assignment(
        _submit, BASELINE_FIELDS,
        sensitive_fields=(('onlyRole', 'admin'),),
    )
    assert tried.count('onlyRole') == 1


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
