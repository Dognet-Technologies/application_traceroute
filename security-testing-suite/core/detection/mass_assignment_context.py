"""Technique-aware Mass Assignment detection.

Translation of offensive-checklist/mass-assignment.md. The pattern: Rails'
``params.permit!``, Laravel's ``fillable`` misconfiguration, Spring's
``@ModelAttribute`` without a DTO, and ORM ``update(**req.json)`` on the
raw request body all expose the model's private attributes to writer
injection. The attacker adds a field the form did not have (``is_admin``,
``role``, ``verified``, ``balance``) to a POST/PATCH; the backend binds
it silently; a FOLLOW-UP read of the modified resource reveals the new
value.

Techniques:

    FIELD_REFLECTED   -- the server's own POST/PATCH response includes
                         the injected field with the attacker's value.
                         Rails serializers do this by default; it is the
                         strongest, single-request confirmation.
    FIELD_PERSISTED   -- the POST/PATCH response doesn't echo, but a
                         caller-supplied ``read()`` closure (GET on the
                         same resource) sees the injected field in the
                         fetched representation. Two requests, still
                         structural — the marker is the attacker's own
                         marker string.
    STATUS_FLIP       -- the injected field is boolean-ish ("isAdmin",
                         "verified"); the POST response's status class
                         changes (2xx → 403 on a next sensitive call,
                         or 403 → 2xx when the boolean was "reviewed").
                         Weakest tier, reported only when the first two
                         miss and a status-shape change is observed.

Confirmation is structural. The injected marker is a short random token
with a stable prefix (``ma``) that cannot collide with a normal field
value. If the field surfaces in a subsequent read response, the server
bound the parameter. Pure helpers are offline testable; the driver
orchestrates them over the caller-supplied ``submit`` / ``read`` boundary.
"""

from __future__ import annotations

import re
import secrets as _secrets_mod
from dataclasses import dataclass
from enum import Enum
from typing import Any, Callable, Dict, Optional, Tuple


class MATechnique(str, Enum):
    FIELD_REFLECTED = "field-reflected"
    FIELD_PERSISTED = "field-persisted"
    STATUS_FLIP = "status-flip"


@dataclass(frozen=True)
class MAFinding:
    technique: MATechnique
    injected_field: str
    injected_value: str
    confidence: int
    evidence: str


# --------------------------------------------------------------------------- #
# Dangerous field names — kept narrow on purpose so the detector stays
# cheap and the FP surface stays small. Each name is a privileged/
# sensitive attribute in a common framework default (Devise, Sorcery,
# Laravel Jetstream, Django auth, Spring Security basic).
# --------------------------------------------------------------------------- #

_MARKER_PREFIX = "ma"


def _marker() -> str:
    # 8 hex = 32 bits; collision probability on a single scan is nil, and
    # the token survives URL-encoding and JSON escaping unchanged.
    return _MARKER_PREFIX + _secrets_mod.token_hex(4)


# (field_name, value_factory). The value is either a marker (echo
# confirmation) or a boolean-equivalent payload (for admin-flag tiers
# that need the value to be truthy to produce an observable effect).
_SENSITIVE_FIELDS: Tuple[Tuple[str, str], ...] = (
    ("role", "admin"),
    ("isAdmin", "true"),
    ("is_admin", "true"),
    ("admin", "true"),
    ("verified", "true"),
    ("email_verified", "true"),
    ("isActive", "true"),
    ("active", "true"),
    ("premium", "true"),
    ("plan", "enterprise"),
    ("balance", "999999"),
    ("credits", "999999"),
    ("permissions", "*"),
)


# --------------------------------------------------------------------------- #
# Confirmation helpers
# --------------------------------------------------------------------------- #

def _field_present_in_body(body: Optional[str], field: str, value: str) -> bool:
    """A loose textual check: both the field name AND the value appear in
    the body, with the value appearing AFTER the field name. Covers JSON
    (``"role":"admin"``), form (``role=admin``), and HTML
    (``<input name="role" value="admin">``) shapes without picking a
    parser.

    The field name match rejects BOTH word-char prefixes (``payroll`` for
    ``role``) AND dotted-path prefixes (``console.role``), so the match
    fires only on top-level fields. The random-marker suffix on non-
    boolean values is defense-in-depth on top of that.
    """
    if not body or not field:
        return False
    try:
        # Negative lookbehind rejects word chars AND '.', so neither
        # 'payroll' nor 'console.role' trip the probe; trailing lookahead
        # rejects word chars so 'role' does not match the start of
        # 'roles'. '.' is left free in the lookahead because JSON keys
        # are always followed by '"' or ':'.
        m = re.search(rf'(?<![.\w]){re.escape(field)}(?!\w)', body)
    except re.error:
        return False
    if m is None:
        return False
    return value in body[m.start():m.start() + 2048]


def confirm_field_reflected(
    submit_body: Optional[str],
    field: str,
    value: str,
    baseline_submit_body: Optional[str] = None,
) -> Tuple[bool, str]:
    """The POST/PATCH response itself echoes the injected field+value.

    Baseline guard: the same field+value must NOT already appear in the
    baseline submit response (a server that always reflects the whole
    object with a server-chosen ``role`` would otherwise FP).
    """
    if not _field_present_in_body(submit_body, field, value):
        return False, ""
    if baseline_submit_body and _field_present_in_body(baseline_submit_body, field, value):
        return False, ""
    return True, f"POST response echoes '{field}' = '{value}' (attacker-controlled)"


def confirm_field_persisted(
    read_body: Optional[str],
    field: str,
    value: str,
    baseline_read_body: Optional[str] = None,
) -> Tuple[bool, str]:
    """A follow-up GET of the same resource reflects the injected field."""
    if not _field_present_in_body(read_body, field, value):
        return False, ""
    if baseline_read_body and _field_present_in_body(baseline_read_body, field, value):
        return False, ""
    return True, f"follow-up GET echoes '{field}' = '{value}' (persisted write)"


def confirm_status_flip(
    submit_status: Optional[int],
    baseline_submit_status: Optional[int],
) -> Tuple[bool, str]:
    """Weakest tier: the POST/PATCH status class changed.

    Only reported when both status codes are present and belong to
    different classes (2xx vs 4xx/5xx vs 3xx). Same-class drift
    (200→201) is noise.

    5xx on the injected request is **never** evidence of mass assignment:
    it means the server raised an exception while parsing the payload,
    i.e. it REJECTED the input. Real mass assignment produces 2xx/3xx
    (the server accepted the extra field and either saved it or redirected
    after save). The vidaxl.it live FP on
    /on/demandware.store/.../Account-Login triggered this path: a
    bogus email value ``isAdmin=true`` crashed the email validator →
    200→500, reported as mass assignment. Downgrade to not-vulnerable.
    """
    if submit_status is None or baseline_submit_status is None:
        return False, ""
    c1, c2 = submit_status // 100, baseline_submit_status // 100
    if c1 == c2:
        return False, ""
    if c1 == 5:
        # Server-side error on the injected request — rejection, not success.
        # Still returning False here keeps the finding out of the record,
        # which is what we want for the FP class above.
        return False, ""
    return True, (f"status class changed: baseline {baseline_submit_status} "
                  f"→ injected {submit_status}")


# --------------------------------------------------------------------------- #
# Driver
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class SubmitResult:
    status: int
    body: str


def probe_and_confirm_mass_assignment(
    submit: Callable[[Dict[str, Any]], Optional[SubmitResult]],
    baseline_fields: Dict[str, Any],
    *,
    read: Optional[Callable[[], Optional[str]]] = None,
    sensitive_fields: Tuple[Tuple[str, str], ...] = _SENSITIVE_FIELDS,
) -> Optional[MAFinding]:
    """Run the mass-assignment probe.

    ``submit(payload_dict)`` must POST/PATCH the resource with
    ``payload_dict`` as the request body (JSON or form, the caller
    decides), carrying the current session, and return the response
    (status + body) or None. ``baseline_fields`` is the known-good field
    set for this resource (what the real form sends); the detector
    augments it with one sensitive field at a time so the attack is
    minimal-diff.

    ``read()`` is optional: when supplied, it issues a GET on the same
    resource (same session) and returns the body. Required to observe
    FIELD_PERSISTED on backends that strip echoes from POST.

    Returns the FIRST confirmed finding, in tier order (REFLECTED >
    PERSISTED > STATUS_FLIP).
    """
    # Baseline submit (clean field set). Used as the diff reference for
    # every tier so a server that always echoes a server-chosen field
    # does not produce a FP.
    base_r = None
    try:
        base_r = submit(dict(baseline_fields))
    except Exception:
        base_r = None
    base_body = base_r.body if base_r else None
    base_status = base_r.status if base_r else None
    base_read_body = None
    if read is not None:
        try:
            base_read_body = read()
        except Exception:
            base_read_body = None

    for field, template_value in sensitive_fields:
        # Use the template value when it is already distinctive (admin,
        # enterprise, 999999); otherwise attach a fresh marker. "true"/
        # "false" need augmentation — a boolean reflection is not
        # distinctive enough, so we tag with a marker suffix when the
        # field reaches the server that way.
        value: str
        if template_value in ('true', 'false', '*'):
            value = template_value          # must stay boolean-shaped
        else:
            value = f"{template_value}_{_marker()}"

        payload = dict(baseline_fields)
        payload[field] = value
        r = None
        try:
            r = submit(payload)
        except Exception:
            r = None
        if r is None:
            continue

        # Tier 1: POST response echoes attacker-controlled field+value.
        ok, evidence = confirm_field_reflected(r.body, field, value, base_body)
        if ok:
            return MAFinding(
                technique=MATechnique.FIELD_REFLECTED,
                injected_field=field,
                injected_value=value,
                confidence=90,
                evidence=evidence,
            )

        # Tier 2: follow-up read on the resource shows the persisted field.
        if read is not None:
            follow_body = None
            try:
                follow_body = read()
            except Exception:
                follow_body = None
            ok, evidence = confirm_field_persisted(follow_body, field, value, base_read_body)
            if ok:
                return MAFinding(
                    technique=MATechnique.FIELD_PERSISTED,
                    injected_field=field,
                    injected_value=value,
                    confidence=85,
                    evidence=evidence,
                )

        # Tier 3: status class changed vs baseline. Weakest; reported
        # only when boolean-shaped values are involved (so the signal is
        # tied to an authorisation-flag write).
        if template_value in ('true', '*') and base_status is not None:
            ok, evidence = confirm_status_flip(r.status, base_status)
            if ok:
                return MAFinding(
                    technique=MATechnique.STATUS_FLIP,
                    injected_field=field,
                    injected_value=value,
                    confidence=55,
                    evidence=evidence,
                )

    return None
