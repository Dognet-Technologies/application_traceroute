"""Technique-aware GraphQL misconfiguration detection.

Translation of offensive-checklist/graphql.md. The boundary is a
``send(body: str) -> Optional[ResponseView]`` closure that POSTs the body as
``application/json`` to a *known* GraphQL endpoint (the caller does the
endpoint discovery -- common paths /graphql, /graphiql, /graphql.php,
/api/graphql, /query are the hunting ground).

Techniques (all NON-DESTRUCTIVE — no DoS / depth-flood / batching abuse at
volume):

    ENDPOINT_EXPOSED      -- `{__typename}` returns ``"data":{"__typename":
                             "Query"}`` (or Mutation/Subscription). Confirms
                             the endpoint is live GraphQL; a prerequisite
                             for every other technique.
    INTROSPECTION_OPEN    -- the schema introspection query returns a real
                             schema (``"__schema":{"types":[`` in body).
                             Intended to be OFF in production.
    FIELD_SUGGESTIONS     -- a bogus field query triggers a "Did you mean"
                             error (``"Did you mean"`` / ``"did you mean"``),
                             which leaks schema fragment by fragment.
    BATCHING_ALLOWED      -- a 2-element JSON array of queries returns a
                             2-element JSON array of results. Breaks per-
                             request rate-limiting.
    ALIAS_UNLIMITED       -- a single query with 100 aliased fields returns
                             100 keys in the response. Breaks per-field
                             rate-limiting / abuses complexity analysis.

Confirmation is purely structural on the server's own JSON output; every
check examines the server's body, not reflections of our payload (an echoed
query string cannot create an ``__schema.types`` structure). Pure helpers
are offline-testable.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from enum import Enum
from typing import Callable, List, Optional, Tuple


class GraphQLTechnique(str, Enum):
    ENDPOINT_EXPOSED = "endpoint-exposed"
    INTROSPECTION_OPEN = "introspection-open"
    FIELD_SUGGESTIONS = "field-suggestions"
    BATCHING_ALLOWED = "batching-allowed"
    ALIAS_UNLIMITED = "alias-unlimited"


@dataclass(frozen=True)
class ResponseView:
    """Normalised view of the server's reply (status + body text)."""
    status: int
    body: str


@dataclass(frozen=True)
class GraphQLFinding:
    technique: GraphQLTechnique
    payload: str
    confidence: int
    evidence: str


# --------------------------------------------------------------------------- #
# Payload builders
# --------------------------------------------------------------------------- #

_TYPENAME_QUERY = '{"query":"{__typename}"}'

_INTROSPECTION_QUERY = (
    '{"query":"query IntrospectionQuery{__schema{types{name kind}}}"}'
)

_BOGUS_FIELD_QUERY = (
    '{"query":"{thisFieldDoesNotExistXYZ123}"}'
)

_BATCH_QUERY = (
    '[{"query":"{__typename}"},'
    '{"query":"{__typename}"}]'
)


def _alias_bomb(n: int = 100) -> str:
    """One query with ``n`` aliased ``__typename`` fields. Benign per se
    (no deep nesting), but confirms alias count is unbounded."""
    aliases = " ".join(f"a{i}:__typename" for i in range(n))
    return json.dumps({"query": "{" + aliases + "}"})


def all_payloads() -> List[Tuple[GraphQLTechnique, str]]:
    return [
        (GraphQLTechnique.ENDPOINT_EXPOSED, _TYPENAME_QUERY),
        (GraphQLTechnique.INTROSPECTION_OPEN, _INTROSPECTION_QUERY),
        (GraphQLTechnique.FIELD_SUGGESTIONS, _BOGUS_FIELD_QUERY),
        (GraphQLTechnique.BATCHING_ALLOWED, _BATCH_QUERY),
        (GraphQLTechnique.ALIAS_UNLIMITED, _alias_bomb(100)),
    ]


# --------------------------------------------------------------------------- #
# Confirmation helpers
# --------------------------------------------------------------------------- #

_TYPENAME_RE = re.compile(r'"__typename"\s*:\s*"(Query|Mutation|Subscription|RootQuery)"')
_SCHEMA_RE = re.compile(r'"__schema"\s*:\s*\{\s*"types"\s*:\s*\[')
# "did you mean" is the GraphQL-reference-style suggestion phrase. Both
# graphql-js, Apollo and Strawberry use it verbatim; accept any casing and
# any quote/escape style around the suggested field name.
_SUGGEST_RE = re.compile(r'did\s+you\s+mean\b', re.I)


def confirm_endpoint(body: str) -> Tuple[bool, str]:
    m = _TYPENAME_RE.search(body or "")
    if m:
        return True, f"__typename returned ({m.group(1)}): GraphQL endpoint confirmed"
    return False, ""


def confirm_introspection(body: str) -> Tuple[bool, str]:
    if not body:
        return False, ""
    if _SCHEMA_RE.search(body):
        # Reject obvious error-wrapper (``"errors":[{"message":"introspection
        # disabled"}]`` could in theory contain ``__schema`` in an error
        # message; the structural form "types":[ is the real signal).
        return True, "introspection query returned a real __schema types array"
    return False, ""


def confirm_field_suggestions(body: str) -> Tuple[bool, str]:
    if not body:
        return False, ""
    m = _SUGGEST_RE.search(body)
    if m:
        return True, f"schema leak via field suggestions ({m.group(0)[:60]})"
    return False, ""


def confirm_batching(body: str) -> Tuple[bool, str]:
    """Body is a JSON array of exactly the number of queries we sent."""
    if not body:
        return False, ""
    try:
        parsed = json.loads(body)
    except Exception:
        return False, ""
    if isinstance(parsed, list) and len(parsed) == 2:
        if all(isinstance(e, dict) and ('data' in e or 'errors' in e) for e in parsed):
            return True, "batched query array returned 2 results (rate-limit bypass surface)"
    return False, ""


def confirm_alias_unlimited(body: str, expected_aliases: int = 100) -> Tuple[bool, str]:
    """Count how many aXX keys appear in the data object."""
    if not body:
        return False, ""
    try:
        parsed = json.loads(body)
    except Exception:
        return False, ""
    data = parsed.get("data") if isinstance(parsed, dict) else None
    if not isinstance(data, dict):
        return False, ""
    hits = sum(1 for k in data if re.fullmatch(r"a\d+", k))
    if hits >= max(10, expected_aliases // 2):
        return True, (f"alias overload accepted: {hits} aliases evaluated "
                      f"(no complexity/alias cap)")
    return False, ""


# --------------------------------------------------------------------------- #
# Driver
# --------------------------------------------------------------------------- #

def probe_and_confirm_graphql(
    send: Callable[[str], Optional[ResponseView]],
) -> List[GraphQLFinding]:
    """Run every non-destructive technique and return ALL confirmed findings.

    Unlike the per-parameter detectors (which stop at the first confirm),
    GraphQL findings are cumulative — an endpoint can leak schema via
    introspection AND allow batching AND have no alias limit all at once,
    each with different impact and remediation. The caller decides what to
    do with the list.
    """
    out: List[GraphQLFinding] = []
    for technique, payload in all_payloads():
        resp = send(payload)
        if resp is None:
            continue
        body = resp.body or ""
        confirmers = {
            GraphQLTechnique.ENDPOINT_EXPOSED: confirm_endpoint,
            GraphQLTechnique.INTROSPECTION_OPEN: confirm_introspection,
            GraphQLTechnique.FIELD_SUGGESTIONS: confirm_field_suggestions,
            GraphQLTechnique.BATCHING_ALLOWED: confirm_batching,
            GraphQLTechnique.ALIAS_UNLIMITED: confirm_alias_unlimited,
        }
        ok, evidence = confirmers[technique](body)
        if not ok:
            continue
        confidence = {
            GraphQLTechnique.ENDPOINT_EXPOSED: 70,
            GraphQLTechnique.INTROSPECTION_OPEN: 95,
            GraphQLTechnique.FIELD_SUGGESTIONS: 80,
            GraphQLTechnique.BATCHING_ALLOWED: 75,
            GraphQLTechnique.ALIAS_UNLIMITED: 75,
        }[technique]
        out.append(GraphQLFinding(technique, payload, confidence, evidence))
    return out
