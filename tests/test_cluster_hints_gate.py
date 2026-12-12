"""
Issue #100-C — gate MESH / API_GW deep passes on cluster/tracing hints.

Live observation on ticket.vulnapp.id (5.18.5 and 5.18.7):
    [HIDDEN] Searching for hidden layers (API Gateway, Service Mesh, etc.)...
    [API_GW] Deep fingerprinting (API Gateway)...
    [API_GW] No API Gateway detected or confidence too low
    [MESH]   Deep fingerprinting (Service Mesh)...
    [MESH]   No Service Mesh detected or confidence too low

The deep passes require internal cluster signals (x-b3-*, traceparent,
Server: envoy|istio|…) that are almost never exposed on public web apps.
They always ran, always returned "no" — misleading output and wasted
round-trips.

The gate: `_has_cluster_hints(response)` returns True iff the baseline
carries at least one distributed-tracing header OR a mesh/gateway tech
marker in Server / X-Powered-By / Via. When False, the deep passes are
skipped with a clear log line and the type is added to
`_deep_rejected_types` (consistent with #100-A).

Plain-assert style.
"""

from core.traceroute.application_traceroute_v4 import ProgressiveStackAnalyzer


class _FakeResp:
    def __init__(self, headers=None):
        self.headers = headers or {}


def _mk_analyzer():
    a = ProgressiveStackAnalyzer.__new__(ProgressiveStackAnalyzer)
    return a


# ---------- _has_cluster_hints: negative cases (gate closed) ---------- #

def test_plain_nginx_response_has_no_cluster_hints():
    """ticket.vulnapp.id baseline: Server: nginx, no tracing. Gate must close."""
    a = _mk_analyzer()
    resp = _FakeResp({
        'Server': 'nginx',
        'Content-Type': 'text/html',
        'Content-Length': '1234',
    })
    assert a._has_cluster_hints(resp) is False


def test_apache_php_response_has_no_cluster_hints():
    """Classic LAMP stack. No hint of mesh/gateway."""
    a = _mk_analyzer()
    resp = _FakeResp({
        'Server': 'Apache/2.4',
        'X-Powered-By': 'PHP/8.1',
    })
    assert a._has_cluster_hints(resp) is False


def test_empty_headers_no_cluster_hints():
    a = _mk_analyzer()
    assert a._has_cluster_hints(_FakeResp()) is False


# ---------- _has_cluster_hints: positive cases (gate open) ------------ #

def test_zipkin_b3_tracing_header_hints_cluster():
    a = _mk_analyzer()
    resp = _FakeResp({
        'Server': 'nginx',
        'X-B3-TraceId': 'abc123def456',
    })
    assert a._has_cluster_hints(resp) is True


def test_w3c_traceparent_header_hints_cluster():
    a = _mk_analyzer()
    resp = _FakeResp({
        'traceparent': '00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01',
    })
    assert a._has_cluster_hints(resp) is True


def test_envoy_upstream_header_hints_cluster():
    a = _mk_analyzer()
    resp = _FakeResp({
        'X-Envoy-Upstream-Service-Time': '42',
    })
    assert a._has_cluster_hints(resp) is True


def test_istio_server_header_hints_cluster():
    a = _mk_analyzer()
    resp = _FakeResp({
        'Server': 'istio-envoy',
    })
    assert a._has_cluster_hints(resp) is True


def test_kong_gateway_powered_by_header_hints_cluster():
    a = _mk_analyzer()
    resp = _FakeResp({
        'Server': 'nginx',
        'X-Powered-By': 'Kong/3.0',
    })
    assert a._has_cluster_hints(resp) is True


def test_envoy_in_via_header_hints_cluster():
    a = _mk_analyzer()
    resp = _FakeResp({
        'Via': '1.1 envoy',
    })
    assert a._has_cluster_hints(resp) is True


# ---------- Header case-insensitivity -------------------------------- #

def test_header_match_is_case_insensitive():
    a = _mk_analyzer()
    # Capital variants and lowercase both match
    for h in ('X-B3-TRACEID', 'x-b3-traceid', 'X-b3-TraceId'):
        assert a._has_cluster_hints(_FakeResp({h: 'x'})) is True
