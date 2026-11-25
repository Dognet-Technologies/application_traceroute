"""
Exact-match header -> signal registry for stack detection (Phase 1).

Replaces the substring matching in ``analyze_header_timeline`` that produced
false positives (e.g. a plain Cloudflare+nginx response reported mysql, workers
and nodejs). Rules:

- Headers are matched by **exact name** (case-insensitive), never substring.
- Provider headers map to a **fixed** (layer, vendor) with a specificity weight.
- Generic headers (Server, X-Powered-By, Via) are **value-derived** by dedicated
  parsers.
- Weight encodes signal strength: a unique provider header (``cf-ray``) outranks
  a generic/value-derived one.

See docs/STACK-DETECTION-PLAN.md. This module is pure and has no I/O.
"""

from dataclasses import dataclass
from typing import Callable, Dict, List, Mapping, Optional, Tuple

# ---- canonical layer types ------------------------------------------------
CDN = 'cdn'
WAF = 'waf'
CACHE = 'cache'
PROXY = 'proxy'
LOAD_BALANCER = 'load_balancer'
API_GATEWAY = 'api_gateway'
FRAMEWORK = 'framework'
BACKEND = 'backend'


@dataclass(frozen=True)
class Detection:
    layer: str
    vendor: str
    weight: int
    evidence: str


# ---- fixed-vendor headers: exact name -> (layer, vendor, weight) -----------
# Keys are lowercase exact header names.
_FIXED: Dict[str, Tuple[str, str, int]] = {
    # Cloudflare
    'cf-ray': (CDN, 'cloudflare', 90),
    'cf-connecting-ip': (CDN, 'cloudflare', 80),
    'cf-cache-status': (CACHE, 'cloudflare', 70),
    'cf-mitigated': (WAF, 'cloudflare', 85),
    # AWS CloudFront
    'x-amz-cf-id': (CDN, 'aws_cloudfront', 90),
    'x-amz-cf-pop': (CDN, 'aws_cloudfront', 85),
    'x-amzn-waf-action': (WAF, 'aws_waf', 85),
    # Fastly
    'fastly-debug-digest': (CDN, 'fastly', 85),
    'x-served-by': (CACHE, 'fastly', 55),
    'x-timer': (CACHE, 'fastly', 40),
    # Akamai
    'akamai-origin-hop': (CDN, 'akamai', 85),
    'akamai-cache-status': (CACHE, 'akamai', 70),
    # Azure
    'x-azure-ref': (CDN, 'azure_cdn', 85),
    'x-msedge-ref': (CDN, 'azure_cdn', 80),
    # Imperva / Incapsula
    'x-iinfo': (WAF, 'imperva', 85),
    'incap-ses': (WAF, 'imperva', 80),
    # Sucuri
    'x-sucuri-id': (WAF, 'sucuri', 85),
    'x-sucuri-cache': (CACHE, 'sucuri', 60),
    # F5 BIG-IP
    'x-f5-bigip': (LOAD_BALANCER, 'f5_bigip', 80),
    # Varnish
    'x-varnish': (CACHE, 'varnish', 80),
    # Envoy / service mesh
    'x-envoy-upstream-service-time': (PROXY, 'envoy', 75),
    # Generic cache
    'x-cache': (CACHE, 'generic_cache', 30),
    'x-cache-hits': (CACHE, 'generic_cache', 30),
}

# ---- value-derived header parsers -----------------------------------------
# Each parser receives the header value and returns (layer, vendor, weight) or None.

def _parse_server(value: str) -> Optional[Tuple[str, str, int]]:
    v = (value or '').lower()
    table = [
        ('nginx', (BACKEND, 'nginx', 70)),
        ('apache', (BACKEND, 'apache', 70)),
        ('microsoft-iis', (BACKEND, 'iis', 70)),
        ('iis', (BACKEND, 'iis', 60)),
        ('litespeed', (BACKEND, 'litespeed', 70)),
        ('openresty', (BACKEND, 'openresty', 70)),
        ('caddy', (BACKEND, 'caddy', 70)),
        ('gunicorn', (BACKEND, 'gunicorn', 65)),
        ('kestrel', (BACKEND, 'kestrel', 65)),
        ('cloudflare', (CDN, 'cloudflare', 50)),   # NOT 'cloudflare_workers'
        ('awselb', (LOAD_BALANCER, 'aws_elb', 70)),
    ]
    for needle, result in table:
        if needle in v:
            return result
    return None


def _parse_powered_by(value: str) -> Optional[Tuple[str, str, int]]:
    v = (value or '').lower()
    table = [
        ('php', (FRAMEWORK, 'php', 60)),
        ('asp.net', (FRAMEWORK, 'aspnet', 60)),
        ('express', (FRAMEWORK, 'express', 60)),
        ('next.js', (FRAMEWORK, 'nextjs', 60)),
        ('servlet', (FRAMEWORK, 'java_servlet', 55)),
    ]
    for needle, result in table:
        if needle in v:
            return result
    return None


_VIA_VENDORS = [
    ('varnish', (CACHE, 'varnish', 60)),
    ('cloudfront', (CDN, 'aws_cloudfront', 70)),
    ('google', (PROXY, 'google_frontend', 50)),
    ('akamai', (CDN, 'akamai', 70)),
    ('squid', (PROXY, 'squid', 60)),
    ('haproxy', (LOAD_BALANCER, 'haproxy', 65)),
    ('envoy', (PROXY, 'envoy', 60)),
]


def _parse_via(value: str) -> List[Tuple[str, str, int]]:
    v = (value or '').lower()
    out = []
    for needle, result in _VIA_VENDORS:
        if needle in v:
            out.append(result)
    return out


_VALUE_DERIVED: Dict[str, Callable] = {
    'server': _parse_server,
    'x-powered-by': _parse_powered_by,
}


def detect_from_headers(headers: Mapping[str, str]) -> List[Detection]:
    """Return scored detections from response headers via exact matching.

    Deduplicated by (layer, vendor), keeping the highest-weight evidence.
    """
    # normalise header names to lowercase once
    lower = {str(k).lower(): str(v) for k, v in dict(headers).items()}
    best: Dict[Tuple[str, str], Detection] = {}

    def _add(layer: str, vendor: str, weight: int, evidence: str):
        key = (layer, vendor)
        cur = best.get(key)
        if cur is None or weight > cur.weight:
            best[key] = Detection(layer, vendor, weight, evidence)

    # 1. Fixed-vendor headers (exact name match)
    for hname, (layer, vendor, weight) in _FIXED.items():
        if hname in lower:
            _add(layer, vendor, weight, f"header:{hname}")

    # 2. Value-derived single-result headers
    for hname, parser in _VALUE_DERIVED.items():
        if hname in lower:
            res = parser(lower[hname])
            if res:
                layer, vendor, weight = res
                _add(layer, vendor, weight, f"{hname}:{lower[hname]}")

    # 3. Via header (multi-result)
    if 'via' in lower:
        for layer, vendor, weight in _parse_via(lower['via']):
            _add(layer, vendor, weight, f"via:{lower['via']}")

    return sorted(best.values(), key=lambda d: (-d.weight, d.layer, d.vendor))
