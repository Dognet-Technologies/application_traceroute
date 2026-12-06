"""Origin-IP discovery — bypass del CDN-WAF colpendo l'origine (F-origin).

Molti WAF sono CDN-fronted (Cloudflare, Sucuri, Imperva/Incapsula, Akamai): se
si trova l'IP del server d'origine e lo si raggiunge diretto con l'Host header
giusto, si aggira del tutto il WAF. Tecnica classica (Awesome-WAF: DNS history /
origin-IP).

Approccio senza dipendenze esterne né API key:
1. risolve sottodomini comuni (direct/origin/cpanel/mail/dev/...) via DNS;
2. scarta gli IP del fronting (apex/www) e i range CDN noti;
3. valida ogni candidato: GET diretto all'IP con Host header → è l'origine SOLO
   se serve contenuto SIMILE al baseline (anti-FP) e NON una pagina-blocco WAF.

Seam iniettabili (`resolver`, `http_get`) → test offline senza rete/DNS.
I candidati sono solo *ipotesi*: l'origine è confermata solo dalla validazione.
"""

from __future__ import annotations

import ipaddress
import logging
import os
import re
import socket
from difflib import SequenceMatcher
from urllib.parse import urlparse

try:
    from core.fusion.evasion import is_waf_block
except ImportError:  # pragma: no cover
    from fusion.evasion import is_waf_block

logger = logging.getLogger(__name__)

_VERIFY_TLS = os.environ.get("SECSUITE_VERIFY_TLS", "").strip().lower() in ("1", "true", "yes", "on")

# sottodomini che spesso puntano DIRETTO all'origine (fuori dal CDN)
_CANDIDATE_SUBS = (
    'direct', 'origin', 'origin-www', 'direct-connect', 'cpanel', 'whm',
    'webmail', 'webdisk', 'ftp', 'sftp', 'mail', 'mail1', 'smtp', 'imap',
    'dev', 'devel', 'development', 'staging', 'stage', 'test', 'testing',
    'admin', 'portal', 'vpn', 'remote', 'server', 'host', 'www2', 'web',
    'backend', 'api', 'old', 'legacy', 'secure', 'beta', 'm', 'blog', 'shop',
)

# range CDN noti (sottoinsieme aggiornabile) — IP in questi NON sono origine
_CLOUDFLARE_RANGES = (
    '173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22',
    '141.101.64.0/18', '108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20',
    '197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13',
    '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22',
)

# WAF CDN-fronted per cui ha senso cercare l'origine
_CDN_WAFS = frozenset({
    'cloudflare_waf', 'sucuri', 'imperva', 'imperva_incapsula',
    'akamai', 'kona_sitedefender', 'azure_waf',
})


def is_cdn_waf(waf_component) -> bool:
    if not waf_component:
        return False
    key = str(waf_component).strip().lower().replace(' ', '_').replace('-', '_')
    return key in _CDN_WAFS or any(w in key for w in ('cloudflare', 'sucuri',
                                                       'incapsula', 'imperva', 'akamai'))


def _apex(host: str) -> str:
    parts = (host or '').split('.')
    return '.'.join(parts[-2:]) if len(parts) >= 2 else host


def _default_resolver(host: str) -> list:
    try:
        return list({ai[4][0] for ai in socket.getaddrinfo(host, None)})
    except Exception:
        return []


def _is_public_ip(ip: str) -> bool:
    """Solo IP pubblici/globali: un candidato origine privato/loopback/
    link-local/riservato non è un'origine reale e non va probato (evita rumore e
    richieste verso infrastruttura interna se il DNS del target è 'sporco')."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (a.is_private or a.is_loopback or a.is_link_local
                or a.is_reserved or a.is_multicast or a.is_unspecified)


def _in_cdn_ranges(ip: str, ranges) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for r in ranges:
        try:
            if addr in ipaddress.ip_network(r):
                return True
        except ValueError:
            continue
    return False


def _default_http_get(ip: str, host: str):
    import requests
    for scheme in ('https', 'http'):
        try:
            r = requests.get(f"{scheme}://{ip}/", headers={'Host': host},
                             timeout=8, verify=_VERIFY_TLS, allow_redirects=False)
            return {'status': r.status_code, 'text': r.text or ''}
        except Exception:
            continue
    return None


def _title(text: str):
    m = re.search(r'<title[^>]*>(.*?)</title>', text or '', re.I | re.S)
    return m.group(1).strip() if m else ''


def _looks_like_app(resp: dict, baseline_text: str) -> bool:
    """Anti-FP: il candidato è l'origine solo se serve l'APP del target, non un
    200 qualunque. Confronto col baseline (titolo uguale, o alta similarità),
    e MAI una pagina-blocco WAF."""
    if not resp:
        return False
    status = resp.get('status') or 0
    text = resp.get('text') or ''
    if is_waf_block(status, text, None):       # è ancora un blocco → non è bypass
        return False
    if status >= 500 or status in (0, 404, 502, 503):
        return False
    if not baseline_text:
        return False
    bt = _title(baseline_text)
    if bt and bt == _title(text):              # titolo identico → forte segnale
        return True
    ratio = SequenceMatcher(None, baseline_text[:3000], text[:3000]).ratio()
    return ratio >= 0.60


def discover_origin(target_url: str, *, baseline_text: str = '', resolver=None,
                    http_get=None, max_candidates: int = 12, cdn_ranges=None) -> dict:
    """Ritorna {'host', 'candidates': [ip...], 'origin': {...}|None}. Non solleva."""
    resolver = resolver or _default_resolver
    http_get = http_get or _default_http_get
    ranges = cdn_ranges if cdn_ranges is not None else _CLOUDFLARE_RANGES
    host = (urlparse(target_url).hostname or '').strip()
    result = {'host': host, 'candidates': [], 'origin': None}
    if not host:
        return result
    apex = _apex(host)

    fronted = set(resolver(host)) | set(resolver('www.' + apex))
    candidates, seen = [], set()
    for sub in _CANDIDATE_SUBS:
        for ip in resolver(f"{sub}.{apex}"):
            if (ip and ip not in fronted and ip not in seen
                    and _is_public_ip(ip) and not _in_cdn_ranges(ip, ranges)):
                seen.add(ip)
                candidates.append((sub, ip))
                if len(candidates) >= max_candidates:
                    break
        if len(candidates) >= max_candidates:
            break
    result['candidates'] = [ip for _, ip in candidates]

    for sub, ip in candidates:
        try:
            resp = http_get(ip, host)
        except Exception as e:
            logger.debug(f"origin probe {ip} fallita: {e}")
            continue
        if _looks_like_app(resp, baseline_text):
            result['origin'] = {'ip': ip, 'via': f"{sub}.{apex}",
                                'status': resp.get('status')}
            logger.info(f"origin-bypass: {host} servito direttamente da {ip} "
                        f"(via {sub}.{apex}) — WAF aggirabile")
            break
    return result
