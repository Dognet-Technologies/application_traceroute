"""Analisi passiva dei security header (F4, parte 'header').

Funzione pura su una mappa di header di risposta → lista di finding. Nessuna
rete qui (la fetch la fa l'orchestratore). Misconfig generici e CVE-da-versione
sono rimandati (issue #55): qui SOLO header di sicurezza.

Severità: 'medium' | 'low' | 'info' (nessun CRITICAL/HIGH — sono hardening
passivo, non vuln confermate; coerente con la disciplina execution-confirmed).
"""

from __future__ import annotations

import re
from typing import Mapping

# (header mancante, severità, problema, raccomandazione)
_MISSING = [
    ('content-security-policy', 'medium', 'Content-Security-Policy assente',
     'Definire una CSP restrittiva (default-src), evitando unsafe-inline'),
    ('strict-transport-security', 'medium', 'HSTS assente',
     'Strict-Transport-Security: max-age=31536000; includeSubDomains'),
    ('x-content-type-options', 'low', 'X-Content-Type-Options assente',
     'X-Content-Type-Options: nosniff'),
    ('referrer-policy', 'low', 'Referrer-Policy assente',
     'Referrer-Policy: strict-origin-when-cross-origin'),
    ('permissions-policy', 'info', 'Permissions-Policy assente',
     'Restringere le feature del browser (camera=(), microphone=(), ...)'),
]

# header che rivelano stack/versione → information disclosure
_LEAK = [
    ('x-powered-by', 'low', 'X-Powered-By espone lo stack applicativo'),
    ('x-aspnet-version', 'low', 'X-AspNet-Version espone la versione .NET'),
    ('x-aspnetmvc-version', 'low', 'X-AspNetMvc-Version espone la versione MVC'),
]

# HSTS considerato debole sotto ~180 giorni
_HSTS_MIN_MAXAGE = 15552000
_VERSION_TOKEN = re.compile(r'\d+\.\d+|\d{2,}')


def _finding(header, severity, issue, recommendation=''):
    return {
        'category': 'security_header',
        'header': header,
        'severity': severity,
        'issue': issue,
        'recommendation': recommendation,
    }


def analyze_security_headers(headers: Mapping) -> list:
    """Ritorna i finding di hardening header per una risposta. Pura, difensiva:
    tollera headers None/vuoti (→ []) e chiavi con case qualsiasi."""
    if not headers:
        return []
    # normalizza le chiavi a lowercase
    h = {}
    try:
        items = headers.items()
    except AttributeError:
        return []
    for k, v in items:
        h[str(k).lower()] = v if v is not None else ''

    findings = []
    csp = h.get('content-security-policy', '') or ''

    for header, sev, issue, rec in _MISSING:
        if header not in h:
            findings.append(_finding(header, sev, issue, rec))

    # X-Frame-Options: manca → clickjacking, MA non segnalare se la CSP già
    # definisce frame-ancestors (protezione equivalente moderna).
    if 'x-frame-options' not in h and 'frame-ancestors' not in csp.lower():
        findings.append(_finding(
            'x-frame-options', 'low', 'X-Frame-Options assente (clickjacking)',
            'X-Frame-Options: DENY/SAMEORIGIN oppure CSP frame-ancestors'))

    # HSTS presente ma max-age troppo basso
    hsts = h.get('strict-transport-security', '') or ''
    if hsts:
        m = re.search(r'max-age\s*=\s*(\d+)', hsts, re.I)
        if m and int(m.group(1)) < _HSTS_MIN_MAXAGE:
            findings.append(_finding(
                'strict-transport-security', 'low',
                f'HSTS max-age basso ({m.group(1)}s)',
                f'Portare max-age ad almeno {_HSTS_MIN_MAXAGE}s'))

    # information disclosure via header
    for header, sev, issue in _LEAK:
        if header in h:
            findings.append(_finding(header, sev, issue,
                                     f'Rimuovere o offuscare l\'header {header}'))

    # Server con token di versione (es. "nginx/1.25.3")
    server = h.get('server', '') or ''
    if server and _VERSION_TOKEN.search(server):
        findings.append(_finding(
            'server', 'info', f'Header Server espone versione ({server})',
            'Rimuovere la versione dal banner Server'))

    return findings
