"""ScanContext — stato condiviso della pipeline fusa traceroute+crawler.

Modello di scansione unico su cui le fasi (recon → detection → evasion → report)
leggono/scrivono: lo stack ricostruito dal traceroute, le tecnologie derivate
(per mirare le wordlist del crawler), la cache dei bypass validati per
``stack_signature`` (ponte evasion #49), i finding, e un solo ``scan_id`` per
l'intera sessione (niente doppio ``record_scan``).

Puro e offline-testabile: nessun I/O di rete, nessun import pesante del crawler.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

try:  # riusa la firma stack canonica del learning_db; fallback sui path import
    from core.learning.learning_db import _build_stack_signature
except ImportError:  # pragma: no cover
    try:
        from learning.learning_db import _build_stack_signature
    except ImportError:
        import json as _json

        def _build_stack_signature(stack_layers: list) -> str:
            sig = {
                'cdn': next((l['component'] for l in stack_layers
                             if l.get('type') == 'CDN'), None),
                'waf': next((l['component'] for l in stack_layers
                             if l.get('type') == 'WAF'), None),
                'backend': next((l['component'] for l in stack_layers
                                 if l.get('type') == 'BACKEND'), None),
            }
            return _json.dumps(sig, sort_keys=True)


# Component/name token che NON sono tecnologie utili per la selezione wordlist.
_TECH_NOISE = frozenset({
    'none', 'forwarding_layer', 'request_tracking', 'unknown', '', 'proxy',
})


def technologies_from_stack(stack_layers) -> dict:
    """Mappa i layer dello stack in un dict ``{nome_tech: {...}}`` che il crawler
    (``_find_wordlist_files_intelligent`` / ``get_wordlists_for_vulnerability``)
    consuma per mirare le wordlist (es. nginx/apache, mysql, cloudflare).

    Estrae ``component`` e ``name`` di ogni layer (lowercased), scartando i
    token-rumore. Il crawler legge i NOMI dalle chiavi del dict.
    """
    tech: dict = {}
    for layer in (stack_layers or []):
        if not isinstance(layer, dict):
            continue
        ltype = (layer.get('type') or '').lower()
        for key in ('component', 'name'):
            val = layer.get(key)
            if not val or not isinstance(val, str):
                continue
            name = val.strip().lower()
            if name and name not in _TECH_NOISE:
                tech.setdefault(name, {'type': ltype, 'source': 'traceroute_stack'})
    return tech


@dataclass
class ScanContext:
    """Stato condiviso tra recon, detection ed evasion."""
    target_url: str
    stack: dict = field(default_factory=lambda: {'layers': []})
    stack_signature: str = ""
    technologies: dict = field(default_factory=dict)
    # ponte evasion: bypass validati per stack_signature (formato traceroute,
    # già compatibile con BypassManager.apply_bypass_to_request)
    bypass_cache: dict = field(default_factory=dict)
    findings: dict = field(default_factory=dict)
    scan_id: Optional[int] = None
    waf_present: Optional[str] = None       # component WAF (es. 'cloudflare_waf') o None
    rate: Optional[float] = None            # req/s dedotto dalla postura recon
    evasion_budget: int = 20                # tentativi di derivazione bypass totali

    @classmethod
    def from_stack(cls, target_url: str, stack: Optional[dict], *,
                   scan_id: Optional[int] = None, rate: Optional[float] = None,
                   evasion_budget: int = 20) -> "ScanContext":
        """Costruisce il contesto da uno stack del traceroute (o vuoto →
        degradazione graceful: nessuna tech, nessun WAF)."""
        stack = stack if isinstance(stack, dict) else {'layers': []}
        layers = stack.get('layers', []) or []
        sig = _build_stack_signature(layers)
        waf = next((l.get('component') for l in layers
                    if isinstance(l, dict) and l.get('type') == 'WAF'
                    and l.get('component')), None)
        return cls(
            target_url=target_url,
            stack=stack,
            stack_signature=sig,
            technologies=technologies_from_stack(layers),
            scan_id=scan_id,
            waf_present=waf,
            rate=rate,
            evasion_budget=evasion_budget,
        )

    def add_bypasses(self, bypasses) -> int:
        """Registra i bypass VALIDATI nella cache sotto lo ``stack_signature``
        corrente, deduplicando per (type, target). Ritorna quanti aggiunti."""
        if not bypasses:
            return 0
        bucket = self.bypass_cache.setdefault(self.stack_signature, [])
        existing = {(b.get('type'), b.get('target')) for b in bucket}
        added = 0
        for b in bypasses:
            if not isinstance(b, dict) or not b.get('validated'):
                continue
            key = (b.get('type'), b.get('target'))
            if key in existing:
                continue
            bucket.append(b)
            existing.add(key)
            added += 1
        return added

    def cached_bypasses(self) -> list:
        """Bypass validati noti per lo stack corrente (da passare al crawler)."""
        return list(self.bypass_cache.get(self.stack_signature, []))

    def spend_evasion_budget(self, n: int = 1) -> bool:
        """Consuma budget di derivazione; False se esaurito (non derivare)."""
        if self.evasion_budget <= 0:
            return False
        self.evasion_budget -= n
        return True
