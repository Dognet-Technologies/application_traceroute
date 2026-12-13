"""Profili di evasione per-vendor derivati dai payload anti-WAF.

Per ogni (vendor, classe) estrae quali PRIMITIVE di evasione compaiono nei
payload che storicamente aggirano quel WAF (corpus Awesome-WAF in
``waf_vendor_payloads.json``), ordinate per frequenza. Serve come PRIOR per
dare priorità alle mutazioni giuste quando il recon rileva un vendor —
NON è un modello del firewall (vedi nota sotto).

⚠️ Il campione è piccolo (~94 payload, molti vendor con n≤3): questi profili
sono un *warm start*, non una reverse-engineering del WAF. Il modello reale di
come lavora un firewall si costruisce SOLO con probing adattivo sul target vivo
(Semantic Bypass Discovery del traceroute) + accumulo degli esiti nel learning_db
(`bypassability_scores`) su molte scansioni reali. I profili sotto si leggono con
`confidence`: 'robust' (n≥7) vs 'anecdotal' (n<7).
"""
import re
from collections import defaultdict
from typing import Dict, List, Optional

try:
    from core.fusion.payload_packs import _vendor_data, map_waf_component_to_vendor
except ImportError:  # pragma: no cover
    from fusion.payload_packs import _vendor_data, map_waf_component_to_vendor

# Grammatica delle primitive di evasione (nome operatore → regex rivelatrice).
# Allineata a come un mutation engine può RICOSTRUIRE la trasformazione.
PRIMITIVES: Dict[str, str] = {
    "case-swap":        r"(?i)(?:sCrIpt|ScRiPt|sVg|oNx|sElEcT|UnIoN|aLeRt|PrOmPt|oNcLiCk|iMg)",
    "url-enc":          r"%[0-9a-fA-F]{2}",
    "double-url-enc":   r"%25[0-9a-fA-F]{2}",
    "unicode-pct-u":    r"%u[0-9a-fA-F]{2,4}",
    "html-entity":      r"&#x?[0-9a-fA-F]+;?",
    "ws-alt":           r"(\t|&Tab;|%09|\\x09|%0[aAdD]|\\x0[a-dA-D])",
    "plus-sep":         r"\+",
    "concat-split-kw":  r"[a-zA-Z]\+[\"'`]|sc\W+ript|jav\W+ascript",
    "backtick":         r"`",
    "paren-less-call":  r"(?:alert|confirm|prompt)\s*`",
    "empty-parens":     r"\(\s*\)",
    "ws-in-proto":      r"java\s*scrip|j\W+a\W+v\W+a\W+s",
    "comment":          r"/\*.*?\*/|/\*![0-9]*|--[ +]|#",
    "exotic-vector":    r"<(?:marquee|menu|object|base|a\d+|svg/|details|contextmenu)",
}

# Sotto questa soglia il profilo è aneddotico (1 payload può distorcere).
MIN_ROBUST_N = 7


def _primitives_of(payloads: List[str]) -> List[tuple]:
    counts: Dict[str, int] = defaultdict(int)
    for p in payloads:
        for name, rx in PRIMITIVES.items():
            if re.search(rx, p):
                counts[name] += 1
    return sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))


def _build_profiles() -> Dict[str, Dict[str, dict]]:
    profiles: Dict[str, Dict[str, dict]] = {}
    for vendor, classes in (_vendor_data() or {}).items():
        profiles[vendor] = {}
        for cls, payloads in classes.items():
            profiles[vendor][cls] = {
                "n": len(payloads),
                "primitives": _primitives_of(payloads),
            }
    return profiles


# Calcolato una volta all'import dal pack (sorgente unica → nessun drift).
VENDOR_EVASION_PROFILES: Dict[str, Dict[str, dict]] = _build_profiles()


def evasion_profile(component_or_vendor: Optional[str], vuln_class: str) -> Optional[dict]:
    """Primitive di evasione note per (vendor, classe), più efficaci prima.

    Accetta sia il component del WAF rilevato dal traceroute (es.
    ``cloudflare_waf``) sia il nome vendor diretto (es. ``Cloudflare``).
    Ritorna ``None`` se il vendor/classe è sconosciuto.

    Output::

        {'vendor': 'Cloudflare', 'vuln_class': 'xss', 'n': 12,
         'primitives': ['case-swap', 'backtick', ...],
         'weights': {'case-swap': 9, ...},
         'confidence': 'robust'|'anecdotal'}
    """
    if not component_or_vendor:
        return None
    vendor = map_waf_component_to_vendor(component_or_vendor) or component_or_vendor
    by_class = VENDOR_EVASION_PROFILES.get(vendor)
    if not by_class or vuln_class not in by_class:
        return None
    entry = by_class[vuln_class]
    return {
        "vendor": vendor,
        "vuln_class": vuln_class,
        "n": entry["n"],
        "primitives": [name for name, _ in entry["primitives"]],
        "weights": dict(entry["primitives"]),
        "confidence": "robust" if entry["n"] >= MIN_ROBUST_N else "anecdotal",
    }
