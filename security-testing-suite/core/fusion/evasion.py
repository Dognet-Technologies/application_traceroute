"""EvasionProvider — ponte on-demand crawler → motore evasion traceroute (#49).

Quando il crawler viene bloccato da un WAF su un endpoint e i bypass noti non
bastano, deriva nuovi bypass validati chiamando *in modo sincrono* il motore del
traceroute (DiscrepancyTester → BypassGenerator → BypassValidator) su QUELL'
endpoint, riusando lo stack già ricostruito e la sessione del crawler.

Disciplina (dal piano):
- gate: parte solo su un BLOCCO-SHAPED-WAF (non authz/404/app);
- impara-una-volta-applica-molte: i validati vanno in ScanContext.bypass_cache
  per stack_signature; budget globale per non esplodere/auto-bannarsi;
- evasion ≠ conferma: QUI si producono solo bypass; la conferma resta ai motori
  context del crawler (test_single_payload conferma solo l'esecuzione).

Import pigri del traceroute: i test iniettano stub e non toccano la rete.
"""

from __future__ import annotations

import concurrent.futures
import logging
import os
import re
from typing import Optional

logger = logging.getLogger(__name__)

_TimeoutError = concurrent.futures.TimeoutError

_WAF_BLOCK_STATUS = {403, 406, 409, 429, 503}

# Verifica TLS: di default OFF — questo è uno scanner che deve raggiungere anche
# target con certificati self-signed/scaduti/misconfigurati (come il resto della
# suite). Opt-in via env per chi opera su reti controllate che vogliono il check.
_VERIFY_TLS = os.environ.get("SECSUITE_VERIFY_TLS", "").strip().lower() in ("1", "true", "yes", "on")

# Marker generici di risposta-WAF (quando il recon NON ha già identificato un WAF).
_WAF_BODY_MARKERS = re.compile(
    r'cf-ray|cloudflare|attention required|access denied|request (blocked|rejected|unsuccessful)|'
    r'incap_ses|incapsula|_incapsula_|akamai|reference\s*#\d|mod_?security|'
    r'web application firewall|\bwaf\b|x-amzn-waf|blocked by|has been blocked|'
    r'sucuri|edgesuite|forbidden by rule',
    re.I,
)


def is_waf_block(status_code: int, body: Optional[str], waf_present: Optional[str]) -> bool:
    """True se la risposta ha la forma di un BLOCCO-WAF (non authz/app).

    Se il recon ha già identificato un WAF (``waf_present``), uno status di blocco
    basta. Altrimenti serve anche un marker-WAF nel corpo, così un 403 di
    autorizzazione o un 503 applicativo non innesca l'evasion.
    """
    if status_code not in _WAF_BLOCK_STATUS:
        return False
    if waf_present:
        return True
    return bool(body and _WAF_BODY_MARKERS.search(body))


class EvasionProvider:
    """Deriva bypass validati on-demand per un endpoint bloccato dal WAF."""

    def __init__(self, scan_context, target_url: str, session=None,
                 engine_runner=None, learning_db=None,
                 derive_timeout=45.0, max_candidates=12):
        self.ctx = scan_context
        self.target_url = target_url
        self._session = session
        self.learning_db = learning_db   # F3: feedback esiti bypass per stack_sig
        # Limiti alla derivazione: contro un WAF reale la pipeline sync del
        # traceroute (discrepancy→genera→valida, 1 richiesta per bypass, nessun
        # cap nativo) può correre per minuti e BLOCCARE il crawler. Timeout
        # wall-clock + tetto ai candidati validati → mai appeso.
        self._derive_timeout = derive_timeout
        self._max_candidates = max_candidates
        # seam iniettabile per i test: (target, endpoint, session, stack) -> list
        # di bypass validati. Default = pipeline reale del traceroute.
        self._engine_runner = engine_runner or self._default_engine_runner

    def _record_outcome(self, bypassed: bool) -> None:
        """F3: registra nel learning_db se il blocco-WAF è stato bypassato per
        questo stack_signature → alimenta i priori/budget cross-sessione.
        No-op senza learning_db o scan_id (difensivo, non solleva)."""
        ldb = self.learning_db
        scan_id = getattr(self.ctx, 'scan_id', None)
        if ldb is None or scan_id is None:
            return
        try:
            ldb.record_bypassability(scan_id, 'waf_block',
                                     self.ctx.stack_signature, bool(bypassed))
        except Exception as e:
            logger.debug(f"record_bypassability fallita: {e}")

    # -- helpers ---------------------------------------------------------- #
    def _session_or_new(self):
        if self._session is not None:
            return self._session
        import requests
        self._session = requests.Session()
        return self._session

    def _stack_analyzer(self):
        """ProgressiveStackAnalyzer leggero che RIUSA lo stack già ricostruito
        (niente re-fingerprint) + la sessione del crawler."""
        try:
            from core.traceroute.application_traceroute_v4 import ProgressiveStackAnalyzer
        except ImportError:  # pragma: no cover
            from traceroute.application_traceroute_v4 import ProgressiveStackAnalyzer
        sa = ProgressiveStackAnalyzer(self.target_url)
        sa.session = self._session_or_new()
        if isinstance(self.ctx.stack, dict) and self.ctx.stack.get('layers'):
            sa.stack = self.ctx.stack
        return sa

    # -- API -------------------------------------------------------------- #
    def derive_for(self, endpoint: str) -> list:
        """Ritorna nuovi bypass VALIDATI per ``endpoint`` (e li mette in cache),
        oppure [] se: budget esaurito, non è un blocco-WAF, o nessun bypass regge.
        Non solleva: su errore ritorna []."""
        if not self.ctx.spend_evasion_budget():
            logger.debug("evasion: budget esaurito, skip")
            return []
        session = self._session_or_new()
        # Gate: è davvero un blocco-WAF?
        try:
            resp = session.get(endpoint, timeout=10, verify=_VERIFY_TLS, allow_redirects=False)
        except Exception as e:
            logger.debug(f"evasion probe fallita su {endpoint}: {e}")
            return []
        body = getattr(resp, 'text', '') or ''
        if not is_waf_block(getattr(resp, 'status_code', 0) or 0, body, self.ctx.waf_present):
            logger.debug(f"evasion: {endpoint} non è un blocco-WAF, skip")
            return []
        # Deriva (sync) via la pipeline (iniettabile): discrepancy → genera →
        # valida. BOUNDED: timeout wall-clock per non appendere il crawler su un
        # WAF reale (la pipeline non ha cap nativo).
        logger.info(f"evasion: derivo bypass per {endpoint} (timeout {self._derive_timeout:.0f}s)...")
        try:
            validated = self._run_bounded(session, endpoint) or []
        except _TimeoutError:
            logger.warning(f"evasion: derivazione oltre {self._derive_timeout:.0f}s su "
                           f"{endpoint}, abbandono (nessun bypass)")
            self._record_outcome(False)
            return []
        except Exception as e:
            logger.debug(f"evasion derive fallita su {endpoint}: {e}")
            return []
        validated = [b for b in validated if isinstance(b, dict) and b.get('validated')]
        self.ctx.add_bypasses(validated)
        self._record_outcome(bool(validated))   # F3: esito per stack_sig
        if validated:
            logger.info(f"evasion: derivati {len(validated)} bypass validati su {endpoint}")
        return validated

    def _run_bounded(self, session, endpoint):
        """Esegue la pipeline di derivazione con timeout wall-clock. Se scade, il
        thread residuo NON viene atteso (shutdown wait=False): le sue richieste
        hanno timeout propri, il crawler prosegue senza restare appeso."""
        ex = concurrent.futures.ThreadPoolExecutor(max_workers=1)
        fut = ex.submit(self._engine_runner, self.target_url, endpoint,
                        session, self.ctx.stack)
        try:
            return fut.result(timeout=self._derive_timeout)
        finally:
            ex.shutdown(wait=False)

    def _default_engine_runner(self, target_url, endpoint, session, stack) -> list:
        """Pipeline reale del traceroute (import pigri, sync)."""
        try:
            from core.traceroute.application_traceroute_v4 import (
                DiscrepancyTester, BypassGenerator, BypassValidator,
            )
        except ImportError:  # pragma: no cover
            from traceroute.application_traceroute_v4 import (
                DiscrepancyTester, BypassGenerator, BypassValidator,
            )
        sa = self._stack_analyzer()
        discrepancies = DiscrepancyTester(
            target_url, endpoint, session, sa).test_all_discrepancies()
        bypasses = BypassGenerator(
            discrepancies, getattr(sa, 'stack', {}), endpoint).generate_all_bypasses() or []
        # Cap sui candidati: validate_all fa 1 richiesta per bypass senza limite
        # nativo → tetto per non martellare il WAF né dilatare i tempi.
        if self._max_candidates and len(bypasses) > self._max_candidates:
            bypasses = bypasses[:self._max_candidates]
        return BypassValidator(bypasses, session).validate_all() or []
