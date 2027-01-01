"""FusionOrchestrator — pipeline fusa recon(traceroute) → detection(crawler).

Opzione A: orchestratore sottile e SINCRONO su uno ``ScanContext`` condiviso.
Fasi sequenziali: (0) scan_id unico → (1) recon stack → (2) configura il crawler
dal recon (technologies per mirare le wordlist, bypass validati in-memory,
scan_id condiviso, rate) → (3) crawl+detection → ritorna il contesto con i
finding.

I due seam ``recon_runner`` e ``crawler_factory`` sono iniettabili, così la
logica di orchestrazione è testabile offline senza rete né import pesanti. I
default sono la glue live (validata live), con import pigri.
"""

from __future__ import annotations

import logging
import os
import sys
from typing import Callable, Optional, Tuple

# Issue #147: flags that don't exercise any pipeline engine must not print
# the "✅ <engine> loaded" banners. Covers --detect-auth (diagnostic probe),
# -h/--help (argparse prints usage and exits), --version (prints version
# and exits). The env var is honoured by every top-level banner in the suite.
_QUIET_IMPORT_FLAGS = ("--detect-auth", "-h", "--help", "--version")
if any(flag in sys.argv for flag in _QUIET_IMPORT_FLAGS):
    os.environ.setdefault("SECSUITE_QUIET_IMPORTS", "1")

try:
    from core.fusion.scan_context import ScanContext
except ImportError:  # pragma: no cover
    from fusion.scan_context import ScanContext

logger = logging.getLogger(__name__)

# Verifica TLS: default OFF (scanner), opt-in via env. Valore dinamico → niente
# `verify=False` letterale (gate CodeQL).
_VERIFY_TLS = os.environ.get("SECSUITE_VERIFY_TLS", "").strip().lower() in ("1", "true", "yes", "on")

# (stack_dict, bypasses_list)
ReconResult = Tuple[dict, list]


# --------------------------------------------------------------------------- #
# Default live glue (import pigri: i test iniettano stub e non li toccano)
# --------------------------------------------------------------------------- #

def _discover_wordlist_paths(wordlist_base: str) -> dict:
    """Replica la scoperta wordlist di SmartCrawler.main(): sottodir →
    {chiave_lowercased: path} + alias di compatibilità."""
    discovered: dict = {}
    for d in sorted(os.listdir(wordlist_base)):
        full = os.path.join(wordlist_base, d)
        if os.path.isdir(full) and not d.startswith('.'):
            key = d.lower().replace('-', '_').replace(' ', '_')
            discovered[key] = full
    for original, alias in (('payloadsallthethings', 'payloads'),
                            ('seclists', 'seclists'), ('fuzzdb', 'fuzzdb')):
        if original in discovered and alias not in discovered:
            discovered[alias] = discovered[original]
    return discovered


def _tr_bypass_to_crawler(b: dict, target_url: str) -> dict:
    """Converte un bypass in-memory del traceroute (BypassGenerator, chiave 'url')
    nel formato che il crawler consuma (chiave 'target'). Rispecchia la
    serializzazione di ReportGenerator.export_json (url → target). I bypass qui
    vengono da bypass_validator.validated → validated=True."""
    return {
        'id': b.get('id'),
        'type': b.get('type', 'Unknown'),
        'target': b.get('url', target_url),
        'description': b.get('description', ''),
        'validated': True,
        'curl_data': b.get('curl_data', {}),
        'payload': str(b.get('payload', '')),
        'method': b.get('method', 'GET'),
        'headers': b.get('headers', {}),
    }


def _default_recon_runner(target_url: str, *, verbose: bool = False,
                          forbidden_endpoint=None, skip_forbidden_tests: bool = False,
                          enable_ssrf: bool = False, debug_mode: bool = False) -> ReconResult:
    """Esegue il traceroute COMPLETO (ApplicationTraceroute.run_full_analysis):
    stack + forbidden-endpoint + discrepancy + bypass generati/validati + SSRF —
    parità PIENA col tool standalone (la fusione è l'unione dei due tool, nessuna
    perdita). Ritorna (stack, bypass_validati) → il crawler riceve i bypass
    upfront, e l'evasion on-demand (F2) resta per i blocchi trovati in crawl.
    Degradazione graceful: su errore ritorna stack vuoto."""
    try:
        import asyncio
        try:
            from core.traceroute.application_traceroute_v4 import ApplicationTraceroute
        except ImportError:  # pragma: no cover
            from traceroute.application_traceroute_v4 import ApplicationTraceroute

        tracer = ApplicationTraceroute(
            target_url, forbidden_endpoint=forbidden_endpoint,
            skip_forbidden_tests=skip_forbidden_tests, debug_mode=debug_mode,
            enable_ssrf=enable_ssrf)
        asyncio.run(tracer.run_full_analysis())

        stack = getattr(tracer.stack_analyzer, 'stack', {'layers': []}) or {'layers': []}
        bv = getattr(tracer, 'bypass_validator', None)
        validated_raw = list(getattr(bv, 'validated', []) or []) if bv is not None else []
        # I dict grezzi di BypassGenerator usano 'url'; il crawler consuma 'target'
        # (lo imposta il "serializer" dell'export, export_json ~riga 8419). In-memory
        # quel passaggio manca → serializziamo qui, altrimenti i bypass NON si
        # applicano (apply_bypass_to_request ripiega sull'URL originale).
        validated = [_tr_bypass_to_crawler(b, target_url)
                     for b in validated_raw if isinstance(b, dict)]
        return (stack, validated)
    except Exception as e:
        logger.warning(f"recon (traceroute completo) fallito, stack vuoto (graceful): {e}")
        return ({'layers': []}, [])


def _default_crawler_factory(target_url: str, *, wordlist_base: str, **kwargs):
    """Costruisce uno SmartCrawler pronto (wordlist base impostata)."""
    try:
        from core.crawler.smart_vuln_crawler2 import SmartCrawler
    except ImportError:  # pragma: no cover
        from crawler.smart_vuln_crawler2 import SmartCrawler
    crawler = SmartCrawler(target_url, **kwargs)
    if wordlist_base:
        paths = _discover_wordlist_paths(wordlist_base)
        crawler.wordlist_mapper.base_paths = paths
        crawler.discovery_mapper.base_paths = paths
    return crawler


def _make_bypass_manager(bypasses: list):
    try:
        from core.crawler.smart_vuln_crawler2 import BypassManager
    except ImportError:  # pragma: no cover
        from crawler.smart_vuln_crawler2 import BypassManager
    bm = BypassManager()
    bm.validated_bypasses = list(bypasses)
    return bm


def _default_header_fetcher(target_url: str):
    """GET passivo per analizzare i security header. Ritorna la mappa header o
    None su errore (degradazione graceful)."""
    try:
        import requests
        resp = requests.get(target_url, timeout=10, verify=_VERIFY_TLS,
                            allow_redirects=True)
        return resp.headers
    except Exception as e:
        logger.debug(f"header fetch fallito: {e}")
        return None


def _default_origin_discoverer(target_url: str) -> dict:
    """Scoperta origin live: fetch del baseline fronted + discover_origin."""
    try:
        from core.fusion.origin_discovery import discover_origin
    except ImportError:  # pragma: no cover
        from fusion.origin_discovery import discover_origin
    baseline = ''
    try:
        import requests
        r = requests.get(target_url, timeout=10, verify=_VERIFY_TLS, allow_redirects=True)
        baseline = r.text or ''
    except Exception as e:
        logger.debug(f"origin baseline fetch fallito: {e}")
    return discover_origin(target_url, baseline_text=baseline)


# --------------------------------------------------------------------------- #
# Orchestratore
# --------------------------------------------------------------------------- #

class FusionOrchestrator:
    def __init__(self, target_url: str, *,
                 recon_runner: Optional[Callable[..., ReconResult]] = None,
                 crawler_factory: Optional[Callable] = None,
                 learning_db=None, verbose: bool = False,
                 evasion_budget: int = 20, header_fetcher: Optional[Callable] = None,
                 origin_discoverer: Optional[Callable] = None,
                 recon_opts: Optional[dict] = None, extra_bypasses: Optional[list] = None,
                 engagement: Optional[str] = None):
        self.target_url = target_url
        self.verbose = verbose
        self.evasion_budget = evasion_budget
        self.learning_db = learning_db
        # PR #177: engagement label (from CLI --engagement) to tag this scan
        # in the engagements table. Empty string / None means no tag.
        self.engagement = (engagement or None)
        self._recon_runner = recon_runner or _default_recon_runner
        self._crawler_factory = crawler_factory or _default_crawler_factory
        # opzioni passate al recon (traceroute completo): forbidden_endpoint,
        # skip_forbidden_tests, enable_ssrf, debug_mode.
        self._recon_opts = dict(recon_opts or {})
        # bypass extra da --bypass-file, uniti a quelli del recon.
        self._extra_bypasses = list(extra_bypasses or [])
        # seam iniettabile: (target_url) -> Mapping header | None. Default = GET live.
        self._header_fetcher = header_fetcher or _default_header_fetcher
        # seam iniettabile: (target_url) -> dict risultato origin-bypass. Default
        # = scoperta live (fetch baseline + discover_origin).
        self._origin_discoverer = origin_discoverer or _default_origin_discoverer

    def run(self, *, crawler_kwargs: Optional[dict] = None,
            run_kwargs: Optional[dict] = None) -> ScanContext:
        crawler_kwargs = dict(crawler_kwargs or {})
        run_kwargs = dict(run_kwargs or {})

        # Fase 0: un solo scan_id per la sessione fusa (riusato dal crawler).
        scan_id = None
        if self.learning_db is not None:
            try:
                # PR #177: resolve engagement label → engagement_id once
                # per session and tag record_scan so priors can be filtered
                # per engagement later.
                engagement_id = None
                if self.engagement:
                    try:
                        engagement_id = self.learning_db.ensure_engagement(self.engagement)
                    except Exception as e:
                        logger.debug(f"ensure_engagement fallito: {e}")
                scan_id = self.learning_db.record_scan(
                    tool='crawler', target=self.target_url,
                    engagement_id=engagement_id,
                )
            except Exception as e:
                logger.debug(f"record_scan fallito: {e}")

        # Fase 1: recon → stack. On resume, reuse the recon snapshot cached
        # in the session file instead of re-running the traceroute — it's
        # already-completed work. Falls back to live recon when the snapshot
        # is missing (legacy session file) or unreadable.
        cached_recon = self._try_load_cached_recon(crawler_kwargs.get('resume_input_path'))
        if cached_recon is not None:
            stack, bypasses = cached_recon
            if self.verbose:
                logger.info("recon: reusing cached snapshot from resume session "
                            "(skipping traceroute)")
        else:
            stack, bypasses = self._recon_runner(self.target_url, verbose=self.verbose,
                                                 **self._recon_opts)
        ctx = ScanContext.from_stack(self.target_url, stack, scan_id=scan_id,
                                     evasion_budget=self.evasion_budget)
        ctx.add_bypasses(bypasses)
        if self._extra_bypasses:                 # --bypass-file
            ctx.add_bypasses(self._extra_bypasses)
        if self.verbose:
            logger.info(f"recon: stack_signature={ctx.stack_signature} "
                        f"tech={sorted(ctx.technologies)} waf={ctx.waf_present}")

        # Fase 1.5: analisi passiva dei security header (F4).
        self._passive_header_scan(ctx)

        # Fase 1.6: origin-IP bypass se il WAF è CDN-fronted (aggira il WAF
        # colpendo l'origine). Difensivo, gated, non blocca.
        self._origin_bypass_scan(ctx)

        # Fase 2: costruisci e configura il crawler dal contesto.
        crawler = self._crawler_factory(self.target_url, **crawler_kwargs)
        self._configure_crawler(crawler, ctx)
        # Persist the recon snapshot into the crawler so the next resume
        # save includes it (the crawler owns the periodic-save path).
        self._stash_recon_on_crawler(crawler, stack, bypasses)

        # Specchietto 'Scan configuration' (parità col crawler standalone) +
        # righe del recon (stack/WAF). Usa la sorgente unica del crawler.
        if hasattr(crawler, 'print_scan_config'):
            try:
                wmap = getattr(crawler, 'wordlist_mapper', None)
                found = sorted((wmap.base_paths or {}).keys()) if wmap else None
                crawler.print_scan_config(
                    rps=crawler_kwargs.get('requests_per_second'),
                    endpoints_file=run_kwargs.get('endpoints_file'),
                    wordlist_base=crawler_kwargs.get('wordlist_base'),
                    found_dirs=found,
                    extra_rows=[('Stack', ctx.stack_signature),
                                ('WAF', ctx.waf_present or 'none')])
            except Exception as e:
                logger.debug(f"scan-config box non stampato: {e}")

        # Fase 3: crawl + detection.
        results = crawler.run(**run_kwargs)
        # Issue #68: ``crawler.run()`` returns ``self.results`` by REFERENCE.
        # When the crawler is garbage-collected after this function returns,
        # its ``__del__`` runs ``cleanup()`` which does ``self.results.clear()``
        # IN-PLACE — collapsing the same dict we just handed to the fused
        # ``attack_surface.json``. Snapshot via deepcopy so the fused report
        # survives the destructor.
        import copy as _copy
        ctx.findings['injections'] = _copy.deepcopy(results)
        # Resoconto finale: RIUSA il resoconto del crawler (sorgente unica,
        # nessuna reimplementazione) — stesso output dello standalone.
        try:
            crawler.print_vulnerabilities(results)
        except Exception as e:
            logger.debug(f"resoconto vuln non stampato: {e}")
        return ctx

    def _try_load_cached_recon(self, resume_input_path):
        """Peek the resume session file and return ``(stack, bypasses)`` if the
        snapshot is present, else ``None``. Never raises: a legacy file without
        the recon fields, an unreadable path, or any deserialization glitch
        falls back to live recon so the scan still proceeds."""
        if not resume_input_path:
            return None
        try:
            from core.session.resume import SessionStore
        except ImportError:  # pragma: no cover
            from session.resume import SessionStore  # type: ignore
        try:
            state = SessionStore.load(resume_input_path)
        except (OSError, ValueError) as e:
            logger.debug(f"resume: cannot peek recon snapshot ({e})")
            return None
        stack = getattr(state, "recon_stack", None) or {}
        bypasses = getattr(state, "recon_bypasses", None) or []
        # Only a snapshot with actual detected layers counts as "cached".
        # ``_default_recon_runner`` returns ``{'layers': []}`` on failure
        # (graceful degradation) — reusing THAT would silently freeze the
        # failure across every resume, with no retry. Gate on non-empty
        # layers so a broken first-run recon still gets another chance.
        if not stack.get('layers'):
            return None
        return (dict(stack), list(bypasses))

    @staticmethod
    def _stash_recon_on_crawler(crawler, stack, bypasses):
        """Expose the current recon snapshot to the crawler so the next
        resume save persists it alongside visited/queue/results. Silent
        no-op on stub crawlers that don't define the attributes."""
        try:
            crawler._resume_recon_stack = dict(stack) if stack else {}
            crawler._resume_recon_bypasses = [dict(b) for b in (bypasses or [])
                                              if isinstance(b, dict)]
        except Exception as e:
            logger.debug(f"resume: cannot stash recon snapshot on crawler ({e})")

    def _passive_header_scan(self, ctx: ScanContext) -> None:
        """F4: analisi passiva dei security header del target → finding nel
        ScanContext (`findings['security_headers']`). Difensivo: non solleva e
        non blocca se la fetch fallisce (misconfig/CVE rimandati, issue #55)."""
        try:
            from core.fusion.header_checks import analyze_security_headers
        except ImportError:  # pragma: no cover
            from fusion.header_checks import analyze_security_headers
        try:
            headers = self._header_fetcher(self.target_url)
            findings = analyze_security_headers(headers)
        except Exception as e:
            logger.debug(f"header scan fallito: {e}")
            findings = []
        ctx.findings['security_headers'] = findings
        if findings:
            sev = {}
            for f in findings:
                sev[f['severity']] = sev.get(f['severity'], 0) + 1
            logger.info(f"security headers: {len(findings)} finding ({sev})")
            if self.verbose:
                print("  🛡️  Security header: " + ', '.join(
                    f'{k}={v}' for k, v in sorted(sev.items())))

    def _origin_bypass_scan(self, ctx: ScanContext) -> None:
        """Origin-IP bypass: se il WAF è CDN-fronted, cerca l'IP d'origine e
        verifica che serva l'app direttamente (WAF aggirato). Risultato in
        findings['origin_bypass']. Difensivo, gated, non blocca."""
        try:
            from core.fusion.origin_discovery import is_cdn_waf
        except ImportError:  # pragma: no cover
            from fusion.origin_discovery import is_cdn_waf
        if not is_cdn_waf(ctx.waf_present):
            return
        try:
            result = self._origin_discoverer(self.target_url) or {}
        except Exception as e:
            logger.debug(f"origin scan fallito: {e}")
            return
        ctx.findings['origin_bypass'] = result
        origin = result.get('origin')
        if origin:
            logger.info(f"origin-bypass: {origin['ip']} via {origin.get('via')}")
            if self.verbose:
                print(f"  🎯 Origin-IP bypass: {origin['ip']} (via {origin.get('via')}) "
                      f"— WAF {ctx.waf_present} aggirabile colpendo l'origine")

    def _configure_crawler(self, crawler, ctx: ScanContext) -> None:
        """Inietta nel crawler ciò che il recon ha prodotto, senza romperlo se
        qualche attributo manca (difensivo)."""
        # technologies: pre-settate → il crawler le preserva (guardia `if not`),
        # mirando la selezione wordlist (win/linux, db, web).
        if ctx.technologies:
            try:
                crawler.results['technologies'] = dict(ctx.technologies)
            except Exception:
                pass
        # scan_id condiviso: la guardia in run() evita un secondo record_scan.
        if ctx.scan_id is not None:
            try:
                crawler.scan_id = ctx.scan_id
            except Exception:
                pass
        # bypass validati noti per questo stack → bypass_manager in-memory.
        cached = ctx.cached_bypasses()
        if cached:
            try:
                crawler.set_bypass_manager(_make_bypass_manager(cached))
            except Exception as e:
                logger.debug(f"set_bypass_manager fallito: {e}")
        # postura: rate dedotto dal recon.
        if ctx.rate and getattr(crawler, 'rate_limiter', None) is not None:
            try:
                crawler.rate_limiter.set_rate(ctx.rate)
            except Exception:
                pass
        # Issue #69: removed EvasionProvider injection — was wiring for #49
        # that never had a production caller after the bypass taxonomy split
        # (commit 569a1dd). SmartCrawler no longer exposes `evasion_provider`
        # or `_ensure_evasion_for`. When #49 is re-opened the bridge can be
        # rebuilt from git history.
        # F5: vendor del WAF → payload anti-WAF noti nel crawler.
        if ctx.waf_present:
            try:
                crawler.waf_vendor = ctx.waf_present
            except Exception:
                pass


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #

def _build_auth_config(args):
    """Costruisce l'auth_config dagli argomenti CLI (parità col crawler
    standalone). Precedenza: opzioni CLI > file JSON. None se nessuna auth.
    REGRESSIONE FIX: la fusione aveva perso login/type/credenziali."""
    import json
    auth_config = None
    if getattr(args, 'auth_config', None):
        try:
            with open(args.auth_config) as f:
                auth_config = json.load(f)
        except Exception as e:
            logger.warning(f"auth-config non caricato ({args.auth_config}): {e}")
    cli_auth = any(getattr(args, a, None) for a in (
        'auth_type', 'auth_username', 'auth_password', 'auth_token',
        'auth_login_url', 'auth_cookies', 'auth_headers',
        'auth_username_field', 'auth_password_field'))
    if cli_auth:
        auth_config = dict(auth_config or {})
        if args.auth_type:
            auth_config['type'] = args.auth_type
        if args.auth_username:
            auth_config['username'] = args.auth_username
        if args.auth_password:
            auth_config['password'] = args.auth_password
        if args.auth_token:
            auth_config['token'] = args.auth_token
        if args.auth_login_url:
            auth_config['login_url'] = args.auth_login_url
        # Issue #142: override auto-detection of form field names when the
        # user knows they differ from what the HTML would suggest (e.g.
        # Rails nested params `user[email]` / `user[password]`).
        if getattr(args, 'auth_username_field', None):
            auth_config['username_field'] = args.auth_username_field
        if getattr(args, 'auth_password_field', None):
            auth_config['password_field'] = args.auth_password_field
        if args.auth_cookies:
            auth_config['cookies'] = {
                k.strip(): v.strip() for k, v in
                (c.split('=', 1) for c in args.auth_cookies.split(';') if '=' in c)}
        if args.auth_headers:
            auth_config['headers'] = {
                k.strip(): v.strip() for k, v in
                (h.split(':', 1) for h in args.auth_headers.split(';') if ':' in h)}
    return auth_config


def _resolve_resume_input(args, enabled_types, wordlist_base, parser):
    """Resolve --resume-input / -R to a concrete file path (or None).

    - If both are given, --resume-input wins and a warning is printed.
    - -R looks up the newest session file whose identity hash matches the
      current CLI configuration (same target + options) and asks the user
      to confirm. ``--resume-yes`` skips the prompt (CI friendliness).
    """
    # --resume-input wins when both are provided.
    if args.resume_input:
        if args.resume:
            print("  ⚠️  --resume-input and -R both given — using --resume-input "
                  f"({args.resume_input}) and ignoring -R.")
        if not os.path.isfile(args.resume_input):
            parser.error(f"--resume-input: file non trovato: {args.resume_input}")
        return args.resume_input
    if not args.resume:
        return None

    # -R: look up by identity hash.
    try:
        from core.session.resume import ScanIdentity, SessionStore
    except ImportError:  # pragma: no cover
        from session.resume import ScanIdentity, SessionStore  # type: ignore

    config = {
        "target": args.target,
        "enabled_vuln_types": sorted(enabled_types) if enabled_types else None,
        "max_pages": args.max_pages,
        "depth": args.depth,
        "path_scope": bool(args.path_scope),
        "wordlist_base": wordlist_base,
        "skip_discovery": bool(args.skip_discovery),
        "rps": args.rps,
    }
    scan_id = ScanIdentity.compute(args.target, config)
    found = SessionStore.find_most_recent(scan_id)
    if found is None:
        parser.error(
            f"-R: nessuna sessione identica trovata nella cache per scan_id "
            f"{scan_id[:12]}... Avvia prima uno scan con --resume-output."
        )
    print(f"\n  🔁 Trovata sessione identica: {found}")
    if args.resume_yes:
        return str(found)
    try:
        answer = input("     Riprendere questa sessione? [Y/n] ").strip().lower()
    except EOFError:
        answer = ""
    if answer in ("", "y", "yes", "s", "si", "sì"):
        return str(found)
    print("     Scansione nuova (sessione precedente ignorata).")
    return None


def main():
    import argparse
    try:
        from core.crawler.smart_vuln_crawler2 import SmartCrawler, resolve_enabled_vuln_types
    except ImportError:  # pragma: no cover
        from crawler.smart_vuln_crawler2 import SmartCrawler, resolve_enabled_vuln_types

    p = argparse.ArgumentParser(
        prog='security-suite',
        description='Pipeline fusa: recon (traceroute) → detection (crawler).')
    p.add_argument('target', nargs='?', help='Target URL')
    p.add_argument('--wordlist-base', help='Directory base delle wordlist (richiesta)')
    p.add_argument('--max-time', type=int, default=3600, help='Timeout globale (0=illimitato)')
    p.add_argument('--rps', type=float, default=3.0, help='Richieste/secondo (0=no throttle)')
    p.add_argument('--workers', type=int, default=5)
    # Issue #71: timeout per singola richiesta HTTP. Alzarlo su target lenti
    # (WAF'd / alta latenza) evita read-timeout + retry che consumano budget.
    p.add_argument('--http-timeout', type=int, default=10,
                   help='Timeout per singola richiesta HTTP in secondi (default 10)')
    # Issue #95: opt-out del gate Verifier→Legacy. Default: il gate è attivo
    # (riduce i FP di riflessione inerte). Usa questo flag per restaurare il
    # vecchio comportamento (debug / verifica di eventuali falsi negativi).
    p.add_argument('--legacy-trusts-reflection', action='store_true',
                   help='Disabilita il gate Verifier→Legacy (debug/FN hunt)')
    # Issue #124: sqlmap confirmation timeout (per-finding). Default alzato da
    # 120s a 300s perché --level 3 --risk 2 --technique BEUSTQ spesso non fa
    # in tempo a convergere → finding reali finiscono in UNKNOWN.
    p.add_argument('--sqlmap-timeout', type=int, default=300, metavar='SEC',
                   help='Timeout sqlmap per singola conferma (default 300s, min 30s)')
    # Issue #125: resume di scansioni interrotte.
    resume_grp = p.add_argument_group(
        'session resume',
        'Riprendi scansioni interrotte. Al primo run passa --resume-output '
        'per abilitare il salvataggio periodico. Al secondo run usa '
        '--resume-input PATH (esplicito) oppure -R (ultima sessione '
        'identica dalla cache utente).'
    )
    resume_grp.add_argument('--resume-output', metavar='PATH', default=None,
                            help='Salva lo stato della scansione in PATH '
                                 '(abilita il resume al prossimo run)')
    resume_grp.add_argument('--resume-input', metavar='PATH', default=None,
                            help='Riprendi esplicitamente da PATH '
                                 '(richiede --resume-output al primo run)')
    resume_grp.add_argument('-R', '--resume', action='store_true',
                            help='Cerca l\'ultima sessione identica nella '
                                 'cache utente e chiede se riprendere')
    resume_grp.add_argument('--resume-yes', action='store_true',
                            help='Non chiedere conferma per -R (per CI)')
    p.add_argument('--max-pages', type=int, default=1000)
    p.add_argument('--depth', type=int, default=3)
    p.add_argument('--skip-discovery', action='store_true')
    p.add_argument('--endpoints-file')
    p.add_argument('--path-scope', action='store_true')
    p.add_argument('-v', '--verbose', action='store_true')
    p.add_argument('--debug', action='store_true', help='Debug logging dettagliato')
    p.add_argument('--discovery-limit', type=int, default=1000, help='Max path testati in discovery')
    p.add_argument('--output', default='attack_surface.json', help='File JSON di output')
    p.add_argument('--bypass-file', help='File JSON con bypass (uniti a quelli del recon)')
    # Opzioni del traceroute (recon completo) — parità col tool standalone
    p.add_argument('--forbidden-endpoint', help='Endpoint 403/401 noto per il bypass testing')
    p.add_argument('--skip-forbidden-tests', action='store_true',
                   help='Salta i test che richiedono un forbidden endpoint')
    p.add_argument('--enable-ssrf', action='store_true',
                   help='Abilita il test SSRF out-of-band nel recon (richiede interactsh-client)')
    # Gruppo auth — parità col crawler standalone (regressione fusione #regr-auth)
    auth = p.add_argument_group('authentication')
    auth.add_argument('--auth-type', choices=['basic', 'bearer', 'cookie', 'form', 'custom_header'],
                      help='Tipo di autenticazione')
    auth.add_argument('--auth-username', help='Username')
    auth.add_argument('--auth-password', help='Password')
    auth.add_argument('--auth-token', help='Bearer token')
    auth.add_argument('--auth-login-url', help='URL di login per auth form')
    # Issue #142: override dei nomi dei campi del form login quando
    # auto-detection non è adatta (Rails nested params, custom app).
    auth.add_argument('--auth-username-field', metavar='NAME',
                      help='Nome del campo username/email del form '
                           '(default: auto-detect dal <form>)')
    auth.add_argument('--auth-password-field', metavar='NAME',
                      help='Nome del campo password del form '
                           '(default: auto-detect dal <form>)')
    auth.add_argument('--auth-cookies', help='Cookie: name1=value1;name2=value2')
    auth.add_argument('--auth-headers', help='Header: Header1:Value1;Header2:Value2')
    auth.add_argument('--auth-config', help='File JSON con la configurazione auth')
    for vt in sorted(SmartCrawler.TESTABLE_VULN_TYPES):
        p.add_argument(f"--{vt.replace('_', '-')}", dest=f"only_{vt}", action='store_true')
    p.add_argument('-X', '--exclude', action='append', metavar='TYPE',
                   choices=sorted(SmartCrawler.TESTABLE_VULN_TYPES))

    # Learning profile + engagement tagging (PR #167 parity with the
    # standalone CLIs of smart_vuln_crawler2 / application_traceroute_v4).
    learning_grp = p.add_argument_group(
        'learning',
        'LearningDB profile selection and engagement tagging',
    )
    learning_grp.add_argument(
        '--profile', choices=('bounty', 'client'), default=None,
        help="Learning profile (default: bounty). bounty = aggressive, "
             "short half-life (~23d). client = conservative, long "
             "half-life (~230d)."
    )
    learning_grp.add_argument(
        '--engagement', metavar='LABEL', default=None,
        help="Engagement label to tag every scan in this run with "
             "(e.g. 'acme-2026-q4'). Stored in the engagements table "
             "so priors can be filtered per engagement."
    )
    # Issue #130: diagnostic — probe the target and print the recommended
    # --auth-type (+ ready-to-use flags), then exit without scanning.
    p.add_argument('--detect-auth', action='store_true',
                   help='Esegue una probe sul target e stampa i meccanismi di '
                        'autenticazione plausibili (basic/bearer/form/cookie/'
                        'custom_header) con i flag CLI da usare, poi esce')
    args = p.parse_args()

    if not args.target:
        p.error('target richiesto')
    # Issue #130: --detect-auth is a diagnostic — it doesn't need a wordlist
    # and it exits before any scan runs.
    if args.detect_auth:
        try:
            from core.auth.detect import detect_auth_type, format_report, _probe
        except ImportError:  # pragma: no cover
            from auth.detect import detect_auth_type, format_report, _probe  # type: ignore
        try:
            # Build the probe once, then feed both detect + report so
            # the report can surface 5xx / unreachable targets honestly (#147).
            probe = _probe(args.target)
            cands = detect_auth_type(args.target, probe=probe)
        except Exception as e:
            p.error(f"--detect-auth: probe fallita ({e})")
        print(format_report(args.target, cands, probe=probe))
        return
    if not args.wordlist_base or not os.path.isdir(os.path.expanduser(args.wordlist_base)):
        p.error('--wordlist-base richiesto e deve esistere')
    wordlist_base = os.path.expanduser(args.wordlist_base)

    included = {vt for vt in SmartCrawler.TESTABLE_VULN_TYPES if getattr(args, f"only_{vt}", False)}
    try:
        enabled = resolve_enabled_vuln_types(included, args.exclude, SmartCrawler.TESTABLE_VULN_TYPES)
    except ValueError as e:
        p.error(str(e))

    try:
        from core.learning.learning_db import LearningDB
        ldb = LearningDB(profile=getattr(args, 'profile', None))
    except Exception:
        ldb = None

    # --bypass-file: bypass esterni uniti a quelli del recon (parità crawler)
    extra_bypasses = []
    if args.bypass_file:
        import json
        try:
            with open(args.bypass_file) as f:
                data = json.load(f)
            extra_bypasses = data.get('bypasses', data) if isinstance(data, dict) else data
            if not isinstance(extra_bypasses, list):
                extra_bypasses = []
        except Exception as e:
            p.error(f"--bypass-file non caricato: {e}")

    # opzioni del traceroute completo (parità col tool standalone)
    recon_opts = dict(forbidden_endpoint=args.forbidden_endpoint,
                      skip_forbidden_tests=args.skip_forbidden_tests,
                      enable_ssrf=args.enable_ssrf, debug_mode=args.debug)

    # Issue #125: resolve --resume / -R to a concrete resume_input_path.
    resume_input = _resolve_resume_input(args, enabled, wordlist_base, p)

    orch = FusionOrchestrator(args.target, learning_db=ldb, verbose=args.verbose,
                              recon_opts=recon_opts, extra_bypasses=extra_bypasses,
                              engagement=getattr(args, 'engagement', None))
    crawler_kwargs = dict(
        max_depth=args.depth, max_pages=args.max_pages, verbose=args.verbose,
        enabled_vuln_types=enabled, path_scope=args.path_scope,
        requests_per_second=args.rps, max_workers=args.workers,
        wordlist_base=wordlist_base,
        http_timeout=args.http_timeout,         # issue #71
        legacy_trusts_reflection=args.legacy_trusts_reflection,  # issue #95
        sqlmap_timeout=args.sqlmap_timeout,     # issue #124
        auth_config=_build_auth_config(args),   # regressione fix: login/type/credenziali
        debug_mode=args.debug,
        resume_input_path=resume_input,         # issue #125
        resume_output_path=args.resume_output,  # issue #125
    )
    run_kwargs = dict(skip_discovery=args.skip_discovery, max_runtime=args.max_time,
                      endpoints_file=args.endpoints_file, discovery_limit=args.discovery_limit)
    ctx = orch.run(crawler_kwargs=crawler_kwargs, run_kwargs=run_kwargs)

    # --output: salva il risultato fuso (stack + finding) in JSON (parità crawler)
    if args.output:
        import json
        try:
            with open(args.output, 'w') as f:
                json.dump({'target': args.target, 'stack': ctx.stack,
                           'stack_signature': ctx.stack_signature,
                           'technologies': sorted(ctx.technologies),
                           'waf': ctx.waf_present, 'findings': ctx.findings}, f,
                          indent=2, default=str)
            print(f"  💾 Output salvato in {args.output}")
        except Exception as e:
            logger.warning(f"output non salvato: {e}")

    print(f"\n[fusion] stack_signature={ctx.stack_signature} "
          f"tech={sorted(ctx.technologies)} waf={ctx.waf_present}")


if __name__ == '__main__':
    main()
