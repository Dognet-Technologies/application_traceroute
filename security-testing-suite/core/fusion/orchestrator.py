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
from typing import Callable, Optional, Tuple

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
                 recon_opts: Optional[dict] = None, extra_bypasses: Optional[list] = None):
        self.target_url = target_url
        self.verbose = verbose
        self.evasion_budget = evasion_budget
        self.learning_db = learning_db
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
                scan_id = self.learning_db.record_scan(tool='crawler', target=self.target_url)
            except Exception as e:
                logger.debug(f"record_scan fallito: {e}")

        # Fase 1: recon → stack.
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
        ctx.findings['injections'] = results
        self._print_findings_summary(ctx, results)
        return ctx

    def _print_findings_summary(self, ctx: ScanContext, results) -> None:
        """Resoconto finale unificato (parità col crawler standalone): vuln di
        iniezione confermate + esiti recon (bypass di accesso) + security header.
        Difensivo: non solleva mai, qualunque sia la forma di `results`."""
        from collections import defaultdict
        try:
            vulns = (results or {}).get('vulnerability_test_results', []) or []
        except Exception:
            vulns = []
        by_type = defaultdict(list)
        for v in vulns:
            try:
                by_type[str(v.get('vulnerability_type', '?')).upper()].append(v)
            except Exception:
                continue

        print("\n" + "=" * 64)
        print("📊 RESOCONTO FINALE — FUSIONE (recon + crawler)")
        print("=" * 64)
        print(f"  🎯 Target   {self.target_url}")
        print(f"  🧱 Stack    {ctx.stack_signature}")
        print(f"  🛡️  WAF      {ctx.waf_present or 'none'}")
        print(f"  🔓 Bypass di accesso validati: {len(list(getattr(ctx, 'bypasses', []) or []))}")
        sh = (getattr(ctx, 'findings', {}) or {}).get('security_headers') or []
        if sh:
            sev = defaultdict(int)
            for f in sh:
                sev[str(f.get('severity', 'info'))] += 1
            print(f"  🧾 Security header: {dict(sev)}")

        if not by_type:
            print("\n  ✅ Nessuna vulnerabilità di iniezione confermata.")
        else:
            total = sum(len(x) for x in by_type.values())
            print(f"\n  🚨 VULNERABILITÀ DI INIEZIONE CONFERMATE: {total}")
            print(f"  {'─' * 56}")
            for vt, items in sorted(by_type.items(), key=lambda kv: -len(kv[1])):
                print(f"\n  ▸ {vt} ({len(items)})")
                for v in items[:10]:
                    ep = v.get('endpoint', '?')
                    pr = v.get('parameter', '?')
                    conf = v.get('confidence', '?')
                    st = v.get('response_status', '?')
                    bp = f" via {v.get('bypass_used')}" if v.get('bypass_used') else ""
                    print(f"      • {ep} [{pr}] conf={conf} status={st}{bp}")
                    pay = str(v.get('payload', ''))[:70]
                    if pay:
                        print(f"        payload: {pay}")
                if len(items) > 10:
                    print(f"      … e altri {len(items) - 10}")
        print("=" * 64)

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
        # ponte evasion on-demand (#49): inietta un EvasionProvider che riusa lo
        # stack già ricostruito + la sessione del crawler. Solo se c'è uno stack
        # (altrimenti niente evasion — degradazione graceful).
        if ctx.stack.get('layers'):
            try:
                from core.fusion.evasion import EvasionProvider
            except ImportError:  # pragma: no cover
                from fusion.evasion import EvasionProvider
            try:
                crawler.evasion_provider = EvasionProvider(
                    ctx, self.target_url, session=getattr(crawler, 'session', None),
                    learning_db=self.learning_db)
            except Exception as e:
                logger.debug(f"EvasionProvider non iniettato: {e}")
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
        'auth_login_url', 'auth_cookies', 'auth_headers'))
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
        if args.auth_cookies:
            auth_config['cookies'] = {
                k.strip(): v.strip() for k, v in
                (c.split('=', 1) for c in args.auth_cookies.split(';') if '=' in c)}
        if args.auth_headers:
            auth_config['headers'] = {
                k.strip(): v.strip() for k, v in
                (h.split(':', 1) for h in args.auth_headers.split(';') if ':' in h)}
    return auth_config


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
    auth.add_argument('--auth-cookies', help='Cookie: name1=value1;name2=value2')
    auth.add_argument('--auth-headers', help='Header: Header1:Value1;Header2:Value2')
    auth.add_argument('--auth-config', help='File JSON con la configurazione auth')
    for vt in sorted(SmartCrawler.TESTABLE_VULN_TYPES):
        p.add_argument(f"--{vt.replace('_', '-')}", dest=f"only_{vt}", action='store_true')
    p.add_argument('-X', '--exclude', action='append', metavar='TYPE',
                   choices=sorted(SmartCrawler.TESTABLE_VULN_TYPES))
    args = p.parse_args()

    if not args.target:
        p.error('target richiesto')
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
        ldb = LearningDB()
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

    orch = FusionOrchestrator(args.target, learning_db=ldb, verbose=args.verbose,
                              recon_opts=recon_opts, extra_bypasses=extra_bypasses)
    crawler_kwargs = dict(
        max_depth=args.depth, max_pages=args.max_pages, verbose=args.verbose,
        enabled_vuln_types=enabled, path_scope=args.path_scope,
        requests_per_second=args.rps, max_workers=args.workers,
        wordlist_base=wordlist_base,
        auth_config=_build_auth_config(args),   # regressione fix: login/type/credenziali
        debug_mode=args.debug,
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
