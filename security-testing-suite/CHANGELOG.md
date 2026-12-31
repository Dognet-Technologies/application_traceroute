# Changelog

All notable changes to Application Stack Traceroute will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased] — branch `add_more_vulncheck`

### Added
- **Server-Side Prototype Pollution detector** (`core/detection/prototype_pollution_context.py`) — Node.js SSPP with 4 techniques: `PROTO_JSON`, `PROTO_QUERY`, `CONSTRUCTOR_CHAIN` (HackerOne #1127498 bypass), `PROTO_DOT` (Fastify). Confirmation is structural (random marker in a follow-up clean request). Dispatched per-endpoint; gated on Node/JS tech fingerprint or JSON Content-Type.
- **CORS misconfiguration detector** (`core/detection/cors_context.py`) — header-layer probe with 6 techniques: `ORIGIN_REFLECT`, `ORIGIN_NULL`, `SUFFIX_TRUST`, `PREFIX_TRUST`, `SUBDOMAIN_WILD`, `PRE_FLIGHT_OPEN` (wildcard-with-credentials OR GET-strict-OPTIONS-lax). Dispatched per-endpoint; findings cumulative.
- **Mass Assignment detector** (`core/detection/mass_assignment_context.py`) — parameter tampering with 3 tiers: `FIELD_REFLECTED` (POST response echoes injected field), `FIELD_PERSISTED` (follow-up GET reveals field, follows `Location:` / JSON `id`), `STATUS_FLIP` (boolean-shaped sensitive field flips status class). Wordlist: 13 sensitive fields (`role=admin`, `isAdmin=true`, `verified=true`, `premium=true`, `balance=999999`, `permissions=*`, etc.). Dispatched per-endpoint on POST/PATCH/PUT. DESTRUCTIVE (up to 14 records created per endpoint).
- **CLI selection grammar** extended to the three new detectors via the existing `TESTABLE_VULN_TYPES` auto-generator: `--prototype-pollution`, `--cors`, `--mass-assignment` act as inclusion filters (same shape as `--xss`, `--sqli`); `-X prototype_pollution`, `-X cors`, `-X mass_assignment` exclude from a run. Default (no flag) keeps all three enabled; use `-X mass_assignment` on production-like targets to skip the destructive INSERT-creating probe.
- **Unit tests**: 81 new tests covering the three detectors (plain-assert, pytest-compatible, standalone-runnable) with FP guards for strict backends.

### Fixed
- `WordlistMapper.load_payloads_from_files` silently dropped every `.md` payload — called `self._substitute_wordlist_placeholders` but the method existed only on `SmartCrawler`, so an `AttributeError` was swallowed by the outer `try/except`. Mirrored the method onto `WordlistMapper` (consistent with existing mirror pattern in `extensions/payload_manager.py`). Impact: 10 wordlist regression tests that had been failing silently are now green.
- `cors_context._host_of`: scheme match was case-sensitive (`HTTPS://host/` returned `'https'`) — fixed by case-folding the scheme prefix check.
- `mass_assignment_context._field_present_in_body`: `\bfield\b` matched dotted paths (`console.role` matched `role`) — tightened to `(?<![.\w])field(?!\w)`.
- `test_vuln_box_wrap_end_to_end`: stub `vuln_logger` was missing the `compute_effective_findings` return value introduced in commit `732341c`; test crashed on the 5-tuple unpack. Configured the mock.

### Internal
- SSPP docstring documents the persistent-pollution side effect (random markers remain on `Object.prototype` until the server process restarts).
- SSPP driver `probe()` signature simplified to `Callable[[], Optional[str]]` (follow-up was already key-agnostic; the parameter was misleading).

---

## [4.0.1] - 2026-03-28

### Fixed
- **security-traceroute**: crash `KeyError: 'api_gateway'` on targets with missing API gateway layer
- **security-traceroute**: 4 false-positive bypass reports with improved diagnostics
- **security-traceroute**: output path now always resolved to canonical `results/` directory regardless of invocation path
- **security-crawler**: `--auth-url` / `--auth-data` flags removed from docs (never existed); correct flags are `--auth-login-url`, `--auth-username`, `--auth-password`
- **README**: Testing section example used wrong flag names (`--auth-url`, `--auth-data`) — corrected
- **README**: added 14 practical usage examples with correct flag names and defaults
- **Code**: removed `create_mock_response` from public package API (`extensions/vulnerability` and `extensions/response`) — it is a test helper, not part of the public interface

### Added
- **security-traceroute**: `--debug` flag — logs all HTTP I/O, headers and data flows to `debug_*.json` in the results directory
- **security-traceroute**: `--debug` documented in CLI options reference

### Internal Engineering Decisions Log

#### CMS Detection & Path Normalization False-Positive Filter
**Problema:** il CMS detector produceva false positive su path normalizzati
(`/admin/..` → `/` con HTTP 200 interpretato come bypass).
**Soluzione adottata:** fingerprint della homepage al momento dell'init; qualsiasi
risposta 200 viene confrontata col fingerprint prima di essere registrata come bypass.
**Scartato:** soglia statica sulla lunghezza della risposta — troppo fragile su siti
con contenuto dinamico.

#### Bypassability Score — da hardcoded a dinamico
**Problema:** `_assess_bypassability()` restituiva valori fissi per tipo di errore
(es. `authz_error` → sempre 65%) indipendentemente dalla confidence della classificazione.
**Soluzione adottata:** score dinamico = `0.5 + (ceiling - 0.5) × confidence`, con
convergence bonus (+3 pp per ogni classificatore aggiuntivo che concorda su un block-type),
cappato al ceiling del tipo primario.
**Scartato:** usare direttamente il campo `confidence` del classificatore come score —
non tiene conto del fatto che tipi diversi hanno bypassabilità intrinseche diverse.

#### Selezione candidati evolutivi — da slice a selezione diversificata
**Problema:** `evolved_candidates[:10]` testava sempre i primi 10 candidati, tutti
prodotti dai primi 1-2 operatori (case_swap + encoding_layer); gli operatori più
interessanti (unicode, null_byte, double_encoding) non venivano mai testati.
**Soluzione adottata:** selezione che garantisce almeno un candidato per operatore
(copertura di tutti e 7), poi riempie fino a 15 candidati con i rimanenti.
**Scartato:** ordinamento per "atteso più efficace" senza dati storici — senza SQLite
qualsiasi ranking a priori è arbitrario quanto lo slice originale.

#### Nodo SSRF nella graph chain — executor mancante
**Problema:** `ssrf_attempt` era nel percorso ottimale A* ma non aveva entry in
`technique_mapping`; veniva silenziosamente saltato senza output.
**Soluzione adottata:** aggiunto ramo `else` con log `[~] No executor (skipped)`;
il feedback di execution non viene registrato per quel nodo (non si abbassa la sua
probabilità senza averlo effettivamente testato).
**Scartato:** rimuovere il nodo dal grafo — SSRF è un vettore reale e il nodo serve
anche come waypoint per il calcolo delle probabilità della catena.

#### Adaptive Replanning output — sempre stampato, mai informativo
**Problema:** `🔄 Adaptive Replanning...` veniva sempre stampato ma il blocco interno
era condizionato a `if adapted_plan['optimal_path'] != attack_plan['optimal_path']`,
che è quasi sempre falso (A* trova lo stesso percorso dopo il Bayesian update delle prob).
**Soluzione adottata:** il blocco mostra sempre il confronto before/after delle
probabilità, sia che il percorso cambi sia che rimanga invariato.

#### Validazione risultati attack chain — modulo esistente vs nuovo
**Problema:** i risultati della graph chain e del semantic bypass non venivano validati.
**Valutato:** `BypassValidator` (semplice, già in v4) — singola re-request, solo
status code 2xx, nessuna analisi differenziale.
**Soluzione adottata:** `IntelligentBypassValidator` esistente — multi-strategy retry,
Bayesian inference, ResponseDifferentialAnalyzer già inizializzato. Integrato via
`_confirm_chain_hit()` helper; condivide session e rate-limiter senza request aggiuntive
all'init. I bypass confermati vengono upgradeati a severity `CRITICAL` e il
`differential_score` passato a `learn_from_success` usa la probability reale del validator.
**Scartato:** sviluppare un validator apposito per la chain — non necessario, il modulo
esistente copre già tutti i casi.

#### Apprendimento strategie IntelligentBypassValidator — in-memory
**Stato attuale:** `successful_strategies` è `dict {category: strategy}` in-memory,
si azzera a ogni sessione, sovrascrive sempre con l'ultima vincente.
**Decisione:** mantenere così fino alla 4.5.0 dove verrà introdotta persistenza SQLite
(vedi sezione v4.5.0 nel roadmap). Persistere il modello attuale prima di ridisegnarlo
come `{category: {strategy: count}}` non avrebbe senso.

---

## [4.0.0] - 2026-02-18

### 🎉 Major Release - Complete Rewrite

This release represents a complete evolution of the tool with unified architecture and production-grade features.

### Added
- **Unified Security Testing Suite**: Combined traceroute + scanner in cohesive workflow
- **Intelligent Behavioral Analysis**: Parameter behavior detection (database, file ops, reflection, command exec)
- **Advanced Pattern Matching**: 
  - Parameter normalization (camelCase → snake_case)
  - Compound pattern detection (e.g., `product_search_query`)
  - Typo and abbreviation matching (e.g., `usrname`, `pwd`)
- **Recursive Wordlist Scanner**: 
  - Automatically finds ALL relevant wordlists
  - Technology-aware payload selection (MySQL vs PostgreSQL)
  - 150+ payloads per vulnerability type (was 10-30)
- **New Vulnerability Categories**:
  - CSRF (Cross-Site Request Forgery)
  - CRLF (HTTP Response Splitting)
  - XPath Injection
  - SSTI (Server-Side Template Injection) - Enhanced
  - XXE (XML External Entity)
- **Vulnerability Verifier System**: Evidence-based confidence scoring
- **Mutation Engine**: Automated payload variation generation
- **Enhanced Authentication**: Form, Basic, Bearer, Custom auth support
- **Debug Logger**: Complete HTTP I/O tracing for troubleshooting
- **Performance Monitoring**: Real-time metrics and statistics

### Changed
- **Detection Rate**: +114% improvement (7 → 15 vulnerabilities on DVWA)
- **Pattern Coverage**: 5x more parameter patterns (SQL: 14 → 45+, LFI: 12 → 50+)
- **Payload Capacity**: 5x more payloads per type (30 → 150+)
- **Speed**: 2x faster with optimized threading and rate limiting
- **Stability**: 99.9% success rate (1 error in 1269 requests)
- **Memory Efficiency**: < 100MB for typical scans

### Fixed
- XSS detection false positives (payload length filter)
- Boolean SQLi baseline value bug (now uses real parameter value)
- Parameter deduplication (increased from 3 to 20 URLs per parameter)
- Confidence threshold tuning (from 50 to 40 for edge cases)
- Session management improvements

### Performance
- **testphp.vulnweb.com**: 27 vulnerabilities in 21.7 minutes
- **DVWA**: 15 vulnerabilities in 18 minutes
- **Request Rate**: Stable 1.0 req/s with rate limiting
- **Memory**: 76 MB average, 145 MB peak

### Technical Improvements
- Complete refactoring to modular architecture
- Separated concerns: analyzer, verifier, mutation, bypass
- Comprehensive error handling and logging
- Type hints and documentation throughout codebase
- Production-ready code quality

---

## [3.5.0] - 2025-XX-XX (Previous Stable)

### Overview
Last stable release of the separated tools architecture.

### Tools
- `application_traceroute.py` - Infrastructure fingerprinting
- `smart_crawler.py` - Basic vulnerability scanning

### Features
- Infrastructure mapping (CDN, WAF, Proxy, Backend)
- Parser discrepancy detection (basic)
- Manual bypass configuration
- XSS and SQLi detection (basic)
- Simple crawling (no behavioral analysis)

### Limitations
- Separate tools requiring manual workflow
- Limited wordlist support (hardcoded paths)
- Basic pattern matching (exact names only)
- ~30 payloads per vulnerability type
- No mutation or bypass automation
- Limited authentication support

---

## [3.0.0] - 2025-XX-XX

### Added
- Initial public release
- Application stack fingerprinting
- Basic bypass detection
- Simple payload testing

---

## [Unreleased] - Future Roadmap

### Planned for v4.5.0

#### 🧠 SQLite Persistence for Adaptive Learning

**Decision:** Aggiungere persistenza SQLite all'`IntelligentBypassValidator` per rendere
l'apprendimento delle strategie di validazione cross-sessione e per-target.

**Contesto:** Attualmente `successful_strategies` in `IntelligentBypassValidator` è un
semplice `dict {category: strategy}` in-memory: si azzera a ogni run e sovrascrive sempre
con l'ultima strategia vincente senza contare le frequenze.

**Schema minimo pianificato:**
```sql
CREATE TABLE strategy_success (
    category     TEXT NOT NULL,
    strategy     TEXT NOT NULL,
    target_hash  TEXT NOT NULL,  -- hash(netloc), non l'URL reale
    count        INTEGER DEFAULT 1,
    last_seen    DATETIME,
    PRIMARY KEY (category, strategy, target_hash)
);
```

**Decisioni prese:**
- `target_hash = hash(netloc)`: l'apprendimento deve essere per-target perché una
  strategia che funziona su un nginx misconfigured non è generalizzabile
- Due pesi in `_get_ordered_strategies()`: score per-target (peso alto) + score globale
  aggregato su tutti i target (peso basso) per favorire la generalizzazione progressiva
- Il modello attuale `{category: strategy}` va sostituito con `{category: {strategy: count}}`
  prima di persistere, per avere ranking robusto invece di sovrascrittura
- TTL/decay da definire: pattern appresi oltre N mesi vanno svalutati (target può
  cambiare configurazione)

**Decisioni scartate:**
- JSON su disco (come fa `VulnerabilityVerifier`): troppo lento in lettura/scrittura
  per una struttura che viene aggiornata a ogni bypass confermato
- Persistenza immediata senza ridisegnare il modello: salvare l'attuale dict su SQLite
  così com'è perpetuerebbe il limite "ultima vincente sovrascrive tutto"
- Store unificato VulnerabilityVerifier + IntelligentBypassValidator in un unico DB nella
  stessa sessione: valutare nella 4.5.0 se conviene condividere lo stesso file SQLite

---

### Planned for v4.1.0
- [ ] Python package installation (`pip install application-traceroute`)
- [ ] Setup.py for easy installation
- [ ] Docker container support
- [ ] Web UI dashboard (optional)
- [ ] Real-time reporting to Slack/Discord

### Planned for v4.2.0
- [ ] Machine learning-based vulnerability prediction
- [ ] GraphQL API support
- [ ] WebSocket testing
- [ ] gRPC protocol support
- [ ] Enhanced mobile app testing

### Planned for v5.0.0
- [ ] Distributed scanning architecture
- [ ] Cloud deployment options (AWS, GCP, Azure)
- [ ] API for integration with CI/CD pipelines
- [ ] Advanced reporting with charts and graphs
- [ ] Team collaboration features

---

## Migration Guide

### Upgrading from v3.5 to v4.0

**Breaking Changes:**
- Tools are now `smart_vuln_crawler2.py` (was `smart_crawler.py`)
- Command-line arguments have changed
- Output format is now JSON (was mixed)

**Migration Steps:**

1. **Update command line**:
```bash
# OLD (v3.5)
python3 smart_crawler.py target.com --scan

# NEW (v4.0)
python3 smart_vuln_crawler2.py https://target.com --max-pages 100
```

2. **Update authentication**:
```bash
# OLD (v3.5)
--login-url=... --username=... --password=...

# NEW (v4.0+)
--auth-type form --auth-login-url "..." --auth-username "..." --auth-password "..."
```

3. **Update output parsing**:
```bash
# OLD (v3.5)
Results in mixed text format

# NEW (v4.0)
results/target_timestamp/vulnerabilities_*.json
```

4. **Update wordlists**:
```bash
# OLD (v3.5)
Hardcoded paths in code

# NEW (v4.0)
--wordlist-base /path/to/wordlists
# OR auto-detected from common locations
```

### Feature Parity Matrix

| Feature | v3.5 | v4.0 |
|---------|------|------|
| Infrastructure Mapping | ✅ | ✅ |
| XSS Detection | ✅ | ✅ (Enhanced) |
| SQLi Detection | ✅ | ✅ (Enhanced) |
| RCE Detection | ✅ | ✅ (Enhanced) |
| LFI Detection | ✅ | ✅ (Enhanced) |
| CSRF Detection | ❌ | ✅ |
| SSTI Detection | ❌ | ✅ |
| XPath Detection | ❌ | ✅ |
| CRLF Detection | ❌ | ✅ |
| XXE Detection | ❌ | ✅ |
| Behavioral Analysis | ❌ | ✅ |
| Pattern Matching | Basic | Advanced |
| Wordlist Support | Limited | Comprehensive |
| Mutation Engine | ❌ | ✅ |
| Auth Support | Basic | Advanced |
| JSON Output | ❌ | ✅ |

---

## Version Numbering

We follow Semantic Versioning:
- **MAJOR** (4.x.x): Breaking changes, architecture changes
- **MINOR** (x.1.x): New features, backward compatible
- **PATCH** (x.x.1): Bug fixes, minor improvements

---

## Support

For questions about specific versions:
- v4.0: [GitHub Issues](https://github.com/yourusername/application_traceroute/issues)
- v3.5: Legacy support only (critical bugs only)
- < v3.0: No longer supported

---

**Note**: This changelog covers major versions. For detailed commit history, see [Git Log](https://github.com/yourusername/application_traceroute/commits/main).
