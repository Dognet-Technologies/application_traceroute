# Changelog

Tutte le modifiche rilevanti al progetto sono documentate in questo file.
Formato: [Semantic Versioning](https://semver.org/) — `MAJOR.MINOR.PATCH`

---

## [5.20.6] — 2026-12-13

Release raggruppa 5.18.25 → 5.20.6: autenticazione end-to-end, resume delle scansioni, parser wordlist meno rumoroso, diagnostici per il login.

### Autenticazione

#### Aggiunto
- **`--detect-auth`** (fusion CLI) — probe anonima sul target che classifica il meccanismo di login (`basic / bearer / form / cookie / custom_header`), stampa evidenze e flag CLI pronti all'uso. (#130)
- **Curl di retrieval per-tipo** nel report di `--detect-auth`: HEAD per cookie guest, POST login per form, esempi per basic/bearer/custom_header. (#132)
- **Curl di login per-sito**: estrae i nomi veri degli `<input>` dal form HTML (identificatore + password + hidden), usa `--data-urlencode` per gestire special-char. (#140)
- **Flusso two-step con CSRF**: quando il form ha un hidden token (CSRF / `_token` / `authenticity_token` / `xsrf`), il curl suggerito fa GET → grep del token → POST con credenziali + token. (#140)
- **Curl autenticato per il candidate cookie**: quando sono rilevati sia form sia cookie, il cookie candidate propone anche il POST di login per catturare una sessione autenticata, non solo la guest. (#138)
- **Nuovi flag CLI** `--auth-username-field NAME` e `--auth-password-field NAME` per override dell'auto-detect dei campi form. (#142)

#### Risolto
- **Re-auth loop del crawler**: auto-detecta i nomi dei campi dal form invece di forzare `username`/`password`. Priorità: CLI > auto-detect > legacy fallback. (#142)
- **`_check_login_success`**: rifiuta final URL con marker di fallimento (`status=failed`, `error=1`, `login_failed`, `errno=`, …) e riconosce `signin`/`login`/`auth`/`session` come login-page (prima solo `login` → false-positive su `signin.php?status=failed`). (#142)

### Resume scansioni

#### Aggiunto
- **`--resume-output PATH`** — al primo run salva periodicamente lo stato (queue, visited, findings) e forza un flush a scan-end / abort. (#125)
- **`--resume-input PATH`** — al secondo run riprende esplicitamente da PATH. (#125)
- **`-R` / `--resume`** — auto-discovery dell'ultima sessione identica nella cache utente (`~/.cache/security-suite/sessions/`) con conferma interattiva. `--resume-yes` skippa il prompt per CI. (#125)
- Scan identity SHA-256 (target + sorted canonical options) — un resume rifiuta di caricare stato da config diverse. (#125)
- Modulo `core/session/resume.py` con `ScanIdentity`, `SessionState`, `SessionStore` (atomic save, find_most_recent).

### Wordlist / payload loader

#### Risolto
- **`.md` extraction code-fence-only**: per i file Markdown nel wordlist_map vengono processate solo le righe dentro ```` ``` ```` fenced blocks. Risultato sui 30 README.md di PayloadsAllTheThings: 469 → 44 noise lines (30% → 4.8%). File su disco invariati. (#136)
- **Filtro markdown-noise esteso** (#134):
  - Link-list items con suffisso descrittivo: `* [tool](url) - description`
  - Numbered list: `1. Size of a string`
  - Blockquote: `> XPath Injection is...`
  - Prose: ≥15 char + 3+ parole + zero injection-chars
  - Template placeholder: `CHAR_HERE`, `SIZE_INT`, `INT_ORD_*`, `__TIME__`, `__INT__`, `__COLUMN__`, `__TABLE__`
  - Variable concatenation: `" +var+ "`

### Timeout e qualità scan

#### Aggiunto
- **`--sqlmap-timeout SEC`** (default 300 s, floor 30 s) per la conferma sqlmap dei finding SQLi. (#124)

### Documentazione

#### Aggiornato
- README allineato alla 5.20 con sezione "What's new" aggiornata.
- `docs/MANUAL.md` aggiornato per auth autodetect, campi form, flusso CSRF two-step, override `--auth-*-field`.

---

## [3.5.5] — 2026-03-11

### SmartCrawler (`SmartCrawler/smart_vuln_crawler2.py`)

#### Aggiunto
- **`SemanticResponseDiffer`** — confronto semantico delle risposte HTTP che normalizza
  CSRF token, session ID, timestamp e cache buster prima del diff. Riduce i falsi positivi
  causati da contenuto dinamico della pagina.
- **`RateLimiter`** — token bucket thread-safe con jitter randomico (default 30%) per
  distribuire le richieste in modo da evitare pattern detection da WAF.
- **`PerformanceMonitor`** — traccia richieste HTTP, payload testati, vulnerabilità trovate
  e utilizzo memoria (psutil opzionale). Stats loggate a fine scansione.
- **`LRUCache`** — cache con limite di dimensione (default 5000 entry) per evitare memory
  leak su scansioni lunghe.
- **`SmartCrawler.should_test_parameter()` / `mark_parameter_tested()`** — deduplication
  basata su LRU: evita di ritestare lo stesso (endpoint, param, vuln_type) su pagine diverse.
- **`VulnerabilityLogger.VULN_METADATA`** — mapping completo vuln_type → CWE ID, OWASP
  category, CVSS score, severity per SQLi/XSS/RCE/LFI/RFI/SSTI/XXE/SSRF/IDOR/OPEN_REDIRECT/CSRF.
- **`VulnerabilityLogger.SEVERITY_ICONS`** — icone colorate (🔴🟠🟡🟢) per output terminale.
- **`VulnerabilityLogger.confidence_bar()`** — barra visuale di confidenza `[████████░░] 80%`.
- **`VulnerabilityLogger.detect_false_positive_indicators()`** — segnala 403/404/redirect
  come possibili falsi positivi nel JSON di output.
- **`VulnerabilityLogger.generate_verification_hint()`** — genera comandi sqlmap/dalfox/
  commix/tplmap/curl pronti all'uso per ogni finding.
- **`__version__ = "3.5.5"`** nel modulo.
- Epilog argparse con esempi di utilizzo e workflow tipico.

#### Modificato
- `log_vulnerability()` — ora include severity, CVSS, CWE, OWASP, false positive indicators
  e verification hint nel JSON. Log line arricchita con severity icon e CVSS score.
- `SmartCrawler.__init__` — inizializza `perf_monitor`, `rate_limiter`, `_tested_params`.
- `test_vulnerability_immediately()` — controlla deduplication prima di ogni test.
- Argparse `description` aggiornata a `v3.5.5`.

#### Corretto
- Rimossi 3 metodi `get_output_dir()` / `get_summary()` duplicati in `VulnerabilityLogger`
  (bug preesistente).
- Spaziatura e whitespace irregolari nel corpo di `VulnerabilityLogger` (accessi
  `self. vuln_file`, `method. upper()`, etc.).

### Application Traceroute (`Application_tracereout_3.5/application_traceroute_v3.5.py`)

#### Modificato
- Versione aggiornata da `v3.5-dev` a `v3.5.5` nel docstring, nel banner di avvio,
  nel report testuale e nella descrizione argparse.

### Documentazione

#### Aggiunto
- **`CHANGELOG.md`** — questo file.

#### Modificato
- **`README.md`** — riscritto: workflow a 3 step, reference dei 3 tool con usage completo,
  diagramma architetturale aggiornato, tabella moduli, sezione "Novità in v3.5.5",
  requisiti aggiornati (rimossi scipy/scikit-learn/rich/click/matplotlib non usati).

---

## [3.5.0] — 2026-01-xx

### Aggiunto
- Application Traceroute con Bayesian bypass inference
- Semantic bypass engine con algoritmo genetico (7 operatori di mutazione)
- Graph attack planner con A* search e Nash equilibrium
- SmartCrawler con BehavioralContextEngine e multi-type authentication
- Intelligent Bypass Validator v5.0

---

## [3.0.0] — 2025-xx-xx

### Aggiunto
- Prima release pubblica
- Stack fingerprinting base
- Bypass generation senza validazione statistica
