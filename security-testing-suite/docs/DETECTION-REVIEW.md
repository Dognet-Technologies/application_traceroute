# Code review — flusso di detection (`ProgressiveStackAnalyzer`)

> Branch `feature/stack-detection-rework` · review via agente `python-reviewer`.
> `✅` = verificato a mano sul codice. Line ±3.

## Radici verificate (fix più alto impatto)
- **F2 ✅ CRITICAL — schema WAF morto.** `deep_waf_fingerprinting` legge `block_patterns` e
  `response_signatures`, chiavi che il WAF DB **non definisce** (definisce `body_patterns`,
  `response_codes`, `cookies`, `error_pages`, mai letti). ⇒ un WAF si rileva **solo** via regex
  header; 80+ richieste di payload d'attacco non aggiungono mai confidence; cookie Wordfence/Sucuri
  e il 403 di baseline ignorati.
- **F5 ✅ CRITICAL — falso positivo mysql.** `deep_database_fingerprinting` soglia `>= 30`;
  `X-Powered-By: PHP` dà `tech_headers` +15 **+** `backend_correlation` +15 = 30 ⇒ `mysql_mariadb`
  come layer senza alcuna evidenza DB diretta.
- **F14 ✅ HIGH — timing invalido che avvelena i prior.** `record_timing` è dentro il loop CDN e
  **prima** del gate `confidence>=40`: registra l'RTT osservato come "latenza Cloudflare/Akamai/…"
  per **ogni** candidato, su ogni target ⇒ i prior derivano verso l'RTT dello scanner (feedback
  loop). Inoltre la latenza è RTT client (TLS+DNS+distanza), non dice quale CDN è presente; misurata
  18 volte invece di 1; 0 (misura fallita) contato come latenza.

## CRITICAL — detection sbagliata o morta
- **F1** Header-presence trattata come identità vendor + `headers` con semantica mista. Nomi generici
  registrati come firme: `nodejs_express`←`x-powered-by`, `rails`←`x-request-id`, `varnish_cache`←
  `x-cache`, `fastly`←`x-served-by/x-cache-hits`, `aws_waf`/gateway/lambda←`x-amzn-requestid`,
  `fortinet`←`x-forwarded-for`, `f5_asm`←`bigip`, `modsecurity`←`modsec`. Match su NAME (timeline) o
  su `"name: value"` (deep). *Fix:* match esatto sul nome + mappa separata `header_values`; pesi ≤10
  per header generici.
- **F3** Segnali deboli superano la soglia 40 in `deep_cdn`: behavioral +20 su status 200/403/**404**
  (404 è la norma per path mancante), body 30 + timing 10 = 40 ⇒ una pagina che cita "cloudflare"
  diventa CDN. *Fix:* richiedere ≥1 classe di segnale forte; 404 = nessuna evidenza.
- **F4** Doppio conteggio in `deep_backend`: `server_patterns`(+40) e `tech_headers`(+30) testano
  lo stesso `Server`; `framework_patterns` regex sul body (+30). `Server: nginx` → 70–100. Pattern
  deboli (`lua`, `iis`, `puma`) matchano dentro parole. Solo `detected[0]` tenuto ⇒ nginx+PHP+Node
  mai insieme.
- **F6 ✅(parz.)** `_identify_from_server` first-match substring: `cloudflare`→`cloudflare_workers`;
  `Apache-Coyote`/`Tomcat`→`apache_httpd` (entry irraggiungibili); pattern corti dentro parole;
  multi-prodotto perde il resto; versione presa dal primo `/x.y` trovato.
- **F7** `_identify_from_value` trasforma valori non identificanti in nomi di componente:
  `X-Cache: HIT`→cache "hit", `X-Runtime: 0.012`→framework "0.012", `X-Amz-Cf-Id: <token>`→CDN col
  request-id. Passano la promozione a layer (confidence 30). *Fix:* mappare per NOME header→vendor,
  ignorare il valore.

## HIGH — dedup, promozione, conflitti, ordinamento
- **F8** Promozione e dedup con semantica vendor contraddittoria: `_promote_timeline_hops_to_layers`
  salta un hop se la family esiste in QUALSIASI type ⇒ il WAF Cloudflare non si aggiunge se esiste
  già il CDN Cloudflare; il gate `deep_covered_types` scarta secondi hop legittimi (Cloudflare WAF +
  ModSecurity ⇒ perso il secondo). `_TECH_FAMILY` incompleto (`nginx_web_server`, `apache_httpd`,
  `cloudflare_edge` non mappati).
- **F9** `_deduplicate_layers` chiave debole: tie tiene il primo; evidenze dei record scartati perse
  (header-based e body-based di Cloudflare non si fondono); family da `component` ⇒ `cloudflare_waf`
  e `cloudflare` restano separati.
- **F10** `_resolve_vendor_conflicts` con regole sbagliate: match solo sulla chiave esatta
  `cloudflare` (non `cloudflare_edge`); quando scatta cancella ogni WAF non-Cloudflare <60 (ModSec
  reale cancellato); `list.remove(rem)` rimuove per uguaglianza dict (può togliere un altro entry
  uguale).
- **F11 ✅** Due schemi di ordine in disaccordo: `_get_layer_order` (mesh 55 dopo proxy 45, cache 65)
  vs `correlate_stack.order_priority` (mesh 5 prima di proxy 6, CMS 11 vs 110). L'ordine finale usa
  solo `order_priority` ⇒ il campo `order` del timeline e l'ordine degli hop Via sono ignorati.
- **F12** Dedup timeline su `(type, component)` collassa hop Via reali multipli; `split(',')` rompe
  hop con virgola nel commento; `_identify_from_via` first-match substring (`ats` in "chats",
  `f5` in hostname, `google`→`google_cloud_lb` per qualsiasi servizio Google).
- **F13** `X-Forwarded-*`/`Forwarded` (header di **richiesta** riflessi) diventano un hop LB; bonus
  forwarding +20 condiviso a TUTTi i candidati LB prima di evidenza reale; `if forwarding_bonus:
  pass` no-op.

## HIGH — timing e confidence
- **F15** `_estimate_layer_latencies`/`correlate_stack`: split percentuale statico presentato come
  `timing_ms` misurato; l'ultimo layer (BACKEND) non riceve correlazione; incoerenza con due layer
  dello stesso type; `_attribute_headers` ignora `position`.
- **F16** Confidence non comparabile tra type (CDN 0–100, WAF somma illimitata +30/payload, DB scala
  diversa soglia 30); segnali forti (`cf-ray`) e deboli (parola nel body) stesso peso 40/30.

## MEDIUM — robustezza
- **F17** Probing attivo sempre eseguito (payload d'attacco per 20+ WAF, stessi 4 req ripetuti,
  risultato inusato per F2); può far bloccare l'IP dello scanner → riletto come "WAF".
- **F18** `except: pass` / `except Exception: pass` nei probe (`deep_cdn` ~2285, `deep_waf` ~2398,
  `_measure_latency`, LB, DB, `test_behavioral_paths`) nascondono fallimenti ⇒ "non rilevato"
  indistinguibile da negativo reale. *Fix:* `except requests.RequestException`, log debug, contatore.
- **F19** `analyze_header_timeline`: cookie match substring; branch dict ignora `h_pattern`; check
  anti-duplicato confronta nome-header con nome-vendor (quasi mai vero).
- **F20** `deep_*`: pattern trattati come regex (metacaratteri in `f5-bigip`, `naxsi/waf`); match
  anche nel VALUE; `response.text.lower()` ricalcolato per candidato; `break` su `confidence>=40`
  fragile.

## Ordine di fix consigliato (in-place, con characterization test a guardia)
1. **F2 + F1**: match esatto sul nome header + mappa `header_values`; **sistemare le chiavi di schema
   lette dai deep_*** e aggiungere un test che verifica che ogni chiave del fingerprint DB sia
   consumata. *(Elimina gran parte dei FP e riattiva la detection WAF.)*
2. **F3/F4/F5**: richiedere classi di segnale indipendenti, togliere il doppio conteggio, fermare le
   detection inference-only (mysql) e single-word.
3. **F6/F7**: parsing `Server`/valori most-specific-first, stop ai valori-come-nome.
4. **F8–F11**: una sola tabella vendor-family + ordinamento condivisi, merge delle evidenze nel
   dedup, rimuovere il gate che scarta secondi hop legittimi.
5. **F14/F15**: misurare la latenza una volta, registrare il prior solo per il vincitore, non
   presentare split statici come misure.
6. **F18**: loggare i fallimenti dei probe invece di `pass`.
