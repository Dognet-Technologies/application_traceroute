# Piano — Rework del rilevamento stack

> Branch: `feature/stack-detection-rework` · Base: `4.1.0-suite-stable` (v5.0.0)
> Stato: piano approvato, Fase 0 in corso.

## Problema trasversale
Il rilevamento stack ha **due pipeline scollegate** che si sovrappongono, usa **match a
substring** (falsi positivi) e ha **pesi impliciti/hardcoded** sparsi. Da qui l'output poco
leggibile: confidence, ordine e timing derivano da euristiche incoerenti.

Riferimenti verificati sul codice (`core/traceroute/application_traceroute_v4.py`):
- `analyze_header_timeline` (`:1692`) — detector **binario** a substring (`h_pattern in h_name`,
  `:1711`), nessuna confidence → produce `stack['timeline']`.
- `deep_*_fingerprinting` (`:2325+`) — detector **scored** (punti-confidence per segnale,
  `best_match`) → produce `stack['layers']`.
- `_promote_timeline_hops_to_layers` (`:2180`) inietta hop del timeline nei layer a
  `confidence=30` fissa (`:2224`).
- Due ordinamenti diversi: `_get_layer_order` (`:1821`) ≠ `correlate_stack.order_priority` (`:3499`).
- `_attribute_headers` (`:3598`) ritorna l'**unione di tutti gli header di tutti i provider**
  della categoria, non quelli realmente osservati nella risposta.
- `_identify_from_value` (`:1839`) è un if-chain grezzo.
- Pesi: punti-confidence hardcoded nei `deep_*`; distribuzione latenze statica (`:3552`);
  `learning_db.evidence_weights` usato solo in parte (gancio già esistente, come per le latenze
  `:3576`).
- Entropia: `advanced_bypass_engine.py:210` (`_calculate_entropy`, Shannon) è **1 delle 8
  dimensioni** del vettore differenziale per il *bypass*, non per la detection dello stack.

## Aree e interventi

### 1. Rilevamento hop/layer — unificare le due pipeline
Una **sola pipeline scored**. Il timeline diventa una *proiezione* ordinata dei layer, non un
secondo detector. Un **unico `LAYER_ORDER`** condiviso. Niente più hop deboli iniettati a
confidence fissa.

### 2. Determinazione vendor — modello a segnali pesati
Tabella di **segnali con peso per specificità** (header univoco ≫ cookie ≫ body-pattern generico
≫ response_code). Confidence = somma pesata normalizzata. **Override dinamico** via
`learning_db.evidence_weights`.

### 3. Header — togliere l'ambiguità
**Registro header unico** (`header esatto → {owner layer, vendor, peso}`), match **esatto** (non
substring) con gestione esplicita del multi-owner. `_attribute_headers` ritorna **solo gli header
presenti nella risposta** mappati a quel componente.

### 4. Calcolo discrepanze — scoring coerente
Costruzione discrepanza **centralizzata** (`_probe_and_record` unico) con severity derivata da
*(confermato vs discrepancy)* × *forza del segnale*, agganciata al vocabolario `bypass_types`.

### 5. Pesi — una sola fonte dichiarativa
Modulo `detection/signals.py` **dichiarativo** (segnale→peso) consumato da tutta la detection;
default statici + override da `learning_db` (stesso pattern delle latenze).

### 6. Shannon/entropy — riorganizzare e separare
Estrarre un util `information_theory` condiviso, **documentare** il vettore 8-dim e i suoi pesi,
e tenere l'entropia **nel dominio differential/bypass**, separata dalla confidence di stack.

## Esecuzione a fasi (con rete di sicurezza)

Il rilevamento è *behavior-sensitive* → prima si **congela** il comportamento con golden test,
poi si refattorizza in modo incrementale, ogni fase in TDD con commit separati.

0. **Golden tests** — `Response` ricostruite da **catture reali** (i debug JSON in `results/*/debug_*.json`
   contengono `responses` con header/status/body reali; es. una risposta con `CF-Ray`+`Server`).
   I test coprono i metodi **puri e deterministici** (`analyze_header_timeline`, `_identify_from_*`),
   che sono esattamente quelli cambiati in Fase 1; i `deep_*` (fanno probe di rete) verranno testati
   con una session mockata nelle fasi successive. Helper `make_response(status, headers, body)`.
1. **`signals.py` + registro header** (aree 3+5): fonte unica, match esatto. *Sblocca subito
   l'ambiguità header.*
2. **Pipeline unica scored** (aree 1+2): un detector, un ordinamento, confidence pesata.
3. **Discrepanze centralizzate** (area 4).
4. **Entropy/Shannon** (area 6): estrazione util + doc.

**Rischi:** refactor del god-class `application_traceroute_v4.py` (~8.6k righe); mitigati dai
golden test di Fase 0.
