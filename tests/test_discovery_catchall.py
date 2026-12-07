"""Soft-404 / catch-all calibration nella discovery (anti endpoint-fantasma).

FP live (Juice Shop SPA): ogni path → 200 identico 9984B → 526 'Found endpoint'
fantasma che bruciano il budget. La calibrazione proba path casuali inesistenti:
se rispondono come 'trovati' con la stessa Content-Length, quella firma è il
catch-all e i match vengono scartati. Se i path casuali danno 404/errore o
risposte diverse → nessun filtro (conservativo).
"""

from core.crawler.smart_vuln_crawler2 import SmartCrawler


class _Resp:
    def __init__(self, status, length=None):
        self.status_code = status
        self.headers = {'Content-Length': length} if length is not None else {}


class _Session:
    """head() restituisce le risposte da una lista, una per chiamata."""
    def __init__(self, responses):
        self._responses = list(responses)
        self.calls = 0

    def head(self, url, **kwargs):
        self.calls += 1
        return self._responses.pop(0)


def _crawler(responses):
    c = SmartCrawler.__new__(SmartCrawler)
    c.session = _Session(responses)
    c.target_url = "http://t"
    c.verbose = False
    c._catchall = None
    return c


# ---- _calibrate_catchall ----------------------------------------------------

def test_calibrate_detects_catchall_spa():
    c = _crawler([_Resp(200, '9984'), _Resp(200, '9984')])
    c._calibrate_catchall()
    assert c._catchall == {'status': 200, 'length': '9984'}


def test_calibrate_no_catchall_on_real_404():
    c = _crawler([_Resp(404), _Resp(404)])
    c._calibrate_catchall()
    assert c._catchall is None


def test_calibrate_no_catchall_when_lengths_differ():
    # path casuali con lunghezze diverse → non è una pagina-tappeto stabile
    c = _crawler([_Resp(200, '100'), _Resp(200, '200')])
    c._calibrate_catchall()
    assert c._catchall is None


def test_calibrate_no_catchall_on_head_error():
    class _Boom:
        def head(self, *a, **k):
            raise ConnectionError("boom")
    c = SmartCrawler.__new__(SmartCrawler)
    c.session = _Boom()
    c.target_url = "http://t"
    c.verbose = False
    c._catchall = None
    c._calibrate_catchall()
    assert c._catchall is None


# ---- _is_catchall_response --------------------------------------------------

def test_is_catchall_matches_signature():
    c = _crawler([])
    c._catchall = {'status': 200, 'length': '9984'}
    assert c._is_catchall_response(200, '9984') is True        # pagina-tappeto
    assert c._is_catchall_response(200, '512') is False        # stesso status, altra len (reale)
    assert c._is_catchall_response(500, '9984') is False       # status diverso (reale)
    assert c._is_catchall_response(200, None) is False         # len assente → non si sopprime


def test_is_catchall_false_without_calibration():
    c = _crawler([])
    c._catchall = None
    assert c._is_catchall_response(200, '9984') is False


# ---- #81: catch-all signature with length=None (HEAD 403-wall) --------------
# FP live (edilnet.it): la calibrazione sonda via HEAD; su un 403-wall nginx
# NON manda Content-Length. La firma risulta (403, None). La guard esistente
# `c['length'] is not None` nel vecchio codice la rendeva un no-op: filtro
# annunciato ("filtro endpoint-fantasma attivo") che però lasciava passare
# TUTTI i 403 della wordlist (/.env, /.git, /.bashrc…). Fix: quando la firma
# è length-agnostic, lo status da solo basta a dire "non informativo".


def test_is_catchall_length_none_signature_matches_on_status_only():
    """Firma catch-all (403, None): qualsiasi 403 va considerato pagina-tappeto."""
    c = _crawler([])
    c._catchall = {'status': 403, 'length': None}
    # Content-Length assente nella response: catchall.
    assert c._is_catchall_response(403, None) is True
    # Anche con Content-Length presente nella response: resta catchall
    # (la firma è length-agnostic → lo status è l'unico segnale).
    assert c._is_catchall_response(403, '1234') is True
    # Status diverso resta un hit reale.
    assert c._is_catchall_response(200, None) is False
    assert c._is_catchall_response(404, None) is False


def test_is_catchall_length_specific_signature_still_strict():
    """Regression: il vecchio contratto (firma con length precisa) resta tale."""
    c = _crawler([])
    c._catchall = {'status': 200, 'length': '9984'}
    assert c._is_catchall_response(200, '9984') is True
    assert c._is_catchall_response(200, '512') is False
    assert c._is_catchall_response(200, None) is False   # no 'non-si-sopprime'


# ---- #77: seed common vulnerable endpoints must honour catch-all filter -----
# FP live (Juice Shop + ogni SPA): la fase 'Seeding 13 common vulnerable
# endpoints' metteva TUTTI i .php in coda con '✓ Found (200)' perché HEAD
# accettava [200,301,302,401,403] senza chiamare _is_catchall_response — pur
# avendo la discovery nello stesso run GIÀ calibrato il filtro. Risultato: 13
# endpoint fantasma per ogni scan SPA, testati e potenzialmente generatori
# di FP a valle.


class _SeedQueue:
    def __init__(self, maxsize=0):
        self.items = []
        self.maxsize = maxsize

    def put(self, item, block=True, timeout=None):
        self.items.append(item)

    def put_nowait(self, item):
        self.items.append(item)

    def qsize(self):
        return len(self.items)

    def full(self):
        return False


def _seed_crawler(responses, catchall=None):
    """Crawler stub per testare _seed_common_vulnerable_endpoints."""
    c = SmartCrawler.__new__(SmartCrawler)
    c.session = _Session(responses)
    c.target_url = "http://t"
    c.verbose = False
    c._catchall = catchall
    c.url_queue = _SeedQueue()
    c.visited_urls = set()
    c.results = {'interesting_files': []}
    # _queue_url calls self.normalize_url → provide identity to avoid network.
    c.normalize_url = lambda u: u
    return c


def test_seed_endpoints_skips_catchall_matches():
    """Firma catchall (200, '9984'): un HEAD su /showimage.php che torna la
    stessa coppia è pagina-tappeto → NON va messo in coda."""
    # 13 common endpoints → 13 HEAD responses, tutte catchall.
    responses = [_Resp(200, '9984') for _ in range(13)]
    c = _seed_crawler(responses,
                      catchall={'status': 200, 'length': '9984'})
    c._seed_common_vulnerable_endpoints()
    assert c.url_queue.qsize() == 0, (
        "Tutti i seed combaciano con catchall → coda deve restare vuota"
    )


def test_seed_endpoints_queues_real_hit():
    """Response con length DIVERSA dal catchall è un endpoint reale."""
    responses = [_Resp(200, '555') for _ in range(13)]
    c = _seed_crawler(responses,
                      catchall={'status': 200, 'length': '9984'})
    c._seed_common_vulnerable_endpoints()
    assert c.url_queue.qsize() == 13, (
        "Length diversa dalla firma catchall → endpoint reali, vanno in coda"
    )


def test_seed_endpoints_skips_catchall_length_none_signature():
    """Firma length-agnostic (403, None) copre anche il seeding: HEAD 403 sui
    13 .php comuni è pagina-tappeto dotfile-deny, niente in coda."""
    responses = [_Resp(403, None) for _ in range(13)]
    c = _seed_crawler(responses,
                      catchall={'status': 403, 'length': None})
    c._seed_common_vulnerable_endpoints()
    assert c.url_queue.qsize() == 0


def test_seed_endpoints_without_catchall_queues_as_before():
    """Nessuna calibrazione (e il seeding non deve calibrare a vuoto se la
    discovery calibration già è girata e ha deciso 'no catchall')."""
    responses = [_Resp(200, '100')] + [_Resp(404) for _ in range(12)]
    c = _seed_crawler(responses, catchall=None)
    # In questa variante il seeding non deve mettere in coda i 404; solo il 200.
    c._seed_common_vulnerable_endpoints()
    assert c.url_queue.qsize() == 1


if __name__ == "__main__":
    import sys
    mod = sys.modules[__name__]
    tests = [getattr(mod, n) for n in dir(mod) if n.startswith("test_")]
    failures = 0
    for t in tests:
        try:
            t()
        except AssertionError as e:
            failures += 1
            print(f"FAIL {t.__name__}: {e}")
    print(f"\n{len(tests) - failures}/{len(tests)} passed")
    sys.exit(1 if failures else 0)
