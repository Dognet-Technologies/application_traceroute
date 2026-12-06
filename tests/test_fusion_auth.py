"""Regressione: la fusione (security-suite) aveva perso auth/login/credenziali.
Verifica che _build_auth_config ricostruisca l'auth_config dagli args CLI,
poi passato a SmartCrawler(auth_config=...) → setup_authentication."""

from core.fusion.orchestrator import _build_auth_config

_FIELDS = ('auth_config', 'auth_type', 'auth_username', 'auth_password',
           'auth_token', 'auth_login_url', 'auth_cookies', 'auth_headers')


class _Args:
    def __init__(self, **kw):
        for f in _FIELDS:
            setattr(self, f, kw.get(f))


def test_no_auth_returns_none():
    assert _build_auth_config(_Args()) is None


def test_form_login_with_credentials():
    c = _build_auth_config(_Args(auth_type='form', auth_username='u',
                                 auth_password='p', auth_login_url='https://t/login'))
    assert c == {'type': 'form', 'username': 'u', 'password': 'p',
                 'login_url': 'https://t/login'}


def test_bearer_token():
    assert _build_auth_config(_Args(auth_type='bearer', auth_token='tok')) == {
        'type': 'bearer', 'token': 'tok'}


def test_cookies_and_headers_parsed():
    c = _build_auth_config(_Args(auth_type='cookie', auth_cookies='a=1;b=2',
                                 auth_headers='X-A:1;X-B:2'))
    assert c['type'] == 'cookie'
    assert c['cookies'] == {'a': '1', 'b': '2'}
    assert c['headers'] == {'X-A': '1', 'X-B': '2'}


def test_cli_overrides_json_file(tmp_path):
    import json
    f = tmp_path / "auth.json"
    f.write_text(json.dumps({'type': 'form', 'username': 'fromfile', 'password': 'x'}))
    c = _build_auth_config(_Args(auth_config=str(f), auth_username='fromcli'))
    assert c['username'] == 'fromcli'       # CLI ha precedenza
    assert c['password'] == 'x'             # resta dal file


def test_crawler_init_applies_auth_config():
    # il costruttore applica l'auth_config (setup_authentication) → il fix regge
    from core.crawler.smart_vuln_crawler2 import SmartCrawler
    c = SmartCrawler("http://t", auth_config={'type': 'cookie',
                                              'cookies': {'sid': 'abc'}})
    assert c.auth_manager.auth_config == {'type': 'cookie', 'cookies': {'sid': 'abc'}}


if __name__ == "__main__":
    import sys
    mod = sys.modules[__name__]
    tests = [getattr(mod, n) for n in dir(mod) if n.startswith("test_") and n != 'test_cli_overrides_json_file']
    fails = 0
    for t in tests:
        try:
            t()
        except AssertionError as e:
            fails += 1
            print(f"FAIL {t.__name__}: {e}")
    print(f"\n{len(tests) - fails}/{len(tests)} passed (tmp_path test via pytest)")
    sys.exit(1 if fails else 0)
