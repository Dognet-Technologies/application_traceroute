"""
Shared ``requests`` session with a bounded default timeout (code review R1).

``requests`` defaults to ``timeout=None`` (block forever). Several scan calls
omitted an explicit timeout, so a target that accepts the TCP connection but
never responds — a common WAF "tarpit" countermeasure against scanners — could
hang the whole (synchronous) scan indefinitely.

``TimeoutSession`` injects a bounded default on every request that does not
specify one, while leaving explicit per-call timeouts untouched. Because
``requests.Session.get/post/head/...`` all funnel through ``request()``,
overriding ``request()`` covers every verb and every call site.
"""

import requests

# Generous but bounded; individual calls may still pass a shorter timeout.
DEFAULT_TIMEOUT = 15  # seconds


class TimeoutSession(requests.Session):
    """A ``requests.Session`` that applies ``default_timeout`` when a request is
    issued without an explicit ``timeout``."""

    def __init__(self, default_timeout: float = DEFAULT_TIMEOUT):
        super().__init__()
        self.default_timeout = default_timeout

    def request(self, method, url, **kwargs):  # type: ignore[override]
        if kwargs.get('timeout') is None:
            kwargs['timeout'] = self.default_timeout
        return super().request(method, url, **kwargs)
