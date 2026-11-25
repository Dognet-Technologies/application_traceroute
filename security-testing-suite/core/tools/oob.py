"""
Out-of-band (OOB) interaction support for blind vulnerability confirmation
(SSRF, blind XXE, etc.).

v1 — interactsh only, as a thin wrapper around the official ``interactsh-client``
binary. This introduces **no new Python dependency**: the binary is optional and
auto-detected, exactly like the sqlmap / commix wrappers under ``core/tools``.
If it is not installed, OOB confirmation degrades gracefully (reported as
unavailable) instead of failing the scan.

The streaming subprocess parsing (domain extraction + interaction JSON) is
factored into pure static methods so it is unit-tested without the binary.
Validate once against your installed ``interactsh-client`` version.
"""

from __future__ import annotations

import json
import re
import select
import shutil
import subprocess
import threading
import time
from dataclasses import dataclass
from typing import List, Optional, Protocol, runtime_checkable

# Public interactsh (oast.*) domains and the legacy interact.sh.
_OAST_RE = re.compile(
    r'\b([a-z0-9]{16,}\.(?:oast\.(?:pro|live|site|fun|online|me)|interact\.sh))\b',
    re.I,
)

# Common parameter names servers fetch (SSRF sinks).
_SSRF_PARAMS = (
    'url', 'uri', 'next', 'dest', 'destination', 'redirect', 'redirect_uri',
    'image', 'img', 'imageurl', 'callback', 'webhook', 'feed', 'host', 'site',
    'link', 'data', 'reference', 'return', 'returnurl', 'continue', 'file',
    'path', 'load', 'page', 'fetch', 'proxy', 'target', 'out', 'view', 'show',
)


@dataclass(frozen=True)
class OOBInteraction:
    """A single OOB callback caught by the provider."""
    protocol: str            # 'dns' | 'http' | 'smtp' | ...
    full_id: str             # full domain that was hit, e.g. c1234....oast.pro
    remote_address: str      # source IP that reached out
    timestamp: str
    raw: str = ''


@runtime_checkable
class OOBProvider(Protocol):
    @property
    def available(self) -> bool: ...
    def register(self) -> Optional[str]: ...                 # OOB domain, or None
    def poll(self, wait: float = 0.0) -> List[OOBInteraction]: ...
    def close(self) -> None: ...


class NullOOBProvider:
    """Used when no OOB backend is available; confirms nothing."""
    available = False

    def register(self) -> Optional[str]:
        return None

    def poll(self, wait: float = 0.0) -> List[OOBInteraction]:
        return []

    def close(self) -> None:
        return None


def build_ssrf_payloads(target_url: str, oob_domain: str) -> List[dict]:
    """Build SSRF probe requests that, if the server fetches them, call back to
    ``oob_domain``. Pure function (no I/O) so it is unit-tested directly.

    Each entry is ``{'url': str, 'headers': dict, 'label': str}``. The path
    component embeds the parameter/vector name so an incoming callback can be
    attributed to the vector that triggered it.
    """
    base = (target_url or '').split('?')[0]
    oob = f"http://{oob_domain}"
    sep = '&' if '?' in (target_url or '') else '?'
    payloads: List[dict] = []
    for name in _SSRF_PARAMS:
        payloads.append({
            'url': f"{base}{sep}{name}={oob}/{name}",
            'headers': {},
            'label': f"param:{name}",
        })
    # Header-based vectors (some proxies/backends fetch these).
    payloads.append({'url': base, 'headers': {'X-Forwarded-Host': oob_domain}, 'label': 'header:X-Forwarded-Host'})
    payloads.append({'url': base, 'headers': {'Referer': f"{oob}/ref"}, 'label': 'header:Referer'})
    payloads.append({'url': base, 'headers': {'X-Original-URL': f"{oob}/xou"}, 'label': 'header:X-Original-URL'})
    return payloads


class InteractshProvider:
    """OOB provider backed by the ``interactsh-client`` binary."""

    BINARY = 'interactsh-client'

    def __init__(self, server: Optional[str] = None, binary: Optional[str] = None,
                 register_timeout: float = 15.0):
        self.server = server
        self.binary = binary or self.BINARY
        self.register_timeout = register_timeout
        self._proc: Optional[subprocess.Popen] = None
        self._domain: Optional[str] = None
        self._interactions: List[OOBInteraction] = []
        self._lock = threading.Lock()
        self._reader: Optional[threading.Thread] = None

    @property
    def available(self) -> bool:
        return shutil.which(self.binary) is not None

    def register(self) -> Optional[str]:
        if not self.available:
            return None
        cmd = [self.binary, '-json']
        if self.server:
            cmd += ['-s', self.server]
        try:
            # interactsh-client prints the registered domain on its INF log
            # (stderr); the JSON interactions go to stdout. Merge both so a
            # single reader sees the domain line and the interactions.
            self._proc = subprocess.Popen(
                cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, bufsize=1,
            )
        except Exception:
            self._proc = None
            return None

        deadline = time.time() + self.register_timeout
        out = self._proc.stdout
        while out is not None and time.time() < deadline and self._domain is None:
            # Respect the deadline even if the client stops emitting output:
            # wait for data to be readable before the (blocking) readline (MED-2).
            remaining = deadline - time.time()
            try:
                ready, _, _ = select.select([out], [], [], min(1.0, max(0.0, remaining)))
            except Exception:
                ready = [out]  # select unavailable (e.g. non-Unix): fall back
            if not ready:
                continue
            line = out.readline()
            if not line:
                break
            dom = self._match_domain(line)
            if dom:
                self._domain = dom
                break

        if self._domain:
            self._reader = threading.Thread(target=self._read_loop, daemon=True)
            self._reader.start()
        else:
            self.close()
        return self._domain

    def _read_loop(self) -> None:
        out = self._proc.stdout if self._proc else None
        if out is None:
            return
        for line in iter(out.readline, ''):
            inter = self._parse_interaction(line)
            if inter is not None:
                with self._lock:
                    self._interactions.append(inter)

    def poll(self, wait: float = 0.0) -> List[OOBInteraction]:
        if wait and wait > 0:
            time.sleep(wait)
        with self._lock:
            return list(self._interactions)

    def close(self) -> None:
        proc, self._proc = self._proc, None
        if proc is None:
            return
        # Terminate and REAP the client so it does not linger / zombie (MED-1).
        try:
            proc.terminate()
            proc.wait(timeout=3)
        except Exception:
            try:
                proc.kill()
                proc.wait(timeout=3)
            except Exception:
                pass

    # ---- pure, unit-tested parsing helpers -------------------------------
    @staticmethod
    def _match_domain(line: str) -> Optional[str]:
        m = _OAST_RE.search(line or '')
        return m.group(1).lower() if m else None

    @staticmethod
    def _parse_interaction(line: str) -> Optional[OOBInteraction]:
        line = (line or '').strip()
        if not line.startswith('{'):
            return None
        try:
            d = json.loads(line)
        except Exception:
            return None
        proto = d.get('protocol')
        if not proto:
            return None
        return OOBInteraction(
            protocol=str(proto),
            full_id=str(d.get('full-id') or d.get('unique-id') or ''),
            remote_address=str(d.get('remote-address') or ''),
            timestamp=str(d.get('timestamp') or ''),
            raw=line[:500],
        )


def get_default_oob_provider(server: Optional[str] = None) -> OOBProvider:
    """Return an interactsh provider if the binary is available, else a Null
    provider that confirms nothing."""
    provider = InteractshProvider(server=server)
    return provider if provider.available else NullOOBProvider()
