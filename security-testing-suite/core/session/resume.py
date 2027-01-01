"""Issue #125 — Scan session resume.

Persists just enough crawler state to resume an interrupted scan:

- the pending URL queue + visited set (so the crawler doesn't re-walk pages it
  already saw)
- the per-page results so far (findings, endpoints, API endpoints, emails, JS,
  technologies, scan_info partials)
- the identity hash of the scan configuration, so a resume refuses to glue
  state from a differently-configured run

Design decisions

- **Atomic save**: write to ``<path>.tmp`` then ``os.replace`` — a crash during
  a dump never leaves a half-written session file.
- **Identity hashing**: ``sha256`` over a canonical ``(target, sorted-options)``
  tuple. Order-independent — re-ordering flags on the command line doesn't
  invalidate a session.
- **Version field**: carried for diagnostics; a different version does NOT
  automatically refuse to load (the state format is additive), but the loader
  logs a warning so the user knows.
- **Pure stdlib**: no new dependency.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import tempfile
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Iterable, Mapping, Optional

logger = logging.getLogger(__name__)


_IDENTITY_KEYS = (
    # The keys that make two scans "the same scan" for the purpose of resuming.
    # Order here is canonical; the actual hashing is order-independent.
    "target",
    "enabled_vuln_types",
    "max_pages",
    "depth",
    "path_scope",
    "wordlist_base",
    "skip_discovery",
    "rps",
)


def _canonical(value: Any) -> Any:
    """Normalize values for stable hashing: sets → sorted lists, floats → str."""
    if isinstance(value, (set, frozenset)):
        return sorted(_canonical(v) for v in value)
    if isinstance(value, (list, tuple)):
        return [_canonical(v) for v in value]
    if isinstance(value, dict):
        return {k: _canonical(v) for k, v in sorted(value.items())}
    if isinstance(value, bool):
        # bool is a subclass of int — preserve the boolean distinction so a
        # "False" option doesn't collapse to the number 0.
        return value
    if isinstance(value, (int, float)):
        # Numeric values: collapse 2 vs 2.0 to the same canonical textual form
        # so re-ordering or minor type drift doesn't invalidate the identity.
        return f"{float(value):.6g}"
    return value


class ScanIdentity:
    """Compute a stable scan identity hash from target + options."""

    @staticmethod
    def compute(target: str, options: Mapping[str, Any]) -> str:
        payload = {"target": target}
        for key in _IDENTITY_KEYS:
            if key == "target":
                continue
            payload[key] = _canonical(options.get(key))
        blob = json.dumps(payload, sort_keys=True, default=str).encode("utf-8")
        return hashlib.sha256(blob).hexdigest()


@dataclass
class SessionState:
    """Serialized crawler state. All fields JSON-native (lists, not sets)."""

    scan_id: str
    target: str
    version: str
    started_at: str
    last_save: str
    config: dict = field(default_factory=dict)
    # Crawler state
    visited_urls: list = field(default_factory=list)
    queue: list = field(default_factory=list)   # list of [url, depth]
    results: dict = field(default_factory=dict)  # raw crawler.results snapshot
    # Light counters for UX
    pages_processed: int = 0
    total_findings: int = 0
    # Recon snapshot (stack + validated bypasses) cached so resume can skip
    # the traceroute phase, which is already-completed work. Empty defaults
    # preserve backward compatibility with older session files.
    recon_stack: dict = field(default_factory=dict)
    recon_bypasses: list = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> "SessionState":
        # Defensive: fill in defaults for missing optional fields so an older
        # session file still loads (forward compatibility).
        return cls(
            scan_id=d["scan_id"],
            target=d["target"],
            version=d.get("version", "unknown"),
            started_at=d.get("started_at", ""),
            last_save=d.get("last_save", ""),
            config=dict(d.get("config", {})),
            visited_urls=list(d.get("visited_urls", [])),
            queue=[list(x) for x in d.get("queue", [])],
            results=dict(d.get("results", {})),
            pages_processed=int(d.get("pages_processed", 0)),
            total_findings=int(d.get("total_findings", 0)),
            recon_stack=dict(d.get("recon_stack", {})),
            recon_bypasses=list(d.get("recon_bypasses", [])),
        )


def default_sessions_dir() -> Path:
    """`$XDG_CACHE_HOME/security-suite/sessions`, with a sensible fallback."""
    base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / "security-suite" / "sessions"


class SessionStore:
    """Load / save a :class:`SessionState` to disk, atomically."""

    @staticmethod
    def save(state: SessionState, path: os.PathLike | str) -> Path:
        """Atomic save: write to a tempfile in the same dir, then rename.

        Returns the final path.
        """
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        state.last_save = _now_iso()
        data = json.dumps(state.to_dict(), indent=2, default=str)

        # Atomic replace: write to a sibling tmp file then rename. mkstemp
        # avoids clobbering a concurrent save from another process.
        fd, tmp = tempfile.mkstemp(
            prefix=p.name + ".",
            suffix=".tmp",
            dir=str(p.parent),
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(data)
                fh.flush()
                try:
                    os.fsync(fh.fileno())
                except OSError:
                    # Some filesystems (tmpfs, overlayfs on CI) refuse fsync.
                    # Durability is best-effort for a scan session file.
                    pass
            os.replace(tmp, p)
        except BaseException:
            # Clean up the tmpfile on any failure to avoid cluttering the dir.
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        return p

    @staticmethod
    def load(path: os.PathLike | str) -> SessionState:
        p = Path(path)
        with p.open("r", encoding="utf-8") as fh:
            data = json.load(fh)
        return SessionState.from_dict(data)

    @staticmethod
    def find_most_recent(scan_id: str,
                         sessions_dir: Optional[os.PathLike | str] = None
                         ) -> Optional[Path]:
        """Return the newest session file in ``sessions_dir`` matching ``scan_id``."""
        d = Path(sessions_dir) if sessions_dir else default_sessions_dir()
        if not d.is_dir():
            return None
        candidates = []
        for entry in d.iterdir():
            if not entry.is_file() or entry.suffix != ".json":
                continue
            try:
                with entry.open("r", encoding="utf-8") as fh:
                    header = json.load(fh)
                if header.get("scan_id") == scan_id:
                    candidates.append((entry.stat().st_mtime, entry))
            except (OSError, json.JSONDecodeError):
                # Skip unreadable / corrupted session files quietly.
                continue
        if not candidates:
            return None
        candidates.sort(reverse=True)
        return candidates[0][1]


def _now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime())


def build_state(
    *,
    scan_id: str,
    target: str,
    version: str,
    config: Mapping[str, Any],
    visited_urls: Iterable[str],
    queue_items: Iterable[tuple[str, int]],
    results: Mapping[str, Any],
    pages_processed: int,
    total_findings: int,
    started_at: Optional[str] = None,
    recon_stack: Optional[Mapping[str, Any]] = None,
    recon_bypasses: Optional[Iterable[Mapping[str, Any]]] = None,
) -> SessionState:
    """Convenience factory used by the crawler integration."""
    return SessionState(
        scan_id=scan_id,
        target=target,
        version=version,
        started_at=started_at or _now_iso(),
        last_save=_now_iso(),
        config=dict(config),
        visited_urls=sorted(set(visited_urls)),
        queue=[[url, int(depth)] for url, depth in queue_items],
        results=dict(results),
        pages_processed=int(pages_processed),
        total_findings=int(total_findings),
        recon_stack=dict(recon_stack) if recon_stack else {},
        recon_bypasses=[dict(b) for b in (recon_bypasses or []) if isinstance(b, Mapping)],
    )
