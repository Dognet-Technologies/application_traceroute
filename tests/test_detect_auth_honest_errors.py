"""Issue #147 — --detect-auth reports 5xx / network errors honestly + quiet imports."""
import inspect
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "security-testing-suite"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.auth.detect import (
    _Probe,
    _unreachable,
    detect_auth_type,
    format_report,
)


def _probe(**kw):
    kw.setdefault("final_url", "https://t/")
    kw.setdefault("status_code", 200)
    kw.setdefault("headers", {})
    kw.setdefault("text", "")
    kw.setdefault("cookies", [])
    return _Probe(**kw)


# ─── _Probe model ──────────────────────────────────────────────────────────

def test_probe_carries_error_field():
    p = _unreachable("https://t/", "connection refused")
    assert p.error == "connection refused"
    assert p.status_code == 0


def test_probe_is_server_error_true_for_5xx():
    assert _probe(status_code=502).is_server_error is True
    assert _probe(status_code=503).is_server_error is True
    assert _probe(status_code=500).is_server_error is True


def test_probe_is_server_error_false_for_non_5xx():
    assert _probe(status_code=200).is_server_error is False
    assert _probe(status_code=401).is_server_error is False
    assert _probe(status_code=301).is_server_error is False


# ─── detect_auth_type short-circuits on error / 5xx ────────────────────────

def test_detect_auth_returns_empty_on_probe_error():
    p = _unreachable("https://t/", "connection refused")
    assert detect_auth_type("https://t/", probe=p) == []


def test_detect_auth_returns_empty_on_5xx():
    p = _probe(status_code=502, final_url="https://t/")
    assert detect_auth_type("https://t/", probe=p) == []


def test_detect_auth_still_classifies_on_good_response():
    html = '<form action="/l"><input type="password"></form>'
    p = _probe(status_code=200, headers={"content-type": "text/html"},
               text=html)
    cands = detect_auth_type("https://t/", probe=p)
    assert any(c.auth_type == "form" for c in cands)


# ─── format_report renders the diagnosis ───────────────────────────────────

def test_format_report_shows_unreachable_target():
    p = _unreachable("https://t/", "connection refused / DNS failure")
    out = format_report("https://t/", [], probe=p)
    assert "Target unreachable" in out
    assert "connection refused" in out
    # Must NOT fall back to the misleading "no auth matched" message.
    assert "No auth mechanism matched" not in out


def test_format_report_shows_5xx_status_explicitly():
    p = _probe(status_code=502, final_url="https://jobportal.vulnapp.id/login")
    out = format_report("https://jobportal.vulnapp.id/login", [], probe=p)
    assert "502" in out
    assert "server error" in out.lower()
    assert "No auth mechanism matched" not in out


def test_format_report_shows_tls_handshake_failure():
    p = _unreachable("https://t/", "TLS handshake failed: SSLError")
    out = format_report("https://t/", [], probe=p)
    assert "TLS handshake failed" in out


def test_format_report_shows_timeout():
    p = _unreachable("https://t/", "target connect-timed out after 10.0s")
    out = format_report("https://t/", [], probe=p)
    assert "timed out" in out.lower()


def test_format_report_backward_compat_without_probe_kw():
    """Old callers (no probe kw) keep seeing the legacy 'no auth matched' msg."""
    out = format_report("https://t/", [])
    assert "No auth mechanism matched" in out


def test_format_report_200_with_candidates_unchanged():
    html = '<form action="/l"><input type="password"></form>'
    p = _probe(status_code=200, headers={"content-type": "text/html"},
               text=html, final_url="https://t/")
    cands = detect_auth_type("https://t/", probe=p)
    out = format_report("https://t/", cands, probe=p)
    assert "Best match: form" in out
    assert "No auth mechanism matched" not in out
    assert "Target unreachable" not in out


# ─── Quiet-imports banner gate (issue #147 part 2) ─────────────────────────

def test_fusion_cli_sets_quiet_imports_for_diagnostic_flags():
    import core.fusion.orchestrator as fus_orch
    src = inspect.getsource(fus_orch)
    assert "SECSUITE_QUIET_IMPORTS" in src, (
        "orchestrator must set quiet-imports for diagnostic flags"
    )
    # Must cover --detect-auth, --help, -h, --version (none of them runs a scan).
    for flag in ("--detect-auth", "--help", "-h", "--version"):
        assert flag in src, (
            f"quiet-imports guard must list {flag!r} (#147)"
        )


def test_banner_modules_respect_quiet_imports_env():
    """Each top-level banner must be guarded by the quiet-imports env check."""
    import re
    base = Path(__file__).resolve().parents[1] / "security-testing-suite"
    hits = []
    for name in (
        "core/engines/advanced_bypass_engine.py",
        "core/engines/graph_attack_planner.py",
        "core/engines/semantic_bypass_engine.py",
        "core/engines/intelligent_bypass_validator.py",
        "core/exporters/enhanced_json_exporter.py",
        "core/crawler/smart_vuln_crawler2.py",
    ):
        txt = (base / name).read_text()
        if "SECSUITE_QUIET_IMPORTS" not in txt:
            hits.append(name)
    assert not hits, (
        f"these files have banner statements not guarded by the "
        f"quiet-imports env: {hits}"
    )


def test_version_at_least_5_20_7():
    import core
    parts = tuple(int(p) for p in core.__version__.split(".")[:3])
    assert parts >= (5, 20, 7)
