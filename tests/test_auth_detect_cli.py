"""Issue #130 — CLI wiring for --detect-auth."""
import inspect
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "security-testing-suite"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.fusion import orchestrator as fus_orch


def test_fusion_cli_exposes_detect_auth_flag():
    src = inspect.getsource(fus_orch)
    assert "'--detect-auth'" in src, (
        "fusion CLI must expose --detect-auth (#130)"
    )


def test_detect_auth_runs_before_wordlist_validation():
    """--detect-auth must NOT require --wordlist-base (it's a diagnostic)."""
    src = inspect.getsource(fus_orch.main)
    detect_idx = src.find("args.detect_auth")
    wl_idx = src.find("--wordlist-base richiesto")
    assert detect_idx != -1, "main() must check args.detect_auth"
    assert wl_idx != -1, "main() must still gate wordlist for normal runs"
    assert detect_idx < wl_idx, (
        "--detect-auth must short-circuit BEFORE the --wordlist-base check, "
        "so the diagnostic works without a wordlist"
    )


def test_detect_auth_exits_after_printing():
    src = inspect.getsource(fus_orch.main)
    # The detect-auth branch must return without reaching the scan setup.
    chunk = src.split("args.detect_auth", 1)[1].split("wordlist_base = ", 1)[0]
    assert "return" in chunk, (
        "--detect-auth branch must return without running the scan"
    )


def test_version_bumped_to_5_20_0():
    import core
    parts = tuple(int(p) for p in core.__version__.split(".")[:3])
    assert parts >= (5, 20, 0), (
        f"MINOR bump expected for #130 (got {core.__version__})"
    )
