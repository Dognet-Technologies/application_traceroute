"""
Regression tests for the sqlmap-confirmation bug observed on real targets.

On a real scan, sqlmap timed out 6/6 times and the crawler reported
"0 confirmed, 6 false positives removed, 0 unknown" — i.e. a sqlmap TIMEOUT
was treated as "not vulnerable" and the SQLi finding was silently discarded.

Root cause: ``ToolWrapper.scan`` swallows ``TimeoutExpired`` / generic errors
and returns ``ToolResult(is_vulnerable=False)``, indistinguishable from a real
"sqlmap ran and found nothing". The caller (``_confirm_sqli_with_sqlmap``) then
counts it as a rejected false positive and drops the finding.

Fix: ``ToolResult`` carries ``completed`` (False when the tool could not run).
A not-``completed`` result must be classified as UNKNOWN (keep the finding),
never as a rejection.

Plain-assert based so it runs under pytest (CI) and standalone via
``python -m tests.test_sqlmap_confirmation``.
"""

import subprocess

from core.tools.base_wrapper import ToolResult, ToolWrapper, VulnSeverity


class _DummyWrapper(ToolWrapper):
    """Minimal concrete wrapper whose _run_scan we control per-test."""

    def __init__(self, raise_exc=None, result=None):
        super().__init__()
        self.tool_name = "dummy"
        self._tool_path = "/bin/true"  # make is_available() true
        self._raise_exc = raise_exc
        self._result = result

    def is_available(self) -> bool:  # avoid depending on a real binary
        return True

    def _run_scan(self, url, parameter, method="GET", data=None) -> ToolResult:
        if self._raise_exc is not None:
            raise self._raise_exc
        return self._result

    def _parse_output(self, output, url, parameter) -> ToolResult:  # pragma: no cover
        raise NotImplementedError


def _ok_result(is_vulnerable: bool) -> ToolResult:
    return ToolResult(
        tool_name="dummy",
        vulnerability_type="sqli",
        is_vulnerable=is_vulnerable,
        confidence=0.9 if is_vulnerable else 0.0,
        severity=VulnSeverity.HIGH if is_vulnerable else VulnSeverity.INFO,
        url="http://t/",
        parameter="id",
    )


def _classify(res: ToolResult) -> str:
    """Mirror of the decision the crawler's _confirm_sqli_with_sqlmap must make."""
    if not getattr(res, "completed", True):
        return "unknown"       # tool could not run -> KEEP the finding
    if res.is_vulnerable:
        return "confirmed"
    return "rejected"          # tool ran and found nothing -> drop the finding


def test_timeout_marks_result_not_completed():
    w = _DummyWrapper(raise_exc=subprocess.TimeoutExpired(cmd="sqlmap", timeout=120))
    res = w.scan("http://t/", "id")
    assert res.is_vulnerable is False
    assert res.completed is False, "a timed-out scan must NOT look completed"
    assert _classify(res) == "unknown", "timeout must be unknown, never rejected"


def test_generic_error_marks_result_not_completed():
    w = _DummyWrapper(raise_exc=RuntimeError("boom"))
    res = w.scan("http://t/", "id")
    assert res.is_vulnerable is False
    assert res.completed is False
    assert _classify(res) == "unknown"


def test_clean_not_vulnerable_is_a_real_rejection():
    w = _DummyWrapper(result=_ok_result(is_vulnerable=False))
    res = w.scan("http://t/", "id")
    assert res.completed is True
    assert _classify(res) == "rejected", "a completed clean run is a true negative"


def test_clean_vulnerable_is_confirmed():
    w = _DummyWrapper(result=_ok_result(is_vulnerable=True))
    res = w.scan("http://t/", "id")
    assert res.completed is True
    assert _classify(res) == "confirmed"


def test_toolresult_completed_serialized():
    res = _ok_result(is_vulnerable=False)
    assert res.to_dict()["completed"] is True


if __name__ == "__main__":
    import traceback

    passed = failed = 0
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            try:
                fn()
                passed += 1
                print(f"  PASS {name}")
            except Exception:
                failed += 1
                print(f"  FAIL {name}")
                traceback.print_exc()
    print(f"\n{passed} passed, {failed} failed")
    raise SystemExit(1 if failed else 0)
