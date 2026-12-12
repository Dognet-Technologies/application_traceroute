"""
Issue #102 — consolidate the triplicate output path block at the end of
the traceroute run.

Before (ticket.vulnapp.id live scan):
    💾 JSON Export (v2.8 compatible): /home/.../ticket.../bypasses_*.json
       📁 Output directory: /home/.../ticket.../
       Total bypasses: 0
       Validated: 0

    📄 Text Report: /home/.../ticket.../traceroute_*.txt

After:
    📁 Output: /home/.../ticket_vulnapp_id_1797101720/
       ├── bypasses_ticket_vulnapp_id_1797101720.json  (0 bypasses, 0 validated)
       └── traceroute_ticket_vulnapp_id_1797101720.txt

Source-anchored tests — the real end-to-end verification happens on live
scans, but these lock in the structural invariants.
"""

import inspect

from core.traceroute import application_traceroute_v4 as mod


def test_legacy_jsonexport_line_is_gone():
    """The pre-#102 verbose 'JSON Export (v2.8 compatible)' line
    contained runtime-contract jargon the user does not care about."""
    src = inspect.getsource(mod)
    assert 'JSON Export (v2.8 compatible)' not in src, \
        "legacy JSON Export line still in source"


def test_legacy_output_directory_duplicate_line_is_gone():
    """The pre-#102 redundant 'Output directory:' line printed the same
    dir as the JSON line → now consolidated into a single 'Output:' block."""
    src = inspect.getsource(mod)
    # Look for the specific legacy duplicate — allow 'Output:' (the new form)
    assert 'Output directory:' not in src, \
        "legacy duplicate 'Output directory:' line still in source"


def test_new_consolidated_output_block_present():
    """The new single Output block header and the tree-like separators."""
    src = inspect.getsource(mod)
    assert '📁 Output:' in src
    # Tree-like listing of produced files under the directory
    assert '├──' in src and '└──' in src, \
        "consolidated tree-style Output listing not present"


def test_export_stats_stashed_on_report_generator():
    """ReportGenerator.export_json must stash stats on the instance so the
    orchestrator's final Output block can read them without re-opening the
    JSON file."""
    src = inspect.getsource(mod)
    assert 'self._last_export_stats' in src, \
        "export_json no longer stashes _last_export_stats; the new Output " \
        "block relies on this"
    # And the orchestrator reads it defensively via getattr(..., {})
    assert "getattr(self.report_generator, '_last_export_stats', {})" in src, \
        "orchestrator does not read _last_export_stats defensively"


def test_consolidated_block_shows_basename_not_full_path():
    """Inside the tree block we show basenames (file.json, file.txt),
    not full paths — the path appears once in the Output: header."""
    src = inspect.getsource(mod)
    # The tree entries should call os.path.basename on each filename
    assert "os.path.basename(_json_path)" in src
    assert "os.path.basename(report_path)" in src
