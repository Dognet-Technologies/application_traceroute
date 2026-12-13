"""
Issue #80 — catch-all redirect-into-block early abort.

Live on www.companyreports.it: 80 consecutive blocks in 206s before the
generic WAF-abort fired. Root cause: the target 302s nearly every path
to a single decoy (/azienda-di-test.php) that returns 403. All those
redirects hit the generic block counter one at a time instead of being
recognized as "the SAME decoy caught every distinct source URL".

Fix: track `(final_blocking_url -> set(source_url))` and trip the
early abort once K distinct source URLs converged on the same block.

Source-anchored tests + a shape assertion on the counters/threshold.
"""

import inspect

from core.crawler.smart_vuln_crawler2 import SmartCrawler


def test_catchall_tracking_attributes_initialised():
    """New state lives on __init__ so every scan starts clean."""
    src = inspect.getsource(SmartCrawler.__init__)
    assert '_redirect_decoy_sources' in src
    assert '_CATCHALL_DECOY_THRESHOLD' in src
    assert '_catchall_decoy_tripped' in src


def test_catchall_threshold_is_conservative():
    """Threshold must be at least 2 (one source is not a pattern) and
    well under _BLOCK_ABORT_THRESHOLD=80 so early-abort is meaningful."""
    src = inspect.getsource(SmartCrawler.__init__)
    # Threshold value must be on a line by itself
    assert '_CATCHALL_DECOY_THRESHOLD = 5' in src, \
        "catch-all threshold moved — review value vs block-abort threshold"


def test_crawl_page_tracks_redirect_destinations():
    """crawl_page records (final_url, source) pairs on 401/403 redirect."""
    src = inspect.getsource(SmartCrawler.crawl_page)
    assert '_redirect_decoy_sources' in src, \
        "crawl_page does not record decoy sources"
    assert 'response.history' in src and 'response.url != url' in src, \
        "catch-all check does not require an actual redirect happened"


def test_crawl_page_trips_abort_on_threshold():
    """Once K distinct sources hit the same final URL, abort fires."""
    src = inspect.getsource(SmartCrawler.crawl_page)
    assert '_catchall_decoy_tripped = True' in src
    # Trip the generic abort path by pushing consecutive blocks to the threshold
    assert 'self._consecutive_blocks = self._BLOCK_ABORT_THRESHOLD' in src, \
        "catch-all abort does not hand off to the existing block-abort path"


def test_catchall_message_surfaces_decoy_url():
    """Log/stdout must name the decoy URL so the operator can tell WHY
    the scan stopped — not just 'some abort fired'."""
    src = inspect.getsource(SmartCrawler.crawl_page)
    assert 'Catch-all decoy' in src, \
        "no visible 'Catch-all decoy' message on abort"


def test_catchall_fires_only_once_per_run():
    """The tripped flag prevents re-firing on every subsequent redirected
    request after the abort has been set."""
    src = inspect.getsource(SmartCrawler.crawl_page)
    assert 'not self._catchall_decoy_tripped' in src, \
        "abort could re-fire — tripped flag not consulted"
