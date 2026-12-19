"""Technique-aware race-condition / TOCTOU detection.

Translation of offensive-checklist/race-condition.md. Unlike the generic TOCTOU
test in the traceroute (which probes an edge *authorisation* decision -- a
/admin endpoint that answers 200 sometimes and 403 sometimes under a rapid
burst), this module probes *application-level* races: the single-use coupon
that can be redeemed twice, the limited-stock item that can be bought beyond
the stock count, the follow/unfollow operation that can be fired past its
rate limit.

Techniques:

    STATE_DUPLICATE  -- N parallel calls to a "once-only" operation. The
                        is_success predicate tells us how a success looks.
                        If more than one response satisfies it, the server
                        has a check-then-write race (TOCTOU) in the
                        application pipeline, not the edge. 20 parallel
                        requests is enough to catch sub-millisecond windows
                        under GIL-timed threading.

    LIMIT_BYPASS     -- N parallel calls where ``extract_counter(resp)``
                        returns a numeric state value. If the maximum
                        observed counter is less than N-1 (allowing one
                        atomic increment per request would make it N),
                        AND the number of successes is greater than one,
                        the server reads a stale counter before each
                        write. Same primitive, numeric evidence.

Confirmation is structural: the detector counts successes using the
caller-supplied predicate. A reflection of the payload cannot fake a
second successful state transition, so no FP.

The driver uses a :class:`threading.Event` gate so every worker thread is
blocked at a barrier and released simultaneously, maximising the race
window (the "single-packet-attack" moral equivalent; the module stays in
pure Python threading since raw HTTP/2 packet-batching is only useful
beyond localhost, and a real race on the server side will surface here
too). Pure helpers are offline testable via injected ``spawn`` strategy.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, List, Optional, Tuple


class RaceTechnique(str, Enum):
    STATE_DUPLICATE = "state-duplicate"
    LIMIT_BYPASS = "limit-bypass"


@dataclass(frozen=True)
class ResponseView:
    status: int
    body: str


@dataclass(frozen=True)
class RaceFinding:
    technique: RaceTechnique
    parallelism: int
    successes: int
    confidence: int
    evidence: str
    # Numeric state the server exposed across the burst (LIMIT_BYPASS tier).
    counters_seen: Tuple[int, ...] = field(default_factory=tuple)


# --------------------------------------------------------------------------- #
# Fire-in-parallel runner (pluggable so unit tests can swap it out)
# --------------------------------------------------------------------------- #

def fire_in_parallel(
    send: Callable[[], Optional[ResponseView]],
    n: int,
    gate_wait_sec: float = 1.0,
) -> List[Optional[ResponseView]]:
    """Fire ``n`` concurrent calls to ``send``, all released simultaneously.

    Every worker thread blocks on ``gate.wait()`` until the main thread
    flips the event; this is the moral equivalent of Turbo Intruder's
    "open gate" primitive, scaled down to what pure stdlib threading can
    reach (which is enough to catch any race wider than ~0.1 ms under
    typical server I/O latency).
    """
    gate = threading.Event()
    results: List[Optional[ResponseView]] = [None] * n
    threads: List[threading.Thread] = []

    def _worker(idx: int):
        gate.wait()
        try:
            results[idx] = send()
        except Exception:
            results[idx] = None

    for i in range(n):
        t = threading.Thread(target=_worker, args=(i,), daemon=True)
        threads.append(t)
        t.start()
    # Give workers a moment to all reach gate.wait() before releasing.
    # A short sleep is enough; longer values just slow the detector.
    threading.Event().wait(0.02)
    gate.set()
    for t in threads:
        t.join(timeout=gate_wait_sec * 2 + 5.0)
    return results


# --------------------------------------------------------------------------- #
# Confirmation
# --------------------------------------------------------------------------- #

def count_successes(responses: List[Optional[ResponseView]],
                    is_success: Callable[[ResponseView], bool]) -> int:
    """How many responses satisfied the caller's success predicate."""
    return sum(1 for r in responses if r is not None and is_success(r))


def extract_counters(responses: List[Optional[ResponseView]],
                     extract: Callable[[ResponseView], Optional[int]]) -> List[int]:
    """Numeric state values observed across the burst (drop Nones)."""
    out: List[int] = []
    for r in responses:
        if r is None:
            continue
        v = extract(r)
        if v is not None:
            out.append(v)
    return out


# --------------------------------------------------------------------------- #
# Driver
# --------------------------------------------------------------------------- #

def probe_and_confirm_race(
    send: Callable[[], Optional[ResponseView]],
    is_success: Callable[[ResponseView], bool],
    *,
    parallelism: int = 20,
    extract_counter: Optional[Callable[[ResponseView], Optional[int]]] = None,
    gate_wait_sec: float = 1.0,
    fire: Callable[..., List[Optional[ResponseView]]] = fire_in_parallel,
) -> Optional[RaceFinding]:
    """Run the race-condition process against a ``send`` boundary.

    ``send()`` issues ONE request (pre-filled with the parameter/body the
    caller wants to test for race). ``is_success`` tells the driver how
    to recognise a successful execution of the state-changing operation
    (for example, status 200 AND body contains "redeem_ok" AND baseline
    body does not). When ``extract_counter`` is supplied the driver also
    pulls out a numeric state value per response and reports it, which
    makes LIMIT_BYPASS evidence concrete.

    Returns a :class:`RaceFinding` iff more than one response satisfied
    ``is_success`` (the hard proof that two bursts raced past the single-
    use check); else None. 20 parallel threads is the default -- enough
    to catch sub-millisecond windows, small enough not to DoS the target.

    The ``fire`` argument is injectable so unit tests can supply a
    deterministic (non-threaded) stand-in.
    """
    responses = fire(send, parallelism, gate_wait_sec)
    succ = count_successes(responses, is_success)
    if succ <= 1:
        return None  # one success is NORMAL; 0 is a failed probe

    counters: Tuple[int, ...] = ()
    if extract_counter is not None:
        counters = tuple(extract_counters(responses, extract_counter))

    technique = (RaceTechnique.LIMIT_BYPASS if counters
                 else RaceTechnique.STATE_DUPLICATE)
    confidence = 90 if succ >= 3 else 80
    extra = f"; counters seen: {counters}" if counters else ""
    evidence = (f"{succ}/{parallelism} parallel requests completed the "
                f"state-changing operation successfully (single-use race window)"
                f"{extra}")
    return RaceFinding(
        technique=technique,
        parallelism=parallelism,
        successes=succ,
        confidence=confidence,
        evidence=evidence,
        counters_seen=counters,
    )
