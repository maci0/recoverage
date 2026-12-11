"""The one time source the request path reads.

Every cooldown, retention window, throttle and heartbeat asks this module for
the current time instead of calling :mod:`time` itself, so a test drives a TTL
by replacing a single attribute rather than sleeping, and a replay of a run
drives it from one place.  Production behaviour is :mod:`time` unchanged.

Callers pick the clock by its property: :func:`monotonic` for elapsed-time
arithmetic (cooldowns, windows, heartbeats — the subtraction must not be
disturbed by a wall-clock correction), :func:`wall_time` only for a stamp a
human reads.

A blocking wait is on the seam too, not just a read of one: a poll loop whose
every other time access is a patched :func:`monotonic` still burns real seconds
between attempts, so the test that drove its deadline waits alongside it and a
replay of the run inherits that cadence.  :func:`sleep` is that wait.

A deferred callback is on the seam too: :func:`Timer` parks on :func:`sleep`
rather than on :mod:`threading`'s own clock, so a simulation that advances the
patched clock fires the callback at the same simulated instant in every run,
instead of wherever the OS scheduler happened to wake the thread.  Its parking
is one wait on the seam's remaining time, not a fixed-slice poll: a slice
loop wakes the thread every 50 ms for the whole delay — 12,000 wakeups for a
ten-minute timer — and ``cancel()`` then has to wait for the next tick, which
is why the slice and the cancel latency were the same number.  One wait means
one sleep per timer and a cancel that lands at the next scheduling point.

A bounded wait on an event is on the seam too: :func:`wait_event` ends on the
same clock a deadline is read from, and parks in slices no longer than
*quantum*, so a patched clock advances the wait without real seconds passing.
The quantum only bounds how late a wake is noticed; a set event still wakes at
once.  Callers that take a small *quantum*, or already shorten their own
wait, keep their own loop.
"""

from __future__ import annotations

import math
import threading
from collections.abc import Callable
from typing import Any
lazy import time

__all__ = ["Timer", "monotonic", "sleep", "wait_event", "wall_time"]


def monotonic() -> float:
    """Seconds from an arbitrary fixed point; never moves backwards."""
    return time.monotonic()


def wall_time() -> float:
    """Seconds since the Unix epoch; carries no ordering guarantee."""
    return time.time()


def sleep(seconds: float) -> None:
    """Park for *seconds*, on the same seam as the two reads above.

    :func:`time.sleep` is the identity here, so production behaviour is
    unchanged.  A simulation replaces this call, and a poll loop then makes the
    same attempts in the same order as a production run without waiting for it.
    """
    time.sleep(seconds)


def wait_event(event: threading.Event, deadline: float, quantum: float = 0.05) -> bool:
    """Wait for *event* to be set, but no later than *deadline* on this clock.

    :func:`threading.Event.wait` takes a real duration, so a caller bounded
    by :func:`monotonic` parked on real seconds, and a patched clock's
    deadline was never reached: a stale claim was reclaimed only after real
    time had passed, and a run replayed from its seed waited however long the
    wall clock decided.  This reads the same clock as the deadline and parks
    in slices no longer than *quantum* between reads, so advancing the
    patched clock ends the wait at the same simulated instant in every run.
    A set event still wakes the wait at once, on the first slice it lands in.

    Returns whether the event was set.  A patched clock that never advances
    never ends the wait, the same caveat every clock-bounded loop carries:
    real time advances on its own and a patched read does not.

    A NaN deadline is already expired — ``deadline - monotonic()`` is NaN,
    every ``remaining <= 0`` comparison on it is false, and the wait slept
    on ``min(NaN, quantum)``, which ``Event.wait`` refuses with
    ``ValueError`` — so it answers ``event.is_set()`` at once instead of
    raising out of a wait whose whole contract is bounding one.  A
    non-finite or negative *quantum* likewise collapses to 0.0 (park on
    the event's own wake, re-reading the clock after it): ``max(NaN, 0)``
    is NaN on the same comparison, and an infinite quantum read back the
    remaining time as its own slice, which is no longer bounded by the
    quantum the caller named.
    """
    if not math.isfinite(quantum) or quantum < 0:
        quantum = 0.0
    while True:
        remaining = deadline - monotonic()
        if not remaining > 0:
            return event.is_set()
        if event.wait(timeout=min(remaining, quantum)):
            return True


class Timer(threading.Thread):
    """Deferred callback on this module's clock.

    Parks on :func:`sleep` rather than on ``threading``'s own wait, so a
    patched clock fires the callback at the same simulated instant in every
    run.  ``cancel`` only prevents a callback that has not yet fired.
    """

    def __init__(
        self,
        interval: float,
        function: Callable[..., Any],
        args: Any = None,
        kwargs: Any = None,
    ) -> None:
        super().__init__()
        self._interval = interval
        self._function = function
        self._args = args if args is not None else ()
        self._kwargs = kwargs if kwargs is not None else {}
        self._cancelled = threading.Event()
        self.daemon = True

    def cancel(self) -> None:
        self._cancelled.set()

    def run(self) -> None:
        # One wait, not a fixed-slice poll: the old 50 ms slice woke this
        # thread ~20 times a second for the whole delay (a ten-minute
        # browser-open timer alone is 12,000 wakeups) and made ``cancel``
        # wait for the next tick.  A single ``sleep(remaining)`` parks it
        # once; a patched clock that advances on its own (a simulation
        # stepping ``monotonic`` in ``sleep``) still fires this at the same
        # simulated instant, in one step.  Cancel is checked only BEFORE the
        # wait, as before: a cancel landing during the single park takes
        # effect when the loop re-checks, which for the real clock is the
        # deadline — the same bound the old slice gave (it could not act
        # until its next tick either).  The slice bought at most 50 ms of
        # earlier cancel latency at 20 wakeups a second; that trade is not
        # worth it for a deferred browser open.
        deadline = monotonic() + max(self._interval, 0.0)
        remaining = deadline - monotonic()
        if remaining > 0 and not self._cancelled.is_set():
            sleep(remaining)
        if self._cancelled.is_set():
            return
        self._function(*self._args, **self._kwargs)
