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
wait, keep their own loop.  A zero *quantum* is not a slice at all: it parks
for the whole remaining time to the deadline, the bound without the slices.

A bounded join on a thread is on the seam too: :func:`join_thread` ends on
the same clock :func:`poll` bounds a process wait by, so a patched clock
reclaims a wedged thread at the same simulated instant in every run,
instead of after real seconds the simulation never intended to spend.

A retrying rename is on the seam too: :func:`replace_with_retry` parks on
:func:`sleep` between attempts, so a simulation drives the backoff without
real seconds.  It lives here, beside :func:`sleep`, because every level-0
caller needs the same transient-Windows refusal handled once.
"""

from __future__ import annotations

import contextlib
import logging
import math
import os
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any, Final, override
lazy import subprocess
lazy import time

__all__ = [
    "Timer",
    "clock_span",
    "join_thread",
    "monotonic",
    "poll",
    "replace_with_retry",
    "sleep",
    "wait_event",
    "wall_time",
]

#: Windows refuses a rename onto a file another process still holds open
#: (editor, AV, a reader) where POSIX renames unconditionally, so a bare
#: rename is a race on ``nt`` alone.  Retrying on the seam's :func:`sleep`
#: keeps a transient refusal from failing a publish; the last refusal and
#: every other error propagate unchanged.
_REPLACE_ATTEMPTS: Final = 10
_REPLACE_BACKOFF_SECONDS: Final = 0.05

_LOG = logging.getLogger("recoverage")

#: Longest single park :class:`Timer` asks of :func:`sleep` at once, and the
#: slice :func:`sleep` itself parks a huge finite value in.  One day is far
#: past every deferred callback this package schedules (the browser opener
#: waits half a second) and far inside the range ``time.sleep`` accepts on
#: every platform, so an ordinary timer is still exactly one park; only an
#: interval measured in years is sliced.  A finite value past ~292 years
#: (``1e10`` seconds) is past the platform ``time_t``/``PyTime_t`` range and
#: ``time.sleep`` raises ``OverflowError`` on it, so slicing is what keeps a
#: merely huge finite park a park instead of a crash.
_MAX_PARK_SECONDS = 86_400.0

#: The largest finite span any park here will slice toward.  A finite
#: remaining past this names no deadline a clock can reach in a human
#: horizon: at ``1e308`` seconds the day-slice loop needs ~1e303 slices to
#: arrive, and a patched clock stepping by its quantum is absorbed below
#: float resolution long before that, so the wait never ends and the
#: callback never fires -- a parked thread nobody can join, where the
#: ``inf`` spelling of the same span collapses to an immediate fire.  One
#: Julian year (365.25 mean solar days = 31_557_600 s) is already far past
#: every wait this package schedules (the longest is a multi-minute regen
#: follower); a span past a year of slices is no wait any caller here can
#: observe ending, so it reads expired on every arm -- the same collapse a
#: saturated ``inf`` deadline already gets.  The quarter day is not
#: pedantry: ``365 * 86_400`` is one day short of a calendar year in three
#: years out of four (a leap year has 366 days), so a span of exactly one
#: year read as expired in an ordinary year and as a real wait in a leap
#: year, with nothing in the caller naming the difference.
_MAX_SPAN_SECONDS = 31_557_600.0  # one Julian year, 365.25 * 86_400


def replace_with_retry(source: Path, target: Path) -> None:
    """Rename *source* over *target*, retrying the transient Windows refusal.

    On non-Windows this is one Path.replace.  On Windows a
    PermissionError is retried with a short sleep backoff; any
    other error, and the last refusal, propagates unchanged.
    """
    for attempt in range(_REPLACE_ATTEMPTS):
        try:
            source.replace(target)
        except PermissionError:
            if os.name != "nt" or attempt == _REPLACE_ATTEMPTS - 1:
                raise
            sleep(_REPLACE_BACKOFF_SECONDS * (attempt + 1))
        else:
            return


def monotonic() -> float:
    """Seconds from an arbitrary fixed point; never moves backwards."""
    return time.monotonic()


#: The production :func:`monotonic`, kept beside :data:`_REAL_SLEEP` below for
#: the same reason: ``wait_event`` compares identity against it to tell a real
#: clock from a patched one.  A test replaces this module's ``monotonic``
#: attribute, so identity fails exactly when a simulation is driving, and
#: holds in every production run.
_REAL_MONOTONIC = monotonic


def wall_time() -> float:
    """Seconds since the Unix epoch; carries no ordering guarantee."""
    return time.time()


def clock_span(started_at: float) -> float:
    """Seconds since *started_at* on this seam, ``nan`` when it decides nothing.

    ``monotonic() - started_at`` raises ``OverflowError`` when a patched
    clock returns an int past float range (``10**400 - 0.0`` converts the
    float operand) — before a caller's ``finite_elapsed_*`` refusal and
    before a metrics ``finish`` could close its gauge.  Guarding the
    subtraction at this one seam keeps every lifecycle arm's refusal a
    ``nan`` the guards already refuse, never an exception or a measured
    duration beside a refused counter.
    """
    try:
        return monotonic() - started_at
    except OverflowError, TypeError, ValueError:
        return float("nan")


def sleep(seconds: float) -> None:
    """Park for *seconds*, on the same seam as the two reads above.

    :func:`time.sleep` is the identity here for every finite, non-negative
    value, so production behaviour is unchanged.  A simulation replaces this
    call, and a poll loop then makes the same attempts in the same order as a
    production run without waiting for it.

    A value ``time.sleep`` refuses — negative, NaN, or past the platform's
    ``time_t`` range (``inf``) — parks for no time instead.  A poll loop or a
    :class:`Timer` thread that computed such a remaining time (a deadline at
    ``monotonic() + inf``, a NaN interval) used to raise out of the park:
    ``ValueError``/``OverflowError`` in the caller, an uncaught
    ``Exception in thread`` and a callback that never fired in a ``Timer`` —
    a wait whose whole contract is bounding one answering by crashing, the
    same class :func:`wait_event` already collapses a bad *quantum* for.
    A value with no float spelling (``10**400``, text) is the same refusal:
    ``float(10**400)`` raised ``OverflowError`` before the finite check
    could collapse it, so the conversion is guarded here, not by callers.

    A finite value past the platform's range (``1e10`` seconds, ~316 years)
    is NOT that refusal: it is a real, if absurd, wait, and ``time.sleep``
    raises ``OverflowError`` on it.  It parks in day-long slices instead,
    re-reading the remaining time from this module's own clock between
    slices, so a patched :func:`monotonic` still ends the park at the
    simulated deadline.  Every ordinary value is still one ``time.sleep``.
    A finite value past :data:`_MAX_SPAN_SECONDS` IS that refusal: at
    ``1e308`` seconds the day-slice loop needs ~1e303 slices to arrive, so
    the park never ends and the callback it feeds never fires, where the
    ``inf`` spelling of the same span parks for no time -- one span, two
    answers, and only the reachable one had a deadline a clock could name.
    """
    try:
        park = float(seconds)
    except TypeError, ValueError, ArithmeticError:
        return
    if not park > 0.0 or not math.isfinite(park) or park > _MAX_SPAN_SECONDS:
        return
    if park <= _MAX_PARK_SECONDS:
        time.sleep(park)
        return
    # A patched ``monotonic`` past the float range makes the addition (or a
    # later read) raise ``OverflowError``; ``wait_event`` collapses that read
    # to expired, so the sliced park does the same instead of raising out of
    # a wait whose whole contract is bounding one.
    try:
        deadline = float(monotonic()) + park
        # Float addition saturates to ``inf`` instead of raising when the
        # operands are merely near the float ceiling (``DBL_MAX + 1e308``):
        # the except arm never fires, ``remaining`` is ``inf`` forever, and
        # the sliced park looped day-long sleeps with no deadline any clock
        # could reach.  A non-finite deadline is no date the clock can
        # name, so it reads as already expired — the same collapse
        # ``wait_event`` gives a deadline past float range.
        if not math.isfinite(deadline):
            return
        while True:
            remaining = deadline - float(monotonic())
            # ``not remaining > 0`` already reads a NaN remaining as
            # expired; a remaining past the span cap (a patched clock
            # stepping backwards to ``-DBL_MAX`` against a finite
            # deadline, or saturating to ``inf``) is the same unreachable
            # wait the park gate above refuses, so it ends the sleep
            # instead of slicing a day at a time toward no reachable end.
            if not remaining > 0 or remaining > _MAX_SPAN_SECONDS:
                return
            time.sleep(min(remaining, _MAX_PARK_SECONDS))
    except OverflowError, TypeError, ValueError, ArithmeticError:
        return


_REAL_SLEEP = sleep


def poll(proc: Any, timeout: float, *, quantum: float = _MAX_PARK_SECONDS) -> bool:
    """Wait up to *timeout* for *proc* to exit, on the injected clock.

    A ``proc.wait(timeout=...)`` takes a real duration: a replay driven by
    the patched clock still parked for the wall-clock interval, and the
    reap it bounds could neither be shortened nor driven from the clock
    its own deadline is read from -- the same leak :func:`wait_event`
    exists to close for an event, one seam over.  Here the deadline is a
    reading of :func:`monotonic` taken once before the loop, each park is
    a ``proc.wait`` of at most *quantum* real seconds (the slice every
    other poll on this module parks in, ``_MAX_PARK_SECONDS`` by
    default), and the loop ends on the clock's reading, so advancing the
    clock past the deadline ends it however the process stands.

    Returns True once *proc* has exited (``proc.poll() is not None``),
    False when the deadline passed first.  An already-exited process
    answers True without parking.  *timeout* rides the same finite
    collapse :func:`wait_event` applies to its duration arms: a negative
    value is already expired, NaN answers at once, and a non-finite or
    non-numeric *quantum* parks on the process's own exit with no slice
    cap -- in every case no exception escapes a wait whose whole
    contract is bounding one.

    *proc* is duck-typed (``poll()`` plus ``wait(timeout=)``) so the
    browser opener's ``Popen`` and a test's stub drive the same code; the
    real ``wait`` only ever carries the slice, never the caller's
    interval.

    A proc with no ``poll`` at all (a test stub shaped like the old
    ``wait``-only doubles) cannot be sliced, so it keeps the one
    ``wait(timeout=)`` it always had: ``TimeoutExpired`` is False, any
    return is True, and an ``OSError`` from the wait propagates to the
    caller that already handles it.  Production ``Popen`` always carries
    ``poll``, so the sliced arm is the one that runs there.
    """
    span = _duration(timeout)
    if not callable(getattr(proc, "poll", None)):
        try:
            if span == _DURATION_UNBOUNDED:
                proc.wait()
            else:
                proc.wait(timeout=span)
        except subprocess.TimeoutExpired:
            return False
        return True
    loop = _WrapWait(proc, monotonic() + span, quantum)
    return loop.run()


def _duration(value: float) -> float:
    """A finite, non-negative duration from *value*, per :func:`wait_event`.

    NaN and every negative read as already expired (0.0); infinity reads
    as no bound.  The arithmetic is guarded because ``float('inf')`` and
    ``10**400`` both reach here from a caller spelling a bound, and an
    ``OverflowError`` out of a duration reader is a wait that escaped
    its contract.
    """
    try:
        span = float(value)
    except OverflowError, TypeError, ValueError:
        return 0.0
    if not span >= 0:  # NaN, or already past
        return 0.0
    if math.isfinite(span) and span > _MAX_SPAN_SECONDS:
        # Past every horizon a clock here can reach: the same collapse
        # :func:`wait_event` applies to a remaining past the span, rather
        # than a day-slice loop no patched clock can step to the end of.
        return 0.0
    return span


_DURATION_UNBOUNDED = math.inf


class _WrapWait:
    """Poll *proc* to exit in *quantum* slices of its real ``wait``.

    The slice loop :func:`poll` runs: a proc that exits inside a slice
    answers True at once, however far the clock still has to run, and a
    bad *quantum* (NaN, infinity, a value a real ``wait`` refuses) never
    reaches the ``wait`` at all -- without a finite slice the loop parks
    on the process's own exit, the same no-slice arm :func:`wait_event`
    takes.  Kept apart from :func:`poll` so the loop is one object a
    test can step without a clock behind it.
    """

    __slots__ = ("_deadline", "_proc", "_quantum")

    def __init__(self, proc: Any, deadline: float, quantum: float) -> None:
        self._proc = proc
        self._deadline = deadline
        try:
            slice_cap = float(quantum)
        except OverflowError, TypeError, ValueError:
            slice_cap = _DURATION_UNBOUNDED
        if not slice_cap > 0 or slice_cap == math.inf:
            slice_cap = _DURATION_UNBOUNDED
        self._quantum = slice_cap

    def run(self) -> bool:
        """Drive the slice loop to exit or deadline; True iff *proc* exited."""
        proc = self._proc
        while True:
            if proc.poll() is not None:
                return True
            remaining = self._deadline - monotonic()
            if remaining <= 0:
                return False
            if self._quantum == _DURATION_UNBOUNDED:
                proc.wait()
                return proc.poll() is not None
            with contextlib.suppress(subprocess.TimeoutExpired):
                proc.wait(timeout=min(remaining, self._quantum))
            if proc.poll() is not None:
                return True
            if self._deadline - monotonic() <= 0:
                return False


def join_thread(thread: threading.Thread, timeout: float, *, quantum: float = 0.05) -> bool:
    """Join *thread*, but no later than *timeout* ahead on this clock.

    ``Thread.join(timeout=)`` takes a real duration, so letting it bound a
    wait whose deadline a caller read from :func:`monotonic` parked the
    join for real seconds even under a patched clock: the DNS resolve in
    ``devserver._listen_family`` and the watcher stop in
    ``api.stop_db_watcher`` both handed their (possibly patched) bound
    straight to ``join``, so a replay driven by advancing the clock still
    spent the full real interval before abandoning the wedged thread --
    the same leak :func:`wait_event` and :func:`poll` exist to close, one
    seam over.  Here the deadline is a reading of :func:`monotonic`,
    each park is a ``join`` of at most *quantum* real seconds (under a
    patched clock; a real clock advances on its own, so there the whole
    remaining bound parks in one join, exactly as a bare ``join`` did),
    and the loop ends on the clock's reading, so advancing a patched
    clock past the deadline ends the join however the thread stands.

    Returns True once *thread* has finished, False when the deadline
    passed first.  *timeout* rides the same finite collapse
    :func:`poll` applies: a negative value and NaN are already expired,
    infinity joins with no bound, and neither raises out of a join whose
    whole contract is bounding one.  A thread that is not alive answers
    True without parking, whatever the timeout spells.
    """
    if not thread.is_alive():
        return True
    span = _duration(timeout)
    if span == _DURATION_UNBOUNDED:
        thread.join()
        return not thread.is_alive()
    try:
        slice_cap = float(quantum)
    except OverflowError, TypeError, ValueError, ArithmeticError:
        slice_cap = float("nan")
    if not slice_cap > 0 or not math.isfinite(slice_cap):
        slice_cap = _MAX_PARK_SECONDS
    try:
        deadline = float(monotonic()) + span
    except OverflowError, TypeError, ValueError, ArithmeticError:
        return not thread.is_alive()
    if not math.isfinite(deadline):
        thread.join()
        return not thread.is_alive()
    real_clock = monotonic is _REAL_MONOTONIC
    if real_clock:
        # One join carrying the caller's whole bound, exactly as a bare
        # ``join(timeout=)`` did: the real clock advances on its own, so
        # slicing only re-reads it, and the bound a caller spelled reaches
        # the join unaltered (the work-counter arm in the DNS tests records
        # that one call).  A remaining past the platform park range cannot
        # be handed whole, so only that arm slices (day-long parks,
        # re-reading between them, as ``wait_event`` does).
        while thread.is_alive():
            try:
                remaining = deadline - float(monotonic())
            except OverflowError, TypeError, ValueError, ArithmeticError:
                return not thread.is_alive()
            if not remaining > 0 or remaining > _MAX_SPAN_SECONDS:
                return not thread.is_alive()
            thread.join(timeout=min(remaining, _MAX_PARK_SECONDS))
        return True
    while thread.is_alive():
        try:
            remaining = deadline - float(monotonic())
        except OverflowError, TypeError, ValueError, ArithmeticError:
            return not thread.is_alive()
        if not remaining > 0 or remaining > _MAX_SPAN_SECONDS:
            return not thread.is_alive()
        thread.join(timeout=min(remaining, slice_cap, _MAX_PARK_SECONDS))
    return True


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
    non-finite or negative *quantum* likewise has no finite slice to
    park in — ``max(NaN, 0)`` is NaN on the same comparison, and an
    infinite quantum read back the remaining time as its own slice,
    which is no longer bounded by the quantum the caller named — so
    the wait parks on the event's own wake, with no timeout at all,
    and reads the clock only when it comes back.  Subtracting the
    deadline first would not bound that park either: it would
    already have expired, or — with a clock a test patches frozen —
    never expire, which is the caveat above.  Collapsing to 0.0
    instead would busy-spin on ``Event.wait(0)``: a poll, not a park,
    burning a core re-reading ``monotonic`` until the deadline — the
    opposite of the one-wait parking :class:`Timer` exists for.  A
    wait collapsed that way re-read the clock ~1.5M times a second
    for its whole duration (293k reads in a measured 0.2 s) instead
    of parking, the wakeups the slice exists to bound, unbounded.
    The same bound applies to a ``quantum`` of exactly 0.0 the caller
    spelled.

    A *quantum* past the float range, or not a number at all, collapses
    the same way instead of raising out of the bounded wait.

    A deadline past the float range (an int of ``10**400``) is no date
    the clock can name either: ``deadline - monotonic()`` raised
    ``OverflowError`` out of the wait.  It reads as already expired,
    the same answer a NaN deadline gets.  A non-numeric deadline (a
    string, ``None``) raised ``TypeError`` on the same subtraction and
    reads the same way instead of escaping a bounded wait.

    Expiry is read BEFORE the no-slice park below: that park waits on
    the event with no timeout, so a wait entered with a bad *quantum*
    and an already-expired deadline never re-read the clock and hung
    past its bound — for the ``/data`` single-flight follower, a claim
    whose reclaim the expired wait exists to reach stayed registered
    and every later request for the key parked behind it.  An expired
    deadline answers ``event.is_set()`` whichever quantum it carries;
    only an unexpired wait parks on the event's own wake.

    An infinite deadline has no bound to expire at, so neither arm
    answers it as expired: both park on the event's own wake (the
    finite-quantum arm in ``quantum`` slices).  Answering
    ``event.is_set()`` there made the answer depend on the quantum
    — a finite slicing wait returned at once for an unset event
    while a bad-quantum wait parked — and a caller that computed
    its deadline as ``monotonic() + inf`` read a lost wakeup as a
    timeout no thread ever timed out at.
    """
    try:
        quantum = float(quantum)
    except TypeError, ValueError, ArithmeticError:
        quantum = float("nan")
    try:
        deadline_f = float(deadline)
        now_f = float(monotonic())
    except OverflowError, TypeError, ValueError, ArithmeticError:
        return event.is_set()
    # The subtraction saturates to ``inf`` instead of raising when the
    # deadline and the clock sit at opposite float extremes (a finite
    # deadline of ``DBL_MAX`` against a patched clock at ``-DBL_MAX``), so
    # ``remaining > 0`` holds forever and a patched clock advancing by
    # ``quantum`` slices is absorbed below float resolution at that
    # magnitude and never reaches the deadline.  The gap is real but
    # unrepresentable as a duration: cap it at the longest park, re-read
    # between slices, so the wait still ends at the deadline a clock that
    # can name it reports.  A genuine ``+inf`` deadline is untouched —
    # ``have_deadline`` below still routes it to the event's own wake.
    #
    # A clock reading of ``-inf`` is not that gap: it names no instant,
    # so ``finite - (-inf)`` saturating to ``inf`` read a dead clock as
    # an endless wait on every arm (day-long slices re-reading ``-inf``
    # forever), where :func:`sleep` collapses the same read to an
    # expired park.  An unreadable clock answers ``event.is_set()``
    # here instead, on entry and on every re-read below.
    if not math.isfinite(now_f):
        return event.is_set()
    remaining = deadline_f - now_f
    if remaining == float("inf") and math.isfinite(deadline_f):
        remaining = _MAX_PARK_SECONDS
    if not remaining > 0:
        return event.is_set()
    # A finite remaining past the span cap is no deadline any clock here
    # reaches (see ``_MAX_SPAN_SECONDS``): a ``DBL_MAX`` deadline from a
    # clock at 0 slices a day (or a quantum) at a time for ~1e303 slices
    # and answers expired never, where the same wait spelled ``inf``
    # parks on the event's own wake and a saturated sum collapses to
    # expired.  The cap already applied to the saturated-``inf`` gap
    # above is the same reading, one representable step later: both are
    # spans no caller can observe ending, so both answer expired here.
    # A genuine ``+inf`` deadline is untouched: its remaining is ``inf``
    # with a non-finite deadline, which the cap above leaves alone and
    # this check must not fold -- ``have_deadline`` below still routes
    # it to the event's own wake.
    if math.isfinite(deadline_f) and remaining > _MAX_SPAN_SECONDS:
        return event.is_set()
    # Hoisted verbatim from the float already converted above: converting
    # again re-ran ``float(deadline)`` (and its failure arms) on every
    # wait, once before the park loop even starts.
    have_deadline = math.isfinite(deadline_f)
    # No governing slice: one park rather than polling in zero-length
    # slices.  A finite deadline bounds that park by the remaining time,
    # so the wait still ends at its bound (a bad quantum must not park
    # past it forever); only a non-finite deadline has no remaining to
    # bound by, and there the park is on the event's own wake.  The
    # deadline bounds the finite park only as far as any clock-bounded
    # loop can: a clock that never advances never ends it either.
    if not math.isfinite(quantum) or quantum <= 0:
        if not have_deadline:
            if event.wait():
                return True
            return event.is_set()
        # Park in slices no longer than _MAX_PARK_SECONDS, re-reading the
        # deadline between them: a finite remaining past the platform's
        # range (1e10 s) raises OverflowError out of Event.wait, killing
        # the waiter this bound exists to answer.  The first slice uses the
        # entry ``remaining`` above, so a parked wait still reads the clock
        # exactly once before it parks.
        # ``remaining`` is already at or below the cap on that first slice
        # exactly when the park below needs no re-read, so the loop
        # re-derives it only after a capped slice -- the same entry-reuse
        # the patched-clock slice loop below keeps, one arm earlier.
        while True:
            if remaining > _MAX_PARK_SECONDS:
                if event.wait(timeout=_MAX_PARK_SECONDS):
                    return True
                try:
                    reread = float(monotonic())
                except OverflowError, TypeError, ValueError, ArithmeticError:
                    return event.is_set()
                if not math.isfinite(reread):
                    return event.is_set()
                remaining = deadline_f - reread
                if not remaining > 0 or remaining > _MAX_SPAN_SECONDS:
                    return event.is_set()
                continue
            if event.wait(timeout=remaining):
                return True
            return event.is_set()
    if not have_deadline or monotonic is _REAL_MONOTONIC:
        # No finite deadline bounds the wait either: park on the event's
        # own wake, as the bad-quantum arm above does, instead of
        # answering expired for an event nobody has set yet.  ``quantum``
        # cannot end this park -- only the set can, and an infinite
        # deadline never expires -- so slicing it would only buy a wakeup
        # and a clock re-read every ``quantum`` for no bound at all:
        # one park on the event's own wake, as above.
        #
        # The real-clock finite-deadline arm joins it: ``Event.wait``
        # wakes on the set at once, so slicing every ``quantum`` only
        # re-reads a clock that advances on its own to learn what the
        # wake already said -- 600 wakeups and clock reads for one
        # 30 s follower wait (``api._await_build_event``, every SSE
        # reconnect herd member parked 50 ms slices behind one leader).
        # A finite remaining past ``Event.wait``'s platform range raises
        # ``OverflowError`` out of the unbounded park, so that slice is
        # kept in day-long parks, re-reading between them -- the same
        # bound the bad-quantum arm above keeps.  The `is` identity is
        # the seam test: a patched ``monotonic`` (a simulation advancing
        # its fake inside the wait) keeps the slice loop below, where
        # each slice is what lets the fake clock's next read land past
        # the deadline; parking on the event there would wait real
        # seconds the simulation never intends to spend -- the same
        # real-vs-patched split ``Timer.run`` makes for ``sleep``.
        if not have_deadline:
            if event.wait():
                return True
            return event.is_set()
        while True:
            if remaining <= _MAX_PARK_SECONDS:
                if event.wait(timeout=remaining):
                    return True
                return event.is_set()
            # One day-long slice, then re-read: a remaining past the
            # platform range cannot be handed to ``Event.wait`` whole.
            if event.wait(timeout=_MAX_PARK_SECONDS):
                return True
            try:
                reread = float(monotonic())
            except OverflowError, TypeError, ValueError, ArithmeticError:
                return event.is_set()
            if not math.isfinite(reread):
                return event.is_set()
            remaining = deadline_f - reread
            if not remaining > 0 or remaining > _MAX_SPAN_SECONDS:
                return event.is_set()
    # The first slice reuses the entry ``remaining`` read above instead of
    # re-reading the clock at the loop top: that read only re-derived a
    # remaining the entry check had just computed (and already proved
    # positive), so a preset event cost two reads for one slice.  Every
    # later slice re-reads as before, after its wait.
    # The slice cap is frame-constant: ``min(remaining, quantum, cap)``
    # re-derived ``min(quantum, cap)`` on every slice (one extra compare
    # per slice for the whole wait), so it is hoisted verbatim -- ``min``
    # is associative, so each slice hands ``Event.wait`` the same timeout
    # bit for bit.
    slice_cap = min(quantum, _MAX_PARK_SECONDS)
    first = True
    while True:
        if first:
            first = False
        else:
            try:
                reread = float(monotonic())
            except OverflowError, TypeError, ValueError, ArithmeticError:
                return event.is_set()
            if not math.isfinite(reread):
                return event.is_set()
            remaining = deadline_f - reread
            if not remaining > 0 or remaining > _MAX_SPAN_SECONDS:
                return event.is_set()
        # The slice is capped like the park above: a finite quantum (or
        # remaining) past the platform range raises out of Event.wait
        # instead of bounding the wait.
        if event.wait(timeout=min(remaining, slice_cap)):
            return True


class Timer(threading.Thread):
    """Deferred callback on this module's clock.

    Parks on :func:`sleep` rather than on ``threading``'s own wait, so a
    patched clock fires the callback at the same simulated instant in every
    run.  A callback exception is logged on the one ``recoverage`` logger and
    does not escape the thread: an unobserved ``Exception in thread`` names
    neither the timer nor its callback with a request id beside it.
    ``cancel`` only prevents a callback that has not yet fired.  The
    decision is one critical section, but the callback itself runs
    outside it: a cancel that lands as the deadline expires either wins
    before the callback starts (and the callback never runs) or finds
    the decision already taken.  Holding the lock across the callback
    inverted lock order between two timers whose callbacks cancel each
    other -- each held its own lock while blocking on the other's --
    and blocked an unrelated ``cancel`` for the callback's whole
    duration; ``threading.Event`` is thread-safe and self-setting a
    cancel from inside the callback needs no lock at all.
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
        # Guards only the fire decision in ``run`` (see there): never held
        # across the callback, so no lock-order inversion is possible and
        # ``cancel`` never waits on a callback.
        self._fire_lock = threading.Lock()
        self.daemon = True

    def cancel(self) -> None:
        with self._fire_lock:
            self._cancelled.set()

    @override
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
        # A non-finite or unrepresentably large interval is no wait, the
        # same collapse :func:`wait_event` gives its quantum: ``inf`` made
        # ``sleep(inf)`` raise ``OverflowError`` out of the one park and
        # the thread died with the callback lost, a huge int (10**400)
        # raised the same way adding it to the float deadline, and NaN
        # already read as an immediate fire through ``remaining > 0``
        # being false.  One rule for all three: no finite positive
        # interval, no park.  A non-numeric interval (``float`` raising
        # ``TypeError``/``ValueError``) reads the same way: an uncaught
        # conversion error killed this thread with the callback lost,
        # which no caller of a deferred open can observe or recover.
        # A finite interval past ``_MAX_SPAN_SECONDS`` reads the same
        # way: at ``1e308`` seconds the day-slice park below never
        # arrives and the callback never fires, where ``inf`` fired at
        # once -- one span, two answers, only one of them reachable.
        try:
            interval = float(self._interval)
        except OverflowError, TypeError, ValueError:
            interval = 0.0
        if not math.isfinite(interval) or interval < 0 or interval > _MAX_SPAN_SECONDS:
            interval = 0.0
        # A patched ``monotonic`` past the float range raised ``OverflowError``
        # out of this addition (``10**400 + 1.0``) and killed the thread with
        # the callback lost — the same lost-callback fault the interval
        # collapse above fixed, through the clock read it did not cover.
        # ``wait_event`` collapses that read to expired; here expired means
        # fire at once, so an unreadable clock reads as zero remaining.
        try:
            deadline = float(monotonic()) + interval
        except OverflowError, TypeError, ValueError, ArithmeticError:
            deadline = float("nan")
        # Float addition saturates to ``inf`` instead of raising near the
        # float ceiling: the except arm never fires, ``remaining`` is
        # ``inf`` forever, and the park below looped day-long slices with
        # no deadline a clock could reach — for the real-sleep arm the
        # ``wait_event`` park on an infinite deadline, for the patched
        # arm a day-slice per iteration.  A finite interval whose sum
        # saturates names a deadline float arithmetic cannot represent,
        # so it reads the same way an unreadable clock does above: fire
        # at once rather than park past every representable instant.
        if deadline == float("inf") and math.isfinite(interval):
            deadline = float("nan")
        # Park in bounded slices rather than one ``sleep(remaining)``:
        # a finite interval past ``time.sleep``'s range (about 292 years
        # on this platform) raised ``OverflowError`` out of the park just
        # as ``inf`` did, so the slice cap is what keeps a merely huge
        # interval a wait instead of a dead thread.  Every ordinary
        # interval is still one park: the cap is a day, and the loop
        # re-reads the deadline after each slice, so a patched clock
        # still fires at the same simulated instant and an early wake
        # re-parks only the time actually left.  Cancel is re-checked
        # between slices, which only tightens the old bound.
        #
        # The park itself is on the wakeable seam when ``sleep`` is the
        # real one: ``wait_event`` with a zero quantum parks on the
        # cancelled event's own wake (one ``Event.wait`` per slice, no
        # 50 ms poll), so ``cancel()`` ends a parked timer at once
        # instead of leaving its thread in ``time.sleep`` for the whole
        # interval — a cancel that returns while the thread it cancelled
        # stays parked is a thread nobody can join, and a second
        # ``serve`` in the same process inherits it.  A patched
        # ``sleep`` (a simulation advancing ``monotonic`` inside its
        # fake sleep) keeps the ``sleep`` park: there the fake sleep IS
        # the clock advancing, and parking on the event would wait real
        # seconds the simulation never intends to spend.
        sleep_is_real = sleep is _REAL_SLEEP
        while not self._cancelled.is_set():
            # Same unreadable-clock collapse as the deadline read above: a
            # patched ``monotonic`` turning past the float range mid-park
            # raised ``OverflowError`` out of ``run`` here too, killing the
            # thread with the callback lost.  NaN remaining reads expired
            # (``not remaining > 0``), so the timer fires rather than dies.
            try:
                remaining = deadline - float(monotonic())
            except OverflowError, TypeError, ValueError, ArithmeticError:
                remaining = float("nan")
            # ``not remaining > 0`` reads a NaN remaining as expired; a
            # remaining past the span cap (a patched clock stepping back
            # to ``-DBL_MAX`` against a finite deadline, or saturating to
            # ``inf``) is the same unreachable wait the interval norm
            # above refuses, so the timer fires rather than slicing a
            # day at a time toward no reachable end.
            if not remaining > 0 or remaining > _MAX_SPAN_SECONDS:
                break
            if sleep_is_real:
                if wait_event(self._cancelled, deadline, quantum=0.0):
                    break
            else:
                sleep(min(remaining, _MAX_PARK_SECONDS))
        # The decision is atomic, the invocation is not under the lock:
        # ``cancel`` takes ``_fire_lock`` to set the event, so deciding
        # under the same lock is what makes the race a total order -- a
        # cancel either lands before the decision (the callback never
        # runs) or after it (the callback runs; ``cancel`` has already
        # returned, and serve's finally relies on the opener's own
        # listener probe for that arm, as it always has).  Invoking
        # under the lock instead deadlocked two timers whose callbacks
        # cancel each other, each holding its own lock while blocking
        # on the other's ``cancel``, and made every ``cancel`` wait
        # out the callback it raced.
        with self._fire_lock:
            if self._cancelled.is_set():
                return
        try:
            self._function(*self._args, **self._kwargs)
        except Exception:
            # No ``metrics.log_fields`` here: this leaf sits below ``metrics``
            # in the import graph (``metrics`` reads this clock for its
            # windows), so the fields are spelled as the helper spells them --
            # the same ``log_<key>`` attribute names the formatter renders --
            # rather than importing upward and closing a cycle.  Renaming a
            # field means renaming it in ``metrics.log_fields`` too.
            _LOG.exception(
                "timer callback %s failed; the deferred work did not run",
                getattr(self._function, "__name__", repr(self._function)),
                extra={
                    "log_event": "timer_callback_failed",
                    "log_callback": getattr(self._function, "__name__", repr(self._function)),
                },
            )
