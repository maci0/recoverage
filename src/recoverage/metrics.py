"""In-process RED counters for the dashboard server.

The server is a single process serving one operator (or one team behind a
shared coverage read).  There is no metrics backend to push to, so the
numbers live in memory and are read back through ``/api/health``: request
count, error count, slow-request count, and the latency figures needed to
tell "one slow request" from "every request got slower" (a max, and the
p50/p95 of a bounded window of the most recent timed requests).

Cardinality is bounded on purpose.  Routes are bucketed by their Bottle rule
(``/api/targets/<target>/data``), never by the raw path, so a caller cannot
grow the map by inventing target names; anything that reaches a handler
without a rule falls back to its first path segment, and
:data:`ROUTE_LABEL_MAX` caps that map for the rest.
"""

from __future__ import annotations

import logging
from collections import deque
from dataclasses import dataclass, field
lazy import math
lazy import threading
lazy from heapq import nsmallest
lazy from typing import Any, Final

lazy from recoverage import clock

# The package logger, NOT getLogger(__name__): see documents.py. Every module
# logs on the one "recoverage" logger so the request-id filter reaches them.
__all__ = [
    "AUTH",
    "CACHES",
    "CACHE_NAMES",
    "CONNECTIONS",
    "DATA_PAYLOAD_CACHE",
    "DISASSEMBLY_CACHE",
    "DOCUMENT_CACHE",
    "ERROR_WINDOW_SECONDS",
    "LATENCY_WINDOW",
    "LOG_FIELDS_ATTR",
    "MS_DIGITS",
    "P50",
    "P95",
    "POTATO_CACHE",
    "RATE_DIGITS",
    "REFUSAL_WINDOW_SECONDS",
    "REGEN",
    "REQUESTS",
    "REVALIDATION_CACHE",
    "ROUTE_LABEL_MAX",
    "SLOW_REQUEST_MS",
    "STATS_CACHE",
    "UNBOUNDED_ROUTES",
    "AuthStats",
    "CacheStats",
    "ConnectionStats",
    "RegenStats",
    "RequestStats",
    "finite_duration",
    "finite_elapsed_ms",
    "finite_elapsed_s",
    "log_fields",
    "log_safe",
    "regen_log_fields",
    "route_label",
    "status_bucket",
]

_log = logging.getLogger("recoverage")

#: A request slower than this is counted separately and logged at WARNING.
#: Above the slowest cold-start read the dashboard makes, far below anything
#: an operator would call a hang.
SLOW_REQUEST_MS: Final = 1_000.0

#: Requests that never leave the handler while it runs (the SSE event stream
#: holds its response open by design), so their "duration" is connection
#: lifetime, not service time.  Counting them would poison every latency
#: number in the snapshot.
UNBOUNDED_ROUTES: Final = frozenset({"/api/events"})

#: Most route labels :class:`RequestStats` keeps.  A label from the matched
#: Bottle rule is one of the server's own few dozen, but :func:`route_label`
#: falls back to the first path segment for a request that matched nothing, and
#: that segment is caller-chosen, so the map needs a cap.
#:
#: The cap alone does not protect the routes the server really serves: under
#: plain oldest-first eviction, 64 distinct unknown first segments is enough to
#: push out a real route row inserted on its first request, and a caller
#: choosing that many names silently blanks the breakdown an operator reads.
#: So the two kinds of label are not treated alike.  A rule label evicts the
#: oldest entry when the map is full (there are only a few dozen of them, and
#: each is one the server really serves); a fallback label is never inserted
#: into a full map, so the 404s that fill it cost no real route its row.  The
#: request still counts in the process-wide totals and in ``by_status``.
ROUTE_LABEL_MAX: Final = 64

#: Timed durations kept for the percentile figures in the snapshot.  A fixed
#: window of the most recent requests, not the whole run: ``p50_ms`` and
#: ``p95_ms`` answer "is every request slow RIGHT NOW", which is the question an
#: operator has while a dashboard is slow, and a window bounds both the memory
#: (a deque of 512 floats, dropped oldest-first) and the work (one append per
#: timed request, and the sort happens only when ``/api/health`` is polled).
#: A lifetime histogram would answer the other question, "was the process ever
#: slow", which ``max_ms`` already answers, and would grow without limit.
LATENCY_WINDOW: Final = 512

#: The quantiles reported, and the digits every millisecond figure in a
#: snapshot is rounded to.  The process-wide block and the per-route rows are
#: read side by side, so they take their precision and their quantiles from
#: the same two names.
P50: Final = 0.50
P95: Final = 0.95
MS_DIGITS: Final = 3
#: Digits a rate (error_rate) is rounded to, beside the latencies it sits beside.
RATE_DIGITS: Final = 6
#: The running latency mean is maintained incrementally
#: (:meth:`RequestStats.finish` adds ``(sample - mean) / count`` per timed
#: sample) rather than as a sum divided at read time, because a sum of
#: near-maximal finite samples overflows to ``inf`` -- and the ceiling a
#: saturating sum would clamp to is that same overflow: the largest finite
#: float times a timed count of 2 is already ``inf``, so the clamp read
#: ``inf`` and ``mean_ms`` shipped as the non-JSON token ``Infinity``
#: beside a ``max_ms`` of 1e308 (three 1e308 ms samples read exactly that).
#: The increment never forms the sum: the difference of two finite durations
#: is finite, dividing it by the count stays finite, and the result is a
#: convex combination of the old mean and the sample, so it stays within
#: their range and finite however large the samples were.  Three samples
#: of 1e308 ms therefore read a mean of 1e308 ms, not ``Infinity``.

#: The ten ``by_status`` spellings :func:`status_bucket` can answer, in class
#: order.  Formatted once here rather than per request: the per-request loop
#: in ``finish``/``reclassify`` only has to clamp and index.
_STATUS_BUCKETS: Final = tuple(f"{digit}xx" for digit in range(10))


def status_bucket(status: int) -> str:
    """The ``by_status`` key a *status* is counted under, e.g. ``"2xx"``.

    One function because a request is counted in :meth:`RequestStats.finish`
    and moved in :meth:`RequestStats.reclassify`: two spellings of the rule
    would put one request in two differently named buckets and the counts
    would stop reconciling.
    """
    # A negative status is not an HTTP class: floor-division would spell -1
    # as "-1xx", a bucket no reader expects.  Clamp to ``0xx`` so the key
    # stays in the ``[0-9]xx`` shape the snapshot promises.  The upper clamp
    # is the same promise at the other end: an oversized status spells
    # ``1000000000000000000xx`` for ``10**20``, a key no reader pattern expects.
    # A table read, not an f-string formatted per request: ``finish`` calls
    # this on the request path, and the clamp above is what makes the index
    # land in 0..9. The spellings are the f-string's, pinned by test.
    # A non-int status (200.7, "200", True) decides no class: indexing the
    # table with its ``// 100`` raised TypeError on the request path, which
    # is counted through here. Bucket it as ``0xx`` beside the negatives.
    if not isinstance(status, int) or isinstance(status, bool):
        return _STATUS_BUCKETS[0]
    return _STATUS_BUCKETS[max(0, min(status, 999)) // 100]


def _is_error_status(status: int) -> bool:
    """Whether *status* files as an error: a genuine ``int`` of 500 or more.

    The error half of :func:`status_bucket`'s rule, spelled once beside it:
    ``finish`` and ``reclassify`` compared ``status >= 500`` directly, which
    raised ``TypeError`` on a non-int status (``"500"``, ``None``) the bucket
    above already accepts as ``0xx``, and counted ``inf`` as an error beside
    its ``0xx`` bucket -- ``errors: 1`` over a ``by_status`` holding no 5xx,
    so the two figures stopped reconciling. A status deciding no class is
    not an error either.
    """
    return isinstance(status, int) and not isinstance(status, bool) and status >= 500


def finite_duration(duration_ms: float) -> float | None:
    """*duration_ms* if it can enter a latency figure, else ``None``.

    Public because ``server`` and ``api`` take the same refusal for a
    broken clock read outside the counters (a duration quoted in a log
    field, a wait sliced under a patched clock): the name carries no
    underscore so the cross-module reach is the declared surface, not a
    private of the leaf. A duration comes from ``clock.monotonic()`` differences, so a non-finite
    or negative value is a broken clock read, not a measurement.  Left in,
    NaN poisons ``_mean_ms`` forever (every later mean and quantile is NaN,
    which ``json.dumps`` writes as the non-JSON token ``NaN``), ``inf``
    pins ``max_ms`` at infinity, and a negative drags the mean below zero.
    Refusing it here keeps persistence from ever seeing a non-finite
    duration, and keeps an inconclusive read inconclusive: the caller files
    it under ``invalid_durations``/``last_ms=None``, never as a measured
    0 ms that would pass every latency verdict as the fastest sample in the
    window.
    """
    # A bool is an int subclass (``True`` is 1 ms), and ``math.isfinite``
    # takes it: refusing it here keeps a flags-as-duration caller from
    # filing a measured 1 ms sample, the same way a non-finite read is kept
    # out of the window. A non-number (``"5"``, ``None``) or an int past the
    # float range (``10**400``, from a patched clock seam) raises inside
    # ``math.isfinite`` instead of answering False, which took the counting
    # hook down with it; both are the same inconclusive read, so both file
    # as ``None``. A surviving int is read as the float every downstream
    # figure (mean, quantiles, ``round``) converts it to anyway.
    # The float arm runs first: every real caller passes a
    # ``clock.monotonic()`` difference (a float, possibly a subclass),
    # so the common per-request path takes one ``isinstance`` and no
    # ``float()`` copy or tuple build. ``NaN >= 0.0`` is False, so the
    # sign test alone refuses it beside ``inf`` via ``isfinite``; a
    # float subclass returns itself, exactly as the old ``float()``
    # arm returned a plain float of equal value.
    if isinstance(duration_ms, float):
        return duration_ms if duration_ms >= 0.0 and math.isfinite(duration_ms) else None
    if isinstance(duration_ms, bool) or not isinstance(duration_ms, int):
        return None
    try:
        value = float(duration_ms)
    except OverflowError:
        return None
    # ``float(int)`` raises on overflow rather than returning ``inf``,
    # so a surviving value is finite by construction.
    return value if value >= 0.0 else None


def _finite_instant(value: float) -> float | None:
    """A monotonic clock reading as a plain finite float, else ``None``.

    :func:`finite_duration`'s sibling for a reading rather than a
    duration: a monotonic value may legitimately be negative (a patched
    seam, a platform epoch), so only finiteness and numeric shape are
    judged. A bool, a non-number, or an int past the float range is
    ``None`` -- the same inconclusive-read refusal :func:`finite_duration`
    makes -- rather than raising inside the subtraction that reads it
    back (``100.0 - '5'`` is a ``TypeError`` and ``100.0 - 10**400`` an
    ``OverflowError`` out of a health probe).
    """
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    try:
        return float(value)
    except OverflowError:
        return None


def finite_elapsed_s(elapsed: object) -> float | None:
    """*elapsed* seconds if it can be quoted, else ``None`` (decides nothing).

    One spelling for every regen lifecycle arm (``api`` and the ``serve
    --regen`` startup wrapper in ``cli``): a broken ``clock.monotonic()``
    read (non-finite, negative, or an int past float range) must neither
    raise in the seconds-to-milliseconds scale nor read as a measured
    duration beside a counter that refused it.  Refused through
    :func:`finite_duration` on the millisecond spelling the counter
    files, so prose and counter share one verdict; a surviving int is
    read as the float the counter stores anyway.
    """
    if isinstance(elapsed, bool) or not isinstance(elapsed, int | float):
        return None
    try:
        seconds = float(elapsed)
    except OverflowError:
        return None
    return seconds if finite_duration(seconds * 1000.0) is not None else None


def finite_elapsed_ms(elapsed: object) -> float:
    """*elapsed* in milliseconds, or ``nan`` when the clock read decides nothing.

    ``elapsed * 1000.0`` raises ``OverflowError`` on an int past float
    range (``10**400`` s from a patched clock) before ``REGEN.finish``
    could close ``in_flight``, stranding the gauge at 1 — so the scale
    goes through :func:`finite_elapsed_s`'s refusal, and ``finish`` files
    the ``nan`` as ``last_duration_ms: None``, never as measured.
    """
    shown = finite_elapsed_s(elapsed)
    return shown * 1000.0 if shown is not None else float("nan")


def _quantile(samples: deque[float], fraction: float) -> float:
    """Quantile of an unsorted window without sorting it.

    An empty window or a non-finite *fraction* decides nothing: it returns
    ``0.0`` (no sample) but warns first, so a broken caller can never
    silently read as the fastest window in a latency verdict -- the warning
    is the refusal, and the number under it is never a verdict.  The
    snapshot path never passes either (:data:`P50`/:data:`P95` over a
    non-empty recent window are the only calls), so these arms are
    reachable only from a direct caller.
    """
    if not samples:
        _log.warning("quantile of an empty window decides nothing; returning 0.0 (no sample)")
        return 0.0
    # ``math.isfinite`` raises on a non-number or an int past the float
    # range rather than answering False, so the guard reads the fraction as
    # a float first: either shape is the same non-finite caller the warning
    # below names, never a crash out of a figure read. The ``isinstance``
    # arm keeps ``float()`` from accepting a string spelling as a number.
    try:
        fraction_value = (
            float(fraction)
            if isinstance(fraction, (int, float)) and not isinstance(fraction, bool)
            else math.nan
        )
    except OverflowError, TypeError, ValueError:
        fraction_value = math.nan
    if not math.isfinite(fraction_value):
        _log.warning(
            "non-finite quantile fraction %r decides nothing; returning 0.0 (no sample)",
            fraction,
        )
        return 0.0
    fraction = fraction_value
    share = min(max(fraction, 0.0), 1.0)
    position = share * (len(samples) - 1) + 0.5
    k = min(len(samples) - 1, math.floor(position)) + 1
    if k == len(samples):
        return float(max(samples))
    if k <= 2:
        return float(min(samples) if k == 1 else nsmallest(2, samples)[-1])
    # One sorted pass decides both snapshot quantiles; a lone quantile at a
    # wide window (only the test calls this directly) sorts once here too,
    # the form _quantiles already proved faster than two nsmallest passes.
    return float(sorted(samples)[k - 1])


def _quantiles(samples: deque[float]) -> tuple[float, float]:
    """The ``(p50, p95)`` of one window, sorted once.

    ``snapshot`` asks for both quantiles of every route row (up to
    ``ROUTE_LABEL_MAX`` of them) plus the process-wide pair, all under
    ``_lock``.  Two ``nsmallest`` passes per window are O(n*k) each,
    while one ``sorted`` per window makes both reads O(1) once the
    window is ordered.
    The values are the same ``_quantile`` defines (same clamped index
    into the sorted order); a non-finite share cannot occur because
    :data:`P50`/:data:`P95` are the only fractions ever passed.
    """
    if not samples:
        _log.warning(
            "quantiles of an empty window decide nothing; returning (0.0, 0.0) (no sample)"
        )
        return (0.0, 0.0)
    ordered = sorted(samples)
    last = len(ordered) - 1
    # Integer indices for the two fractions this serves: ``floor(last / 2 +
    # 0.5)`` is ``len // 2`` and ``floor(0.95 * last + 0.5)`` is
    # ``(95 * last + 50) // 100`` (both exact for every length up to the
    # window cap, and for every length in general: 0.95 is 95/100, and the
    # +0.5 is the rounding the float form adds).  The index arithmetic was
    # two float multiplies and two ``math.floor`` calls per window -- up to
    # 65 windows per snapshot -- for digits the sort already spent far more
    # on; the integer form keeps the same indices (pinned lane-for-lane by
    # test_quantiles_paired_form_matches_scalar_on_every_lane) with no
    # float rounding to argue about at the boundaries.
    return (
        float(ordered[len(ordered) // 2]),
        float(ordered[min(last, (95 * last + 50) // 100)]),
    )


@dataclass
class _RouteRow:
    """One row of the per-route breakdown.

    A dataclass rather than a dict of mixed values: the row holds two counters,
    a float and a deque, and a dict spelling them is a union every read has to
    narrow.
    """

    requests: int = 0
    errors: int = 0
    max_ms: float = 0.0
    #: This route's own bounded window, behind its p50/p95.  The same
    #: LATENCY_WINDOW the process-wide figures use, so the per-route memory is
    #: bounded by ROUTE_LABEL_MAX * LATENCY_WINDOW samples and a route that
    #: goes quiet forgets its own history on the same terms.
    recent_ms: deque[float] = field(default_factory=lambda: deque(maxlen=LATENCY_WINDOW))


@dataclass
class _CacheRow:
    """One cache's hit and miss counters."""

    hits: int = 0
    misses: int = 0


class RequestStats:
    """Per-route request counters, guarded by one lock.

    Every mutation takes ``_lock`` and every read copies under it, so a
    ``/api/health`` snapshot can never observe a half-updated route.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._total = 0
        self._errors = 0
        self._slow = 0
        self._max_ms = 0.0
        self._mean_ms = 0.0
        self._timed = 0
        self._invalid_durations = 0
        self._in_flight = 0
        self._stale_claims = 0
        self._transport_rejected = 0
        # Monotonic stamp of the last 5xx finish (or reclassify into 5xx),
        # behind errors_recently(): the one scalar /api/health judges a
        # CURRENT error storm by, where the lifetime error_rate above can
        # only say a storm happened sometime.
        self._last_error_at: float | None = None
        # The bounded window behind p50_ms / p95_ms; see LATENCY_WINDOW.
        self._recent_ms: deque[float] = deque(maxlen=LATENCY_WINDOW)
        self._by_route: dict[str, _RouteRow] = {}
        self._by_status: dict[str, int] = {}

    def start(self) -> None:
        """Open one request: *in_flight* up by one until :meth:`finish`."""
        with self._lock:
            self._in_flight += 1

    def finish(
        self,
        route: str,
        status: int,
        duration_ms: float,
        timed: bool = True,
        rule_matched: bool = True,
    ) -> None:
        """Record one completed request.

        *timed* is False for the routes whose response is held open: their
        duration is connection lifetime, so it updates the counters but not
        the latency extremes.

        *rule_matched* is False for the caller-chosen fallback label
        :func:`route_label` builds when no Bottle rule matched.  Such a label
        is dropped rather than admitted to a full map, so a caller naming
        enough unknown paths cannot evict the routes the server really serves
        (see :data:`ROUTE_LABEL_MAX`); the request is still counted in the
        totals and in ``by_status``.
        """
        finite = finite_duration(duration_ms)
        if finite is None:
            # A broken clock read decides nothing: count it apart, never as
            # a 0 ms sample in the window/mean/max or the slow-rate
            # denominator, where it would read as the fastest request seen.
            timed = False
        slow = timed and finite is not None and finite >= SLOW_REQUEST_MS
        with self._lock:
            # A count cannot go below zero: a finish with no matching start
            # (a direct caller, a hook that ran without its pair) reads 0,
            # never -1, the same clamp ConnectionStats.release takes.
            self._in_flight = max(0, self._in_flight - 1)
            self._total += 1
            if finite is None:
                self._invalid_durations += 1
            is_error = _is_error_status(status)
            if is_error:
                self._errors += 1
                stamp = _finite_instant(clock.monotonic())
                if stamp is not None:
                    self._last_error_at = stamp
            if slow:
                self._slow += 1
            if timed and finite is not None:
                self._timed += 1
                # Incremental mean, never a running sum: see the ``_mean_ms``
                # note above.  ``(finite - mean) / timed`` is finite for
                # finite operands and lands the mean between its old value
                # and the sample, so N maximal samples read a mean of the
                # maximal figure rather than overflowing the sum (and any
                # count-scaled ceiling on it) to ``inf``.
                self._mean_ms += (finite - self._mean_ms) / self._timed
                self._max_ms = max(self._max_ms, finite)
                self._recent_ms.append(finite)
            bucket = status_bucket(status)
            self._by_status[bucket] = self._by_status.get(bucket, 0) + 1
            if route in self._by_route:
                route_row = self._by_route[route]
            elif not rule_matched and len(self._by_route) >= ROUTE_LABEL_MAX:
                return
            else:
                while len(self._by_route) >= ROUTE_LABEL_MAX:
                    del self._by_route[next(iter(self._by_route))]
                route_row = self._by_route[route] = _RouteRow()
            route_row.requests += 1
            if is_error:
                route_row.errors += 1
            if timed and finite is not None:
                route_row.max_ms = max(route_row.max_ms, finite)
                route_row.recent_ms.append(finite)

    def reclassify(self, route: str, from_status: int, to_status: int) -> None:
        """Re-bucket a finished request under its real status.

        Bottle runs ``after_request`` before the error handler turns an
        escaped exception into a 500 (or a 503, for a database failure), so
        the hook sees 200 for a request that never succeeded.  The error
        handler calls this with what it is about to answer.

        The request is re-bucketed, not retracted: ``_by_status`` moves it
        between status buckets, so ``_by_route`` keeps counting it too, and
        the per-route request counts keep summing to ``total``.  Retracting it
        from the route row instead made a route whose every request failed
        report ``requests: 0, errors: 3``.  The route's error count follows
        the same 500 threshold as the process-wide one, so a reclassification
        into a non-5xx bucket does not leave the two disagreeing.
        """
        if from_status == to_status:
            return
        old, new = status_bucket(from_status), status_bucket(to_status)
        delta = int(_is_error_status(to_status)) - int(_is_error_status(from_status))
        with self._lock:
            # The move is only sound from a bucket the request was counted
            # in: reclassifying a status never counted (or counted twice)
            # would drive errors outside [0, total] and error_rate outside
            # [0, 1].  A missing old bucket decides nothing, so the counts
            # stay put rather than inventing a request that never finished.
            if self._by_status.get(old, 0) <= 0:
                return
            self._by_status[old] -= 1
            if self._by_status[old] <= 0:
                del self._by_status[old]
            self._by_status[new] = self._by_status.get(new, 0) + 1
            self._errors = max(0, min(self._total, self._errors + delta))
            if delta > 0:
                # Re-bucketed INTO 5xx after the hook counted a 200: the
                # error the error handler is about to answer is the most
                # recent one, so stamp it here or errors_recently() names
                # an older storm (or none) beside a live 500.
                stamp = _finite_instant(clock.monotonic())
                if stamp is not None:
                    self._last_error_at = stamp
            row = self._by_route.get(route)
            if row is not None:
                row.errors = max(0, row.errors + delta)

    def errors_recently(self) -> bool:
        """Whether a request finished 5xx (or was re-bucketed into 5xx) in
        the last :data:`ERROR_WINDOW_SECONDS`.

        The lifetime ``error_rate`` in :meth:`snapshot` says a storm
        happened sometime; it cannot say whether one is happening now --
        a storm that recovered still reads as its peak rate forever, and
        one 500 on a quiet server reads as 100%.  ``/api/health`` judges
        the CURRENT state off this stamp instead, the same shape
        :meth:`ConnectionStats.refused_recently` uses for its cap: the
        last error, inside the window, with the clock read judged the
        same inconclusive way.
        """
        with self._lock:
            last = self._last_error_at
        if last is None:
            return False
        now = _finite_instant(clock.monotonic())
        if now is None:
            # A broken clock read decides nothing (see refused_recently):
            # the lifetime counters still name the errors, but no window
            # can be judged from a reading that names no instant.
            return False
        # ``0 <= elapsed``: a clock that stepped backwards names an error
        # in its future, not its window -- admitting the negative delta
        # read an error stamped an hour ahead as "just failed" for as
        # long as the step lasted.
        return 0.0 <= now - last <= ERROR_WINDOW_SECONDS

    def note_transport_rejection(self) -> None:
        """Record one request the HTTP transport refused before any route ran.

        An over-long or malformed request line, an unsupported version, an
        oversized header block, a client that stalled past the socket deadline:
        every one of those is answered by ``devserver``'s handler class, ahead
        of ``before_request``, so it reaches no counter here and no ``by_status``
        bucket.  The log line it does write is the only trace, and a scanner
        looping on a malformed request produces one line per attempt and no
        number an operator can alert on.  Counted apart from the request
        counters, which cannot hold it: there is no route, no status and no
        duration to file it under.
        """
        with self._lock:
            self._transport_rejected += 1

    def note_stale_claim(self) -> None:
        """Record one single-flight claim that outlived the thread that took it.

        ``/data`` serializes one payload build per key, so a leader whose
        thread is killed before its ``finally`` leaves a claim no waiter can
        wake on: every later request for that key pays the full wait before it
        reclaims it and builds its own.  The reclaim recovers the request and
        says nothing about the fault that caused it, so the count here is the
        only reading that distinguishes one killed leader from a dashboard that
        merely refetches a lot.
        """
        with self._lock:
            self._stale_claims += 1

    def snapshot(self) -> dict[str, Any]:
        """A JSON-ready copy of the counters.

        ``mean_ms`` is a lifetime average over every timed request, so it
        moves when the workload changes.  The mean divides by the timed
        count, not by ``total``, so a connection held open by an
        :data:`UNBOUNDED_ROUTES` route is counted in ``total`` and absent
        from the sum, and drags neither figure down.  ``max_ms`` is the
        worst single timed request since start, and ``p50_ms``/``p95_ms``
        are quantiles of the last :data:`LATENCY_WINDOW` timed requests:
        the mean of a mostly-fast window hides a tail, and the max alone
        cannot tell "one slow request" from "every request got slower",
        which is the distinction a p95 carries.  ``latency_window`` says how
        many samples the two quantiles were taken from, so a figure read off
        a quiet server is not read as a verdict on a busy one.  The
        process-wide pair pools every route's samples, so it pools cost
        classes too: near a 5% heavy share its p95 rank flips between the
        ordinary and heavy classes run to run, and added ordinary traffic
        slides it without any route changing.  Judge a route's latency on
        its ``by_route`` row, whose window holds one class's samples.
        ``in_flight`` counts requests currently inside a
        handler, so a snapshot taken from ``/api/health`` includes the
        request asking.  No timed sample reports ``p50_ms``/``p95_ms``,
        ``mean_ms`` and ``max_ms`` as ``None`` (inconclusive), never
        ``0.0``: a zero would pass every latency alert as the fastest
        sample instead of refusing to judge.  The per-route ``max_ms``
        does the same when its window is empty.
        """
        # Copy every figure under the lock, then sort and take quantiles
        # outside it: holding ``_lock`` across the sort stalls every
        # request's ``finish`` behind a health poll that only reads.
        with self._lock:
            total, errors, slow = self._total, self._errors, self._slow
            timed, invalid = self._timed, self._invalid_durations
            in_flight, stale_claims = self._in_flight, self._stale_claims
            transport_rejected = self._transport_rejected
            mean = self._mean_ms
            max_ms = self._max_ms
            recent_copy = deque(self._recent_ms)
            by_status_copy = dict(self._by_status)
            route_copies = {
                route: (row.requests, row.errors, row.max_ms, deque(row.recent_ms))
                for route, row in self._by_route.items()
            }
        by_route: dict[str, Any] = {}
        for route in sorted(route_copies):
            requests, route_errors, route_max_ms, recent_ms = route_copies[route]
            if recent_ms:
                p50, p95 = _quantiles(recent_ms)
                p50_ms: float | None = round(p50, MS_DIGITS)
                p95_ms: float | None = round(p95, MS_DIGITS)
            else:
                # No timed sample: inconclusive, not fastest-ever. 0.0
                # reads as a pass on every p95/p50 alert, so an
                # untimed-only route (or a fresh process) would
                # silently clear a latency regression. None matches
                # error_rate/slow_rate on the same empty input.
                p50_ms = p95_ms = None
            by_route[route] = {
                "requests": requests,
                "errors": route_errors,
                # A route with no timed sample has no max: 0.0 would
                # pass a max_ms alert as fastest-ever (see docstring).
                "max_ms": round(route_max_ms, MS_DIGITS) if recent_ms else None,
                "latency_window": len(recent_ms),
                "p50_ms": p50_ms,
                "p95_ms": p95_ms,
            }
        if recent_copy:
            top_p50, top_p95 = _quantiles(recent_copy)
            top_p50_ms: float | None = round(top_p50, MS_DIGITS)
            top_p95_ms: float | None = round(top_p95, MS_DIGITS)
        else:
            top_p50_ms = top_p95_ms = None
        return {
            "total": total,
            "errors": errors,
            # The 5xx share, so an operator (or a monitor polling
            # /api/health) can alert on the error rate without
            # dividing two lifetime counters by hand.  ``None`` until
            # the first request finishes: 0/0 is not a rate.
            "error_rate": round(errors / total, RATE_DIGITS) if total else None,
            "slow": slow,
            # The slow share of finished requests, beside error_rate:
            # a latency regression reads as every request slow, not as
            # an error spike, and the alert has to be tuned on the one
            # number that moves.  ``None`` until the first timed request.
            "slow_rate": round(slow / timed, RATE_DIGITS) if timed else None,
            "invalid_durations": invalid,
            "in_flight": in_flight,
            "stale_claims": stale_claims,
            "transport_rejected": transport_rejected,
            "slow_threshold_ms": SLOW_REQUEST_MS,
            # No timed sample: inconclusive, not fastest-ever (see above).
            "mean_ms": round(mean, MS_DIGITS) if timed else None,
            "max_ms": round(max_ms, MS_DIGITS) if timed else None,
            "latency_window": len(recent_copy),
            "p50_ms": top_p50_ms,
            "p95_ms": top_p95_ms,
            "by_status": {k: by_status_copy[k] for k in sorted(by_status_copy)},
            "by_route": by_route,
        }

    def reset(self) -> None:
        """Zero the lifetime counters.

        ``_in_flight`` is a gauge, not a lifetime counter, and is left alone:
        a request already inside a handler holds its slot, and zeroing it here
        would let that request's ``finish`` drive the gauge negative.
        """
        with self._lock:
            self._total = 0
            self._errors = 0
            self._slow = 0
            self._mean_ms = 0.0
            self._timed = 0
            self._invalid_durations = 0
            self._max_ms = 0.0
            self._stale_claims = 0
            self._transport_rejected = 0
            self._last_error_at = None
            self._recent_ms.clear()
            self._by_route.clear()
            self._by_status.clear()


#: The process-wide registry the hooks update and /api/health reads.
REQUESTS = RequestStats()


class RegenStats:
    """Outcome and duration counters for explicit read-only coverage refresh.

    A refresh can run expensive project analysis, so the per-request
    latency numbers say little about it: one sample, and none at all while it
    is still running.  A hung regen is the failure an operator most needs to
    see and the one the request counters cannot show, so the run's state is
    tracked on its own: ``in_flight`` says a run is going, ``last_duration_ms``
    says how long the previous one took, and ``failures`` separates a refresh
    that will not run from one nobody asked to run.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._runs = 0
        self._failures = 0
        self._rejected = 0
        self._in_flight = 0
        self._last_ms: float | None = None
        self._last_ok: bool | None = None

    def start(self) -> None:
        """Open one regen run: *in_flight* and *runs* up by one."""
        with self._lock:
            self._in_flight += 1
            self._runs += 1

    def finish(self, ok: bool | None, duration_ms: float) -> None:
        """Record one finished run. *duration_ms* comes from ``clock.monotonic``.

        *ok* is None for a run that was REFUSED rather than attempted (another
        process holds the tree's regen lock): the gauge closes and the
        duration is recorded, but the run counts under neither ``failures`` nor
        a successful finish, because a duplicate that never wrote anything is
        not a pipeline that broke.  A refused POST that never got this far
        counts through :meth:`reject` instead.
        """
        with self._lock:
            # A count cannot go below zero: a finish with no matching start
            # reads 0, never -1 (see RequestStats.finish).
            self._in_flight = max(0, self._in_flight - 1)
            if ok is False:
                self._failures += 1
            # None for a broken clock read: "decides nothing" stays apart
            # from a measured 0 ms, beside last_ok=None.
            self._last_ms = finite_duration(duration_ms)
            self._last_ok = ok

    def reject(self) -> None:
        """Record a POST refused before the pipeline ran.

        Two kinds, both the same event to an operator: the in-process lock or
        the cooldown turning away a second click (a dashboard whose Reload
        button is being double-clicked reports runs and no failures; the
        refused attempts are the whole story), and the endpoint's security
        gate answering 403 to a peer that is not this dashboard.  Neither is a
        failure, and without this counter they are indistinguishable from a
        pipeline that nobody triggered.
        """
        with self._lock:
            self._rejected += 1

    def snapshot(self) -> dict[str, Any]:
        """A JSON-ready copy. ``last_ok`` is None until the first run finishes."""
        with self._lock:
            return {
                "runs": self._runs,
                "failures": self._failures,
                "rejected": self._rejected,
                "in_flight": self._in_flight,
                "last_duration_ms": round(self._last_ms, 3) if self._last_ms is not None else None,
                "last_ok": self._last_ok,
            }

    def reset(self) -> None:
        """Zero the lifetime counters.

        ``_in_flight`` is a gauge, not a lifetime counter, and is left alone
        for the reason :meth:`RequestStats.reset` gives: a regen already
        running holds its slot, and zeroing it here would let that run's
        ``finish`` drive the gauge negative, so ``/api/health`` would answer
        ``regen.in_flight: -1`` and every reading after it one off.
        """
        with self._lock:
            self._runs = 0
            self._failures = 0
            self._rejected = 0
            self._last_ms = None
            self._last_ok = None


#: The regen registry every in-process regen entry point updates, and
#: /api/health reads.  NOT ``/api/regen`` alone: the server has a second
#: entry point (``serve --regen``, which runs the same pipeline before the
#: listener binds), and a run that only the HTTP handler counted left
#: ``runs: 0`` in the snapshot of a process that had just rebuilt the whole
#: database.
REGEN = RegenStats()

#: The ``extra=`` attribute :mod:`recoverage.server` renders a record's named
#: fields from, named here so the regen lifecycle lines build their ``extra``
#: against the same constant the request path does rather than spelling it.
LOG_FIELDS_ATTR: Final = "log_fields"

# Control characters (C0, DEL, C1), the two Unicode line terminators, and
# the invisible format/bidi controls, which would otherwise let a crafted
# URL or header forge entries in the log (%0A in the path percent-decodes
# to a raw newline; U+202E reorders the rendered line so a hostile value
# reads as a different one).  Each is replaced by its \xNN escape so the
# offending request stays identifiable while remaining one plain line.
# C1 and U+2028/U+2029 are in the table for the same reason as C0: every
# consumer that breaks a log on \n breaks on them too, and a
# percent-escaped %C2%85 (NEL) or %E2%80%A8 reaches ``log_safe`` decoded.
# The bidi/format set (U+200B..U+200F, U+202A..U+202E, U+2060..U+2064,
# U+2066..U+206F, U+FEFF) is escaped for the same reason the threat model
# requires for document names: an echoed ``X-Request-ID`` (see
# ``server._new_request_id``, whose only sanitizer is this table) or a
# logged peer/host must not be able to make the operator read a spoofed
# value.  Ordinary non-ASCII text stays readable.
_LOG_CONTROL_CHARS = (
    {c: f"\\x{c:02x}" for c in range(32)}
    | {127: "\\x7f"}
    | {c: f"\\x{c:02x}" for c in range(0x80, 0xA0)}
    | {0x2028: "\\x2028", 0x2029: "\\x2029"}
    | {c: f"\\x{c:04x}" for c in range(0x200B, 0x2010)}
    | {c: f"\\x{c:04x}" for c in range(0x202A, 0x202F)}
    | {c: f"\\x{c:04x}" for c in range(0x2060, 0x2065)}
    | {c: f"\\x{c:04x}" for c in range(0x2066, 0x2070)}
    | {0xFEFF: "\\xfeff"}
)


def touch(cache: dict[Any, Any], key: Any) -> None:
    """Move *key* to the newest end of *cache*, if it is present.

    Eviction reads insertion order, and a hit that does not move the key
    leaves the entry a reader keeps asking for as the oldest one. The cap
    then drops that entry and the next request rebuilds it. Caller holds
    the cache's own lock. One definition here (level 0) so every bounded
    memo -- server, api, potato, disasm, cli -- shares the arithmetic
    without reaching up into the kernel.
    """
    try:
        value = cache.pop(key)
    except KeyError:
        return
    cache[key] = value


def evict_oldest(cache: dict[Any, Any], max_size: int) -> None:
    """Drop oldest entries (dict insertion order) until *cache* holds < max_size.

    ONE definition of the bounded-cache arithmetic behind every per-snapshot
    memo in the package (/data payloads, /stats, the function list totals,
    and Potato's cells and per-section stats). Caller holds the cache's own lock.
    """
    if len(cache) >= max_size:
        overflow = len(cache) - max_size + 1
        for old_key in list(cache)[:overflow]:
            cache.pop(old_key, None)


def log_safe(value: str) -> str:
    """Escape line-breaking control characters in untrusted text for the log.

    The one spelling every level below ``server`` can reach: ``metrics``
    already owns :data:`LOG_FIELDS_ATTR`, so the log-field vocabulary and
    its escaping sit in the one leaf a transport module may import, rather
    than forcing ``documents``, ``cli`` and ``ops`` to reach up into the
    kernel for a ``str.translate``.
    """
    return value.translate(_LOG_CONTROL_CHARS)


# Terminal text takes the same table: every C0/C1 control and the line
# separators, which is exactly the set that clears a screen or splits a
# log line.  A separate name so a terminal caller reads as one.
terminal_safe = log_safe


def log_fields(**fields: object) -> dict[str, dict[str, object]]:
    """The ``extra=`` for a record that is not a request or a regen line.

    Transition lines (health degraded to healthy and back, the config-only
    target fallback opening and closing) are the ones an operator pivots from
    a metric anomaly to, so they carry the same named fields the request
    lines do: the event, the new state, and the reason, without reading
    the prose to learn which transition it was.
    """
    return {LOG_FIELDS_ATTR: dict(fields)}


def regen_log_fields(outcome: str, elapsed_s: float | None = None) -> dict[str, dict[str, object]]:
    """The ``extra=`` for one regen lifecycle line, from every entry point.

    A regen is the one operation that runs for minutes, and the one an
    operator has to correlate with ``/api/health``'s ``regen`` block, so every
    line of its lifecycle carries the outcome and the elapsed time as fields:
    the counter says three runs failed, the fields say which three and how long
    each took, without reading the prose.

    This lives beside :data:`REGEN` rather than in ``api`` because the pipeline
    has more than one caller in this process: ``POST /api/regen`` and the
    ``serve --regen`` startup run are the same operation, and two spellings of
    this shape are how an operator ends up filtering on a field one of them
    never writes.  ``elapsed_s`` is seconds (the unit the prose prints); each
    caller closes :data:`REGEN` in milliseconds through
    :meth:`RegenStats.finish`, which takes ``elapsed_ms``.
    """
    fields: dict[str, object] = {"event": "regen", "outcome": outcome}
    # A negative elapsed is a broken clock read, the same value
    # ``RegenStats.finish`` refuses through ``finite_duration``: filing it
    # as ``duration_s: -5.0`` would have the log fields and the counter
    # disagree about whether the run took any measurable time at all. The
    # read goes through ``finite_duration`` (seconds here, against the
    # milliseconds there, but the same finite-and-non-negative rule) so a
    # bool, a non-number, or an int past the float range omits the field
    # instead of raising out of the log call that carries it.
    finite_s = finite_duration(elapsed_s) if elapsed_s is not None else None
    if finite_s is not None:
        fields["duration_s"] = round(finite_s, 1)
    return {LOG_FIELDS_ATTR: fields}


#: The names the cache counters are keyed by.  Bounded by the call sites, never
#: by request data, so this map cannot grow the way a route label can.  The
#: full vocabulary is :data:`CACHE_NAMES` and :meth:`CacheStats._count`
#: admits only those names: an unregistered name is never admitted to
#: ``_by_cache``.  The bound is that closed set, not an eviction; a caller
#: cannot grow the map by inventing a name.
DATA_PAYLOAD_CACHE: Final = "data_payload"
STATS_CACHE: Final = "stats"
REVALIDATION_CACHE: Final = "revalidate"
#: The persisted TOML parse (`documents`): a hit is a document read from the
#: JSON cache, a miss a full `tomllib` parse.
DOCUMENT_CACHE: Final = "document"
#: The per-slice disassembly memo (`disasm._disassemble_loaded`): a hit is a
#: slice the memo already held, a miss a fresh capstone decode.
DISASSEMBLY_CACHE: Final = "disassembly"
#: Potato Mode's per-snapshot memos (`potato._GRID_CACHE`,
#: `potato._SECTION_DATA_CACHE`, `potato._POTATO_STATS_CACHE`,
#: `potato._PARENT_INDEX`, `potato._COVERAGE_MAP_CACHE`): a hit is a render a
#: sibling memo answered, a miss a fresh walk of the frozen snapshot.
POTATO_CACHE: Final = "potato"

#: Every cache name :class:`CacheStats` counts, as a closed vocabulary.
CACHE_NAMES: Final = frozenset(
    {
        DATA_PAYLOAD_CACHE,
        STATS_CACHE,
        REVALIDATION_CACHE,
        DOCUMENT_CACHE,
        DISASSEMBLY_CACHE,
        POTATO_CACHE,
    }
)


class CacheStats:
    """Hit and miss counts for the memos and the conditional-GET path.

    The dashboard is fast or slow mostly because of these, and the two causes
    are indistinguishable from latency alone: a payload memo that stopped
    hitting makes every poll rebuild a multi-megabyte body, and an ETag that
    stopped revalidating does the same one step earlier.  Neither showed up in
    any counter, so ``/api/health`` could report a rising ``mean_ms`` with no
    way to say whether the server got slower or the cache stopped working.

    ``REVALIDATION_CACHE`` counts ``If-None-Match`` answers: a hit is the 304
    the client asked for, a miss is a request the server had to answer in full
    (a first load, a changed build, or a client that stopped sending the
    validator).
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._by_cache: dict[str, _CacheRow] = {}

    def hit(self, name: str) -> None:
        # Inlined ``_count``: this runs on every cache read on the request
        # path, so the extra call and the outcome branch came off the hot
        # path.  The unregistered-name warning below is unchanged.
        if name not in CACHE_NAMES:
            _log.warning("unregistered cache counter %r dropped (not in CACHE_NAMES)", name)
            return
        with self._lock:
            row = self._by_cache.get(name)
            if row is None:
                row = self._by_cache[name] = _CacheRow()
            row.hits += 1

    def miss(self, name: str) -> None:
        if name not in CACHE_NAMES:
            _log.warning("unregistered cache counter %r dropped (not in CACHE_NAMES)", name)
            return
        with self._lock:
            row = self._by_cache.get(name)
            if row is None:
                row = self._by_cache[name] = _CacheRow()
            row.misses += 1

    def snapshot(self) -> dict[str, dict[str, int]]:
        """A JSON-ready copy, one row per cache that has been read from."""
        with self._lock:
            return {
                name: {"hits": row.hits, "misses": row.misses}
                for name, row in sorted(self._by_cache.items())
            }

    def reset(self) -> None:
        with self._lock:
            self._by_cache.clear()


#: The registry the request path updates and ``/api/health`` reads.
CACHES = CacheStats()


class AuthStats:
    """Counters for the bearer-token gate, and the gate's own window.

    The gate logs every rejected token and every throttled peer, but a log line
    is an event, not a rate: once it has rotated, or when the reader is a poll
    of ``/api/health``, there was nothing left to say that a peer spent its
    whole window guessing.  The refused attempts are the only reading that
    separates a scanner working through a network-reachable ``--token`` server
    from a quiet one, and ``throttled`` separates a peer that filled its window
    from one that gave up after a couple of typos.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._failures = 0
        self._throttled = 0

    def note_failure(self) -> None:
        """One rejected token (missing or wrong), answered 401."""
        with self._lock:
            self._failures += 1

    def note_throttled(self) -> None:
        """One request refused because the peer's window was already full."""
        with self._lock:
            self._throttled += 1

    def snapshot(self) -> dict[str, int]:
        """A JSON-ready copy of the lifetime counters."""
        with self._lock:
            return {"failures": self._failures, "throttled": self._throttled}

    def reset(self) -> None:
        with self._lock:
            self._failures = 0
            self._throttled = 0


#: The registry the auth gate updates and /api/health reads.
AUTH = AuthStats()

#: How long one refusal at the connection cap keeps ``/api/health`` degraded.
#: ``refused`` is a lifetime count, so judging it alone left one burst
#: degrading every probe until restart.
REFUSAL_WINDOW_SECONDS: Final = 60.0

#: How long the most recent 5xx keeps ``/api/health`` degraded.  The lifetime
#: ``error_rate`` cannot judge that: one 500 during startup reads as a 100%
#: rate on a quiet server and a recovered server's rate never falls, so the
#: window is taken off the stamp of the LAST error instead -- the same shape
#: the connection refusal above uses.  A recovered server clears on the next
#: probe past the window; a server still 500ing re-stamps every failure.
ERROR_WINDOW_SECONDS: Final = 60.0


#: Largest cap a snapshot can spell exactly.  ``/api/health`` ships ``max``
#: as a JSON number, and a JS reader parses it as a double: past 2**53 that
#: rounds (`9007199254740993` reads back as `9007199254740992`), so the
#: health block would name a cap the process never enforced.  The real cap
#: is validated to ``<= 65536`` in ``config``/``devserver``; this bound only
#: governs a direct caller spelling a cap no reader can state back.
_MAX_EXACT_LIMIT: Final = 2**53


def _valid_limit(limit: int) -> int:
    """A connection cap as the admission check compares it.

    ``open >= limit`` is False for every ``open`` when *limit* is NaN, so a
    NaN cap admitted without bound while the snapshot spelled ``max: NaN``
    (a token no JSON reader accepts); a negative or bool cap refused every
    connection.  The only caps ``devserver.configure_transport`` passes are
    validated ints in ``1..MAX_MAX_CONNECTIONS``, so an out-of-shape value
    here is a direct caller: read it as 0, the "no cap configured" spelling
    the snapshot already uses, rather than as a cap of any other shape.
    A cap past :data:`_MAX_EXACT_LIMIT` reads as 0 for the same reason:
    ``json.dumps`` would spell it exactly, but every JSON reader that
    parses numbers as doubles (the SPA included) would round it, so the
    snapshot would name a different cap than the one enforced.
    """
    if (
        isinstance(limit, bool)
        or not isinstance(limit, int)
        or limit < 0
        or limit > _MAX_EXACT_LIMIT
    ):
        return 0
    return limit


class ConnectionStats:
    """Admission gauge for the connection cap, plus the refusals it has made.

    The third saturation bound in the package (``devserver._MAX_CONNECTIONS``),
    and the one that was invisible.  A server at this cap answers 503 to
    everything and keeps every page rendering for the clients already on it,
    so ``/api/health`` read ``healthy`` while refusing every new tab; the only
    trace was one log line per refused accept.  ``open`` against ``max`` is the
    distance to that refusal, the same reading ``streams`` gives for the SSE
    cap, and ``refused`` separates a cap that has been full once from a server
    that has refused everything since the operator last looked.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._open = 0
        self._max = 0
        self._refused = 0
        self._last_refused: float | None = None

    def set_limit(self, limit: int) -> None:
        """Record the cap this process enforces, before the first accept.

        Called from ``devserver.configure_transport`` so ``max`` answers "what
        is the cap" from the moment the listener is configured, rather than
        only once a connection has been admitted.  A process that never
        reached ``serve`` leaves it 0, which is what that is: no cap is being
        enforced there.
        """
        with self._lock:
            self._max = _valid_limit(limit)

    def admit(self, limit: int) -> bool:
        """Take a slot if the map of connections has room; answer whether it did.

        *limit* is passed rather than read from a module constant so the cap
        and the gauge cannot be configured apart.  The 0 the snapshot spells
        for "no cap configured" is not an admission cap: reaching it here
        refuses rather than admitting without bound, and the refusal below
        (counted, windowed) is what ``/api/health`` can see, so an
        unconfigured transport degrades visibly instead of reading unlimited.
        """
        limit = _valid_limit(limit)
        with self._lock:
            if limit == 0 or self._open >= limit:
                self._refused += 1
                # Stored through _finite_instant, never raw: a broken clock
                # read (nan, a non-number, an int past the float range)
                # decides nothing about the window, and the subtraction in
                # refused_recently must not raise out of a health probe
                # over a value it stored itself.
                self._last_refused = _finite_instant(clock.monotonic())
                return False
            self._open += 1
            self._max = limit
            return True

    def release(self) -> None:
        with self._lock:
            self._open = max(0, self._open - 1)

    @property
    def open(self) -> int:
        """Live connections, for the admission path and the tests that wait on it."""
        with self._lock:
            return self._open

    def snapshot(self) -> dict[str, Any]:
        """A JSON-ready copy.  ``max`` is 0 until the transport is configured, so
        a mounted WSGI app that never reached ``serve`` reports no cap rather
        than one it is not enforcing."""
        with self._lock:
            return {
                "open": self._open,
                "max": self._max,
                "refused": self._refused,
            }

    def refused_recently(self) -> bool:
        """Whether the cap refused a connection in the last :data:`REFUSAL_WINDOW_SECONDS`."""
        with self._lock:
            last = self._last_refused
        if last is None:
            return False
        now = _finite_instant(clock.monotonic())
        if now is None:
            # A broken clock read decides nothing: the refusal happened
            # (the counter moved), but no window can be judged from a
            # reading that names no instant. Answering False beside the
            # counter is the inconclusive spelling, never a crash.
            return False
        # ``0 <= elapsed``: a clock that stepped backwards names a refusal
        # in its future, not its window -- admitting the negative delta
        # read a refusal stamped an hour ahead as "just refused" for as
        # long as the step lasted.
        return 0.0 <= now - last <= REFUSAL_WINDOW_SECONDS

    def reset(self) -> None:
        """Zero the lifetime refusal count and the cap.

        ``open`` is a gauge, not a lifetime counter, and is left alone for the
        reason :meth:`RequestStats.reset` gives: a connection already accepted
        holds its slot, and zeroing it here would let that connection's
        release drive the gauge negative.  A caller that must return the gauge
        to zero releases the connections it is holding first.
        """
        with self._lock:
            self._max = 0
            self._refused = 0
            self._last_refused = None


#: The admission registry ``devserver`` updates and /api/health reads.
CONNECTIONS = ConnectionStats()


def route_label(path: str, rule: str | None) -> str:
    """A bounded label for *path*: its route *rule*, else its first segment."""
    if rule:
        return rule
    # Leading slashes are stripped in a loop, not with lstrip: a single
    # leading slash is the common case, and the loop ends after one check.
    # ``lstrip`` scanned the whole run of slashes (and, for an all-slashes
    # path, the whole string) before ``split`` scanned it again.
    start = 0
    while start < len(path) and path[start] == "/":
        start += 1
    end = path.find("/", start)
    head = path[start:] if end < 0 else path[start:end]
    return f"/{head}" if head else "/"
