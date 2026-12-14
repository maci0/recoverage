"""Tests for lifecycle guarantees (regen ordering, reaping, bounded waits).

Pins:

- ``run_regen`` refreshes the shared live project model in process without
  writing files; portable exports remain read-only and failures stay visible.
- ``_open_and_reap`` must reap the browser-opener child (setsid alone does not
  prevent zombies), bound its wait so a hung opener cannot stall serve, and
  detach the opener from the console on every platform that needs it.
- A client that hangs up on ``/api/events`` must give back both slots it took:
  the ``_SSE_MAX_CLIENTS`` entry and the connection-admission slot behind its
  handler thread. Both are global and neither comes back on its own.
"""

from __future__ import annotations

import logging
import math
import os
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

import pytest
from conftest import SYNTHETIC_DB_DIR

from recoverage import clock, devserver
from recoverage.cli import _open_and_reap
from recoverage.devserver import _server_class_for
from recoverage.regen import _project_lock, run_regen

#: The zombie scan below reads /proc/<pid>/stat, which only Linux provides.
#: Probed, not keyed on os.name: macOS and the BSDs are posix and ship no
#: /proc, so a posix gate sent the scan into a directory that is not there and
#: every macOS run of this file errored on FileNotFoundError before the
#: assertion it exists to make.
HAS_PROC = Path("/proc/self/stat").is_file()


def _recv_until_prefix(sock: socket.socket, prefix: bytes, *, limit: int = 65536) -> bytes:
    """Read until *prefix* is fully buffered or the peer closes / limit.

    One ``recv`` is not a verdict: TCP may split the status line across
    segments, so ``recv(64).startswith(b"HTTP/1.1 503")`` can fail an
    unchanged build on a short first segment and pass on a reply whose
    status never fully arrived. Accumulate until the prefix is decidable
    (mirrors the ping-loop above) and judge only the buffered bytes.
    """
    buf = b""
    while not buf.startswith(prefix) and len(buf) < limit:
        # A short buffer that is not a prefix of the wanted status can
        # never become one; stop early rather than drain to close.
        if buf and not prefix.startswith(buf):
            break
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf += chunk
    return buf


def _await_state(
    predicate, *, timeout: float = 5.0, interval: float = 0.02, label: str = "expected state"
) -> None:
    """Poll until *predicate* holds; wall time is only the refusal bound.

    These gates judge a STATE (a gauge, a registration, a parked frame), not
    a duration: the verdict is the predicate, read as data. The monotonic
    deadline is the wall-time bound that refuses a run which never reaches
    that state, so a loaded machine can make it inconclusive (timeout)
    rather than wrong in the other direction -- it can never make a
    not-yet-true state read true. Labelled here so no reader mistakes the
    bound for a perf budget (review sections 1-2: wall time on a shared
    machine decides nothing about speed; a count or state does).
    """
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(interval)
    # One last read at the bound: state reached exactly at the deadline
    # is a pass on the predicate, not on the clock's rounding.
    assert predicate(), f"inconclusive: {label} not reached within {timeout:g}s wall bound"


@pytest.mark.parametrize("chunked", [False, True])
def test_an_unread_body_cannot_become_another_request(chunked: bool) -> None:
    import threading
    from wsgiref.simple_server import make_server

    seen: list[str] = []

    def ignoring_body(environ: Any, start_response: Any) -> list[bytes]:
        seen.append(environ["PATH_INFO"])
        start_response("200 OK", [("Content-Length", "2")])
        return [b"OK"]

    server = make_server(
        "127.0.0.1",
        0,
        ignoring_body,
        server_class=devserver._ThreadingWSGIServer,
        handler_class=devserver._KeepAliveRequestHandler,
    )
    # poll_interval=0.01, not serve_forever()'s 0.5s default: shutdown()
    # only wakes the accept loop on its next poll, so every test server
    # here paid up to 0.5s of pure poll quantisation in teardown (five
    # deadline tests measured 0.50-0.55s for a sub-millisecond wait).
    # The loop is test-local, so tightening it changes no production path.
    thread = threading.Thread(target=lambda: server.serve_forever(poll_interval=0.01), daemon=True)
    thread.start()
    inner = b"GET /body-is-not-a-request HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    if chunked:
        framing = b"Transfer-Encoding: chunked\r\n"
        body = f"{len(inner):x}\r\n".encode() + inner + b"\r\n0\r\n\r\n"
    else:
        framing = f"Content-Length: {len(inner)}\r\n".encode()
        body = inner
    try:
        with socket.create_connection(server.server_address, timeout=5) as client:
            client.sendall(b"POST /one HTTP/1.1\r\nHost: localhost\r\n" + framing + b"\r\n" + body)
            reply = bytearray()
            while part := client.recv(65536):
                reply.extend(part)
        assert seen == ["/one"]
        assert reply.count(b"HTTP/1.1") == 1
        assert b"Connection: close\r\n" in reply
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
    # ``join(timeout)`` without a liveness verdict reads a wedged accept
    # loop neither as pass nor fail: the next test inherits the port and
    # thread.  Every sibling teardown in this file asserts finished.
    assert not thread.is_alive(), "serve_forever thread never stopped"


def test_unframed_http_request_exposes_an_empty_body(monkeypatch: pytest.MonkeyPatch) -> None:
    import http.client
    import threading
    from wsgiref.simple_server import make_server

    from bottle import Bottle

    from recoverage.server import read_request_body

    application = Bottle()

    @application.post("/body")
    def body() -> bytes:
        return read_request_body(64)

    monkeypatch.setattr(devserver, "_CLIENT_SOCKET_TIMEOUT_SECONDS", 1)
    server = make_server(
        "127.0.0.1",
        0,
        application,
        server_class=devserver._ThreadingWSGIServer,
        handler_class=devserver._KeepAliveRequestHandler,
    )
    thread = threading.Thread(target=lambda: server.serve_forever(poll_interval=0.01), daemon=True)
    thread.start()
    connection = http.client.HTTPConnection(*server.server_address, timeout=5)
    try:
        # putrequest avoids HTTPConnection.request's automatic Content-Length: 0.
        connection.putrequest("POST", "/body")
        connection.putheader("Connection", "close")
        connection.endheaders()
        response = connection.getresponse()
        assert response.status == 200
        assert response.read() == b""
    finally:
        connection.close()
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
    assert not thread.is_alive()


def _own_zombie_pids() -> set[int]:
    """PIDs of this process's children currently in the zombie state."""
    zombies: set[int] = set()
    me = os.getpid()
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            stat = (entry / "stat").read_text()
            fields = stat[stat.rindex(")") + 1 :].split()
            state, ppid = fields[0], int(fields[1])
        except OSError, ValueError, IndexError:
            # A pid whose stat vanishes or does not split cannot be judged
            # not-a-zombie: ppid is unknowable after the refusal, so the
            # scan's empty result would pass a leaked child it never
            # counted. Name the refusal (review section 1) instead of
            # folding it into the passes-next-to-it answer. Print, not
            # warn: a transient /proc race (a pid that exits between the
            # iterdir and the read) is routine on a busy system, and
            # filterwarnings=error would fail the gate on a refusal
            # that has nothing to do with this process's child.
            print(f"cannot read {entry}/stat; zombie scan cannot judge pid {entry.name}")  # noqa: T201 -- a refused stat must name the unjudged pid
            continue
        if ppid == me and state == "Z":
            zombies.add(int(entry.name))
    return zombies


class TestWaitEventFiniteBounds:
    """``clock.wait_event`` bounds by a finite deadline and a finite quantum.

    A NaN deadline made ``remaining`` NaN, every ``remaining <= 0``
    comparison false, and the slice passed to ``Event.wait`` NaN — which
    it refuses with ``ValueError`` — so a wait whose contract is bounding
    one raised instead of answering whether the event was set.  A NaN or
    infinite quantum reached the same ``min``/``max`` comparisons, and
    collapsed to a 0.0 slice: not a park but a busy-spin on
    ``Event.wait(0)``, re-reading ``monotonic`` hundreds of thousands of
    times per wait.  A bad quantum now parks on the event itself, so an
    unset event never ends such a wait — the caveat every clock-bounded
    loop already carries for a patched clock that never advances.
    """

    def test_a_nan_deadline_is_already_expired(self) -> None:
        import threading

        unset = threading.Event()
        assert clock.wait_event(unset, float("nan"), quantum=0.01) is False
        unset.set()
        assert clock.wait_event(unset, float("nan"), quantum=0.01) is True

    @pytest.mark.parametrize("quantum", [float("nan"), float("inf"), -1.0, 0.0, 10**400])
    def test_a_bad_quantum_parks_instead_of_spinning(
        self, quantum: float, monkeypatch: Any
    ) -> None:
        """No finite slice parks on the event; it must not poll.

        A work counter, not wall time, and a positive parked proof, not a
        fixed join window: the window's length was the spin's opportunity
        and the parked wait's scheduling delay alike, so on a loaded machine
        a thread that had not been scheduled yet read ``reads == 0`` and
        ``is_alive()`` like a parked one, while a thread scheduled late
        after its entry read still passed.  Polling in zero-length slices
        reads ``monotonic`` repeatedly; parking reads it once at entry
        (the expiry check that precedes the park).  ``entered`` proves the
        waiter reached the wait, and the poll below waits for that one
        entry read instead of judging a fixed 0.3 s: once it lands, a
        spinning wait keeps reading (bounded by the deadline join) and a
        parked wait does not.
        """
        import threading

        reads = [0]
        entered = threading.Event()
        real_monotonic = clock.monotonic

        def counting() -> float:
            reads[0] += 1
            entered.set()
            return real_monotonic()

        monkeypatch.setattr(clock, "monotonic", counting)
        event = threading.Event()
        answer: list[bool] = []
        waiter = threading.Thread(
            target=lambda: answer.append(
                clock.wait_event(event, real_monotonic() + 30.0, quantum=quantum)
            ),
            daemon=True,
        )
        waiter.start()
        # Positive control: the waiter reached the wait's entry read.
        # Without it ``reads == 0`` is indistinguishable from a
        # never-scheduled spinning thread.
        assert entered.wait(5), "waiter never entered wait_event"
        assert reads[0] == 1, f"the wait read the clock {reads[0]} times instead of parking once"
        assert waiter.is_alive(), "a bad-quantum wait ended without the event or the deadline"

        # Parked proof, not a window: a fixed 0.3 s spin window passed a
        # slow poll that landed its second read after the window closed
        # and paid 0.3 s on every correct run.  Instead wait until the
        # waiter's own stack shows it inside ``Event.wait`` with a
        # positive remaining timeout (the bad-quantum arm's bounded
        # park), which a zero-slice spinner never shows: it cycles
        # through ``wait_event`` without dwelling in ``wait``.  Once
        # parked, one clock read for the whole wait is the verdict;
        # no wall-clock window decides it, so neither a loaded machine
        # (late scheduling) nor a slow poll (second read after an
        # arbitrary window) can flip it.
        def _waiter_parked() -> bool:
            frames = sys._current_frames()
            try:
                frame = frames.get(waiter.ident)
                names = []
                while frame is not None:
                    names.append(frame.f_code.co_name)
                    if frame.f_code.co_name == "wait_event":
                        timeout = frame.f_locals.get("remaining")
                        return "wait" in names and isinstance(timeout, float) and timeout > 0
                    frame = frame.f_back
                return False
            finally:
                del frames

        _await_state(
            _waiter_parked,
            timeout=5,
            interval=0.005,
            label="waiter never parked in Event.wait with a positive timeout",
        )
        assert reads[0] == 1, f"the wait read the clock {reads[0]} times instead of parking once"
        event.set()
        waiter.join(5)
        assert not waiter.is_alive(), "waiter did not finish after the event was set"
        assert answer == [True], answer

    @pytest.mark.parametrize("quantum", [float("nan"), float("inf"), -1.0, 0.0])
    def test_an_expired_deadline_ends_a_bad_quantum_wait(self, quantum: float) -> None:
        """Expiry is read before the no-slice park, or the wait hangs past its bound.

        The bad-quantum arm parks on ``event.wait()`` with no timeout, so a
        wait entered with an already-expired deadline never re-read the
        clock: measured parked past 1 s against a deadline 1 s in the past.
        For the /data follower that is the reclaim path itself never being
        reached.  The answer is the event's own state, as on the finite arm.
        """
        import threading

        unset = threading.Event()
        assert clock.wait_event(unset, clock.monotonic() - 1.0, quantum=quantum) is False
        unset.set()
        assert clock.wait_event(unset, clock.monotonic() - 1.0, quantum=quantum) is True

    def test_a_non_numeric_deadline_is_already_expired(self) -> None:
        """``"soon" - monotonic()`` raised ``TypeError`` out of the wait.

        The subtraction's other arms (overflow, NaN) already collapse to
        the expired answer; a deadline that is not a number at all is no
        date the clock can name either, and a bounded wait must not raise
        instead of answering whether the event was set.
        """
        import threading

        assert clock.wait_event(threading.Event(), "soon", quantum=0.01) is False  # type: ignore[arg-type]
        preset = threading.Event()
        preset.set()
        assert clock.wait_event(preset, None, quantum=float("nan")) is True  # type: ignore[arg-type]

    def test_a_set_event_still_wakes_a_nan_quantum_wait(self) -> None:
        import threading

        event = threading.Event()
        setter = threading.Timer(0.05, event.set)
        setter.start()
        try:
            assert clock.wait_event(event, clock.monotonic() + 30.0, quantum=float("nan")) is True
        finally:
            setter.join(5)
        assert not setter.is_alive(), "setter timer did not finish"

    @pytest.mark.parametrize("quantum", [float("nan"), float("inf"), -1.0, 0.0])
    def test_a_bad_quantum_still_ends_at_a_finite_deadline(self, quantum: float) -> None:
        """A bad quantum must not park past a finite deadline.

        The bad-quantum arm used to park on ``event.wait()`` with no
        timeout unconditionally, so an unset event with a real deadline
        0.2 s ahead never came back: the one wait whose contract is
        bounding hung past its bound, and a follower behind a dead
        leader's claim (the reclaim this wait exists to reach) parked
        forever.  The park is bounded by the remaining time to the
        deadline; a set event still wakes it at once, and only a
        non-finite deadline has no remaining to bound it by.
        """
        import threading
        import time

        unset = threading.Event()
        # Reaching the assertion is the bounded-park verdict: the wait
        # returns ``False`` only at its deadline, so a park past it never
        # returns here.  A ``< 5`` wall-clock guard failed an unchanged
        # build on a loaded machine whose thread was scheduled late.
        assert clock.wait_event(unset, time.monotonic() + 0.2, quantum=quantum) is False

        event = threading.Event()
        setter = threading.Timer(0.05, event.set)
        setter.start()
        try:
            assert clock.wait_event(event, time.monotonic() + 30.0, quantum=quantum) is True
        finally:
            setter.join(5)
        assert not setter.is_alive(), "setter timer did not finish"

    def test_a_deadline_past_the_float_range_is_already_expired(self) -> None:
        """``10**400 - monotonic()`` raised ``OverflowError`` out of the wait.

        A count wider than a float is a date no clock can name; the wait
        answers the event's own state, exactly as a NaN deadline does,
        instead of raising out of a bounded wait's reclaim path.
        """
        import threading

        assert clock.wait_event(threading.Event(), 10**400, quantum=0.01) is False  # type: ignore[arg-type]
        preset = threading.Event()
        preset.set()
        assert clock.wait_event(preset, 10**400, quantum=0.01) is True  # type: ignore[arg-type]

    def test_a_huge_int_bound_does_not_raise(self) -> None:
        """A 10**400 quantum/deadline and a Decimal NaN bound do not raise.

        ``float()``/``math.isfinite`` raise ``OverflowError`` on an int
        too large to convert, and a Decimal NaN raises on comparison, so
        the bound the finite-bounds guard exists to give a wait raised
        instead.  A huge negative deadline is expired; a huge positive
        one answers the event's own state, and a bad quantum still
        wakes on a set event.
        """
        import threading
        from decimal import Decimal

        unset = threading.Event()
        assert clock.wait_event(unset, -(10**400), quantum=0.01) is False
        event = threading.Event()
        event.set()
        assert clock.wait_event(event, 10**400, quantum=10**400) is True
        assert clock.wait_event(event, Decimal("NaN"), quantum=Decimal("NaN")) is True

    @pytest.mark.parametrize("quantum", [0.05, float("nan")])
    def test_a_deadline_past_the_reachable_span_is_already_expired(
        self, quantum: float, monkeypatch: Any
    ) -> None:
        """A finite deadline ``1e308`` s away is no deadline a clock reaches.

        The sliced and bounded arms parked toward it a day (or a
        quantum) at a time for ~1e303 slices, so an unset event never
        answered expired and a follower behind a dead leader's claim
        parked forever -- where the same wait spelled ``inf`` parks on
        the event's own wake and a saturated sum collapses to expired.
        A span past ``_MAX_SPAN_SECONDS`` reads expired on every arm,
        answering the event's own state like a NaN deadline.  The
        patched clock is frozen at 0, so reaching the assertion is the
        verdict: an unpatched span keeps slicing real parks past the
        test's life (the previous form hung here).  A genuine ``+inf``
        deadline is untouched: it still wakes on a set event, which the
        expired answer also gives, so the unset arm is what pins the
        fold -- an ``inf`` wait on an unset event parks and this test's
        return would never arrive.
        """
        import threading

        monkeypatch.setattr(clock, "monotonic", lambda: 0.0)
        big = 1.7976931348623157e308
        assert clock.wait_event(threading.Event(), big, quantum=quantum) is False  # type: ignore[arg-type]
        preset = threading.Event()
        preset.set()
        assert clock.wait_event(preset, big, quantum=quantum) is True  # type: ignore[arg-type]

    def test_the_reachable_span_is_a_calendar_year_in_every_year(self) -> None:
        """`_MAX_SPAN_SECONDS` is one Julian year, not 365 days.

        365 days is one day short of a calendar year in three years out
        of four (a leap year has 366), so a span of exactly one year --
        the wait this cap exists to bound -- read expired in an ordinary
        year and as a real wait in a leap year, with nothing in the
        caller naming the difference.  The cap is 365.25 mean solar days
        (31_557_600 s), past every calendar year it guards.
        """
        assert clock._MAX_SPAN_SECONDS == 365.25 * 86_400.0
        assert clock._MAX_SPAN_SECONDS >= 366 * 86_400.0 - 86_400.0

    def test_a_fraction_deadline_expires_instead_of_parking_past_it(self) -> None:
        """A Fraction/Decimal deadline takes the float slice like a float does.

        ``remaining`` kept the deadline's type, so ``min(remaining, quantum)``
        returned a Fraction and ``Event.wait`` parked on it well past the
        deadline a real clock had already passed.  The subtraction coerces
        both operands to float, so a near Fraction deadline expires on the
        same schedule as the float spelling.
        """
        import threading
        from decimal import Decimal
        from fractions import Fraction

        unset = threading.Event()
        fraction_deadline = Fraction(repr(clock.monotonic() + 0.2))
        # No wall-clock bound: a parked-past-the-deadline wait returns
        # ``False`` only after the deadline, so reaching the next line is
        # the verdict, and a ``< 5`` guard failed an unchanged build on a
        # loaded machine whose thread was scheduled late.
        assert clock.wait_event(unset, fraction_deadline, quantum=0.01) is False  # type: ignore[arg-type]
        decimal_deadline = Decimal(repr(clock.monotonic() + 0.2))
        assert clock.wait_event(unset, decimal_deadline, quantum=0.01) is False  # type: ignore[arg-type]
        assert clock.wait_event(unset, Fraction(-1), quantum=0.01) is False  # type: ignore[arg-type]


class TestPollBounds:
    """``clock.poll`` bounds a process wait by the injected clock.

    A bare ``proc.wait(timeout=...)`` takes a real duration, so a replay
    driven by the patched clock still parked for the wall-clock interval
    and the reap it bounds could be ended only by real time passing --
    the same leak ``wait_event`` closes for an event, one seam over.  Here
    the deadline is a reading of ``monotonic`` and each park is one slice
    of the real ``wait``: advancing the patched clock past the deadline
    ends the wait however the process stands, and a process that exits
    inside a slice answers at once however far the clock still has to run.
    """

    def test_a_driven_clock_ends_a_wait_on_a_live_process(self, monkeypatch: Any) -> None:
        now = [100.0]
        monkeypatch.setattr(clock, "monotonic", lambda: now[0])
        waits: list[float | None] = []

        class _LiveProc:
            def poll(self) -> None:
                return None

            def wait(self, timeout: float | None = None) -> int:
                waits.append(timeout)
                now[0] += 10.0  # each slice advances the simulated clock
                raise subprocess.TimeoutExpired(cmd="opener", timeout=timeout or 0)

        assert clock.poll(_LiveProc(), 25.0, quantum=10.0) is False  # type: ignore[arg-type]
        # Three slices: 10 + 10 + the 5 remaining.  No slice ever carried
        # more than the quantum -- the caller's interval never reached the
        # real wait whole.
        assert waits == [10.0, 10.0, 5.0], waits

    def test_an_exited_process_answers_without_parked_slices(self, monkeypatch: Any) -> None:
        now = [0.0]
        monkeypatch.setattr(clock, "monotonic", lambda: now[0])

        class _DoneProc:
            def poll(self) -> int:
                return 0

            def wait(self, timeout: float | None = None) -> int:
                raise AssertionError("an exited process must not be waited on")

        assert clock.poll(_DoneProc(), 25.0) is True  # type: ignore[arg-type]

    def test_a_process_exiting_mid_wait_answers_true(self, monkeypatch: Any) -> None:
        now = [0.0]
        monkeypatch.setattr(clock, "monotonic", lambda: now[0])
        exits = [False]

        class _ExitsProc:
            def poll(self) -> int | None:
                return 0 if exits[0] else None

            def wait(self, timeout: float | None = None) -> int:
                exits[0] = True
                return 0

        assert clock.poll(_ExitsProc(), 25.0, quantum=10.0) is True  # type: ignore[arg-type]

    def test_a_proc_with_no_poll_keeps_the_single_wait(self) -> None:
        """A stub shaped like the old ``wait``-only doubles keeps working.

        Production ``Popen`` always carries ``poll``; the doubles in the
        opener tests do not.  Without the fall-through they would raise
        ``AttributeError`` out of a wait whose contract is bounding one,
        and the callers that already handle ``TimeoutExpired``/``OSError``
        would never see them.
        """

        class _StubProc:
            def wait(self, timeout: float | None = None) -> int:
                raise subprocess.TimeoutExpired(cmd="opener", timeout=timeout or 0)

        assert clock.poll(_StubProc(), 0.3) is False  # type: ignore[arg-type]

    @pytest.mark.parametrize("timeout", [-1.0, float("nan")])
    def test_an_expired_timeout_answers_at_once(self, timeout: float, monkeypatch: Any) -> None:
        monkeypatch.setattr(clock, "monotonic", lambda: 50.0)

        class _LiveProc:
            def poll(self) -> None:
                return None

            def wait(self, timeout: float | None = None) -> int:
                raise AssertionError("an expired wait must not park")

        assert clock.poll(_LiveProc(), timeout) is False  # type: ignore[arg-type]


class TestJoinThreadBounds:
    """``clock.join_thread`` bounds a thread join by the injected clock.

    ``Thread.join(timeout=)`` takes a real duration, so the DNS resolve
    (``devserver._listen_family``) and the watcher stop
    (``api._stop_db_watcher``) parked for real seconds even when a patched
    clock had already passed their bound -- a replay from one seed waited
    however long the wall clock decided, one seam over from the leaks
    ``wait_event``/``poll`` close.  Advancing the patched clock past the
    deadline now ends the join however the thread stands; a finished
    thread answers at once with no park at all.
    """

    def test_a_driven_clock_ends_a_join_on_a_live_thread(self, monkeypatch: Any) -> None:
        now = [100.0]
        monkeypatch.setattr(clock, "monotonic", lambda: now[0])
        release = threading.Event()
        thread = threading.Thread(target=lambda: release.wait(timeout=30), daemon=True)
        thread.start()
        joins: list[float | None] = []
        real_join = threading.Thread.join

        def recording_join(
            self_thread: threading.Thread, timeout: float | None = None, **_kw: Any
        ) -> None:
            if self_thread is thread:
                joins.append(timeout)
                now[0] += 10.0  # each slice advances the simulated clock
                # The slice is simulated seconds: park for none of it in
                # real time, so the test does not spend the 25 s the fake
                # clock stepped through.
                real_join(self_thread, 0.0)
            else:
                real_join(self_thread, timeout)

        monkeypatch.setattr(threading.Thread, "join", recording_join)
        try:
            assert clock.join_thread(thread, 25.0, quantum=10.0) is False
        finally:
            release.set()
            real_join(thread, timeout=5)
        # Three slices: 10 + 10 + the 5 remaining.  No slice ever carried
        # more than the quantum -- the caller's interval never reached the
        # real join whole under a patched clock.
        assert joins == [10.0, 10.0, 5.0], joins

    def test_a_finished_thread_answers_without_parking(self, monkeypatch: Any) -> None:
        monkeypatch.setattr(clock, "monotonic", lambda: 0.0)
        thread = threading.Thread(target=lambda: None)
        thread.start()
        thread.join(timeout=5)
        assert not thread.is_alive()
        assert clock.join_thread(thread, 25.0) is True

    @pytest.mark.parametrize("timeout", [-1.0, float("nan")])
    def test_an_expired_timeout_answers_at_once(self, timeout: float, monkeypatch: Any) -> None:
        monkeypatch.setattr(clock, "monotonic", lambda: 50.0)
        release = threading.Event()
        thread = threading.Thread(target=lambda: release.wait(timeout=30), daemon=True)
        thread.start()
        try:
            assert clock.join_thread(thread, timeout) is False
        finally:
            release.set()
            thread.join(timeout=5)


class TestSleepAndTimerFiniteBounds:
    """``sleep``/``Timer`` refuse no park differently: a bad interval parks 0.

    ``time.sleep`` raises on a negative length, NaN and a value past
    ``time_t`` (inf), so a ``Timer`` whose interval was inf died with an
    uncaught ``OverflowError`` in its own thread and its callback never
    fired — the browser-open timer silently not opening, with the cancel in
    ``serve``'s ``finally`` unable to revive a thread that had already
    exited.  The seam collapses all three to the expired-deadline answer
    ``wait_event`` already gives, and a finite park passes through.
    """

    @pytest.mark.parametrize("seconds", [-1.0, float("nan"), float("inf"), 10**400, "soon", None])
    def test_sleep_refuses_no_park(self, seconds: Any) -> None:
        # Reaching the assertion is the verdict (a parked sleep would
        # still be inside the call); no wall-clock bound, which judged
        # the loaded machine's scheduling rather than the park. The
        # explicit None result is the no-park answer a bad interval
        # collapses to, so the assertion is in the code, not implied.
        assert clock.sleep(seconds) is None  # type: ignore[arg-type]

    def test_sleep_refuses_an_unrepresentable_park(self) -> None:
        """10**400 and Decimal NaN raised out of isfinite/the comparison.

        math.isfinite(10**400) raises OverflowError (too large to convert
        to float) and Decimal("NaN") > 0 raises decimal.InvalidOperation;
        both are the expired-remaining shape sleep collapses, so neither
        parks nor raises.
        """
        from decimal import Decimal

        assert clock.sleep(10**400) is None  # type: ignore[arg-type]
        assert clock.sleep(Decimal("NaN")) is None  # type: ignore[arg-type]

    @pytest.mark.parametrize("seconds", [1e308, 1.7976931348623157e308])
    def test_sleep_refuses_a_park_past_the_reachable_span(self, seconds: float) -> None:
        """A finite park the day-slice loop can never arrive at reads expired.

        At ``1e308`` seconds the sliced arm parks a day at a time for
        ~1e303 slices and never returns, where ``inf`` parks for no
        time -- one span, two answers, and only the reachable one had
        a deadline a clock could name.  Reaching the assertion is the
        verdict, as for the other refused parks: a parked sleep is
        still inside the call.
        """
        assert clock.sleep(seconds) is None

    def test_sleep_parks_for_a_finite_interval(self, monkeypatch: Any) -> None:
        """A finite interval reaches ``time.sleep`` once, at that length.

        The verdict is the delegation, not elapsed wall time: a
        ``>= 0.04`` bound on a 0.05 s park judged the scheduler (a thread
        woken late passed a sleep that never parked, and one woken early
        by a coarse clock failed a correct park), and an upper bound
        would fail an unchanged build under load.  Recording the call
        ``clock.sleep`` makes proves the park happened, its length, and
        that a finite ordinary value is still one park; a no-park
        collapse returns None without recording anything, as
        ``test_sleep_refuses_no_park`` holds for the bad arms.
        """
        import recoverage.clock as clock_module

        calls: list[float] = []
        real_sleep = clock_module.time.sleep

        def recording(seconds: float) -> None:
            calls.append(seconds)
            real_sleep(seconds)

        monkeypatch.setattr(clock_module.time, "sleep", recording)
        assert clock.sleep(0.05) is None
        assert calls == [0.05], calls

    @pytest.mark.parametrize("interval", [-1.0, float("nan"), float("inf"), "soon", None, object()])
    def test_a_bad_interval_fires_at_once(self, interval: Any) -> None:
        """Non-finite and non-numeric intervals both fire at once.

        Non-finite values used to die with an uncaught ``OverflowError``
        in the timer thread; non-numeric ones died the same way through
        ``float(interval)`` — the same lost callback, through the arm
        the non-finite fix missed.
        """
        fired: list[str] = []
        timer = clock.Timer(interval, lambda: fired.append("fired"))
        timer.start()
        timer.join(5)
        assert not timer.is_alive(), "timer did not finish after its wait"
        assert fired == ["fired"]

    @pytest.mark.parametrize("interval", [1e308, 1.7976931348623157e308])
    def test_a_huge_finite_interval_fires_at_once(self, interval: float) -> None:
        """A finite interval past the reachable span fires at once.

        At ``1e308`` seconds the real-sleep arm parked the timer thread
        in day slices forever and the callback never fired -- a parked
        thread nobody can join, where ``inf`` fired at once.  One span,
        two answers, only one reachable: the norm reads every span the
        park cannot slice to as the expired answer the non-finite arm
        already gives, so the timer finishes and the callback runs.
        """
        fired: list[str] = []
        timer = clock.Timer(interval, lambda: fired.append("fired"))
        timer.start()
        timer.join(5)
        assert not timer.is_alive(), "timer did not finish after its wait"
        assert fired == ["fired"]

    def test_cancel_at_the_deadline_is_atomic_with_the_fire(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The deadline check and the callback start are one critical
        section: a cancel landing in the gap between them must not fire a
        callback the caller just cancelled.  The fake sleep parks the
        timer thread while the main thread cancels inside that gap."""
        import threading

        fired: list[str] = []
        release = threading.Event()
        parked = threading.Event()

        def sleep(_seconds: float) -> None:
            parked.set()
            release.wait(5)

        monkeypatch.setattr(clock, "sleep", sleep)
        timer = clock.Timer(30.0, lambda: fired.append("fired"))
        timer.start()
        assert parked.wait(5), "timer never parked"
        timer.cancel()
        release.set()
        timer.join(5)
        assert not timer.is_alive(), "timer did not finish"
        assert fired == [], fired

    def test_cancel_after_the_fire_decision_cannot_suppress_the_callback(self) -> None:
        """Check and decision are one section; the invocation is outside it.

        ``cancel`` takes the fire lock only to set the event, so deciding
        under the same lock makes the race a total order: a cancel landing
        before the decision suppresses the callback, and one landing
        after it cannot -- the callback runs even though ``cancel`` has
        already returned.  Invoking under the lock instead blocked a
        racing ``cancel`` for the callback's whole duration and
        deadlocked two timers whose callbacks cancel each other (each
        holding its own lock while blocking on the other's), so the
        invocation left the critical section: ``cancel`` never waits on
        a running callback.  Serve's finally relies on the opener's own
        listener probe for that post-decision arm.
        """
        import threading

        started = threading.Event()
        proceed = threading.Event()
        fired: list[str] = []

        def callback() -> None:
            started.set()
            assert proceed.wait(5), "test never released the callback"
            fired.append("fired")

        timer = clock.Timer(0.01, callback)
        timer.start()
        assert started.wait(5), "timer never fired"
        # The callback is running, so the fire decision is already taken
        # and the fire lock is free: a racing cancel must return at once
        # (recording its return while the callback still runs) rather
        # than queue on the lock -- and must not suppress the callback.
        returned: list[str] = []

        def cancel_and_record() -> None:
            timer.cancel()
            returned.append("cancelled")

        canceller = threading.Thread(target=cancel_and_record, daemon=True)
        canceller.start()
        canceller.join(5)
        assert not canceller.is_alive(), "cancel blocked on a running callback"
        assert returned == ["cancelled"], "cancel did not return while the callback ran"
        assert fired == [], "callback recorded its append before the test released it"
        proceed.set()
        timer.join(5)
        assert not timer.is_alive(), "timer never finished after the callback"
        assert fired == ["fired"]

        # A callback cancelling its own timer re-enters trivially: the
        # event is already decided, so the cancel sets it and returns
        # instead of deadlocking on a lock the callback does not hold.
        self_done: list[str] = []

        def self_cancelling() -> None:
            self_timer.cancel()
            self_done.append("done")

        self_timer = clock.Timer(0.01, self_cancelling)
        self_timer.start()
        self_timer.join(5)
        assert not self_timer.is_alive(), "self-cancelling timer deadlocked"
        assert self_done == ["done"]


class TestLiveRefresh:
    def test_refreshes_without_writing_files(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from types import SimpleNamespace

        calls: list[tuple[Path, bool]] = []

        def load(root: Path, *, refresh: bool = False) -> Any:
            calls.append((root, refresh))
            return SimpleNamespace(snapshots={"GAME": object()}, failures={})

        monkeypatch.setattr("rebrew.coverage.project.load_project_coverage", load)
        assert run_regen(tmp_path) is None
        assert calls == [(tmp_path, True)]
        assert [p.name for p in tmp_path.iterdir() if p.name != ".recoverage-regen.lock"] == []

    def test_failed_targets_remain_visible(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from types import SimpleNamespace

        from recoverage.regen import RegenError

        monkeypatch.setattr(
            "rebrew.coverage.project.load_project_coverage",
            lambda *a, **k: SimpleNamespace(
                snapshots={"GOOD": object()}, failures={"BAD": "missing binary"}
            ),
        )
        with pytest.raises(RegenError, match="BAD: missing binary"):
            run_regen(tmp_path)

    def test_offline_snapshots_are_read_only(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from recoverage.regen import RegenError

        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(tmp_path))
        with pytest.raises(RegenError, match="read-only") as failure:
            run_regen(tmp_path)
        assert failure.value.exit_code == 2
        assert [p.name for p in tmp_path.iterdir() if p.name != ".recoverage-regen.lock"] == []


class TestWindowsRegenLock:
    def test_a_fresh_windows_lockfile_is_seeded_before_locking(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The Microsoft CRT refuses to lock a byte past end-of-file, so an
        empty lockfile raised EINVAL on Windows before the lock was taken.
        The Windows arm writes the locked byte and retries on that error, so
        a fresh lockfile locks like a kept one."""
        import errno as _errno
        import sys as _sys

        import recoverage.regen as regen_module

        calls: list[str] = []

        class _FakeMsvcrt:
            LK_NBLCK = 1
            LK_UNLCK = 2

            def locking(self, fd: int, mode: int, nbytes: int) -> None:
                calls.append(f"lock:{mode}:{nbytes}")
                if (
                    mode == self.LK_NBLCK
                    and len((tmp_path / ".recoverage-regen.lock").read_bytes()) == 0
                ):
                    raise OSError(_errno.EINVAL, "Invalid argument")

        monkeypatch.setitem(_sys.modules, "msvcrt", _FakeMsvcrt())
        monkeypatch.setattr(regen_module.os, "name", "nt")
        with _project_lock(tmp_path):
            pass
        assert (tmp_path / ".recoverage-regen.lock").read_bytes() == b"\x00"
        assert calls == ["lock:1:1", "lock:1:1", "lock:2:1"]


class TestOpenAndReap:
    def test_the_timer_parks_once_not_per_slice(self, monkeypatch: Any) -> None:
        """An idle timer is one wait, not a 50 ms poll loop."""
        import recoverage.clock as clock

        now = [1000.0]
        waits: list[float] = []

        def sleep(seconds: float) -> None:
            waits.append(seconds)
            now[0] += seconds

        monkeypatch.setattr(clock, "monotonic", lambda: now[0])
        monkeypatch.setattr(clock, "sleep", sleep)

        fired: list[str] = []
        timer = clock.Timer(30.0, lambda: fired.append("fired"))
        timer.start()
        timer.join(5)

        # The waits assertion below is only a verdict if the thread
        # finished: a parked-never thread reads the same ``waits`` a
        # correct one-park timer does, so ``len(waits) == 1`` passes a
        # timer that never woke.  Every sibling asserts finished first.
        assert not timer.is_alive(), "timer did not finish after its wait"
        assert fired == ["fired"], fired
        assert len(waits) == 1, f"parked {len(waits)} times: {waits}"

    def test_a_cancelled_timer_never_fires(self, monkeypatch: Any) -> None:
        """cancel before the deadline suppresses the callback."""
        import recoverage.clock as clock

        now = [1000.0]

        def sleep(seconds: float) -> None:
            now[0] += seconds

        monkeypatch.setattr(clock, "monotonic", lambda: now[0])
        monkeypatch.setattr(clock, "sleep", sleep)

        fired: list[str] = []
        timer = clock.Timer(30.0, lambda: fired.append("fired"))
        timer.cancel()
        timer.start()
        timer.join(5)

        # ``fired == []`` alone passes a timer still parked inside its
        # fake sleep (never scheduled, or sleep never returns): reaching
        # join's own timeout is indistinguishable from having finished
        # without firing.  The thread must be shown finished first, so
        # "never fires" is a verdict about the cancel check and not
        # about never reaching it (section 4: runs that did not do the work).
        assert not timer.is_alive(), "cancelled timer never finished its wait"
        assert fired == [], fired

    @pytest.mark.parametrize("interval", [float("inf"), float("nan"), 10**400])
    def test_a_non_finite_interval_is_no_wait_not_a_dead_thread(
        self, monkeypatch: Any, interval: float
    ) -> None:
        """``inf``/huge intervals park never; they must not kill the timer.

        ``sleep(inf)`` raised ``OverflowError`` out of the one park and
        the thread died with the callback lost (a huge int raised the
        same way adding it to the float deadline), while NaN already
        fired at once.  One rule now: no finite positive interval, no
        park — the callback fires immediately, as NaN always did.
        """
        import recoverage.clock as clock

        waits: list[float] = []

        def sleep(seconds: float) -> None:
            waits.append(seconds)

        monkeypatch.setattr(clock, "sleep", sleep)

        fired: list[str] = []
        timer = clock.Timer(interval, lambda: fired.append("fired"))
        timer.start()
        timer.join(5)

        assert not timer.is_alive(), "timer did not finish after its wait"
        assert fired == ["fired"], fired
        assert waits == [], waits

    def test_a_huge_finite_interval_parks_in_slices(self, monkeypatch: Any) -> None:
        """A finite interval past ``time.sleep``'s range is sliced, not fatal.

        ``sleep(1e308)`` raised ``OverflowError`` ("timestamp out of
        range for C PyTime_t") out of the park on this platform, killing
        the thread before it could fire.  The park is capped at a day
        per slice and the deadline re-read between slices, so a patched
        clock still fires the callback at the same simulated instant.
        """
        import recoverage.clock as clock

        now = [1000.0]
        waits: list[float] = []

        def sleep(seconds: float) -> None:
            waits.append(seconds)
            now[0] += seconds

        monkeypatch.setattr(clock, "monotonic", lambda: now[0])
        monkeypatch.setattr(clock, "sleep", sleep)

        fired: list[str] = []
        timer = clock.Timer(200_000.0, lambda: fired.append("fired"))
        timer.start()
        timer.join(5)

        assert not timer.is_alive(), "timer did not finish after its wait"
        assert fired == ["fired"], fired
        assert waits == [86_400.0, 86_400.0, 27_200.0], waits

    def test_missing_opener_falls_back_to_webbrowser(
        self, monkeypatch: Any, tmp_path: Path
    ) -> None:
        opened: list[str] = []
        import webbrowser

        monkeypatch.setattr(webbrowser, "open", lambda url: opened.append(url) or True)
        _open_and_reap("http://127.0.0.1:8001", [str(tmp_path / "no-such-binary")])
        assert opened == ["http://127.0.0.1:8001"]

    def test_hung_opener_is_killed_within_bound(self, monkeypatch: Any) -> None:
        """A wedged opener must not stall serve startup forever: bounded
        wait, then kill + reap (which also prevents the zombie).

        A WORK COUNTER, not a clock: the previous form spawned a real
        ``sleep(60)`` child and judged wall time (``elapsed >= 0.3`` and
        ``elapsed < 5``), so on a loaded CI machine the ``< 5`` arm could
        fail an unchanged build, and a wait that returned early for the
        wrong reason could pass the ``>= 0.3`` arm.  The stub's first
        ``wait`` raises ``TimeoutExpired`` at once, so what is pinned is
        the wiring: both waits receive the bound the module global holds
        (a distinct sentinel, so a hard-coded value is seen), the timeout
        routes into kill + reap, and the call still reports launched.
        """
        import recoverage.cli as cli

        # Read the production value FIRST: after the patch the name resolves
        # to the sentinel, so asserting on it afterwards restates what the
        # test wrote.  The sentinel differs from production, which is what
        # proves the waits read the global rather than restating it.
        production_bound = cli._BROWSER_OPEN_TIMEOUT_SECONDS
        assert 0 < production_bound < 30, f"production opener wait is {production_bound}s"
        monkeypatch.setattr(cli, "_BROWSER_OPEN_TIMEOUT_SECONDS", 0.3)

        waits: list[float | None] = []
        killed: list[bool] = []

        class _HungProc:
            pid = 4242

            def kill(self) -> None:
                killed.append(True)

            def wait(self, timeout: float | None = None) -> int:
                waits.append(timeout)
                if len(waits) == 1:
                    raise subprocess.TimeoutExpired(cmd="opener", timeout=timeout or 0)
                return 0

        proc = _HungProc()
        monkeypatch.setattr(cli.subprocess, "Popen", lambda *a, **k: proc)
        # Stay on the POSIX branch (start_new_session, killpg by pid) so
        # the Windows creation flags are never evaluated off Windows;
        # record the group kill instead of the proc.kill() the nt branch
        # would call on a real child.
        monkeypatch.setattr(cli.os, "killpg", lambda pid, sig: killed.append(True), raising=False)

        assert _open_and_reap("http://127.0.0.1:8001", ["opener", "http://127.0.0.1:8001"]) is True
        assert waits == [0.3, 0.3], f"waits saw {waits}, not the opener bound twice"
        assert killed == [True], "the timed-out opener was not killed"

    def test_nothing_listening_means_no_browser(self, monkeypatch: Any) -> None:
        """The deferred opener asks the listener before it launches a tab.

        ``Timer.cancel`` returns without waiting for the timer thread, so a
        start that fails while the callback is already running (EADDRINUSE, a
        Ctrl+C inside the scheduling window) still runs it, and cancelling it
        does nothing.  Without the probe that is a tab at a port nothing will
        ever listen on, which is the outcome the cancel exists to prevent.
        """
        import recoverage.cli as cli

        monkeypatch.setattr(cli, "_OPEN_LISTEN_WAIT_SECONDS", 0.2)
        opened: list[str] = []
        monkeypatch.setattr(cli, "open_browser", lambda url: opened.append(url) or True)

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]  # bound, never listening: nothing accepts

            cli._open_when_listening(f"http://127.0.0.1:{port}")

        assert opened == [], "opened a tab at an address with no listener"

    def test_the_probe_polls_on_the_clock(self, monkeypatch: Any) -> None:
        """The wait between probes is on ``recoverage.clock`` like the deadline.

        A loop whose every other time access is a patched ``clock.monotonic``
        but which parks on ``time.sleep`` burns real seconds between attempts,
        so a run of it is neither fast to drive nor replayable: the same
        request sequence takes however long the wall clock decided.  Driving
        both from one patched clock makes the attempts the only thing a
        simulation has to control, and the count below is the property being
        pinned: the loop gives up on its own deadline rather than on however
        long the sleeps summed to.
        """
        import recoverage.cli as cli
        from recoverage import clock

        now = [1_000.0]
        waits: list[float] = []

        def sleep(seconds: float) -> None:
            waits.append(seconds)
            now[0] += seconds

        monkeypatch.setattr(clock, "monotonic", lambda: now[0])
        monkeypatch.setattr(clock, "sleep", sleep)
        monkeypatch.setattr(cli, "open_browser", lambda url: pytest.fail("opened a tab"))

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]  # bound, never listening: nothing accepts
            cli._open_when_listening(f"http://127.0.0.1:{port}")

        assert waits, "the probe never parked, so its poll interval went unread"
        assert all(wait == cli._OPEN_LISTEN_POLL_SECONDS for wait in waits), waits
        # The loop ran out the clock's budget in whole poll intervals: the wait
        # that carried it past the deadline is present, and no wait followed it
        # (the exit is the deadline check, not a fixed attempt count).  A
        # tolerance of one covers accumulating 0.05 in binary floating point,
        # which reaches the deadline a hair early or late per hundred adds.
        budget = math.ceil(cli._OPEN_LISTEN_WAIT_SECONDS / cli._OPEN_LISTEN_POLL_SECONDS)
        assert budget <= len(waits) <= budget + 1, waits
        assert now[0] >= 1_000.0 + cli._OPEN_LISTEN_WAIT_SECONDS

    def test_the_probe_connect_timeout_ends_on_the_clock(self, monkeypatch: Any) -> None:
        """``_listening`` spends its one probe budget, not a second per host.

        The connect timeout handed to the socket is the time left to a
        deadline read from ``clock.monotonic``: advancing the patched
        clock past it ends the probe with no further candidate attempted,
        so a replay stops at the same simulated instant instead of
        parking a real second per address.  A non-finite clock reading
        fails closed rather than handing the socket an unbounded connect.
        """
        import recoverage.cli as cli
        from recoverage import clock

        seen: list[float | None] = []
        calls = [0]

        def advancing() -> float:
            calls[0] += 1
            return 1_000.0 if calls[0] <= 2 else 1_000.0 + cli._OPEN_PROBE_TIMEOUT_SECONDS + 1

        def refuse(_addr: Any, timeout: float | None = None, **_kw: Any) -> Any:
            seen.append(timeout)
            raise OSError("refused (stub)")

        monkeypatch.setattr(clock, "monotonic", advancing)
        monkeypatch.setattr(cli.socket, "create_connection", refuse)
        assert cli._listening(("127.0.0.1", "::1", "127.0.0.1"), 8001) is False
        assert seen == [cli._OPEN_PROBE_TIMEOUT_SECONDS], seen

        monkeypatch.setattr(clock, "monotonic", lambda: float("inf"))
        seen.clear()
        assert cli._listening(("127.0.0.1",), 8001) is False
        assert seen == [], seen

    def test_a_listener_is_what_releases_the_browser(self, monkeypatch: Any) -> None:
        """The probe is a liveness check, not a way to suppress the opener.

        The port the banner prints is handed to the browser only once the
        server answers on it, so the ordinary start still opens its tab.
        """
        import recoverage.cli as cli

        opened: list[str] = []
        monkeypatch.setattr(cli, "open_browser", lambda url: opened.append(url) or True)

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            port = listener.getsockname()[1]
            cli._open_when_listening(f"http://127.0.0.1:{port}")

        assert opened == [f"http://127.0.0.1:{port}"]

    def test_a_dead_serve_opens_no_tab_for_a_successor(self, monkeypatch: Any) -> None:
        """A probe still running at serve exit must not open for the next serve.

        ``Timer.cancel`` does not wait, so a callback already probing when
        serve returns survived the cancel; its listener probe then answered
        to the successor serve that bound the port in this process and
        opened a second tab for it.  The death signal serve sets beside the
        cancel is checked every poll, so the dead serve stays silent
        whichever listener later answers.
        """
        import threading

        import recoverage.cli as cli

        cancelled = threading.Event()
        opened: list[str] = []

        def successor_is_listening(candidates: Any, port: int) -> bool:
            return cancelled.is_set()

        monkeypatch.setattr(cli, "_listening", successor_is_listening)
        monkeypatch.setattr(cli, "open_browser", lambda url: opened.append(url) or True)
        monkeypatch.setattr(cli, "_OPEN_LISTEN_WAIT_SECONDS", 5.0)
        monkeypatch.setattr(cli, "_OPEN_LISTEN_POLL_SECONDS", 0.01)

        thread = threading.Thread(
            target=cli._open_when_listening,
            args=("http://127.0.0.1:9", cancelled),
            daemon=True,
        )
        thread.start()
        cancelled.set()  # serve died; a successor now holds the port
        thread.join(timeout=2)

        assert not thread.is_alive(), "the probe ignored this serve's death signal"
        assert opened == [], "a dead serve opened a tab for its successor"

    def test_a_duplicate_execution_opens_one_tab(self, monkeypatch: Any) -> None:
        """Running the deferred opener twice for one serve opens once.

        The browser launch is the side effect; a replayed timer callback
        or two threads racing past the probe must converge to the one-run
        state instead of stacking tabs.  The latch is per serve, so a
        fresh latch (a second serve in this process) still opens.
        """
        import threading

        import recoverage.cli as cli

        opened: list[str] = []
        monkeypatch.setattr(cli, "_listening", lambda candidates, port: True)
        monkeypatch.setattr(cli, "open_browser", lambda url: opened.append(url) or True)
        latch = cli._OnceLatch()
        url = "http://127.0.0.1:8001"
        threads = [
            threading.Thread(target=cli._open_when_listening, args=(url, None, latch))
            for _ in range(5)
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=2)
        cli._open_when_listening(url, None, latch)
        assert opened == [url], opened
        cli._open_when_listening(url, None, cli._OnceLatch())
        assert opened == [url, url], opened

    def test_a_failed_launch_does_not_burn_the_latch(self, monkeypatch: Any) -> None:
        """A retry of a launch that reported failure launches again.

        The latch names a launched tab; one whose opener failed (a
        headless box) launched nothing, so holding the claim suppressed
        every later retry of this serve's deferred opener, while the
        per-URL arm beside it released its claim and retried for real.
        A cancelled-after-claim execution releases the same way.  A
        successful launch still holds the latch against duplicates.
        """
        import threading

        import recoverage.cli as cli

        url = "http://127.0.0.1:8001"
        opened: list[str] = []

        def flaky(candidate: str) -> bool:
            opened.append(candidate)
            return len(opened) >= 2

        monkeypatch.setattr(cli, "_listening", lambda candidates, port: True)
        monkeypatch.setattr(cli, "open_browser", flaky)
        latch = cli._OnceLatch()
        cli._open_when_listening(url, None, latch)
        cli._open_when_listening(url, None, latch)
        assert opened == [url, url], opened
        cli._open_when_listening(url, None, latch)
        assert opened == [url, url], opened

        launched: list[str] = []
        monkeypatch.setattr(
            cli, "open_browser", lambda candidate: launched.append(candidate) or True
        )
        cancelled = threading.Event()
        latch2 = cli._OnceLatch()
        claim = latch2.claim

        def claim_then_cancel() -> bool:
            cancelled.set()
            return claim()

        latch2.claim = claim_then_cancel  # type: ignore[method-assign]
        cli._open_when_listening(url, cancelled, latch2)
        assert launched == [], launched
        cli._open_when_listening(url, threading.Event(), latch2)
        assert launched == [url], launched

    def test_detach_flags_match_the_platform(self, monkeypatch: Any) -> None:
        """Openers detach everywhere, by the mechanism each platform has.

        POSIX gets start_new_session (passed separately, not here), Windows the
        creation flags, and the flags must stay 0 elsewhere: a stray non-zero
        value makes Popen raise ValueError on every other platform.

        The flags are probed rather than keyed on ``os.name``, because the
        Windows branch is only reachable on Windows and the two facts below
        belong to different platforms: on POSIX the flags must be 0, on Windows
        they must be both creation flags.
        """
        import recoverage.cli as cli

        new_group = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", None)
        detached = getattr(subprocess, "DETACHED_PROCESS", None)
        if new_group is None or detached is None:
            # Every non-Windows platform lands here: the flags must not leak
            # into Popen, which rejects a non-zero creationflags off Windows.
            assert cli._windows_detach_flags() == 0
            pytest.skip("Windows creation flags are not defined on this platform")
        # On Windows os.name is already "nt", so the flags come back as-is;
        # the patched os.name just exercises the same string elsewhere.
        assert cli._windows_detach_flags() == new_group | detached
        monkeypatch.setattr(cli.os, "name", "nt")
        assert cli._windows_detach_flags() == new_group | detached

    def test_reap_never_raises_into_the_caller(self, monkeypatch: Any) -> None:
        """A kill or wait that fails is the failure this function is there to
        absorb: both of its callers are error paths, one of them inside a
        daemon Timer, so an exception escaping here prints an unobserved
        "Exception in thread" and leaves the child unreaped."""
        import recoverage.cli as cli

        class _BrokenProc:
            pid = 4242

            def kill(self) -> None:
                raise OSError("ESRCH: no such process")

            def wait(self, timeout: float | None = None) -> int:
                raise OSError("ESRCH: no such process")

        monkeypatch.setattr(cli.os, "name", "nt")  # the direct-kill branch
        assert cli._kill_and_reap(_BrokenProc()) is None  # type: ignore[arg-type]

    @pytest.mark.skipif(os.name != "posix", reason="the killpg branch is POSIX-only")
    def test_a_failed_posix_kill_is_logged_not_silent(
        self, monkeypatch: Any, caplog: pytest.LogCaptureFixture
    ) -> None:
        """Parity with the Windows arm: a killpg refusal is logged with the pid,
        so the reap timeout that follows does not read as a landed SIGKILL."""
        import recoverage.cli as cli

        class _UnkillableProc:
            pid = 4242

            def wait(self, timeout: float | None = None) -> int:
                return 0

        def refused_killpg(pid: int, sig: int) -> None:
            raise PermissionError(1, "Operation not permitted")

        monkeypatch.setattr(cli.os, "killpg", refused_killpg)
        with caplog.at_level(logging.WARNING, logger="recoverage"):
            cli._kill_and_reap(_UnkillableProc())  # type: ignore[arg-type]
        assert any(
            "4242" in record.getMessage() and "could not be killed" in record.getMessage()
            for record in caplog.records
        ), [record.getMessage() for record in caplog.records]

    @pytest.mark.skipif(os.name != "posix", reason="the killpg branch is POSIX-only")
    def test_the_posix_kill_never_raises_into_the_caller(
        self, monkeypatch: Any, caplog: pytest.LogCaptureFixture
    ) -> None:
        """The never-raises contract covers every killpg refusal, not only
        ESRCH/EPERM: an EINVAL (a pid the kernel rejects) escaped the narrow
        catch into the daemon Timer / error path that called the reap."""
        import recoverage.cli as cli

        class _Proc:
            pid = 4242

            def wait(self, timeout: float | None = None) -> int:
                return 0

        def invalid_killpg(pid: int, sig: int) -> None:
            raise OSError(22, "Invalid argument")

        monkeypatch.setattr(cli.os, "killpg", invalid_killpg)
        with caplog.at_level(logging.WARNING, logger="recoverage"):
            assert cli._kill_and_reap(_Proc()) is None  # type: ignore[arg-type]
        assert any("could not be killed" in record.getMessage() for record in caplog.records)

    def test_reap_wait_is_bounded(self, monkeypatch: Any, caplog: pytest.LogCaptureFixture) -> None:
        """A SIGKILL that never lands must not trade a hung opener for a
        thread blocked in wait() forever: the reap carries the same bound.

        The stub's ``wait`` raises the moment it is called, so wall clock
        proves nothing here. What the property actually is — the bound is
        handed to ``wait`` at all, and it is the opener's — is pinned by
        recording the timeout argument and by the abandonment warning that
        names the child.
        """
        import recoverage.cli as cli

        seen: list[float | None] = []

        class _StuckProc:
            pid = 4242

            def kill(self) -> None:
                return None

            def wait(self, timeout: float | None = None) -> int:
                seen.append(timeout)
                raise subprocess.TimeoutExpired(cmd="opener", timeout=timeout or 0)

        monkeypatch.setattr(cli, "_BROWSER_OPEN_TIMEOUT_SECONDS", 0.1)
        monkeypatch.setattr(cli.os, "name", "nt")
        with caplog.at_level(logging.WARNING, logger="recoverage"):
            cli._kill_and_reap(_StuckProc())  # type: ignore[arg-type]
        assert seen == [0.1], f"the reap waited on {seen}, not on the opener's bound"
        assert any("4242" in record.getMessage() for record in caplog.records), (
            "the unreaped opener was left without a line naming it"
        )

    @pytest.mark.skipif(not HAS_PROC, reason="the zombie scan reads /proc, which only Linux has")
    def test_exiting_child_is_reaped_no_zombie(self) -> None:
        """The fire-and-forget opener must be waited on: setsid alone leaves
        zombies behind in a long-lived server.

        Scans this process's own children instead of ``waitpid(-1)``: a
        bare waitpid would reap (and thereby hide) a child left by another
        test, and would report that foreign child as this test's leak.
        """
        # This interpreter rather than a `true` binary: the child has to exist
        # on every platform, and /usr/bin/true is not on PATH everywhere.
        _open_and_reap("http://127.0.0.1:8001", [sys.executable, "-c", "pass"])
        assert _own_zombie_pids() == set(), "an opener child was left unreaped (zombie)"


#: Each platform's loopback interface name: Linux ``lo``, macOS ``lo0``,
#: Windows ``loopback_0``.
_LOOPBACK_NAMES = frozenset({"lo", "lo0", "loopback_0"})

#: ``if_nametoindex``'s refusal of an unknown name: ENODEV on Linux and
#: Windows, ENXIO on macOS.
_NO_SUCH_INTERFACE = "No such device|Device not configured"


def _loopback_name() -> str:
    """This host's loopback interface name, as ``if_nametoindex`` takes it."""
    names = [name for _, name in socket.if_nameindex() if name in _LOOPBACK_NAMES]
    assert len(names) == 1, f"no single loopback among {socket.if_nameindex()}"
    return names[0]


class TestBindAddressFamily:
    """``--bind`` accepts an IPv6 literal, so the listener has to be able to
    take one.

    ``config.validate_bind`` keeps the colons of an IPv6 address (it rejects
    only a ``:`` that is a port), and ``server._peer_is_loopback`` documents a
    dual-stack ``--bind ::`` listener reporting IPv4 peers in mapped form.
    wsgiref's ``WSGIServer`` inherits ``http.server.HTTPServer``'s ``AF_INET``
    and never changes it, so without the family selection below an IPv6 bind
    dies in ``socket.bind()`` on every platform, and serve's OSError handler
    reports "is another instance already running?" for an address-family
    mismatch.
    """

    @pytest.mark.parametrize("host", ["127.0.0.1", "0.0.0.0", "no-such-host.invalid"])
    def test_ipv4_and_unresolvable_bind_stay_on_af_inet(self, host: str) -> None:
        assert _server_class_for(host).address_family is socket.AF_INET

    def test_a_scoped_bind_address_translates_the_zone(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """``fe80::1%eth0`` binds as a 4-tuple; the zone never reaches the
        kernel inside the host string.

        ``config.validate_bind`` accepts a scoped IPv6 literal and
        ``cli.dashboard_url`` already percent-encodes its zone for the
        browser, but the listener handed ``bind()`` the operator's
        ``(host, port)`` pair verbatim, and Linux answers EINVAL for a
        link-local address whose zone was never translated to ``scope_id``
        -- the same opaque ``serve`` failure an AF_INET class gave ``::1``
        before the family selection existed.  A numeric zone passes
        through as the index it is; a ``%25`` zone is the URL spelling of
        the same separator and names the same interface.
        """
        from recoverage.devserver import _scoped_bind_address

        assert _scoped_bind_address("127.0.0.1", 8001) == ("127.0.0.1", 8001)
        assert _scoped_bind_address("::1", 8001) == ("::1", 8001)
        assert _scoped_bind_address("fe80::1%1", 8001) == ("fe80::1", 8001, 0, 1)
        if hasattr(socket, "if_nametoindex"):
            name = _loopback_name()
            lo = socket.if_nametoindex(name)
            assert _scoped_bind_address(f"fe80::1%{name}", 8001) == ("fe80::1", 8001, 0, lo)
            assert _scoped_bind_address(f"fe80::1%25{name}", 8001) == ("fe80::1", 8001, 0, lo)
            # A non-ASCII digit is not the numeric zone it spells: U+0661
            # isdigit()-reads as 1 and U+00B2 raises from int(); both must
            # resolve by name instead, which fails as OSError here. The
            # escapes spell the same code points without ambiguous literals.
            with pytest.raises(OSError, match=_NO_SUCH_INTERFACE):
                _scoped_bind_address("fe80::1%\u0661", 8001)
            with pytest.raises(OSError, match=_NO_SUCH_INTERFACE):
                _scoped_bind_address("fe80::1%\u00b2", 8001)
        # A build without ``socket.if_nametoindex``: a name zone
        # there must refuse as the OSError every other unresolvable zone
        # gives (the arm resolve_listen_port and the listener bind catch),
        # never AttributeError, while a numeric zone still passes through.
        if hasattr(socket, "if_nametoindex"):
            real = socket.if_nametoindex
            monkeypatch.delattr(socket, "if_nametoindex")
            try:
                with pytest.raises(OSError, match="no such interface"):
                    _scoped_bind_address("fe80::1%eth0", 8001)
                assert _scoped_bind_address("fe80::1%1", 8001) == ("fe80::1", 8001, 0, 1)
            finally:
                socket.if_nametoindex = real

    @pytest.mark.skipif(
        not any(
            info[0] is socket.AF_INET6
            for info in socket.getaddrinfo("::1", None, type=socket.SOCK_STREAM)
        ),
        reason="this host has no IPv6 loopback",
    )
    def test_an_ipv6_bind_binds_and_listens(self) -> None:
        server_class = _server_class_for("::1")
        assert server_class.address_family is socket.AF_INET6
        # The whole point: the class the selector returns has to survive a real
        # bind, which AF_INET cannot do for a v6 address on any platform.
        server = server_class(("::1", 0), None)
        try:
            assert server.socket.family is socket.AF_INET6
        finally:
            server.server_close()

    @pytest.mark.skipif(
        not hasattr(socket, "if_nametoindex")
        or not any(
            info[0] is socket.AF_INET6
            for info in socket.getaddrinfo("::1", None, type=socket.SOCK_STREAM)
        ),
        reason="this host has no IPv6 loopback or interface-index lookup",
    )
    @pytest.mark.skipif(
        sys.platform == "win32",
        reason="Windows refuses a zone on ::1 (WSAEADDRNOTAVAIL); a scope binds link-local only",
    )
    def test_a_scoped_ipv6_bind_binds_and_listens(self) -> None:
        """The production class survives a real scoped bind, not just the
        address translation in isolation.

        ``::1%<loopback>`` names loopback through its interface zone -- legal on
        every claimed platform, and the spelling whose untranslated form
        answered EINVAL above.  The port probe shares the translation, so
        ``--port 0`` on a scoped bind resolves a port off the interface the
        listener will hold instead of keeping 0.
        """
        from recoverage.devserver import resolve_listen_port

        host = f"::1%{_loopback_name()}"
        server_class = _server_class_for(host)
        assert server_class.address_family is socket.AF_INET6
        server = server_class((host, 0), None)
        try:
            assert server.socket.family is socket.AF_INET6
            assert server.server_address[1] > 0
        finally:
            server.server_close()
        assert resolve_listen_port(0, host) > 0


class TestListenerReuseOption:
    """SO_REUSEADDR is on POSIX and must be off on Windows.

    wsgiref leaves ``allow_reuse_address = 1`` on the class it hands down, and
    the two platforms read that flag as opposite things: on POSIX it waives a
    TIME_WAIT so a restart binds at once, on Windows it lets a second socket
    bind an address a live socket already holds, splitting the traffic between
    them.  A Windows operator who starts a second ``serve`` on a busy port
    would watch the new one take half the requests, and the "another instance is
    already running" handler would never run because bind() succeeded.
    """

    def test_reuse_is_off_on_windows_and_on_everywhere_else(self) -> None:
        import recoverage.devserver as ds

        # The Windows half of the answer is asserted by the windows-latest
        # entry in the CI matrix, which runs this file; the POSIX half is what
        # the rest of the matrix asserts.  The IPv6 class serve() also returns
        # inherits the flag, and a redefinition there would put two listeners
        # on one setting with different answers.
        expected = os.name != "nt"
        assert ds._ThreadingWSGIServer.allow_reuse_address is expected
        assert ds._ThreadingWSGIServer6.allow_reuse_address is expected


class TestPatchedClockSocketDeadline:
    """Socket reads end on the injected clock, not on real seconds.

    A bare ``settimeout(span)`` parks a stalled read for real seconds a
    simulation driven by a patched ``clock.monotonic`` cannot shorten:
    the same seed spent however long the wall clock decided.  Under a
    patched clock the handler reads through ``_DeadlineReader``, whose
    slices re-read the clock, so advancing the clock past the span ends
    a read no peer completes -- and a slow-drip peer that sends inside
    its simulated span still completes.
    """

    def test_a_patched_clock_expires_a_stalled_request_line(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import threading
        import time
        from wsgiref.simple_server import make_server

        from recoverage import clock

        now = [1000.0]
        monkeypatch.setattr(clock, "monotonic", lambda: now[0])

        def app(environ: Any, start_response: Any) -> list[bytes]:
            start_response("200 OK", [("Content-Length", "2")])
            return [b"OK"]

        server = make_server(
            "127.0.0.1",
            0,
            app,
            server_class=devserver._ThreadingWSGIServer,
            handler_class=devserver._KeepAliveRequestHandler,
        )
        thread = threading.Thread(
            target=lambda: server.serve_forever(poll_interval=0.01), daemon=True
        )
        thread.start()

        def advance() -> None:
            # Simulated time passes faster than real: +5s per 10ms, past
            # the handler's 120s default span within ~0.25s real.
            for _ in range(40):
                now[0] += 5.0
                time.sleep(0.01)

        try:
            with socket.create_connection(server.server_address, timeout=5) as client:
                client.sendall(b"GET /partial-no-newline")
                threading.Thread(target=advance, daemon=True).start()
                client.settimeout(10)
                try:
                    closed = client.recv(1024) == b""
                except TimeoutError, ConnectionError, OSError:
                    closed = True
                assert closed, "server kept a stalled request line past its simulated deadline"
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)
        assert not thread.is_alive()

    def test_a_slow_drip_inside_the_span_completes(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import threading
        import time
        from wsgiref.simple_server import make_server

        from recoverage import clock

        now = [2000.0]
        monkeypatch.setattr(clock, "monotonic", lambda: now[0])
        seen: list[str] = []

        def app(environ: Any, start_response: Any) -> list[bytes]:
            seen.append(environ["PATH_INFO"])
            start_response("200 OK", [("Content-Length", "2")])
            return [b"OK"]

        server = make_server(
            "127.0.0.1",
            0,
            app,
            server_class=devserver._ThreadingWSGIServer,
            handler_class=devserver._KeepAliveRequestHandler,
        )
        thread = threading.Thread(
            target=lambda: server.serve_forever(poll_interval=0.01), daemon=True
        )
        thread.start()

        def advance_slowly() -> None:
            # +0.25s simulated per 50ms real: the drip's 0.35s real
            # arrival is ~1.75s simulated, inside the configured span.
            while True:
                now[0] += 0.25
                time.sleep(0.05)

        try:
            threading.Thread(target=advance_slowly, daemon=True).start()
            with socket.create_connection(server.server_address, timeout=5) as client:
                client.sendall(b"GET /par")
                time.sleep(0.35)
                client.sendall(b"tial HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                reply = bytearray()
                client.settimeout(10)
                while part := client.recv(65536):
                    reply.extend(part)
            assert seen == ["/partial"]
            assert b"200" in reply
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)
        assert not thread.is_alive()


class TestClientConnectionDeadline:
    """Every accepted client connection's handler thread must have a release
    deadline.

    ThreadingMixIn caps neither threads nor connections: without a socket
    deadline on the request handler, a peer that connects and then goes silent
    (crashed laptop, dropped NAT mapping) pins its handler thread forever in
    the request-line read, and an SSE client that stops reading pins it in the
    response write.  The handler's ``timeout`` turns both stalls into
    socket.timeout so the thread exits and the connection is released.
    """

    def test_production_handler_carries_a_finite_deadline(self) -> None:
        """wsgiref's stock handler has ``timeout = None`` (unbounded).  The
        deadline is the whole guarantee, so pin it on the class serve() runs.

        The bound is config's validated range, not a multiple of the SSE
        heartbeat: ``config.client_timeout`` states the floor is not a
        relationship to the heartbeat (a per-operation socket deadline, an
        idle stream blocks on its queue), and the validated range reaches
        24 h, so a heartbeat multiple failed an unchanged, correctly
        configured build (``RECOVERAGE_CLIENT_TIMEOUT=300`` resolves, and
        ``test_serve_installs_the_resolved_bounds_on_the_transport`` pins
        that wiring) while passing the 120 s default it happened to sit
        beside.  A default that is finite and inside the range, and a
        ``configure_transport`` that rejects outside it, are the verdicts
        this pin owes; the heartbeat multiple decided neither.
        """
        from recoverage import config

        timeout = devserver._QuietTimeoutRequestHandler.timeout
        assert isinstance(timeout, (int, float)), "no socket deadline on the handler"
        assert math.isfinite(timeout), f"deadline {timeout!r} must be finite"
        assert config.MIN_CLIENT_TIMEOUT_SECONDS <= timeout <= config.MAX_CLIENT_TIMEOUT_SECONDS, (
            f"deadline {timeout}s outside the validated range "
            f"{config.MIN_CLIENT_TIMEOUT_SECONDS}-{config.MAX_CLIENT_TIMEOUT_SECONDS}s"
        )
        assert timeout == config.DEFAULT_CLIENT_TIMEOUT_SECONDS, (
            f"the class serve() runs carries {timeout}s, not the resolved default "
            f"{config.DEFAULT_CLIENT_TIMEOUT_SECONDS}s: a handler built before "
            "configure_transport installs the resolved value must not read unbounded or stale"
        )

    def test_silent_peer_releases_handler_thread(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import socket
        import threading

        # Drive the PRODUCTION handler, shortened only in the deadline the
        # test would otherwise have to wait 120 s for.  A private stub
        # handler would pass here even with the deadline removed from serve.
        monkeypatch.setattr(devserver._QuietTimeoutRequestHandler, "timeout", 0.5)

        server = devserver._ThreadingWSGIServer(
            ("127.0.0.1", 0), devserver._QuietTimeoutRequestHandler
        )
        # block_on_close=False keeps a regressed (wedged) handler from turning
        # teardown into a hang; daemon threads die with the test process.
        server.block_on_close = False
        # The server's own handler thread is watched, not the process-wide
        # thread count, which any daemon thread another test leaves moves.
        handlers: list[threading.Thread] = []
        started = threading.Event()
        real_request_thread = server.process_request_thread

        def recording_request_thread(request: Any, client_address: Any) -> None:
            handlers.append(threading.current_thread())
            started.set()
            real_request_thread(request, client_address)

        monkeypatch.setattr(server, "process_request_thread", recording_request_thread)
        port = server.server_address[1]
        accept_thread = threading.Thread(
            target=lambda: server.serve_forever(poll_interval=0.01), daemon=True
        )
        accept_thread.start()
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=5):
                # Connected, nothing sent: the handler thread parks in the
                # request-line read on this connection.
                assert started.wait(5), "handler thread never started for the accepted connection"
                (handler,) = handlers

                # The 0.5s deadline must retire that same thread.
                handler.join(10)
                assert not handler.is_alive(), (
                    "silent-peer handler thread never released (unbounded thread pinning)"
                )
        finally:
            server.shutdown()
            server.server_close()
            accept_thread.join(timeout=5)
            assert not accept_thread.is_alive(), (
                "accept thread never finished (unbounded thread pinning)"
            )

    def test_a_deadline_under_the_heartbeat_does_not_close_a_healthy_stream(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The socket deadline is per OPERATION, not a budget for the stream.

        config.client_timeout's floor, the README and .env.example all once
        claimed a deadline under the SSE heartbeat closes a healthy
        /api/events stream, and a config validation test was named for it.
        The claim is false: an idle stream blocks on its event queue rather
        than on the socket, so nothing about the heartbeat interval reaches
        the deadline.  Driven against the real handler stack, with the
        deadline set well under the heartbeat.
        """
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(SYNTHETIC_DB_DIR))
        import threading
        from wsgiref.simple_server import make_server

        from recoverage import api, metrics
        from recoverage.webapp import app

        # A 0.5s heartbeat with a 1s socket deadline, and six pings waited
        # for below: the stream outlives the deadline ~3x over (~3s in),
        # which is the property under test, without spending the ~9.5s a
        # 3s heartbeat cost this one test (two pings plus poll quantisation
        # against the 1s queue poll). The heartbeat value itself is not
        # under test anywhere here -- that nothing about it reaches the
        # deadline is the finding.
        monkeypatch.setattr(api, "_SSE_HEARTBEAT_SECONDS", 0.5)
        monkeypatch.setattr(api, "_SSE_QUEUE_POLL_SECONDS", 0.05)
        monkeypatch.setattr(devserver, "_CLIENT_SOCKET_TIMEOUT_SECONDS", 1)
        monkeypatch.setattr(devserver._QuietTimeoutRequestHandler, "timeout", 1)
        monkeypatch.setattr(
            devserver._QuietTimeoutRequestHandler, "log_message", lambda *a, **k: None
        )

        server = make_server(
            "127.0.0.1",
            0,
            app,
            server_class=_server_class_for("127.0.0.1"),
            handler_class=devserver._QuietTimeoutRequestHandler,
        )
        server.block_on_close = False
        accept_thread = threading.Thread(
            target=lambda: server.serve_forever(poll_interval=0.01), daemon=True
        )
        accept_thread.start()
        try:
            conn = socket.create_connection(("127.0.0.1", server.server_address[1]), timeout=30)
            conn.settimeout(30)
            conn.sendall(
                b"GET /api/events HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept: text/event-stream\r\n\r\n"
            )
            received = b""
            # Six pings at a 0.5s heartbeat with a 1s socket deadline: the
            # stream has outlived the deadline several times over (~3s in),
            # so a deadline read as a connection-lifetime budget would have
            # cut it.
            while received.count(b": ping") < 6:
                chunk = conn.recv(4096)
                assert chunk, "server closed a healthy /api/events stream on the clock"
                received += chunk
            conn.close()
            # Closing the client socket does not release the handler thread
            # synchronously: it is parked in the queue poll and notices only
            # on the next write. A broadcast frame wakes it now; the write
            # to the closed socket then ends the stream. Park until the
            # gauge drops, or the thread outlives the test holding a
            # connection slot the next test reads as its own.
            api._broadcast_db_updated(None)
            _await_state(
                lambda: metrics.CONNECTIONS.open == 0,
                timeout=10,
                label="healthy-stream handler never released its slot",
            )
        finally:
            server.shutdown()
            server.server_close()
            # The first /api/events subscriber started the DB watcher; this test owns it.
            api._stop_db_watcher()
            accept_thread.join(timeout=5)
            assert not accept_thread.is_alive(), (
                "accept thread never finished (unbounded thread pinning)"
            )

    def test_a_dropped_event_stream_gives_its_slot_back(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A client that hangs up on /api/events must release the map entry it holds.

        The stream registers its queue in `_SSE_CLIENTS` BEFORE the iterable
        exists, so a peer that goes away between the handler returning and the
        first write is unregisterable by the generator's `finally` alone: PEP
        3333 lets a server close the iterable it was handed without ever
        iterating it. `_SSEStream._release` covers both exits, and that release
        is the only thing standing between a dropped tab and a
        `_SSE_MAX_CLIENTS` that erodes by one per disconnect for the life of
        the process.

        The bound is the HEARTBEAT, not the disconnect: a peer that vanishes
        without a FIN the server can see is noticed when the next write fails,
        so a slot is held for at most `_SSE_HEARTBEAT_SECONDS`. The test waits
        one heartbeat and asks for the whole burst back, because that is the
        claim; a per-disconnect assertion would fail on a correct release.

        Driven over real sockets against the real handler stack, in a burst, so
        the number that has to come back is one a leak would make obvious.
        """
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(SYNTHETIC_DB_DIR))
        import threading
        from wsgiref.simple_server import make_server

        from recoverage import api, metrics
        from recoverage.webapp import app

        # A short heartbeat, so the release this test waits for arrives in
        # a fraction of a second rather than in the production 15. It is the
        # MECHANISM under test (a failed write releases the slot), not the
        # interval: the bound the production value sets is one heartbeat,
        # which is why shortening it shortens the wait and changes nothing
        # else. The queue poll shrinks with it, or the 1s poll quantises
        # the heartbeat check back up to a second.
        monkeypatch.setattr(api, "_SSE_HEARTBEAT_SECONDS", 0.15)
        monkeypatch.setattr(api, "_SSE_QUEUE_POLL_SECONDS", 0.05)
        monkeypatch.setattr(devserver._QuietTimeoutRequestHandler, "timeout", 5)
        monkeypatch.setattr(
            devserver._QuietTimeoutRequestHandler, "log_message", lambda *a, **k: None
        )

        server = make_server(
            "127.0.0.1",
            0,
            app,
            server_class=_server_class_for("127.0.0.1"),
            handler_class=devserver._QuietTimeoutRequestHandler,
        )
        server.block_on_close = False
        accept_thread = threading.Thread(
            target=lambda: server.serve_forever(poll_interval=0.01), daemon=True
        )
        accept_thread.start()
        port = server.server_address[1]
        # Well under both caps, so the burst is admitted rather than refused.
        burst = 8
        conns: list[socket.socket] = []
        # Each of these takes TWO slots the process never regains by itself: the
        # connection-admission slot behind its handler thread, and its entry in
        # _SSE_CLIENTS. Both are global gauges, so the count this test is
        # asserting against has to be restored before it returns or every later
        # test reads a server that is holding streams nobody opened.
        held_before = metrics.CONNECTIONS.open
        try:
            with api._SSE_CLIENTS_LOCK:
                registered_before = len(api._SSE_CLIENTS)
            for _ in range(burst):
                conn = socket.create_connection(("127.0.0.1", port), timeout=30)
                conn.settimeout(30)
                conn.sendall(
                    b"GET /api/events HTTP/1.1\r\n"
                    b"Host: 127.0.0.1\r\nAccept: text/event-stream\r\n\r\n"
                )
                # Accumulate until the status line is decidable: one recv
                # may split it, and a split " 200 " reads as a refusal.
                status = b""
                while b" 200 " not in status:
                    chunk = conn.recv(4096)
                    assert chunk, "events stream closed before its status line arrived"
                    status += chunk
                assert b" 200 " in status
                conns.append(conn)

            def _burst_registered() -> bool:
                with api._SSE_CLIENTS_LOCK:
                    return len(api._SSE_CLIENTS) >= registered_before + burst

            _await_state(
                _burst_registered, timeout=10, label="event streams never registered their slots"
            )
            with api._SSE_CLIENTS_LOCK:
                # A DELTA, not a total: a neighbouring test's stream releases on
                # the same mechanism and can still be registered when this one
                # starts. What has to hold is the count THIS burst added.
                # `>=`, not `==`: `_await_state` proved at least the burst is
                # registered, but a neighbour's stream released between that
                # poll and this read drops the total below the exact sum on a
                # correct server -- an equality here failed this test for a
                # release it is not judging. The exact give-back below stays
                # `<=`, so a leaked burst slot still fails.
                assert len(api._SSE_CLIENTS) >= registered_before + burst, (
                    "the streams never registered their slots"
                )
            # Hang up mid-body on every one of them: the response is unframed,
            # so this is the path a browser tab closing takes.
            for conn in conns:
                conn.close()
            conns.clear()

            def _slots_given_back() -> bool:
                with api._SSE_CLIENTS_LOCK:
                    return (
                        len(api._SSE_CLIENTS) <= registered_before
                        and metrics.CONNECTIONS.open <= held_before
                    )

            _await_state(
                _slots_given_back,
                timeout=api._SSE_HEARTBEAT_SECONDS + 10,
                interval=0.05,
                label="dropped event streams kept their slots",
            )
            with api._SSE_CLIENTS_LOCK:
                assert len(api._SSE_CLIENTS) <= registered_before, (
                    "disconnected event streams kept their slots; the cap erodes by "
                    "one per dropped tab for the life of the process"
                )
            assert metrics.CONNECTIONS.open <= held_before, (
                "a dropped event stream kept its connection slot"
            )
        finally:
            for conn in conns:
                conn.close()
            server.shutdown()
            server.server_close()
            # The first /api/events subscriber started the DB watcher; this test owns it.
            api._stop_db_watcher()
            accept_thread.join(timeout=5)
            assert not accept_thread.is_alive(), (
                "accept thread never finished (unbounded thread pinning)"
            )

    def test_connections_are_capped_and_the_slot_is_released(self, monkeypatch) -> None:
        """The deadlines above bound how LONG a handler thread lives, never how
        MANY exist: ThreadingMixIn starts one per accept without asking. Open
        past the cap and the extra connections must be refused with a 503
        rather than each taking a thread and a descriptor for the full
        deadline."""
        import socket
        import threading

        from recoverage import metrics

        # The held peers park in the request-line read for the whole test,
        # so their deadline must outlast every poll below: at 5s it equalled
        # the 5s slot polls, and under load the parked handlers expired on
        # the deadline instead of staying held, reading `open < 2` as a
        # lost slot (false failure) while the server was correct. 30s
        # outlasts the test; the sockets are closed explicitly on exit.
        monkeypatch.setattr(devserver._QuietTimeoutRequestHandler, "timeout", 30)
        monkeypatch.setattr(devserver, "_MAX_CONNECTIONS", 2)

        server = devserver._ThreadingWSGIServer(
            ("127.0.0.1", 0), devserver._QuietTimeoutRequestHandler
        )
        server.block_on_close = False
        # Record this server's handler threads so teardown can drain them
        # before the gauge reset below: `reset()` zeroes the lifetime
        # fields but leaves `open` alone (a live connection's release must
        # not drive it negative), so a handler released after the reset
        # reads as its own slot to the next test's health assertion.
        handlers: list[threading.Thread] = []
        real_request_thread = server.process_request_thread

        def recording_request_thread(request: Any, client_address: Any) -> None:
            handlers.append(threading.current_thread())
            real_request_thread(request, client_address)

        monkeypatch.setattr(server, "process_request_thread", recording_request_thread)
        open_before = metrics.CONNECTIONS.open
        port = server.server_address[1]
        accept_thread = threading.Thread(
            target=lambda: server.serve_forever(poll_interval=0.01), daemon=True
        )
        accept_thread.start()
        held: list[socket.socket] = []
        try:
            # Two silent peers occupy the cap; both park in the request-line read.
            for _ in range(2):
                sock = socket.create_connection(("127.0.0.1", port), timeout=5)
                held.append(sock)
            _await_state(
                lambda: metrics.CONNECTIONS.open >= 2,
                timeout=5,
                label="silent peers never took their connection slots",
            )
            assert metrics.CONNECTIONS.open == 2

            # The third is past the cap: refused with a 503, not served.
            with socket.create_connection(("127.0.0.1", port), timeout=5) as extra:
                extra.settimeout(5)
                reply = _recv_until_prefix(extra, b"HTTP/1.1 503")
            assert reply.startswith(b"HTTP/1.1 503"), reply
            assert metrics.CONNECTIONS.open == 2, "a refused connection took a slot"

            # Freeing one slot admits the next connection again. One of the
            # two silent peers is still held, so the freed slot reads as
            # open < cap, not open == 0: waiting for zero parked until the
            # deadline on a correct server and then raced the next accept.
            held.pop().close()
            _await_state(
                lambda: metrics.CONNECTIONS.open < 2,
                timeout=5,
                label="freed connection slot never came back",
            )
            with socket.create_connection(("127.0.0.1", port), timeout=5) as again:
                again.settimeout(5)
                again.sendall(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
                assert _recv_until_prefix(again, b"HTTP/").startswith(b"HTTP/")
        finally:
            for sock in held:
                sock.close()
            server.shutdown()
            server.server_close()
            accept_thread.join(timeout=5)
            assert not accept_thread.is_alive(), (
                "accept thread never finished (unbounded thread pinning)"
            )
            # Drain this server's handlers before the reset: closing the
            # held sockets above only asks the parked request-line reads
            # to fail, and their `release()` runs when each thread exits.
            # Joining the accept thread does not join them (`block_on_close`
            # is off, and ThreadingMixIn does not track daemon threads), so
            # a handler still exiting at the reset lands its release after
            # `open` was left standing and the next health assertion reads
            # this test's slots as its own. Poll the gauge back to its
            # baseline as well as joining: a thread joined is a release
            # already counted, and the poll names the gauge directly if a
            # future edit admits a connection without recording it here.
            for handler in handlers:
                handler.join(timeout=5)
                assert not handler.is_alive(), "handler thread never released its connection slot"
            _await_state(
                lambda: metrics.CONNECTIONS.open <= open_before,
                timeout=5,
                label="capped-test handlers never released their connection slots",
            )
            # The gauge is a process global and `refused`/`max` are LIFETIME
            # fields: this test's 503 refusal and its patched cap outlive it,
            # and a health assertion elsewhere reads them as its own zeros.
            metrics.CONNECTIONS.reset()

    def test_a_transport_rejection_reaches_the_app_logger(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        """A request the transport refuses must land in the app's log, not stderr.

        An over-long request line is answered 414 by the handler itself, before
        any Bottle route exists, so nothing downstream logs it. The stdlib
        default writes it to sys.stderr in http.server's own format, which has
        no level and no request id, so a client stuck in a rejection loop left
        no trace in the one place the operator reads.
        """
        import threading

        caplog.set_level(logging.WARNING, logger="recoverage")
        server = devserver._ThreadingWSGIServer(
            ("127.0.0.1", 0), devserver._QuietTimeoutRequestHandler
        )
        server.block_on_close = False
        port = server.server_address[1]
        accept_thread = threading.Thread(
            target=lambda: server.serve_forever(poll_interval=0.01), daemon=True
        )
        accept_thread.start()
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
                sock.settimeout(5)
                # Past the 64 KiB request-line cap _serve_requests enforces.
                sock.sendall(b"GET /" + b"a" * 70000 + b" HTTP/1.1\r\n\r\n")
                reply = _recv_until_prefix(sock, b"HTTP/1.0 414")
            # HTTP/1.0 on the wire: send_error runs before parse_request has
            # accepted the version, so the handler has none to answer with.
            assert reply.startswith(b"HTTP/1.0 414"), reply
            _await_state(
                lambda: any("Transport rejected" in r.message for r in caplog.records),
                timeout=5,
                label="transport rejection never reached the logger",
            )
        finally:
            server.shutdown()
            server.server_close()
            accept_thread.join(timeout=5)
            assert not accept_thread.is_alive(), (
                "accept thread never finished (unbounded thread pinning)"
            )

        rejections = [r for r in caplog.records if "Transport rejected" in r.message]
        assert rejections, f"the 414 was not logged; captured: {caplog.text}"
        assert rejections[0].levelno == logging.WARNING
        # The peer is the only thing separating one misbehaving client from a
        # scanner here: a transport rejection never reaches a route, so the
        # request-id filter has nothing to stamp.
        assert "127.0.0.1" in rejections[0].message
        # One line per rejection: the stdlib format string is interpolated
        # before logging, and a newline in it would forge a second entry.
        assert "\n" not in rejections[0].message

    def test_a_transport_rejection_carries_the_json_error_envelope(
        self,
    ) -> None:
        """A 414 answers the documented ``{"error", "code", "detail"}`` body.

        Every app-level refusal writes that envelope (`server._json_err`);
        the 414 is the one refusal in the package the stdlib parser used to
        answer with an HTML page, so a client parsing the documented
        contract got no ``code`` on exactly the refusals it is likeliest to
        meet first (an over-long line, oversized headers).  The status,
        the log line and the connection close are unchanged -- only the
        body shape joins the contract every sibling refusal already had.
        """
        import json
        import threading

        server = devserver._ThreadingWSGIServer(
            ("127.0.0.1", 0), devserver._QuietTimeoutRequestHandler
        )
        server.block_on_close = False
        port = server.server_address[1]
        accept_thread = threading.Thread(
            target=lambda: server.serve_forever(poll_interval=0.01), daemon=True
        )
        accept_thread.start()
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
                sock.settimeout(5)
                sock.sendall(b"GET /" + b"a" * 70000 + b" HTTP/1.1\r\n\r\n")
                chunks: list[bytes] = []
                while True:
                    try:
                        part = sock.recv(65536)
                    except TimeoutError, ConnectionError, OSError:
                        break
                    if not part:
                        break
                    chunks.append(part)
                reply = b"".join(chunks)
        finally:
            server.shutdown()
            server.server_close()
            accept_thread.join(timeout=5)
            assert not accept_thread.is_alive()
        head, sep, body = reply.partition(b"\r\n\r\n")
        assert sep, reply[:200]
        assert b"414" in head.split(b"\r\n", 1)[0], reply[:200]
        assert b"application/json" in head.lower(), head
        assert b"connection: close" in head.lower(), head
        # Content-Length names the body the client is handed, framed whole.
        length = [
            int(line.split(b":", 1)[1])
            for line in head.split(b"\r\n")
            if line.lower().startswith(b"content-length:")
        ]
        assert length and length[0] == len(body), (head, body[:200])
        payload = json.loads(body)
        assert payload["code"] == "uri_too_long", payload
        assert payload["detail"] == "", payload
        assert payload["error"] == "URI Too Long", payload
        assert set(payload) == {"error", "code", "detail"}, payload

    def test_transport_error_codes_match_the_app_envelope_vocabulary(self) -> None:
        """One status, one ``code`` spelling, on both sides of the route line.

        The transport writes its refusals itself (no route exists yet), so
        its code map is a second copy of the app envelope's; the two agree
        on every shared status or a client branching on ``code`` reads two
        answers for one refusal.
        """
        import recoverage.server as server_mod

        for status, code in devserver._TRANSPORT_ERROR_CODES.items():
            assert server_mod._STATUS_ERROR_CODES[status] == code, status


class TestCloneScriptAsideClaim:
    def test_the_old_tree_aside_never_uses_mktemp_u(self) -> None:
        """The swap's aside name is claimed, not merely printed.

        `mktemp -u` hands out a name that does not exist, so between the
        print and the `mv` another writer to the destination directory
        can create that name -- a directory nests the old tree inside
        it, a symlink sends the rename outside the directory -- and the
        deletion that follows then misses the old tree at its real
        path. The claimed `mktemp -d` parent is exclusive (created
        atomically, mode 0700), so the child name inside it cannot be
        planted; this pins the claim the swap relies on.
        """
        script = (
            Path(__file__).resolve().parent.parent / "tools" / "ci_clone_rebrew.sh"
        ).read_text(encoding="utf-8")
        # Command lines only: the comment above names the spelling it bans.
        commands = [
            line.split("#", 1)[0]
            for line in script.splitlines()
            if not line.lstrip().startswith("#")
        ]
        assert not any("mktemp -u" in line for line in commands), (
            "the aside/claim names must be mktemp -d claims, never -u prints"
        )
        assert 'aside_dir="$(mktemp -d "${dest_dir}/.rebrew-old.XXXXXX")"' in script
        assert 'aside="${aside_dir}/tree"' in script
        assert 'rm -rf -- "${aside_dir}"' in script


class TestIpv6WildcardAcceptsIpv4Everywhere:
    """An ``::`` listener accepts IPv4 peers on every claimed platform.

    Linux defaults ``IPV6_V6ONLY`` off (dual-stack) and BSD-derived kernels
    (macOS, the ``*BSD`` family) default it ON, so a wildcard bind spelled
    the same way accepted ``127.0.0.1`` on one claimed platform and refused
    it on another.  The IPv6 server class pins the option OFF before
    ``bind()`` where the platform exposes it, so "every interface" means
    one thing on Linux, macOS and Windows alike.
    """

    def test_the_ipv6_listener_clears_v6only_before_bind(self) -> None:
        import socket as _socket

        import recoverage.devserver as ds

        if not hasattr(_socket, "IPV6_V6ONLY"):
            pytest.skip("platform exposes no IPV6_V6ONLY option to pin")
        # A wildcard bind: IPV6_V6ONLY governs whether the ``::`` listener
        # also accepts IPv4 peers, which is the operator-facing promise of
        # "every interface".  (A specific ``::1`` bind reports the option
        # set on Linux whatever was pinned -- there is no IPv4 peer for it
        # to admit -- so the wildcard is the only spelling that decides.)
        server = ds._server_class_for("::")(("::", 0), None)
        try:
            assert server.socket.family is _socket.AF_INET6
            assert server.socket.getsockopt(_socket.IPPROTO_IPV6, _socket.IPV6_V6ONLY) == 0
            port = server.socket.getsockname()[1]
            with _socket.create_connection(("127.0.0.1", port), timeout=5):
                pass
        finally:
            server.server_close()
