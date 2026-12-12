"""Shared harness for booting the dashboard against synthetic coverage documents.

Used by tools/smoke.py and tools/lint_html.py: both build the synthetic
coverage through ``build_sample_db`` (which calls ``tests/coverage_fixture``'s
builder directly), start ``recoverage serve`` on a free local port, probe
documents over HTTP, and always stop the server process.
"""

from __future__ import annotations

import contextlib
import subprocess
import tempfile
import threading
from pathlib import Path
lazy import http.client
lazy import json
lazy import math
lazy import os
lazy import sys
lazy from collections.abc import Callable, Generator
lazy from typing import Any

lazy from recoverage import clock


class _StderrPopen(subprocess.Popen[bytes]):
    """A ``Popen`` carrying the file its stderr was redirected to.

    ``server_stderr`` reads that file back for the failure report; the
    attribute is an instance slot the harness sets at launch, not a
    ``Popen`` feature, so the type names it instead of a ``getattr``.
    """

    stderr_tail: Path | None = None


REPO_ROOT = next(p for p in Path(__file__).resolve().parents if (p / "pyproject.toml").is_file())
SCRATCH_DIR = REPO_ROOT / ".scratch"

#: Seconds between two probes while :func:`wait_for` waits for the listener.
WAIT_FOR_INTERVAL_SECONDS = 0.3

#: Serializes the ``sys.path`` insert/import/remove in ``build_sample_db``:
#: that dance mutates one process-global list, so two concurrent callers
#: interleave it — one removes the entry the other is about to import
#: through (``ImportError`` for a first import; on a free-threaded build the
#: unsynchronized list mutation itself is unsafe), and each ``remove``
#: can take the other's copy. Leaf lock: the import under it takes no
#: other lock this module holds, so acquisition order cannot invert.
_BUILD_DB_LOCK = threading.Lock()


@contextlib.contextmanager
def scratch_project_dir() -> Generator[Path]:
    """Yield an empty throwaway project dir, removed on exit.

    Under the repo's gitignored ``.scratch/``, not the system temp dir: the
    system temp is RAM-backed, so the coverage documents and the served HTML
    tree would eat memory and vanish on reboot, and the build is easier to
    inspect when it lands next to the tree it came from.
    """
    SCRATCH_DIR.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=SCRATCH_DIR) as td:
        project_dir = Path(td) / "proj"
        project_dir.mkdir()
        yield project_dir


def build_sample_db(project_dir: Path) -> Path:
    """Build the sample coverage documents in *project_dir*/db; return their path.

    Re-runnable: any number of calls, in any order, against the same or a
    different *project_dir*, in one process or across processes, all end with
    the same documents.  The builder is called directly with the target
    directory, and the ``tests`` entry added to ``sys.path`` for that import is
    removed again, so no call leaves a copy behind.

    The builder is ``coverage_fixture``'s, not ``conftest``'s: importing
    conftest to reach it ran the suite's import-time fixture write, which lands
    under the cwd the tool was launched from, so the call had to chdir and
    plant a sentinel document to suppress it.
    """
    tests_dir = str(REPO_ROOT / "tests")
    with _BUILD_DB_LOCK:
        sys.path.insert(0, tests_dir)
        try:
            from coverage_fixture import build_synthetic_coverage
        finally:
            with contextlib.suppress(ValueError):
                sys.path.remove(tests_dir)
    # The local import is what keeps this module importable without the
    # suite's conftest; mypy reads it as Any because coverage_fixture is on
    # no module search path, so the return is narrowed by cast.
    return build_synthetic_coverage(project_dir / "db")


# One keep-alive connection per port carries a caller's probe sequence:
# `wait_for` polls a not-yet-listening server for up to 30 s and `lint_html`
# then fetches two documents, so a fresh TCP connection (and the server's
# thread) per call was startup-only work paid dozens of times — the same
# per-call connection `smoke.py`'s probe already avoids on its own. Any
# failure closes the entry, so a dead or restarted server reconnects on the
# next probe instead of pinning a stale socket. A connection is a property
# of the probing process, never shared across ports or after it closes.
#
# `threading` is already imported lazily above. One lock guards the whole
# probe: `HTTPConnection` is not thread-safe, so handing the same cached
# connection to two concurrent `get` callers interleaves their request /
# response bytes on one socket (each reads the other's status/body, or a
# `(0, b"")` refusal), and the check-then-act in `_probe_connection` lets
# two racers both miss, both connect, and leak the overwritten socket.
# Holding the lock across the request (not only the dict) serializes
# probes on a port; it is the only lock in this module, so no acquisition
# order can invert. `RLock` because `get` drops the entry on failure
# through `_drop_probe_connection` while already holding it.
_PROBE_CONNECTIONS: dict[int, http.client.HTTPConnection] = {}
_PROBE_LOCK = threading.RLock()


def _probe_connection(port: int) -> http.client.HTTPConnection:
    # The lock makes the check-then-act one step: without it two racers on
    # one port both miss, both connect, and the overwritten socket leaks.
    with _PROBE_LOCK:
        conn = _PROBE_CONNECTIONS.get(port)
        if conn is None:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            _PROBE_CONNECTIONS[port] = conn
        return conn


def _drop_probe_connection(port: int) -> None:
    with _PROBE_LOCK:
        conn = _PROBE_CONNECTIONS.pop(port, None)
        if conn is not None:
            conn.close()


def get(port: int, path: str) -> tuple[int, bytes]:
    """GET *path* uncompressed (Accept-Encoding: identity); (0, b"") when down.

    A cached keep-alive connection the server closed between probes (a
    restart on the same port, a handler that timed the idle socket out)
    fails its first request and is dropped; retrying once on a fresh
    connection answers from the live server instead of reporting down
    and costing ``wait_for`` a full poll interval before the next probe.
    A server that is actually down still answers (0, b"") on the retry.

    A body truncated mid-read (``IncompleteRead``) is not a complete
    answer at any status: the server answered and the bytes stopped.
    Returning the status beside an empty body made a truncated response
    read exactly like a complete empty one, so a caller checking only
    the status (``wait_for(lambda: get(...) == 200)``) judged a broken
    response as healthy, and a caller checking the body judged an
    empty payload.  The partial bytes ``IncompleteRead`` carries are
    kept, but beside a refused status (0): no caller can read the pair
    as a completed measurement, and the truncation is still named by
    the bytes that arrived instead of a start-up refusal.  Any other
    ``HTTPException`` while reading the body likewise refuses the
    status with no bytes.  That failure is past the retry above: once
    a status has been read the connection is dropped rather than
    re-asked for bytes it already failed to deliver.
    """
    # Serialize the whole probe (see `_PROBE_LOCK`): the cached connection
    # must serve one caller at a time from `request` through the body read,
    # or two callers' bytes interleave on its socket.
    with _PROBE_LOCK:
        for attempt in range(2):
            result: tuple[int, bytes] | None = None
            try:
                conn = _probe_connection(port)
                conn.request("GET", path, headers={"Accept-Encoding": "identity"})
                resp = conn.getresponse()
                status = resp.status
                try:
                    body = resp.read()
                except http.client.IncompleteRead as exc:
                    _drop_probe_connection(port)
                    return 0, exc.partial or b""
                except http.client.HTTPException:
                    _drop_probe_connection(port)
                    return 0, b""
                result = (status, body)
            except ConnectionRefusedError, OSError, http.client.HTTPException:
                # A failed probe must not leave its socket in the cache: a
                # half-open connection kept there is retried by the next caller
                # as if it were the live server's, and a down server reads as a
                # stale failure instead of a fresh refusal.  Drop EVERY failed
                # attempt's entry, not only the last one's predecessor.
                _drop_probe_connection(port)
                if attempt == 1:
                    return 0, b""
                continue
            if result is not None:
                return result
        return 0, b""  # pragma: no cover - the loop returns on every path


def wait_for_health(port: int, timeout: float = 30.0) -> bool:
    """Poll `/api/health` until it says healthy: status 200 AND parsed body.

    A bare ``wait_for(lambda: get(port, "/api/health")[0] == 200)`` judges a
    truncated body, a non-JSON error page, or a ``degraded`` health payload
    as healthy, so a gate waiting on status alone passes a server that never
    loaded its coverage.  This waiter takes the same ruling as
    ``smoke._health_ok``: only a complete 200 whose parsed JSON says
    ``status == "healthy"`` ends the wait.  A degraded payload is kept
    waiting until the timeout, exactly as a refused connection is.
    """

    def _healthy() -> bool:
        status, body = get(port, "/api/health")
        if status != 200 or not body:
            return False
        try:
            parsed = json.loads(body)
        except UnicodeDecodeError, json.JSONDecodeError:
            return False
        if not isinstance(parsed, dict):
            return False
        value = parsed.get("status")
        return isinstance(value, str) and value == "healthy"

    return wait_for(_healthy, timeout)


def wait_for(predicate: Callable[[], bool], timeout: float = 30.0) -> bool:
    """Poll *predicate* on :mod:`recoverage.clock`, the seam the server reads.

    The harness drives a real subprocess, so the wait is on the same module the
    server's own cooldowns and heartbeats read: one patched clock then reaches
    both sides of the probe, and a replayed run makes the same attempts in the
    same order instead of inheriting whatever cadence the wall clock decided.
    """

    # A non-finite timeout names no deadline: ``+inf`` made ``now < deadline``
    # true forever, so a predicate that never held waited forever instead of
    # reporting the wait it actually bounded. Fold it onto the same one-probe
    # arm as NaN below (``now < nan`` is already false); a finite timeout
    # saturating the float sum to ``inf`` lands here too. One read serves both
    # the deadline and the non-finite fold: the second read bought nothing
    # (the calls are adjacent) and, on a patched clock, advanced a fake by a
    # step the replay then has to account for.
    #
    # The timeout and the clock read go through ``float()`` under the same
    # guard ``clock.sleep``/``wait_event`` use: ``now + 10**400`` raised
    # ``OverflowError`` and ``now + "30"``/``now + None`` raised ``TypeError``
    # out of the wait before the predicate was ever asked, and a patched
    # ``monotonic`` returning a huge int or text raised the same way. An
    # unconvertible or non-finite sum is no deadline the clock can name, so
    # it folds onto the one-probe arm instead of raising out of a bounded
    # wait. ``now`` itself is only compared and subtracted below, so the
    # converted float is what the loop re-reads with.
    def _now() -> float:
        try:
            return float(clock.monotonic())
        except OverflowError, TypeError, ValueError, ArithmeticError:
            return float("nan")

    try:
        span = float(timeout)
    except OverflowError, TypeError, ValueError, ArithmeticError:
        span = float("nan")
    now = _now()
    try:
        deadline = now + span
    except OverflowError, TypeError, ValueError, ArithmeticError:
        deadline = float("nan")
    if not math.isfinite(deadline) or not math.isfinite(now):
        deadline = now
    elif math.isfinite(span) and span > clock._MAX_SPAN_SECONDS:
        # A finite span past ``clock``'s reachable-span cap is the same
        # no-deadline shape one representable step later: at
        # ``timeout=1e308`` the loop below polls ``0.3`` s at a time toward
        # a deadline no clock reaches (millions of probes at a simulated
        # 1e6 s and counting), where ``+inf`` already folds onto the
        # one-probe arm above.  Only the finite spelling is folded; a
        # genuine ``+inf`` timeout keeps the non-finite fold's reading.
        deadline = now
    while True:
        # Evaluate once even at a zero, negative or NaN deadline: the loop
        # condition alone reads false for each (``now < now``, ``now < nan``),
        # so an already-ready predicate reported failure without ever being
        # asked, and a caller polling a server that was already up saw a
        # timeout for a wait that never ran.
        if predicate():
            return True
        now = _now()
        if not now < deadline:
            return False
        # Cap the park at the time left: a full interval here overshot every
        # timed-out wait by up to one interval (a 0.1 s wait took 0.3 s) and
        # spent one more probe past the deadline the caller named.
        clock.sleep(min(WAIT_FOR_INTERVAL_SECONDS, deadline - now))


#: Bytes of the server's own stderr kept for the failure report.  Enough for a
#: traceback and the banner, bounded so a chatty run cannot fill the temp dir.
SERVER_STDERR_CAPTURE_BYTES = 64 * 1024


class PopenWithTail(subprocess.Popen[bytes]):
    """A served child whose stderr log rides on the handle.

    ``running_server`` stamps the log path onto the very ``Popen`` a caller
    holds, so a boot failure still names its cause after the harness has
    closed its own handle; the attribute exists only on children this
    harness spawned that way, which is why :func:`server_stderr` reads it
    with ``getattr`` and returns "" for a child without one.
    """

    stderr_tail: Path | None = None


def server_stderr(proc: subprocess.Popen[bytes]) -> str:
    """What the server under *proc* wrote to stderr, decoded for the failure report.

    The report is built from the live file, not from a buffer the harness
    accumulated, so nothing is lost when the child outran whatever was kept in
    memory.  :data:`SERVER_STDERR_CAPTURE_BYTES` is the ceiling, not a
    promise: a full disk or a write error under this directory leaves the file
    short rather than raising out of a teardown that has a verdict to deliver,
    which is the opposite of what the report exists for.
    """
    tail: Path | None = getattr(proc, "stderr_tail", None)
    if tail is None:
        return ""
    try:
        with tail.open("rb") as fh:
            try:
                fh.seek(-SERVER_STDERR_CAPTURE_BYTES, os.SEEK_END)
            except OSError:
                fh.seek(0)
            return fh.read().decode("utf-8", errors="replace").strip()
    except OSError:
        return ""


def report_server_exit(proc: subprocess.Popen[bytes], stream: Any = None) -> None:
    """Print why the server under *proc* is not answering, then that it is gone.

    ``server exited early with code 1`` on its own is the finding this exists
    to fix: every boot failure the harness can hit — a port already bound, a
    ``rebrew-project.toml`` that does not parse, a coverage override pointing
    at a file, an import error in the tree under test — prints its cause on
    stderr and exits 1 or 2, and a harness that sends that stream to
    ``DEVNULL`` reports the code and nothing else, so the CI log names a
    failure with no way to act on it.  The report is emitted from the exit path
    the caller already detected, so a healthy run stays silent.
    """
    out = sys.stderr if stream is None else stream
    if proc.poll() is None:
        return
    print(f"server exited early with code {proc.returncode}", file=out)
    tail = server_stderr(proc)
    if tail:
        print("--- server stderr ---", file=out)
        print(tail, file=out)
        print("--- end server stderr ---", file=out)
    else:
        print("server stderr was empty", file=out)


def _banner_port(proc: subprocess.Popen[bytes], log: Any) -> int:
    """The port *proc* bound, read from its banner line on stdout.

    The banner is printed by the listener callback once the socket holds
    its port, so the number read here is one this child provably owns: no
    probe-and-release window for a foreign server to take, and no health
    answer from a process this run never started.  A child that exits
    first (or never prints) raises instead of blocking the harness on a
    pipe nobody writes to.
    """
    if proc.stdout is None:  # spawn above asks for a pipe; none means no banner can arrive
        raise RuntimeError("server produced no stdout pipe to read its banner from")
    # The read itself is bounded, not only the loop around it: a child that
    # prints nothing blocks a bare readline() past any deadline checked
    # between lines, so the line arrives through a thread whose join carries
    # the timeout (the same shape test_ops_serve._start uses).
    #
    # The reader publishes exactly one line — the banner — through an
    # ``Event``-guarded slot, and discards every pre-banner line instead of
    # accumulating them in a list the waiter also reads.  The list form
    # raced: the waiter broke out on the deadline (or on ``proc.poll()``)
    # and then scanned ``lines`` while the reader was still appending to
    # it, so one read could pair a length/index from one moment with
    # contents from another; and a child that never printed the banner
    # but kept printing startup output grew that list without bound for
    # the whole 30 s wait (measured: ~4.8 GB retained in 8 s against a
    # spewing child).  Nothing downstream used the pre-banner lines —
    # the post-loop ``next(...)`` took the banner line or nothing — so
    # keeping them bought only the race and the growth.  Publication is
    # ``slot = line`` then ``done.set()``; the waiter reads the slot only
    # after ``done`` is set (its join returned, or ``done.is_set()``), so
    # the write happens-before every read and no lock is needed.  EOF
    # publishes ``b""``: done, with no banner to find.
    banner_slot: list[bytes] = []
    reader_done = threading.Event()

    def _readline() -> None:
        # Keep reading until the banner line or EOF: the banner is not
        # guaranteed to be the first line on stdout.  ``serve`` logs a
        # ``Starting recoverage server`` INFO line and other startup
        # output can precede ``_echo_banner``'s line; a reader that took
        # only the first line refused a healthy boot as "did not print
        # its banner" while the real banner sat unread in the pipe, and
        # a later poll could then judge whatever process held the port.
        # Scan lines until the banner text appears or the stream ends;
        # pre-banner lines are drained and dropped (see above).
        try:
            while True:
                line = proc.stdout.readline()  # ty: ignore[missing-union-attribute]
                if not line:
                    banner_slot.append(b"")
                    return
                if b"Serving coverage dashboard at" in line:
                    banner_slot.append(line)
                    return
        finally:
            reader_done.set()

    # Owner of the reader's exit on every path out: join once, then close
    # the pipe only when the reader is done.  Closing while the reader is
    # parked in readline() races it (the read can raise on a closed fd, or
    # block on a pipe a grandchild still holds open), and not closing at
    # all leaks the fd until the collector reaps it.  A reader still
    # alive after the join keeps the pipe: its readline is the only thing
    # that can release it, and the daemon thread dies with the process
    # rather than the harness hanging on a close that waits for EOF.
    def _reap_banner_reader(thread: threading.Thread, child: subprocess.Popen[bytes]) -> None:
        thread.join(timeout=1)
        if not thread.is_alive() and child.stdout is not None:
            with contextlib.suppress(OSError, ValueError):
                child.stdout.close()

    reader = threading.Thread(target=_readline, daemon=True)
    reader.start()
    # ``float()``-guarded like ``wait_for``: an unconvertible patched-clock
    # read (a huge int, text) raised ``OverflowError``/``TypeError`` out of
    # the deadline sum before the banner was ever read, and a non-finite
    # deadline made ``now < deadline`` true forever, parking the harness on
    # a child that never printed.  A dead clock folds onto an already-past
    # deadline, so the loop exits at once and the missing banner is reported
    # below instead of crashing or hanging the harness.
    try:
        _banner_now = float(clock.monotonic())
    except OverflowError, TypeError, ValueError, ArithmeticError:
        _banner_now = float("nan")
    deadline = _banner_now + 30.0
    if not math.isfinite(deadline):
        deadline = _banner_now
    _banner_first = True
    while True:
        # The entry read already proved ``_banner_now < deadline`` when
        # it is finite (``deadline`` is that read plus 30 s, or itself on
        # the fold), so re-reading before the first join only re-derived
        # it a second time for one boot -- the entry-reuse ``clock``
        # keeps.  Later iterations re-read as before, after their join.
        if _banner_first:
            _banner_first = False
            if not _banner_now < deadline:
                break
        else:
            try:
                _banner_now = float(clock.monotonic())
            except OverflowError, TypeError, ValueError, ArithmeticError:
                break
            if not _banner_now < deadline:
                break
        # Cap the park at the time left, as ``wait_for`` does: a flat 0.1 s
        # join overshot every timed-out banner wait by up to that much and
        # spent it past the deadline the harness named.
        reader.join(timeout=min(0.1, deadline - _banner_now))
        # The reader stops at the banner line (or EOF), so a set
        # ``reader_done`` is the completed read; while it is clear the
        # reader is still scanning pre-banner lines.  Reading the slot
        # only under this event is what makes the publication atomic:
        # the ``append`` precedes ``set()`` in the reader, and the event
        # is what the waiter waited on.
        if reader_done.is_set():
            break
        if proc.poll() is not None:
            reader.join(timeout=1)
            break
    # The published slot: the banner line, ``b""`` on EOF, or still
    # empty when the deadline (or the dead child) ended the wait while
    # the reader was parked in ``readline()``.  Only the first carries
    # a banner; the other two decide nothing and refuse below, exactly
    # as a scan finding no banner line did.  The slot is read only when
    # the reader is done or the wait is over — never raced with the
    # reader's single append, which precedes its ``set()``.
    line = banner_slot[0] if banner_slot else b""
    # One decode serves both reads below: the banner is one line, and
    # decoding it twice per boot re-ran the same utf-8/replace pass over
    # identical bytes for the membership test and the port parse.
    line_text = line.decode("utf-8", errors="replace")
    if "Serving coverage dashboard at" in line_text:
        # Refuse a banner with no parseable port rather than letting
        # ``rsplit``/``int`` raise ValueError from the harness, which would
        # report a harness fault instead of the server output that caused it.
        tail_text = line_text.strip()
        port_text = tail_text.rsplit(":", 1)[-1].strip()
        # ``parse_ascii_int`` (config's, via server's shared copy) rather
        # than ``int()``: ``int`` takes the separator in ``1_0``, a sign in
        # ``-1``, and digits from every Unicode Nd set, so a banner spelling
        # port 10 or 4096 that way was accepted as that port, and a value
        # past 65535 was returned as a port no socket can hold — the harness
        # then probed the wrong process or nothing at all. A banner port is
        # one the listener bound, so it is ASCII decimal within ``1..65535``
        # (``--port 0`` is already resolved by the time it prints); anything
        # else refuses below as "named no port" instead of silently joining
        # the wrong server.
        port_token = port_text.split("/", 1)[0].strip()
        try:
            from recoverage.config import parse_ascii_int

            port = parse_ascii_int(port_token)
            if not 1 <= port <= 65535:
                raise ValueError("banner port out of range")
        except ValueError:
            try:
                proc.kill()
                proc.wait(timeout=10)
                _reap_banner_reader(reader, proc)
            finally:
                log.flush()
            tail = server_stderr(proc)
            raise RuntimeError(
                f"server banner named no port: {tail_text!r}"
                + (f"; server stderr: {tail}" if tail else "")
            ) from None
        else:
            # The reader returned on the banner line, so joining it here
            # is immediate.  Joining (and closing, beside the reader —
            # never concurrently with its readline) is what keeps the
            # success path from leaving the thread and the pipe fd to
            # the collector: a later serve in this process inherits one
            # parked reader per boot otherwise.
            _reap_banner_reader(reader, proc)
            return port
    try:
        proc.kill()
        proc.wait(timeout=10)
        _reap_banner_reader(reader, proc)
    finally:
        log.flush()
    tail = server_stderr(proc)
    raise RuntimeError(f"server did not print its banner{': ' + tail if tail else ''}")


@contextlib.contextmanager
def running_server(project_dir: Path) -> Generator[tuple[int, PopenWithTail]]:
    """Run ``recoverage serve`` in *project_dir*; yield ``(port, process)``, stop it.

    stderr goes to a file under the system temp dir rather than to
    ``DEVNULL``: a server that refuses to boot writes the reason there, and
    :func:`report_server_exit` reads it back on the failure paths.  The file is
    unlinked on the way out, so a run leaves nothing behind, and the tail is
    bounded by :data:`SERVER_STDERR_CAPTURE_BYTES`.  ``serve`` logs at INFO by
    default, so a healthy run fills a little of it and the file is where that
    goes instead of the parent terminal.
    """
    # Pass --port 0 and read the bound port back from the banner (printed on
    # stdout once the listener holds its port) rather than probing a free
    # port and releasing it: the released port can be taken by a foreign
    # server between probe and bind, and every probe after that judges the
    # wrong process — a verdict against a server this run never started.
    # stdout therefore goes to a pipe the caller reads here, not DEVNULL;
    # the banner line is scanned for among the child's startup output, not
    # assumed to be the first line: ``serve`` logs before it echoes the
    # banner, and a first-line reader refused a healthy boot.
    # A NamedTemporaryFile kept open is unlinkable-as-a-directory-entry on
    # Windows, and the child inherits the handle; delete=False plus an
    # explicit unlink in the finally is the shape that works on both.
    # SIM115 is off for this line because the lifetime is the child's, not this
    # scope's: a `with` here would close the handle the moment the block ends,
    # and the server has not even been spawned yet.  Every exit below — the
    # spawn failure, the yield's finally — closes and unlinks it exactly once.
    log = tempfile.NamedTemporaryFile(prefix="recoverage-serve-", suffix=".log", delete=False)  # noqa: SIM115
    try:
        proc = PopenWithTail(
            [sys.executable, "-m", "recoverage", "serve", "--no-open", "--port", "0"],
            cwd=str(project_dir),
            env={**os.environ, "RECOVERAGE_SNAPSHOTS": str(project_dir / "db")},
            stdout=subprocess.PIPE,
            stderr=log,
        )
        # Carried on the handle rather than yielded as a third element, so
        # every existing caller keeps its two and a call site that forgets to
        # report still gets a file it can read.
        proc.stderr_tail = Path(log.name)
        port = _banner_port(proc, log)

        # Yield only once this child has answered a complete health
        # body (200, parsed JSON object naming a status): a run whose
        # server never got that far did no work, and every verdict
        # after it -- a status-only probe passes the banner's own
        # listener before routes serve -- would judge a boot that
        # never happened.  ``degraded`` answers here too: smoke's
        # ``--expect-failure`` arm waits for that verdict inside the
        # block, so healthy-vs-degraded stays the caller's ruling
        # (``wait_for_health`` is the healthy bar for callers that
        # want it); this gate refuses only never-answered.
        def _answered() -> bool:
            status, body = get(port, "/api/health")
            if status != 200 or not body:
                return False
            try:
                parsed = json.loads(body)
            except UnicodeDecodeError, json.JSONDecodeError:
                return False
            return isinstance(parsed, dict) and isinstance(parsed.get("status"), str)

        if not wait_for(_answered, timeout=30.0):
            proc.kill()
            proc.wait(timeout=10)
            # _banner_port owns the pipe's close on its success path;
            # this arm tolerates that close already having happened.
            if proc.stdout is not None:
                with contextlib.suppress(OSError, ValueError):
                    proc.stdout.close()
            tail = server_stderr(proc)
            raise RuntimeError(
                "server never answered /api/health" + (f"; server stderr: {tail}" if tail else "")
            )
    except BaseException:
        log.close()
        Path(log.name).unlink(missing_ok=True)
        raise
    try:
        yield port, proc
    finally:
        # The probe cache is keyed by port alone: a later server bound to
        # the same port would inherit this one's keep-alive connection and
        # probe a dead socket as if it were the new server.  Drop it so
        # each ``running_server`` session starts from a fresh connection.
        _drop_probe_connection(port)
        log.close()
        try:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                # kill() signals; only a wait() reaps.  Without this the harness
                # leaves a zombie behind on every timed-out teardown.
                proc.wait()
        finally:
            # _banner_port already reaped its reader and closed the pipe
            # on the success path; this close tolerates that (suppressing
            # a double-close error) and still covers a proc whose stdout
            # survived an early _banner_port failure path.
            if proc.stdout is not None:
                with contextlib.suppress(OSError, ValueError):
                    proc.stdout.close()
            Path(log.name).unlink(missing_ok=True)
