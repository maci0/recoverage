"""The one logging shape every process in this package writes.

The CLI (``serve``) and the ops worker (``ops call``/``ops serve``) are two
transports that read the same log fields, stamp from the same clock, and must
render byte-identical lines for the same record, so the formatter, filter,
handler and layout live here rather than in either of them. A leaf beside
``clock`` and ``metrics`` (which it reads): it imports ``clock`` for the stamp
and ``metrics`` for the log-fields attribute name, and nothing above it, so
``cli`` and ``ops`` both import it instead of one reaching up into the other
for log rendering -- the edge that made the package graph cyclic.

``cli`` re-exports every name here, so ``recoverage.cli.LOG_FORMAT`` and its
siblings keep the spelling existing callers and tests read.
"""

from __future__ import annotations

import contextlib
import json
import logging
import sys
from typing import IO, override

from recoverage import clock, metrics

#: Log line layout, and the stamp it carries.  The date and numeric offset are
#: load-bearing, not decoration: a bare "%H:%M:%S" cannot place a line on a
#: timeline, so 23:59 and 00:01 read as the same moment and a log spanning a
#: fall-back transition prints its repeated hour twice with nothing to tell the
#: two apart.  %z also means a reader never has to assume the host's zone.  The
#: stamp is local time on purpose — an operator comparing it against their own
#: wall clock needs to see their own clock, and the offset is what makes that
#: comparison unambiguous across a DST change.  Elapsed times never come from
#: it; those read `recoverage.clock.monotonic()`.
LOG_FORMAT = "%(asctime)s %(levelname)s [%(name)s] [rid=%(request_id)s] %(message)s"
LOG_DATEFMT = "%Y-%m-%d %H:%M:%S%z"


class ClockStampedFilter(logging.Filter):
    """Re-stamp each record from :mod:`recoverage.clock` as it is handled.

    :mod:`logging` fills ``record.created`` from :func:`time.time` when the
    record is built, and ``%(asctime)s`` renders that field, so the stamp a
    human reads came from outside the :mod:`recoverage.clock` seam — the one
    read under ``src/recoverage/`` that :mod:`time` made on its own.  Every
    other wall-clock stamp the package publishes reads ``clock.wall_time()``,
    so a run driven from one patched clock produced two different instants for
    the same event and a replay of it could not be diffed against the run it
    replays, line for line.

    The filter is where the re-stamp belongs, not ``formatTime``: it leaves
    ``%(asctime)s`` rendering ``record.created`` as the format string says it
    does, so a test that sets ``created`` by hand and formats a bare
    ``logging.Formatter`` still reads back the instant it set (the
    ``TestLogStamp`` fixture in ``tests/test_cli.py`` is one).  Only the records
    this handler actually writes are touched, which is every record the
    operator sees: the ones from loggers this package does not own (bottle,
    rebrew) arrive on the same handler and are stamped the same way.

    The stamp is the instant the handler reached the record, not the instant
    the caller built it, which is the same reading to within the emit for the
    unqueued :class:`logging.StreamHandler` this is attached to.  Nothing in
    the package orders, expires or rate-limits on ``created``; it is read for
    display and nothing else.
    """

    @override
    def filter(self, record: logging.LogRecord) -> bool:
        record.created = clock.wall_time()
        return True


class StructuredFormatter(logging.Formatter):
    """:data:`LOG_FORMAT` plus whatever named fields a record carries.

    A record that passes ``extra={"log_fields": {...}}`` (``server.
    request_log_fields`` writes it) renders those fields after the message as
    ``key=JSON`` pairs.  The message stays prose for a human reading the
    terminal; the fields are what an aggregator indexes, so pivoting from a
    metric anomaly to the requests behind it is a filter over a field rather
    than a regular expression over prose.  JSON-encoding the value keeps a
    space, a quote or a backslash from splitting the field, and escapes
    non-ASCII by default, matching the ``backslashreplace`` the stderr handler
    applies to the stream.

    A record without the attribute renders exactly as the plain format did:
    loggers this package does not own (bottle, rebrew) and the CLI's own lines
    carry no fields, and the formatter must not invent any.
    """

    @override
    def formatMessage(self, record: logging.LogRecord) -> str:
        message = super().formatMessage(record)
        # The message itself, fields or not: args reaching here raw (a slot
        # path, a strerror) carry the same line terminators the fields do,
        # and a handler whose formatter is not this one is no excuse for the
        # line to forge a second one. ``metrics.log_safe`` is the one spelling.
        message = metrics.log_safe(message)
        fields = getattr(record, metrics.LOG_FIELDS_ATTR, None)
        if not fields:
            return message
        rendered = " ".join(
            f"{metrics.log_safe(str(key))}={json.dumps(value)}"
            for key, value in sorted(fields.items())
        )
        return f"{message} {rendered}"


class _StderrHandler(logging.StreamHandler[IO[str]]):
    """The stderr handler `_configure_logging` installs: bound once, quiet once spent.

    `StreamHandler` binds `sys.stderr` once, at construction -- the stream
    of the run that installed it.  That handler outlives its run in a
    long-lived process (an embedding caller, a test runner driving the CLI
    twice), and whoever owned that stream may close it when the run ends.
    Writing then raises inside logging, which replaces the record with a
    "--- Logging error ---" traceback on the *current* stderr -- a later,
    unrelated run's output.  A spent handler must go quiet instead: its
    stream is closed, its run is over, and the next `_configure_logging`
    replaces it with a fresh handler bound to the then-current stream.
    What it must never do is rebind per record to whatever stream is
    current now: that re-arms a dead run's handler inside a stranger's
    capture.  `close()` must not close the shared stream either, which a
    later run in this process still owns.
    """

    def __init__(self) -> None:
        super().__init__(sys.stderr)

    @override
    def emit(self, record: logging.LogRecord) -> None:
        if getattr(self.stream, "closed", False):
            return
        super().emit(record)

    @override
    def close(self) -> None:
        # The stream is sys.stderr, owned by the process, not by this
        # handler: closing it would break every later writer in the
        # process (the next run's handler binds the same object).
        logging.Handler.close(self)


def configure_root_logging(level: int) -> None:
    """Route the root logger to stderr at *level*, with the request-id format.

    The level is the resolved one, so a service can turn the per-request
    chatter down (WARNING) or the detail up (DEBUG) without a code change;
    the level it runs at is reported in the startup banner.

    The request id is the pivot between a log line and the client that
    reported it: it is echoed on the X-Request-ID response header, and carried
    into the traceback line of a failed request.  ``defaults`` fills it in for
    records from loggers the app does not own (bottle, rebrew).
    """
    handler = _StderrHandler()
    # The log carries the same untrusted text as stdout (target ids, request
    # paths, the X-Request-ID value), and stderr carries the locale's codec:
    # under LC_ALL=C, or on a Windows code page, encoding a non-ASCII record
    # raises inside logging and the record is replaced by a
    # "--- Logging error ---" traceback that says nothing about the request.
    # backslashreplace keeps the record readable in whatever the stream is.
    # A stream that cannot be reconfigured (an in-memory test double) keeps
    # its own codec, as in _use_utf8_stdout.
    reconfigure = getattr(handler.stream, "reconfigure", None)
    if reconfigure is not None:
        with contextlib.suppress(ValueError, OSError):
            reconfigure(errors="backslashreplace")
    handler.setFormatter(
        StructuredFormatter(LOG_FORMAT, datefmt=LOG_DATEFMT, defaults={"request_id": "-"})
    )
    # The stamp comes from `clock`, not from logging's own `time.time()`, so
    # every wall-clock reading this process writes is one a test can drive and
    # a replay reproduces. See ClockStampedFilter.
    handler.addFilter(ClockStampedFilter())
    # Not basicConfig: it is a no-op once the root logger has any handler, so
    # a second serve()/ops run in one process (an embedding caller, a test
    # runner driving the CLI twice) kept the first run's handler, level and
    # bound stream, and dropped this run's at DEBUG/WARNING silently -- every
    # later line went to the dead handler, or to a closed stream as a
    # "Logging error" traceback.  Replace recoverage's own handler instead:
    # handlers this module installed on a previous call are dropped (never
    # closed -- that would close the shared sys.stderr), others (a host's, a
    # test's capture) are left alone, and the level always moves.
    root = logging.getLogger()
    for previous in root.handlers[:]:
        if isinstance(previous, _StderrHandler):
            root.removeHandler(previous)
    root.addHandler(handler)
    root.setLevel(level)
