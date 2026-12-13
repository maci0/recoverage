"""The one log shape every process writes.

Layout, stamp filter, structured formatter, quiet-once-spent stderr
handler and ``configure_root_logging`` live here, so the CLI and the ops
worker render byte-identical lines through one set of classes.
:mod:`recoverage.logfmt` binds those identical objects under the
compatibility spelling, so ``logging_setup.StructuredFormatter is
logfmt.StructuredFormatter`` and a handler installed through either
spelling is the same type ``configure_root_logging`` replaces on a
second call.  Two definitions of the same classes meant ``isinstance``
checks in one module missed handlers the other installed, stacking
duplicate handlers.
"""

from __future__ import annotations

import contextlib
import json
import logging
import math
import sys
from typing import IO, Any, override

from recoverage import clock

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

#: The ``extra=`` attribute :class:`StructuredFormatter` renders a record's
#: named fields from. Named here, in the leaf that renders them, so the
#: formatter does not reach into ``metrics`` for its own vocabulary and
#: the field builders in ``metrics``/``server``/``api`` spell the one
#: constant. ``metrics.LOG_FIELDS_ATTR`` re-exports this object.
LOG_FIELDS_ATTR = "log_fields"

# Control characters (C0, DEL, C1), the two Unicode line terminators, and
# the invisible format/bidi controls, which would otherwise let a crafted
# URL or header forge entries in the log (%0A in the path percent-decodes
# to a raw newline; U+202E reorders the rendered line so a hostile value
# reads as a different one). Each is replaced by its \xNN escape so the
# offending request stays identifiable while remaining one plain line.
# C1 and U+2028/U+2029 are in the table for the same reason as C0: every
# consumer that breaks a log on \n breaks on them too, and a
# percent-escaped %C2%85 (NEL) or %E2%80%A8 reaches ``log_safe`` decoded.
# Ordinary non-ASCII text stays readable.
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


def log_safe(value: str) -> str:
    """Escape line-breaking control characters in untrusted text for the log.

    The one spelling every level below ``server`` can reach: this leaf
    owns :data:`LOG_FIELDS_ATTR` and the formatter that renders them, so
    the log-field vocabulary and its escaping sit together, rather than
    forcing ``documents``, ``cli`` and ``ops`` to reach into ``server``
    (or ``metrics``, for a ``str.translate`` that belongs to rendering).
    """
    return value.translate(_LOG_CONTROL_CHARS)


# Terminal text takes the same table: every C0/C1 control and the line
# separators, which is exactly the set that clears a screen or splits a
# log line. A separate name so a terminal caller reads as one.
terminal_safe = log_safe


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
        # line to forge a second one. ``log_safe`` is the one spelling.
        message = log_safe(message)
        fields = getattr(record, LOG_FIELDS_ATTR, None)
        if not fields:
            return message
        try:
            items = sorted(fields.items(), key=lambda item: str(item[0]))
        except Exception:
            return message
        rendered = " ".join(f"{log_safe(str(key))}={_json_field(value)}" for key, value in items)
        return f"{message} {rendered}"


def _json_field(value: Any) -> str:
    """*value* as one JSON field spelling, or ``null`` when it has none.

    ``json.dumps`` writes the non-JSON ``NaN``/``Infinity`` tokens for a
    non-finite float, raises ``ValueError`` on an int past the digit limit
    and ``TypeError`` on bytes/sets/objects — each of which used to raise
    out of ``format`` and lose the whole record to a "Logging error"
    traceback.  A value with no strict-JSON spelling renders ``null``,
    the same "no figure" answer ``server._plain`` gives a payload.
    """
    try:
        return json.dumps(_plain_field(value), allow_nan=False)
    except TypeError, ValueError, OverflowError, RecursionError:
        return "null"


def _plain_field(value: Any) -> Any:
    """*value* with every non-finite float / oversize int blanked to None."""
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, bool) or value is None or isinstance(value, str):
        return value
    if isinstance(value, int):
        try:
            json.dumps(value)
        except ValueError:
            return None
        return value
    if isinstance(value, dict):
        return {str(key): _plain_field(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain_field(item) for item in value]
    return value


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


#: Public alias. The class is defined as ``_StderrHandler`` (its historical
#: spelling in this module); ``StderrHandler`` is the name ``logfmt`` has
#: always published and readers of either spelling must get the one type,
#: or ``configure_root_logging``'s replace-on-second-call misses handlers
#: installed through the other.
StderrHandler = _StderrHandler

__all__ = [
    "LOG_DATEFMT",
    "LOG_FIELDS_ATTR",
    "LOG_FORMAT",
    "ClockStampedFilter",
    "StderrHandler",
    "StructuredFormatter",
    "_StderrHandler",
    "configure_root_logging",
    "log_safe",
    "terminal_safe",
]
