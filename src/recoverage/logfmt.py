"""Log line rendering shared by the dashboard CLI and the ops worker.

A leaf below both: the CLI imports it for ``serve``'s stderr handler, and
``ops`` imports it to stamp and format its own dispatch lines, so neither
reaches up into the other for a formatter. The level-0 rule in
``tests/test_import_graph.py`` holds it below ``server`` and ``cli`` alike;
``recoverage.__init__`` names it so a reader finds it first.

``cli`` (the dashboard) and ``ops`` (the backend worker) both write to
stderr through the same ``StructuredFormatter``/``ClockStampedFilter`` pair,
but ``ops`` reaching into ``cli`` for them made the two entry points import
each other (``cli`` imports ``ops`` at top level for its ``ops`` group).
This leaf owns the rendering so both import one way: ``cli`` re-exports
the names it has always published (``recoverage.cli.LOG_FORMAT`` etc. in
``tests/public_surface.txt``), and ``ops`` imports them here.
"""

from __future__ import annotations

import json
import logging
import sys
from typing import IO, Final, override

lazy from recoverage import clock, metrics

#: Log line layout, and the stamp it carries.  The date and numeric offset
#: are load-bearing, not decoration: a bare ``"%H:%M:%S"`` cannot place a line
#: on a timeline, so 23:59 and 00:01 read as the same moment and a log
#: spanning a fall-back transition prints its repeated hour twice with
#: nothing to tell the two apart.  ``%z`` also means a reader never has to
#: assume the host's zone.  The stamp is local time on purpose: an operator
#: comparing it against their own wall clock needs to see their own clock,
#: and the offset is what makes that comparison unambiguous across a DST
#: change.  Elapsed times never come from it; those read
#: ``recoverage.clock.monotonic()``.
LOG_FORMAT: Final = "%(asctime)s %(levelname)s [%(name)s] [rid=%(request_id)s] %(message)s"
LOG_DATEFMT: Final = "%Y-%m-%d %H:%M:%S%z"


class ClockStampedFilter(logging.Filter):
    """Re-stamp each record from :mod:`recoverage.clock` as it is handled.

    :mod:`logging` fills ``record.created`` from :func:`time.time` when the
    record is built, and ``%(asctime)s`` renders that field, so the stamp a
    human reads came from outside the :mod:`recoverage.clock` seam — the one
    read under ``src/recoverage/`` that :mod:`time` made on its own.  Every
    other wall-clock stamp the package publishes reads ``clock.wall_time()``,
    so a run driven from one patched clock produced two different instants
    for the same event and a replay of it could not be diffed against the
    run it replays, line for line.

    The filter is where the re-stamp belongs, not ``formatTime``: it leaves
    ``%(asctime)s`` rendering ``record.created`` as the format string says
    it does, so a test that sets ``created`` by hand and formats a bare
    ``logging.Formatter`` still reads back the instant it set (the
    ``TestLogStamp`` fixture in ``tests/test_cli.py`` is one).  Only the
    records this handler actually writes are touched, which is every record
    the operator sees: the ones from loggers this package does not own
    (bottle, rebrew) arrive on the same handler and are stamped the same way.

    The stamp is the instant the handler reached the record, not the
    instant the caller built it, which is the same reading to within the
    emit for the unqueued :class:`logging.StreamHandler` this is attached
    to.  Nothing in the package orders, expires or rate-limits on
    ``created``; it is read for display and nothing else.
    """

    @override
    def filter(self, record: logging.LogRecord) -> bool:
        record.created = clock.wall_time()
        return True


class StructuredFormatter(logging.Formatter):
    """:data:`LOG_FORMAT` plus whatever named fields a record carries.

    A record that passes ``extra={"log_fields": {...}}`` (``server.
    request_log_fields`` writes it) renders those fields after the message
    as ``key=JSON`` pairs.  The message stays prose for a human reading the
    terminal; the fields are what an aggregator indexes, so pivoting from a
    metric anomaly to the requests behind it is a filter over a field
    rather than a regular expression over prose.  JSON-encoding the value
    keeps a space, a quote or a backslash from splitting the field, and
    escapes non-ASCII by default, matching the ``backslashreplace`` the
    stderr handler applies to the stream.

    A record without the attribute renders exactly as the plain format
    did: loggers this package does not own (bottle, rebrew) and the CLI's
    own lines carry no fields, and the formatter must not invent any.
    """

    @override
    def formatMessage(self, record: logging.LogRecord) -> str:
        message = super().formatMessage(record)
        fields = getattr(record, metrics.LOG_FIELDS_ATTR, None)
        if not fields:
            return message
        rendered = " ".join(f"{key}={json.dumps(value)}" for key, value in sorted(fields.items()))
        return f"{message} {rendered}"


class StderrHandler(logging.StreamHandler[IO[str]]):
    """The stderr handler :func:`recoverage.cli._configure_logging` installs.

    ``StreamHandler`` binds ``sys.stderr`` once, at construction — the
    stream of the run that installed it.  That handler outlives its run in
    a long-lived process (an embedding caller, a test runner driving the
    CLI twice), and whoever owned that stream may close it when the run
    ends.  Writing then raises inside logging, which replaces the record
    with a "--- Logging error ---" traceback on the *current* stderr — a
    later, unrelated run's output.  A spent handler must go quiet instead:
    its stream is closed, its run is over, and the next
    ``_configure_logging`` replaces it with a fresh handler bound to the
    then-current stream.  What it must never do is rebind per record to
    whatever stream is current now: that re-arms a dead run's handler
    inside a stranger's capture.  ``close()`` must not close the shared
    stream either, which a later run in this process still owns.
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


_StderrHandler = StderrHandler
