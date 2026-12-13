"""Log line rendering for the dashboard CLI and the ops worker.

This is the compatibility spelling for :mod:`recoverage.logging_setup`, the
leaf that owns the one log shape every process in this package writes. Both
names publish the same objects: an earlier duplication gave each module its
own ``StructuredFormatter``/``StderrHandler`` class, so "the same pair every
process writes through" was false -- ``isinstance`` and identity differed by
spelling, and fixing one copy left the other stale. Re-exporting here keeps
``recoverage.logfmt.LOG_FORMAT`` (and its siblings in
``tests/public_surface.txt``) resolving to the objects ``cli`` and ``ops``
actually import from ``logging_setup``.

``configure_root_logging`` stays on ``logging_setup`` only; it is not
re-exported here, so nothing reads this module as a second setup entry point.
"""

from __future__ import annotations

from recoverage import logging_setup as _logging_setup

LOG_DATEFMT = _logging_setup.LOG_DATEFMT
LOG_FORMAT = _logging_setup.LOG_FORMAT
ClockStampedFilter = _logging_setup.ClockStampedFilter
StructuredFormatter = _logging_setup.StructuredFormatter
StderrHandler = _logging_setup._StderrHandler

__all__ = [
    "LOG_DATEFMT",
    "LOG_FORMAT",
    "ClockStampedFilter",
    "StderrHandler",
    "StructuredFormatter",
]
