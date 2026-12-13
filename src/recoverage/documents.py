"""Live project views and portable documents with persisted parse caching.

Live projects bypass the portable persisted-parse cache.

The replacement for ``rebrew.coverage.toml.load_all_coverage_from``'s memo,
which keys the whole directory on one stat tuple: a rebuild that rewrote one
target re-parsed every document, and every restart re-parsed all of them.
``tomllib`` dominated a load when this cache was introduced (a one-off
632 ms of 706 ms for an 8 MB document on the development machine; no gate
reads that figure, and it decides nothing about a later machine or
interpreter), so two things change here and nothing else does:

- The memo is per document.  A changed stat re-reads that file alone; a stat
  that moved over the same bytes (``touch``, a ``cp -p`` restore) keeps the
  snapshot object it already had.  An unchanged directory still returns THE
  SAME mapping and snapshot objects, the identity ``server`` documents.
- The parsed TOML (the dict ``tomllib`` returns, not the snapshot) is written
  as JSON under ``$XDG_CACHE_HOME/recoverage/documents/``, keyed by the
  document's sha256, so a restart over unchanged documents pays ``json.loads``
  instead of ``tomllib.loads`` (the one-off 39 ms against 632 ms above is the
  same historical run, not a current budget).  The cached dict goes
  through rebrew's own ``snapshot_from_document`` exactly as a fresh parse does, so a cache
  file is held to the document's schema and is no more trusted than the TOML
  it stands in for.  JSON rather than pickle for the same reason: loading a
  pickle runs code, and the cache directory is not the coverage directory.

The cache is best effort: an unwritable or missing directory, a corrupt file,
an entry rebrew's schema refuses and a document JSON cannot represent (a TOML
datetime) all fall back to the parse, and the first write failure in a process
logs one WARNING.  It holds one file per document path, and every write keeps
the :data:`_CACHE_MAX_SLOTS` most recently used.

``rebrew.coverage.toml.snapshot_from_document`` is the public shared schema
validator, and ``tests/test_documents.py`` holds every snapshot this module builds
equal to the one ``rebrew.coverage.toml.load_coverage_from`` builds.
"""

from __future__ import annotations

import contextlib
import heapq
import logging
import math
import re
import threading
import weakref
from dataclasses import dataclass, replace
from pathlib import Path, PureWindowsPath
from types import MappingProxyType
lazy import gc
lazy import hashlib
lazy import io
lazy import json
lazy import os
lazy import tomllib
lazy import unicodedata
lazy from collections.abc import Generator, Mapping
lazy from typing import Any, Final

from rebrew.coverage.db import KNOWN_CELL_STATES
from rebrew.coverage.toml import (
    CoverageSnapshot,
    CoverageTomlError,
    Section,
    snapshot_from_document,
)
lazy from rebrew.coverage.project import (
    ProjectCoverageError,
    ProjectCoverageView,
    load_project_coverage,
)
lazy from rebrew.workspace import CONFIG_NAME

lazy from recoverage import clock, metrics
lazy from recoverage._paths import stat_identity

# The package logger, NOT getLogger(__name__): a filter is run only for the
# records logged on the logger it is installed on, never for a child's, so
# under "recoverage.documents" the request-id filter (server._RequestIdFilter)
# never ran and every line this module wrote reached the log with no `rid`,
# which LOG_FORMAT renders as the `-` placeholder.  Those lines are the
# unreadable-document skip, the discarded cached parse and an unwritable cache
# directory — the three that name WHICH document is broken, landing mid-request
# and read exactly when an operator is chasing the 503 they explain, and none
# of them joinable to the request that produced it.  One logger name across the
# package is what carries the correlation into every module; pinned by
# tests/test_metrics.py::TestRequestId.
__all__ = [
    "COVERAGE_GLOB",
    "cache_dir",
    "load_all",
    "refused",
    "relative_text",
    "section_key",
    "snapshot_set",
    "source_refusal",
    "target_key",
    "unreadable",
    "versions",
]

_log = logging.getLogger("recoverage")

#: Glob rebrew's writer names its documents with.
_PREFIX: Final = "coverage-"
_SUFFIX: Final = ".toml"

#: That same glob, for the callers that look at the coverage directory without
#: reading a document: ``server._coverage_file_stats`` (the freshness stamp and
#: the health block's file list) and ``cli``'s db warnings.  ONE definition of
#: how rebrew names a document, in the module that owns that knowledge, so a
#: reader and a stat walk cannot drift onto two spellings of one file.
COVERAGE_GLOB: Final = f"{_PREFIX}*{_SUFFIX}"

#: Version of the cache file's own layout.  Bumped when the layout changes, so
#: a file an older build wrote is a miss rather than a misread.
_CACHE_FORMAT: Final = 1

#: Directory under the XDG cache home this package owns.
_CACHE_SUBDIR: Final = ("recoverage", "documents")

#: Hex digits of the slot name: the full 256 bits of the document path's
#: sha256.  A truncated name is a guessable one — anyone who can write the
#: cache directory (and a collision another document's path can be ground
#: into) plants a slot whose recorded digest matches only by construction,
#: so the name carries the whole digest and a planted slot is a miss.
_SLOT_HEX_CHARS: Final = 64

_SLOT_SUFFIX: Final = ".json"
_TMP_SUFFIX: Final = ".tmp"

#: Cache files kept, most recently used first.  One per document path, so this
#: covers 64 documents across every project and worktree served from this
#: account; at 2-10 MB a slot it bounds the directory near half a gigabyte.
_CACHE_MAX_SLOTS: Final = 64

#: Age in seconds past which a temp file is a killed write's leftover rather
#: than a write in progress (a 10 MB write takes milliseconds).
_STALE_TMP_SECONDS: Final = 3600

#: Ceiling on one slot read in ``_read_cached``.  A slot is ``json.dumps`` of
#: the parsed TOML, so it cannot honestly exceed the document it stands in
#: for by more than the JSON spelling of the same values; twice the largest
#: member a document may hold on the write side (``backup._MAX_MEMBER_BYTES``,
#: the same 1 GiB its reader enforces) leaves headroom for the escaping the
#: JSON spelling adds while keeping a planted or runaway slot file from
#: being read whole into memory on a cache hit.  Past it the slot is a
#: miss, exactly as a corrupt file is: the document is parsed and the slot
#: rewritten, so the bound costs one parse, never correctness.
_MAX_CACHE_SLOT_BYTES: Final = 2 * (1 << 30)

#: ``(name, mtime_ns, size, ino, ctime_ns)``: the inode and ctime catch a
#: same-size rename-over inside one mtime tick, which mtime and size alone
#: cannot see.
_StatKey = tuple[str, int, int, int, int]


@dataclass(frozen=True)
class _Doc:
    stat: _StatKey
    digest: str
    snapshot: CoverageSnapshot


#: One directory's state: its path, the stat of every document, each document's
#: memo entry, the mapping handed to callers, and why each document that failed
#: to load did (file name to reason).  One slot, like rebrew's: a scan of
#: another directory drops the previous one's entries.  Swapped as a whole
#: tuple, which is atomic under the GIL; a miss is serialized by
#: :data:`_LOAD_LOCK`.  The handed-out mapping sits behind a
#: ``MappingProxyType`` over a copy the state keeps private: the state is a
#: process-wide memo every request thread reads, so a plain dict there is
#: shared mutable state a caller could mutate (a deletion poisoning every
#: later read, or a concurrent iterate-plus-mutate raising ``RuntimeError``
#: in a reader thread) with no lock ever naming it.  The live branch in
#: ``snapshot_set`` wraps rebrew's view mapping the same way rather than
#: trusting its type.
_State = tuple[
    Path,
    tuple[_StatKey, ...],
    dict[str, _Doc],
    MappingProxyType[str, CoverageSnapshot],
    dict[str, str],
    tuple[tuple[str, str, str], ...],
    tuple[tuple[str, str, int], ...],
]
_STATE: _State | None = None

#: Live snapshots already integrity-checked by ``snapshot_set``, keyed by
#: ``id()`` with the snapshot behind a weak reference beside it.  A bare
#: ``id()`` key is a wrong verdict waiting on the allocator: the sweep keeps
#: any entry whose id the CURRENT view still holds, and a freed snapshot's
#: address reused by its successor reads as "that id is live", so the
#: successor inherited the predecessor's verdict without a cell walk -- a
#: clean predecessor passed a snapshot whose cells overlap, or a refused
#: predecessor's reason was re-served for a sound one.  The weak reference
#: dies with its object and is checked by identity on every lookup, so a
#: recycled address can never claim another snapshot's verdict (a bare
#: ``weakref.ref`` key cannot serve: it hashes through its unhashable
#: referent).  The value is the refusal reason, or ``None`` for a clean
#: snapshot.  One slot's worth of entries in practice (the current view's
#: targets), never a walk of history.
#: ``_LIVE_CHECKED_MAX`` is the hard ceiling beside that liveness sweep,
#: set above any one view's target count it must hold whole: the sweep
#: alone bounds the common case (it drops every id the current view no
#: longer holds), and this constant only stops a sequence of views from
#: accumulating checked ids without an intervening prune.  A cap at or
#: below one view's target count evicted entries that view still holds,
#: so the next call re-paid the cell walk for the evicted tail on every
#: request.  Past the cap the
#: dropped and its snapshot simply revalidates on its next appearance.
_LIVE_CHECKED_MAX = 4096
_LIVE_CHECKED: dict[int, tuple[weakref.ReferenceType[CoverageSnapshot], str | None]] = {}
#: Serializes every read and write of :data:`_LIVE_CHECKED`.  The memo is
#: swept (stale ids deleted, oldest evicted past the cap) and then read back
#: per snapshot on every live call, and ``snapshot_set`` runs on request
#: threads: unguarded, two threads sweeping the same stale id (or one
#: evicting an entry the other is about to read back) raised ``KeyError`` /
#: "dictionary changed size during iteration" out of a route instead of
#: filing one target unreadable.  The lock is held across the sweep and the
#: per-snapshot verdicts, including the one validation walk a new snapshot
#: pays, so a herd after a rebuild validates each new snapshot once.
_LIVE_CHECKED_LOCK = threading.Lock()

#: ``relative_text`` spellings + compiled patterns per project root, keyed
#: on the root's own stat (``stat_identity``, ``st_mtime_ns``, ``st_ctime_ns``) so a
#: replaced directory (a fresh drill dir, a repointed symlink) re-resolves
#: rather than rewriting under a stale spelling.  ``snapshot_set`` runs this
#: per failure per request over one root: whether a resolve costs more than
#: a stat was never measured with an A/A run, and no gate reads a figure
#: for it -- the memo's justification is one stat beats a resolve per
#: failure.  What decides whether the memo still pays is the work count in
#: ``TestRelativePatternsMemoSkipsTheResolve`` (tests/test_server.py): a
#: counted resolve over a warmed root, with the cold arm as its control.
#: The memo is one slot, like ``_STATE``, so the common case (one active
#: root) always hits.
_RELATIVE_CACHE: (
    tuple[
        Path,
        tuple[int, int, int] | None,
        tuple[tuple[str, re.Pattern[str], re.Pattern[str]], ...],
    ]
    | None
) = None
_RELATIVE_CACHE_LOCK = threading.Lock()


def _relative_patterns(root: Path) -> tuple[tuple[str, re.Pattern[str], re.Pattern[str]], ...]:
    global _RELATIVE_CACHE
    try:
        st = root.stat()
        fingerprint = (stat_identity(st, str(root)), st.st_mtime_ns, st.st_ctime_ns)
    except OSError as exc:
        # No fingerprint can be taken for this root, so no cached entry may
        # answer for it: (0, 0, 0) is a real fingerprint, and a failed stat
        # that hits it serves spellings built for a different directory
        # state. Build fresh under the lock, file under None, and log the
        # failure rather than discarding it silently.
        _log.debug(
            "stat failed for %s (%s: %s); patterns treated as uncached",
            metrics.log_safe(str(root)),
            type(exc).__name__,
            metrics.log_safe(str(exc.strerror or exc)),
        )
        fingerprint = None
    hit = _RELATIVE_CACHE
    if fingerprint is not None and hit is not None and hit[0] == root and hit[1] == fingerprint:
        return hit[2]
    with _RELATIVE_CACHE_LOCK:
        hit = _RELATIVE_CACHE
        if fingerprint is not None and hit is not None and hit[0] == root and hit[1] == fingerprint:
            return hit[2]
        # Re-stat under the lock: the fingerprint above was taken before
        # waiting for it, so a waiter whose root was replaced while it
        # waited would otherwise build spellings for the NEW directory
        # (``resolve`` below reads the current one) and file them under
        # the OLD fingerprint.  That entry can never hit -- the next
        # call stats the new fingerprint and rebuilds -- so it is pure
        # thrash, and it leaves the memo holding a fingerprint that
        # names no directory the patterns were built for.  Filing under
        # a fresh stat taken here keeps the pair consistent; a
        # replacement during the build below still leaves the same
        # one-call window the outer stat always had, and the next call
        # stats it and rebuilds.
        try:
            st = root.stat()
            fingerprint: tuple[int, int, int] | None = (
                stat_identity(st, str(root)),
                st.st_mtime_ns,
                st.st_ctime_ns,
            )
        except OSError as exc:
            # (0, 0, 0) is a REAL fingerprint an empty/absent file stats to,
            # so an unreadable root (permission, racing unlink) would memoize
            # under the same key and serve spellings built for a directory
            # it could not check. None never equals a stored tuple, so the
            # next call stats again -- and the entry just filed under None
            # can never hit, rather than hitting spuriously.
            _log.debug(
                "stat failed for %s (%s: %s); patterns treated as uncached",
                metrics.log_safe(str(root)),
                type(exc).__name__,
                metrics.log_safe(str(exc.strerror or exc)),
            )
            fingerprint = None
        if fingerprint is not None and hit is not None and hit[0] == root and hit[1] == fingerprint:
            return hit[2]
        spellings = sorted({str(root), str(root.resolve())}, key=len, reverse=True)
        compiled = tuple(
            (
                spelling,
                re.compile(re.escape(spelling) + r"[\\/]([^:\"'\r\n]*)"),
                # The bare-root arm must not fire at a LONGER component,
                # and must fire at every boundary that ends one.  The
                # negative form -- fire unless the next character could
                # continue a component -- is the only spelling that holds
                # for every byte a hostile document can put after the
                # root: enumerating terminators missed a DEL and then a
                # caret in successive fuzz rounds, each leaving the
                # absolute root standing in a served payload.  A
                # continuation character is what a longer component's
                # next character can be: alphanumeric (Unicode, via the
                # word-character class without the underscore), ``_``,
                # ``-``, ``.`` -- the siteless-spelling guard's set --
                # or a separator, which the child arm owns.  Everything
                # else, C0/C1 controls and DEL included, caret and
                # quotes and brackets included, ends the component in
                # prose and the root is rewritten there.  A component
                # carrying a space or a combining mark still has its
                # root rewritten by the child arm when a separator
                # follows; only a bare root immediately followed by
                # such a character reads as prose-bounded, which is
                # the pre-existing whitespace terminator's answer.
                re.compile(re.escape(spelling) + r"(?![^\W_]|[_.\-/])"),
            )
            for spelling in spellings
        )
        _RELATIVE_CACHE = (root, fingerprint, compiled)
        return compiled


#: Serializes a reload, so a request herd after a rebuild parses each changed
#: document once and the collector pause below has one owner.  The hit path
#: never takes it.
_LOAD_LOCK = threading.Lock()
_WRITE_WARNED_LOCK = threading.Lock()

#: Whether this process has already warned about a cache write failure.
_WRITE_WARNED = False

#: Serializes the collector pause's refcount below.  ``gc.enable()/disable()``
#: is a process-wide BOOLEAN, not a counter: two overlapping pauses that
#: each read ``isenabled() is True`` before either disables both restore
#: ``enable()`` on exit, so the first one out re-enables the collector
#: while the second is still inside its pause — the perf the pause exists
#: for is silently lost, and a caller that arrived with the collector
#: already disabled by someone outside this module can have it switched
#: back on under it.  The refcount makes overlapping (and nested) pauses
#: compose: only the outermost entry disables, only the outermost exit
#: restores, and the entry state is read once, under the lock, by that
#: outermost entry.
_GC_PAUSE_LOCK = threading.Lock()
_GC_PAUSE_DEPTH = 0
_GC_PAUSE_WAS_ENABLED = False

#: The last (coverage directory, errno) ``_stat_key`` could not list, so
#: the warning below fires on the transition, not per request: the key is
#: read on the request path, and the same degraded-not-failed rule the
#: health probe follows applies.  A missing directory is not recorded
#: here -- it is the ordinary absent case and stays silent.
_STAT_KEY_LIST_FAILURE: list[tuple[str, int | None] | None] = [None]
#: Guards the compare-store pair on that slot: ``_stat_key`` runs on every
#: request thread, so without it two threads released together both read
#: "not yet warned", both store, and both warn -- the per-request flood the
#: transition-only rule exists to stop, from the herd it was written for.
#: The warning itself stays outside the lock, as every warn-once site here.
_STAT_KEY_LIST_FAILURE_LOCK = threading.Lock()


@contextlib.contextmanager
def _paused_gc() -> Generator[None]:
    """Disable the cyclic collector, restoring the prior state on exit.

    The pause restores whether the collector was enabled on entry, so a
    caller that arrived with it disabled keeps it disabled, and an
    exception during the rebuild cannot leave it off for the rest of the
    process.  Overlapping pauses are refcounted (see :data:`_GC_PAUSE_LOCK`):
    the collector stays disabled until the LAST one out, whichever thread
    that is.  The sole production caller holds :data:`_LOAD_LOCK`, so this
    is defence for the precondition the docstring states rather than
    relies on — and for the read-disable pair racing itself.
    """
    global _GC_PAUSE_DEPTH, _GC_PAUSE_WAS_ENABLED
    with _GC_PAUSE_LOCK:
        if _GC_PAUSE_DEPTH == 0:
            _GC_PAUSE_WAS_ENABLED = gc.isenabled()
            gc.disable()
        _GC_PAUSE_DEPTH += 1
    try:
        yield
    finally:
        with _GC_PAUSE_LOCK:
            _GC_PAUSE_DEPTH -= 1
            if _GC_PAUSE_DEPTH == 0 and _GC_PAUSE_WAS_ENABLED:
                gc.enable()


def _stat_key(db_dir: Path) -> tuple[_StatKey, ...]:
    """Every document's stat, name-sorted; a file that vanished is skipped.

    A stat failure other than a vanished file is carried in the key as a
    sentinel entry (``size == -1``, a value ``st_size`` never takes), never
    dropped: dropping it made the directory read as if that document were
    absent -- ``load_all`` returned no snapshot and ``unreadable`` no row --
    so a document that exists but cannot be stat'ed (a permission loss,
    exactly the unreadable-document case the 503 contract exists for) read
    as an empty target and passed gates that should have refused it.  The
    sentinel keeps the file in the change token, so its appearing,
    vanishing or becoming stat-able again still moves the key, and
    :func:`_rebuild` files it as an unreadable row beside its readable
    siblings, which keep serving.  The sentinel carries no errno text: the
    key is computed per request, and the reason is re-read once, at rebuild.
    """
    # Names come from ``scandir`` (no ``Path`` construction per entry, the
    # cost ``_prune`` already avoids on the cache directory), but the stat
    # itself stays ``Path.stat``: the cannot-stat sentinel above is pinned
    # by a fault-injection test that refuses ``coverage-GAME.toml`` at
    # ``Path.stat``, and ``entry.stat()`` would walk past that seam and
    # serve a file the contract says must read unreadable.  A directory
    # that cannot be listed yields no entries here exactly as an empty
    # glob did.
    entries: list[_StatKey] = []
    try:
        scan = os.scandir(db_dir)
    except FileNotFoundError:
        with _STAT_KEY_LIST_FAILURE_LOCK:
            _STAT_KEY_LIST_FAILURE[0] = None
        return ()
    except OSError as exc:
        # An existing-but-unlistable directory is not an absent one: returning
        # () here read as "no documents" -- every target absent, no unreadable
        # row, a vacuous gate -- with nothing logged.  Name it on the
        # transition only (the key is read per request, so a per-call warning
        # would fire on every route).  The sentinel idiom cannot apply:
        # there is no document name to file it under.
        key = (str(db_dir), exc.errno)
        with _STAT_KEY_LIST_FAILURE_LOCK:
            warn = _STAT_KEY_LIST_FAILURE[0] != key
            if warn:
                _STAT_KEY_LIST_FAILURE[0] = key
        if warn:
            _log.warning(
                "cannot list coverage directory %r: %r",
                str(db_dir),
                exc.strerror or str(exc),
                extra=metrics.log_fields(
                    event="coverage_dir_unlistable",
                    path=str(db_dir),
                    reason=exc.strerror or str(exc),
                ),
            )
        return ()
    with _STAT_KEY_LIST_FAILURE_LOCK:
        _STAT_KEY_LIST_FAILURE[0] = None
    with scan:
        for entry in scan:
            name = entry.name
            if not (name.startswith(_PREFIX) and name.endswith(_SUFFIX)):
                continue
            try:
                st = (db_dir / name).stat()
            except FileNotFoundError:
                continue
            except OSError:
                entries.append((name, -1, -1, -1, -1))
                continue
            entries.append(
                (
                    name,
                    st.st_mtime_ns,
                    st.st_size,
                    stat_identity(st, str(db_dir / name)),
                    st.st_ctime_ns,
                )
            )
    entries.sort()
    return tuple(entries)


def cache_dir() -> Path | None:
    """Where parsed documents persist, or None when there is no home to put it in.

    ``$XDG_CACHE_HOME`` when it is set and absolute (the XDG spec says a
    relative value is ignored), else ``%LOCALAPPDATA%`` on Windows or
    ``~/.cache`` elsewhere: a ``.cache`` folder under the profile is not
    where Windows keeps application caches, so there the conforming base is
    the ``LOCALAPPDATA`` directory ``Path.home()`` already resolves to.
    """
    raw = os.environ.get("XDG_CACHE_HOME", "")
    # A Windows-shaped absolute (drive or UNC) carried over from a Windows
    # checkout is not absolute for the POSIX Path: taking it would create a
    # relative "C:\..." directory under the cwd instead of falling back to
    # the platform cache. PureWindowsPath names the drive, so a POSIX host
    # ignores any value Windows would read as anchored to a drive/UNC root;
    # a plain "/tmp/x" has no drive and stays valid on POSIX.
    if raw and Path(raw).is_absolute() and not (os.name != "nt" and PureWindowsPath(raw).drive):
        base = Path(raw)
    else:
        try:
            home = Path.home()
        except RuntimeError:
            # Path.home() raises when neither HOME nor the passwd entry names one.
            return None
        local_appdata = os.environ.get("LOCALAPPDATA", "")
        # Absolute only, like the XDG arm above: a relative value (a unit
        # file or CI spelling that drifted) would otherwise put the cache
        # under whatever cwd the process happens to start in, and each
        # directory it starts in gets its own.
        base = (
            Path(local_appdata)
            if os.name == "nt" and local_appdata and Path(local_appdata).is_absolute()
            else home / ".cache"
        )
    return base.joinpath(*_CACHE_SUBDIR)


def _slot(root: Path, path: Path) -> Path:
    """The cache file for *path*: one per document, overwritten on each rebuild."""
    name = hashlib.sha256(os.fsencode(path.absolute())).hexdigest()[:_SLOT_HEX_CHARS]
    return root / f"{name}{_SLOT_SUFFIX}"


def _read_cached(path: Path, digest: str) -> dict[str, Any] | None:
    root = cache_dir()
    if root is None:
        return None
    slot = _slot(root, path)
    try:
        with slot.open("rb") as fh:
            # Bounded like the backup reader: ``json.load`` alone reads a
            # slot to EOF whatever its size, so a planted or runaway slot
            # file (a sparse multi-gigabyte file in the cache directory) is
            # held whole in memory before the digest field is ever looked
            # at.  One byte past the ceiling refuses it as a miss at the
            # ceiling rather than after allocating it; the parse that
            # follows rewrites the slot.
            raw = fh.read(_MAX_CACHE_SLOT_BYTES + 1)
        if len(raw) > _MAX_CACHE_SLOT_BYTES:
            _log.warning(
                "coverage cache: discarding oversized slot %s for %s "
                "(%d bytes past the %d-byte ceiling); the document is parsed instead",
                slot,
                path.name,
                len(raw),
                _MAX_CACHE_SLOT_BYTES,
                extra=metrics.log_fields(
                    event="document_cache_oversized",
                    path=str(slot),
                    document=path.name,
                    error=f"slot exceeds {_MAX_CACHE_SLOT_BYTES} bytes",
                ),
            )
            return None
        entry = json.loads(raw.decode("utf-8"))
    except FileNotFoundError:
        # The common cold miss: no slot was ever written for this document.
        return None
    except (OSError, ValueError, RecursionError) as exc:
        # Unreadable or not JSON: a miss, and the parse that follows
        # rewrites the slot.  Logged, because a slot that cannot be read
        # (permissions, a corrupt write) otherwise re-parses silently on
        # every start and reads as a document problem rather than a cache
        # one.  The absolute slot path is the cache's own, not the
        # document's: the served unreadable rows name the document by
        # basename only, and this line is operator-facing for the same
        # reason the write-failure warning names its root.
        _log.warning(
            "coverage cache: discarding unreadable slot %s for %s (%s: %s); "
            "the document is parsed instead",
            slot,
            path.name,
            type(exc).__name__,
            exc,
            extra=metrics.log_fields(
                event="document_cache_unreadable",
                path=str(slot),
                document=path.name,
                error=f"{type(exc).__name__}: {exc}",
            ),
        )
        return None
    if (
        not isinstance(entry, dict)
        or entry.get("format") != _CACHE_FORMAT
        or entry.get("sha256") != digest
        or not isinstance(entry.get("doc"), dict)
    ):
        return None
    # The mtime is the recency _prune keeps slots by; a read-only cache still
    # serves, it just cannot record the read.  The touch stamps the seam's
    # ``clock.wall_time()`` explicitly rather than ``os.utime(slot)``'s
    # implicit real-clock ``now``: _prune already judges recency against
    # that seam, so an unstamped touch wrote a real-clock instant a patched
    # clock could neither predict nor replay (and a backward wall step made
    # a just-read slot look future-dated, hence oldest, to the sweep).  A
    # non-finite or unconvertible seam reading skips the touch -- the read
    # still serves -- on the same terms _prune skips its sweep.  The failure
    # is logged once per process (``_warn_utime_failed_once``'s discipline):
    # a read-only cache root would otherwise record no read on every start
    # and age every slot out from under the reader, with nothing saying why
    # the cache never stays warm.
    try:
        _touch_ns = _wall_ns(clock.wall_time())
    except OverflowError, TypeError, ValueError:
        _touch_ns = None
    if _touch_ns is not None:
        try:
            os.utime(slot, ns=(_touch_ns, _touch_ns))
        except OSError as exc:
            _warn_utime_failed_once(slot, exc)
    doc: dict[str, Any] = entry["doc"]
    return doc


def _unlink_quiet(path: Path, what: str) -> None:
    """Delete *path*, swallowing only the failures that are not worth a line.

    ``missing_ok=True`` covers the common race (a concurrent prune took it
    first), but not ``PermissionError`` on a slot another process holds open,
    or a read-only or full filesystem.  Those must not escape: this is called
    from the cleanup arms of the write and the prune, where an escaping OSError
    either replaces the exception that brought us there or turns a successful
    write into a failed one.  The cache is an optimisation, so a file that will
    not delete is an operator note, never a failure of the parse.
    """
    try:
        path.unlink(missing_ok=True)
    except OSError as exc:
        _log.debug(
            "coverage cache: cannot remove %s %r: %r",
            what,
            metrics.log_safe(str(path)),
            metrics.log_safe(str(exc.strerror or exc)),
        )


def _unlink_if_unchanged(path: Path, what: str, *, ino: int, mtime_ns: int, size: int) -> bool:
    """Unlink *path* only if it is still the file the prune scan statted.

    ``_prune`` judges a slot by the stat it took during its scan, but the
    cache directory is shared across processes (``serve``, ``recoverage``
    CLI and the ops worker under one account), and a sibling process can
    rewrite that slot -- ``Path.replace`` of a fresh temp over the same
    deterministic slot name -- between the scan's stat and the unlink the
    verdict calls for.  Unconditional unlink then deletes the fresh slot
    the sibling just wrote: the next start re-parses, and a prune that
    races a refresh on every write keeps the directory permanently colder
    than the cap intends.  Re-statting and comparing the identity the
    scan judged (inode, mtime, size) closes that window to the stat-to-
    unlink gap, the same check-then-act the scan already accepts for a
    concurrent prune's own unlink (``missing_ok``).  Returns whether the
    unlink ran; a changed file is left for the next sweep, which re-judges
    it on its new stat.  The temp and foreign arms pass the stat they
    judged the same way, so a temp a sibling has only just finished
    writing under its final name is never the file a stale verdict took.
    """
    try:
        current = path.stat()
    except OSError:
        return False
    # On Windows Path.stat().st_ino is 0 while the scan judged
    # DirEntry.inode(), so a verbatim tuple compare never matches and
    # no Windows prune ever deletes.  Compare the scan's inode only where
    # Path.stat reports one; elsewhere mtime+size still distinguish a
    # sibling refresh, which is the race this guard exists for.
    current_ino = current.st_ino if os.name != "nt" else ino
    if (current_ino, current.st_mtime_ns, current.st_size) != (ino, mtime_ns, size):
        return False
    _unlink_quiet(path, what)
    return True


def _fsync_dir(path: Path) -> None:
    """fsync a directory so a rename inside it survives a power loss.

    A failure is logged, not swallowed, but only once per path per
    process (the ``_WRITE_WARNED`` pattern): the cache slot the rename
    just published is the parse a later start reads, and an unsynced
    directory entry is the "the slot was written, there is nothing
    there" case a crash leaves behind.  The cache stays best effort --
    the failure cannot fail the load that triggered the write, and the
    cache re-derives on loss -- but it must be visible, the same rule
    ``backup._fsync_dir`` holds, throttled because the document cache
    fsyncs per parsed doc, not per backup: an unwritable cache
    directory put a slot rename beyond the fsync's reach while every
    later write reported success, so a crash silently lost slots the
    operator believed durable.
    """
    if os.name == "nt":
        return
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError as exc:
        _warn_fsync_failed_once(path, exc, opening=True)
        return
    try:
        os.fsync(fd)
    except OSError as exc:
        _warn_fsync_failed_once(path, exc)
    finally:
        try:
            os.close(fd)
        except OSError as exc:
            _log.warning(
                "Cannot close directory descriptor for %s after fsync: %s: %s",
                str(path),
                type(exc).__name__,
                str(exc),
                extra=metrics.log_fields(
                    event="document_cache_fsync_failed",
                    path=str(path),
                    error=f"{type(exc).__name__}: {exc}",
                ),
            )


#: Paths whose fsync failure has already warned this process (see
#: :func:`_fsync_dir`).  Keyed on the directory spelling and the failure
#: mode (open vs fsync) so a second cache root still warns once per mode.
_FSYNC_WARNED: dict[tuple[object, object], None] = {}
_FSYNC_WARNED_MAX = 64
_FSYNC_WARNED_LOCK = threading.Lock()


def _warn_once(key: tuple[object, object]) -> bool:
    """Whether to warn for *key*: first sighting per process, bounded."""
    with _FSYNC_WARNED_LOCK:
        if key in _FSYNC_WARNED:
            return False
        metrics.evict_oldest(_FSYNC_WARNED, _FSYNC_WARNED_MAX)
        _FSYNC_WARNED[key] = None
    return True


def _warn_fsync_failed_once(path: Path, exc: OSError, *, opening: bool = False) -> None:
    if not _warn_once((str(path), opening)):
        return
    _log.warning(
        "coverage cache: cannot %s directory %s%s (%s: %s); a slot rename "
        "may not survive a crash and the document will be re-parsed",
        "open" if opening else "fsync",
        metrics.log_safe(str(path)),
        " to fsync" if opening else "",
        type(exc).__name__,
        metrics.log_safe(str(exc.strerror or exc)),
        extra=metrics.log_fields(
            event="document_cache_fsync_failed",
            path=str(path),
            error=f"{type(exc).__name__}: {exc.strerror or exc}",
        ),
    )


def _warn_utime_failed_once(slot: Path, exc: OSError) -> None:
    """Warn once per process that a cache read could not be recorded.

    ``_read_cached`` touches the slot mtime so ``_prune`` keeps the slots
    in use; on a read-only cache root that touch fails on every start,
    the slots age out under the reader, and the cache never stays warm,
    with nothing saying why.  One line per process is enough to name
    the cause; the read itself still serves.
    """
    if not _warn_once(("utime", str(slot))):
        return
    _log.warning(
        "coverage cache: cannot record the read of slot %s (%s: %s); a "
        "read-only cache root will age slots out and re-parse documents",
        metrics.log_safe(str(slot)),
        type(exc).__name__,
        metrics.log_safe(str(exc.strerror or exc)),
        extra=metrics.log_fields(
            event="document_cache_utime_failed",
            path=str(slot),
            error=f"{type(exc).__name__}: {exc.strerror or exc}",
        ),
    )


def _wall_ns(now: float) -> int:
    """``now`` (a wall-clock reading in seconds) as exact integer nanoseconds.

    The ``divmod`` split _prune uses: ``int(now * 1e9)`` rounds the last
    ~256 ns at present-day magnitudes, and a touch judged against the
    sweep must land on the same integer the sweep computes.  Raises
    ``ValueError``/``TypeError``/``OverflowError`` on a non-finite or
    unconvertible reading, which callers treat as "no stamp".
    """
    if not math.isfinite(now):
        raise ValueError("non-finite wall clock")
    seconds, remainder = divmod(now, 1.0)
    return int(seconds) * 1_000_000_000 + int(remainder * 1_000_000_000)


def _prune(root: Path) -> None:
    """Keep the :data:`_CACHE_MAX_SLOTS` most recently used slots, drop stale temps.

    A slot is per document PATH, so every coverage directory ever served (a
    worktree, a moved checkout) leaves one behind, and a write killed between
    its temp file and the rename leaves the temp.

    A failure to DELETE reports itself and returns: the caller's write has
    already been renamed into place by the time this runs, so letting an
    unlink's OSError escape would make the caller's write-failure warning
    report "documents will be parsed on every start" for a slot that was
    written and read fine.  Only the directory walk itself propagates, because
    that one says the whole cache directory is unusable and the write
    genuinely is not landing.
    """
    # Integer nanoseconds, not the float ``st_mtime``: the rest of the package
    # keys on ``st_mtime_ns`` (see ``server.mtime_ns_to_utc``), and a float
    # second cannot hold that nanosecond, so the stale boundary would depend
    # on the magnitude of the stamp rather than on the age alone.  The
    # seconds and the sub-second remainder are split with divmod so the
    # conversion stays exact (``int(now * 1e9)`` rounds the last ~256 ns
    # at present-day magnitudes from the float's 53-bit mantissa).
    now = clock.wall_time()
    try:
        finite = math.isfinite(now)
    except OverflowError, TypeError, ValueError:
        # ``math.isfinite`` itself raises on a clock no float can hold
        # (``10**400``: OverflowError) and on a non-number (TypeError);
        # guarding only the ``divmod`` below let those escape a sweep
        # whose contract is best-effort deletion.
        finite = False
    if not finite:
        # ``divmod``/``int`` on nan/inf raises ValueError, which would
        # escape a maintenance sweep whose whole contract is best-effort
        # deletion: a frozen or bad wall clock must skip the prune, not
        # abort it (and the write that triggered it).
        _log.debug(
            "coverage cache: cannot prune %r from a non-finite wall clock",
            metrics.log_safe(str(root)),
        )
        return
    try:
        seconds, remainder = divmod(now, 1.0)
        now_ns = int(seconds) * 1_000_000_000 + int(remainder * 1_000_000_000)
    except OverflowError, TypeError, ValueError:
        # ``math.isfinite`` accepts a ``Decimal`` clock, but ``divmod``
        # against a float raises TypeError on one: the finite check above
        # is necessary, not sufficient, for the conversion below.
        _log.debug(
            "coverage cache: cannot prune %r from a wall clock it cannot convert",
            metrics.log_safe(str(root)),
        )
        return
    # ``scandir`` rather than ``iterdir`` + ``Path.stat``: the latter builds
    # a ``Path`` and re-joins the name per entry, and this sweep runs on
    # every cache write.  The suffix tests are ``endswith`` because a slot
    # name is ``<hex>.json`` and a temp ``<name>.tmp`` by construction.
    # ``entry.stat()`` follows links as ``Path.stat()`` did, so a symlinked
    # slot is judged by its target's recency exactly as before (and the
    # unlink that follows a verdict removes the link, never its target).
    # A min-heap holds the newest ``_CACHE_MAX_SLOTS`` slots seen so far:
    # the scan never materialises every slot path/mtime in the directory,
    # so a directory holding one slot per coverage directory ever served
    # costs O(cap) memory and O(n log cap) time instead of an O(n log n)
    # sort of the whole set on every write.  A slot weaker than the
    # weakest kept is evicted on sight (it cannot re-enter the top set),
    # replacing the tail deletions the full sort made after the scan.
    # Temp reaping and foreign-slot dropping ride the same scan.
    stale_cutoff_ns = _STALE_TMP_SECONDS * 1_000_000_000
    slot_len = _SLOT_HEX_CHARS + len(_SLOT_SUFFIX)
    # (heap mtime: 0 for a future stamp, else raw, name, path, ino, size,
    # raw mtime): the raw stamp rides last, for the unlink identity check.
    kept: list[tuple[int, str, str, int, int, int]] = []
    try:
        scan = os.scandir(root)
    except OSError as exc:
        _log.warning(
            "coverage cache: cannot list %r to prune it: %r",
            metrics.log_safe(str(root)),
            metrics.log_safe(str(exc.strerror or exc)),
            extra=metrics.log_fields(event="coverage_cache_prune_failed", error=type(exc).__name__),
        )
        return
    with scan:
        for entry in scan:
            name = entry.name
            is_tmp = name.endswith(_TMP_SUFFIX)
            if not is_tmp and not name.endswith(_SLOT_SUFFIX):
                continue
            try:
                st = entry.stat()
                # ``DirEntry.stat()`` reports ``st_ino`` 0 on Windows, where
                # ``inode()`` asks the filesystem: the identity must match
                # the ``Path.stat()`` re-check in _unlink_if_unchanged, or
                # no Windows prune ever deletes.
                ino = entry.inode() if os.name == "nt" else st.st_ino
            except FileNotFoundError:
                # Removed by another process's prune between the listing and here.
                continue
            except OSError as exc:
                _log.warning(
                    "coverage cache: cannot stat %r while pruning: %r",
                    metrics.log_safe(entry.path),
                    metrics.log_safe(str(exc.strerror or exc)),
                    extra=metrics.log_fields(
                        event="coverage_cache_prune_failed", error=type(exc).__name__
                    ),
                )
                continue
            if is_tmp:
                # A future mtime is an untrusted stamp, not an age: no
                # writer this sweep can name wrote it in the future, so a
                # restored tree, a skewed filesystem clock or a ``touch``
                # carries it.  The negative age already reads as not stale
                # here, which is the safe direction for a live write (a
                # forward clock step must not reap one mid-write), but
                # name it once per sweep instead of letting it sit
                # unjudgeable in silence on every sweep -- the same
                # future-stamp refusal ``api``'s health probe and
                # ``backup``'s freshness monitor make, at sweep volume.
                if st.st_mtime_ns > now_ns:
                    _log.debug(
                        "coverage cache: temp %r is stamped in the future, not reaped",
                        str(entry.path),
                    )
                elif now_ns - st.st_mtime_ns > stale_cutoff_ns:
                    _unlink_if_unchanged(
                        Path(entry.path),
                        "stale temp",
                        ino=ino,
                        mtime_ns=st.st_mtime_ns,
                        size=st.st_size,
                    )
            elif len(name) != slot_len:
                # Not a slot this build names (a legacy truncated name, or a
                # planted file): no reader here will ever open it, and
                # keeping it counts against the cap below while leaving the
                # directory holding bytes nothing served.  Drop it in the
                # same sweep so the directory converges on this shape.
                _unlink_if_unchanged(
                    Path(entry.path),
                    "foreign slot",
                    ino=ino,
                    mtime_ns=st.st_mtime_ns,
                    size=st.st_size,
                )
            else:
                # Name as the tie-breaker: two slots written in one mtime tick
                # order by the directory listing otherwise, and which slot a prune
                # keeps is part of what a replay observes.  The heap order is
                # (mtime_ns, name), strongest last, so its root is the weakest
                # kept slot; a candidate must beat it to displace it.  The
                # identity rides beside the heap key because the unlink below
                # re-stats against it (see :func:`_unlink_if_unchanged`): a
                # slot refreshed by a sibling process after this scan statted
                # it old must survive this sweep's stale verdict.
                #
                # A future mtime keys the heap at the epoch: an unclamped
                # future stamp is immortal here -- it outranks every real
                # slot on every sweep, so the oldest real slot is evicted
                # in its place and the directory converges on keeping the
                # one stamp nobody can judge (a restored tree, a skewed
                # filesystem clock or a ``touch`` all carry one).
                # Clamping to the sweep reading instead would still rank
                # it newest -- read as written just now -- so the stamp
                # is judged unjudgeable-used-oldest: the same refusal
                # ``api``'s health probe makes (a future stamp is
                # untrusted, never fresh evidence), applied to the heap
                # order.  It is displaced by any real slot, and the raw
                # stamp still rides last in the tuple for the unlink
                # identity check below.
                candidate = (
                    0 if st.st_mtime_ns > now_ns else st.st_mtime_ns,
                    name,
                    entry.path,
                    ino,
                    st.st_size,
                    st.st_mtime_ns,
                )
                if len(kept) < _CACHE_MAX_SLOTS:
                    heapq.heappush(kept, candidate)
                elif candidate[:2] > kept[0][:2]:
                    evicted = heapq.heapreplace(kept, candidate)
                    _unlink_if_unchanged(
                        Path(evicted[2]),
                        "stale slot",
                        ino=evicted[3],
                        mtime_ns=evicted[5],
                        size=evicted[4],
                    )
                else:
                    _unlink_if_unchanged(
                        Path(entry.path),
                        "stale slot",
                        ino=ino,
                        mtime_ns=st.st_mtime_ns,
                        size=st.st_size,
                    )


# One definition: clock.replace_with_retry carries the retry arithmetic
# (see recoverage.clock); this name keeps the call sites below in the
# module-local spelling they already use.
_replace_with_retry = clock.replace_with_retry  # noqa: TID255 -- alias resolves at load, by design


def _write_cached(path: Path, digest: str, doc: dict[str, Any]) -> None:
    global _WRITE_WARNED
    root = cache_dir()
    if root is None:
        return
    try:
        body = json.dumps(
            {"format": _CACHE_FORMAT, "sha256": digest, "doc": doc},
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
    except TypeError, ValueError:
        # A TOML date or time has no JSON spelling; rebrew writes none, and a
        # document that has one is parsed on every start instead. The same
        # for a non-finite float (TOML spells `inf`/`nan`): the default
        # encoder writes the tokens `Infinity`/`NaN`, which no JSON parser
        # outside Python accepts, so the slot would hold a spelling its own
        # reader's strict counterparts refuse. `allow_nan=False` raises
        # ValueError for those, and the document parses uncached instead of
        # the write failing the load that triggered it.
        _log.debug("coverage cache: %r holds a value JSON cannot carry, not cached", str(path))
        return
    tmp_path: Path | None = None
    slot = _slot(root, path)
    # The temp's name is the slot's own stem plus ``.tmp`` -- deterministic,
    # so a stranded temp a killed write leaves (and ``_prune`` later reaps
    # by the same suffix) names the slot it belonged to in both a run and
    # its replay.  ``NamedTemporaryFile`` drew the stem from OS entropy, so
    # two replays of one seed left different junk behind with no fault to
    # diff.  The only caller is ``_parse_toml``, reached from ``_load``
    # under ``_LOAD_LOCK`` inside ``_rebuild`` (a second process sharing
    # this cache root races only past the exclusive create below): the
    # attempt suffix disambiguates a leftover at the first name, and
    # ``O_EXCL`` keeps that leftover -- or the racer -- from being
    # truncated under its writer.  The slot's hex stem is already
    # unguessable-per-document, so a planted temp at a later attempt name
    # only ever costs the write its miss, never a slot's bytes.
    try:
        root.mkdir(parents=True, exist_ok=True, mode=0o700)
        fh: io.BufferedWriter | None = None
        for attempt in range(1000):
            suffix = _TMP_SUFFIX if attempt == 0 else f".{attempt}{_TMP_SUFFIX}"
            candidate = root / f"{slot.name[: -len(_SLOT_SUFFIX)]}{suffix}"
            try:
                fd = os.open(candidate, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            except FileExistsError:
                continue
            tmp_path = candidate
            try:
                fh = os.fdopen(fd, "wb")
            except BaseException:
                # ``os.fdopen`` failing leaves the raw descriptor open: the
                # outer arm catches only ``OSError`` (and the ``finally``
                # unlinks the temp name), so an unclosed fd here strands one
                # descriptor per failed cache write in the long-lived
                # server — the same guard ``backup._atomic_write`` holds.
                with contextlib.suppress(OSError):
                    os.close(fd)
                raise
            break
        if fh is None or tmp_path is None:
            raise FileExistsError(str(root))
        with fh:
            fh.write(body)
            fh.flush()
            os.fsync(fh.fileno())
        _replace_with_retry(tmp_path, slot)
        _fsync_dir(root)
        tmp_path = None
        # The sweep stats every slot per write, and a cold load writes
        # every changed document back-to-back -- a 64-document directory
        # paid 64 full scans inside one rebuild.  A write can only evict
        # (or leave junk to reap) in two states: the slot count is past
        # the cap, or a temp/foreign name is present -- a rewrite of an
        # existing slot at exactly the cap can do neither, and without
        # the junk arm that steady state would never sweep again.  Both
        # read off one stat-free listing; the sweep itself is unchanged.
        try:
            slot_count = 0
            junk = False
            # ``scandir`` names only, like ``_prune``: ``iterdir`` builds a
            # ``Path`` per entry for a listing this arm never stats.
            with os.scandir(root) as scan:
                for entry in scan:
                    name = entry.name
                    if name.endswith(_SLOT_SUFFIX):
                        slot_count += 1
                        if len(name) != _SLOT_HEX_CHARS + len(_SLOT_SUFFIX):
                            junk = True
                    elif name.endswith(_TMP_SUFFIX):
                        junk = True
        except OSError as exc:
            # An unlistable cache root is not merely "maybe junk": the
            # sweep below would run blind, and a root that cannot be
            # listed (permissions, a vanished directory) otherwise left
            # no line saying the cache stopped maintaining itself.
            _log.debug(
                "coverage cache: cannot list %r to sweep it (%s: %s)",
                str(root),
                type(exc).__name__,
                exc,
            )
            junk = True
        if junk or slot_count > _CACHE_MAX_SLOTS:
            _prune(root)
    except OSError as exc:
        with _WRITE_WARNED_LOCK:
            already_warned = _WRITE_WARNED
            _WRITE_WARNED = True
        if not already_warned:
            _log.warning(
                "coverage cache: cannot write under %r (%s); documents will be "
                "parsed on every start",
                str(root),
                metrics.log_safe(str(exc.strerror or exc)),
                extra=metrics.log_fields(
                    event="document_cache_write_failed",
                    path=str(root),
                    error=f"{type(exc).__name__}: {exc.strerror or exc}",
                ),
            )
    finally:
        if tmp_path is not None:
            # Through _unlink_quiet, not a bare unlink(missing_ok=True): an
            # OSError raised in a finally REPLACES whatever exception is
            # unwinding through this arm, so a temp file that cannot be
            # deleted (a permission the directory does not grant, a read-only
            # mount) would surface as the cache's failure and hide the write
            # error the operator needs.
            _unlink_quiet(tmp_path, "temp")


def _parse_toml(path: Path, data: bytes, digest: str) -> dict[str, Any]:
    """*data* parsed as TOML, the parse written to the cache."""
    try:
        # A text wrapper rather than bytes.decode: the universal-newline read
        # rebrew's own reader (Path.read_text) does, so both see one string.
        # ``utf-8-sig`` rather than ``utf-8``: it strips a leading BOM and is
        # plain UTF-8 without one, so a document a Windows editor saved with
        # a BOM (``\xef\xbb\xbfversion = 1``) parses instead of refusing as
        # malformed TOML at column 1 — the same edge ``config`` already
        # treats as an encoding artefact on a path spelling, not as content.
        # Detach promptly: the wrapper's destructor owns the BytesIO, and
        # leaving it to GC keeps one reference cycle (and the document bytes)
        # alive until the cyclic collector runs, per cold parse.
        wrapper = io.TextIOWrapper(io.BytesIO(data), encoding="utf-8-sig")
        try:
            text = wrapper.read()
        finally:
            wrapper.detach()
    except UnicodeError as exc:
        raise CoverageTomlError(f"{path}: cannot read ({exc})") from exc
    try:
        doc = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise CoverageTomlError(f"{path}: malformed TOML ({exc})") from exc
    except RecursionError as exc:
        # Deeply-nested TOML (``a = [[[[...]]]]``) makes ``tomllib`` recurse
        # to Python's limit and raise ``RecursionError``, not ``TOMLDecodeError``.
        # Without this arm it escapes ``_rebuild``'s ``CoverageTomlError``
        # handler and 500s every snapshot-keyed route instead of 503 for one
        # bad file.  Same guard backup.py holds on its own ``tomllib.loads``.
        raise CoverageTomlError(f"{path}: malformed TOML ({exc})") from exc
    # Counted once the parse the cache missed on has actually happened: a
    # malformed document never reaches here, so a directory holding one bad
    # file cannot inflate misses on every reload and read as a cache that
    # stopped being consulted (the hit arm counts only a snapshot built).
    metrics.CACHES.miss(metrics.DOCUMENT_CACHE)
    _write_cached(path, digest, doc)
    return doc


_CELL_STATE_KNOWN = frozenset(KNOWN_CELL_STATES)

#: Every accepted spelling of a cell state mapped to the one the
#: vocabulary writes: stripped and case-folded, the same fold
#: :func:`_validate_cells` has always accepted a state by.  The
#: vocabulary is all lowercase ASCII, so this map is a bijection onto
#: itself and no two states fold together; a spelling absent here is
#: the unknown state the validator refuses.
_CELL_STATE_CANONICAL: Final = MappingProxyType(
    {state.strip().casefold(): state for state in KNOWN_CELL_STATES}
)


def _validate_cells(path: Path, cells: Any, name: str, size: int) -> bool:
    """Raise on a bad cell in *cells*; return True when the stored order broke.

    The one spelling of the per-cell rules: both passes in
    :func:`_check_cells` run this loop (the stored order first, then the
    sorted copy when an inversion stopped it), so the checks cannot drift
    between passes the way three hand copies did.  The loop is inlined
    rather than calling a per-cell helper only to remove the per-cell call
    frame over a 40k-cell section.  The rationale for each rule lives
    beside the caller in ``_check_cells``.  Sortedness is judged alongside
    validation: an inversion stops here, before that cell's overlap check,
    and the caller re-validates the sorted copy.  On a sorted copy the
    inversion test can never fire, so the sorted pass reuses the same loop
    unchanged.
    """
    known = _CELL_STATE_KNOWN
    # ``size`` is fixed for the section, so ``size > 0`` is hoisted out of the
    # per-cell loop (the ``previous_end`` sentinel likewise: every accepted
    # cell has ``end > start >= 0``, so -1 names no previous end). Both are
    # the same tests the loop made per cell, spelled once. The cell fields are
    # read into locals once per cell: frozen dataclass attribute access was
    # spelled up to four times per field (checks, sortedness, overlap) and
    # again inside every error f-string, which the locals spell verbatim --
    # no arithmetic is regrouped, so no error text or verdict moves. The
    # previous (start, end) pair carries the same -1 sentinel: the
    # sortedness test reads it only after this cell passed the reversed
    # check above (``start >= 0``), so a -1 previous start can never satisfy
    # ``start < previous_start`` nor ``start == previous_start``, and the
    # ``is not None`` guards spelled -1 the same way.
    bounded = size > 0
    previous_end = -1
    previous_start = -1
    previous_pair_end = -1
    for cell in cells:
        state = cell.state
        start = cell.start
        end = cell.end
        if state not in known and state.strip().casefold() not in known:
            raise CoverageTomlError(
                f"{path}: cell {start}..{end} in section {name!r} has unknown state {state!r}"
            )
        if start < 0 or end < start:
            raise CoverageTomlError(f"{path}: cell {start}..{end} in section {name!r} is reversed")
        if cell.span < 1:
            raise CoverageTomlError(
                f"{path}: cell {start}..{end} in section {name!r} has span {cell.span} < 1"
            )
        if bounded and end > size:
            raise CoverageTomlError(
                f"{path}: cell {start}..{end} runs past the end of section {name!r} ({size} bytes)"
            )
        if start < previous_start or (start == previous_start and end < previous_pair_end):
            return True
        previous_start = start
        previous_pair_end = end
        if start == end:
            continue
        if previous_end >= 0 and start < previous_end:
            raise CoverageTomlError(
                f"{path}: cell {start}..{end} in section {name!r} overlaps "
                f"a cell ending at {previous_end}"
            )
        # end >= previous_end here: reaching this line means the cell did
        # not overlap the running maximum, so it starts at or after it.
        previous_end = end
    return False


def _check_cells(path: Path, snapshot: CoverageSnapshot) -> CoverageSnapshot:
    """*snapshot* with every cell inside its section, else ``CoverageTomlError``.

    A cell's ``start``/``end`` are offsets into its section (rebrew's grid builds
    them from section offsets; ``ops.py`` adds ``section.va`` to them; ``end`` is
    exclusive, ``Cell.size`` is ``end - start``).  Rebrew reads the rows without a
    bound check, so a cell past its section's end (a corrupt or hand-edited file,
    or one that wrote addresses) is refused here as unreadable rather than folded
    into every snapshot-keyed route.  A section whose size the catalog did not
    record reads as 0 (``""`` in the file, ``_int``'s default) and bounds
    nothing -- a ``.bss`` carries no file extent, the reader cannot tell that
    0 from a recorded empty section, and its cells stay unbounded either way.

    Overlapping cells are refused for the same reason: the bucket fold sums
    ``cell.size`` per state and ``covered_bytes`` is total minus the uncovered
    bucket, so two cells covering one byte count it twice and a document can
    report more covered bytes than the section holds.  The check is on the
    sorted intervals, not the stored order: order itself is not a correctness
    condition (the SPA resolves a VA with a linear ``findIndex``), overlap is.
    Zero-length cells (``start == end``) overlap nothing.
    """
    for name, section in snapshot.sections.items():
        size = section.size
        if size < 0:
            raise CoverageTomlError(
                f"{path}: section {name!r} declares a negative size ({size} bytes)"
            )
        # The same writer clamp covers the other non-negative geometry: 0 is
        # "absent" for unitBytes/columns (the readers' defaults), and a
        # negative spelling is corrupt-only.  Section VA and file offset are
        # NOT here: a negative VA is a deliberate document value (ops adds it
        # to cell offsets; `server.hex_addr` renders it), and a negative file
        # offset already answers as a refused byte slice at the route.
        if section.unit_bytes < 0:
            raise CoverageTomlError(
                f"{path}: section {name!r} declares a negative unitBytes "
                f"({section.unit_bytes} bytes)"
            )
        if section.columns < 0:
            raise CoverageTomlError(
                f"{path}: section {name!r} declares a negative columns ({section.columns})"
            )
        cells = section.cells
        # One validation pass, not two walks of the largest section: the
        # sortedness scan used to precede the validation scan over the
        # same 40k cells. Validating as stored while tracking the
        # previous (start, end) pair decides sortedness on the fly; on
        # the first inversion the validated prefix is discarded and the
        # section is re-validated from the sorted copy. The prefix before
        # an inversion is sorted by construction, so its overlap verdict
        # matches the sorted pass; per-cell checks are order-independent.
        # Rebrew's writer coerces an unknown state to ``unknown``
        # (``normalize_cell_row``) and never writes one outside the
        # vocabulary, so a state that names nothing even folded is a
        # corrupt or hand-edited document.  Serving it would count its
        # bytes as covered (``Section.covered_bytes`` is
        # total-minus-``none``) while no legend or bucket names it:
        # ``_bucket_counts`` folds it into ``other`` for CELL counts,
        # but ``Section.buckets`` keys it by the raw state, which no
        # consumer sums.  A case/whitespace spelling of a known state
        # (``Exact``, ``" exact"``) is accepted and canonicalised to
        # the vocabulary spelling by :func:`_canonicalise_cell_states`
        # below: serving it as written left Potato (the one surface
        # folding case, and not whitespace) painting it exact while
        # the SPA keyed its exact palette to PROBLEM and the stats
        # buckets rebrew derived at load counted it as ``other``.
        # The writer also
        # normalizes span to >= 1 (rebrew ``normalize_cell_row``
        # ``max(span, 1)``); a raw 0/negative span is the one surface
        # that would disagree with every lattice reader.
        if not _validate_cells(path, cells, name, size):
            continue
        # Sorted copy cannot invert, so its True return is unreachable;
        # the call re-validates order/overlap on the sorted spelling.
        _validate_cells(path, sorted(cells, key=lambda c: (c.start, c.end)), name, size)
    return _canonicalise_cell_states(snapshot)


def _canonicalise_cell_states(snapshot: CoverageSnapshot) -> CoverageSnapshot:
    """*snapshot* with every cell state in the vocabulary spelling.

    :func:`_validate_cells` has already refused any state that is not a
    case/whitespace variant of a known one, so every state here folds
    through ``_CELL_STATE_CANONICAL``.  A snapshot whose states are all
    already canonical -- the only kind rebrew's writer produces -- is
    returned unchanged, so the common path costs one folded comparison
    per cell and no rebuild.  Rebuilding a section re-derives its
    ``buckets``/``covered_bytes``/``bucket_counts`` in ``__post_init__``
    (the fold the stats routes serve), which is exactly the derivation
    the verbatim spelling defeated, so the rebuilt snapshot is the
    ``dataclasses.replace`` chain, never a hand-copied section.
    """
    canonical = _CELL_STATE_CANONICAL
    # The vocabulary spelling is its own canonical form (the map is a
    # bijection onto itself), so membership answers the common path and the
    # strip+casefold fold runs only on a miss.  The fold per cell was the
    # whole cost of this walk over a 40k-cell section on every load, for a
    # comparison the dict lookup already decided.
    needs_rebuild = any(
        cell.state not in canonical
        and canonical.get(cell.state.strip().casefold(), cell.state) != cell.state
        for section in snapshot.sections.values()
        for cell in section.cells
    )
    if not needs_rebuild:
        return snapshot
    sections: dict[str, Section] = {}
    for name, section in snapshot.sections.items():
        rebuilt: list[Any] = []
        for cell in section.cells:
            if cell.state in canonical:
                rebuilt.append(cell)
            else:
                rebuilt.append(replace(cell, state=canonical[cell.state.strip().casefold()]))
        cells = tuple(rebuilt)
        sections[name] = section if cells == section.cells else replace(section, cells=cells)
    return replace(snapshot, sections=MappingProxyType(sections))


def _check_unique_vas(path: Path, snapshot: CoverageSnapshot) -> CoverageSnapshot:
    """*snapshot* unless two functions, globals, or verify results share a VA.

    ``functions_by_va`` is a dict comprehension over the rows, so a duplicated
    VA silently keeps the last row and the other function's detail, search
    hit and cell parentage all resolve to the wrong name -- with no signal the
    document was corrupt.  A VA of 0 is the reader's default for a row that
    spelled none, so zero-VA rows are exempt: several of them are several
    unnamed rows, not one address claimed twice.  Negative VAs are likewise
    distinct values a document may carry deliberately (see ``server.hex_addr``)
    and collide only when spelled twice.
    """
    # One walk per row kind carries both checks: the size scan used to be a
    # second full pass over functions and globals.  A negative size is
    # RECORDED here and raised only after the VA scan completes, so the
    # first fault reported is unchanged -- a VA collision anywhere (in
    # functions before globals, in row order within each) still outranks
    # every size fault, exactly as the two-pass form reported it, and the
    # earliest size fault in the same order is the one kept.  Recording the
    # first fault defers only its raise, not its identity.
    size_fault: str | None = None
    for kind, rows in (("function", snapshot.functions), ("global", snapshot.globals)):
        seen: set[int] = set()
        for row in rows:
            # Row sizes are non-negative: the writer clamps them
            # (`clamp_nonneg_int`), so a negative size is corrupt-only.
            # Rebrew's stats derivation clamps a function size before
            # summing, which would otherwise hide the corruption behind a
            # zero total while the served row still carried -48, and a
            # global row's size is served verbatim.  ``None`` (an
            # unrecorded function size) stays exempt.
            row_size = row.size
            if size_fault is None and row_size is not None and row_size < 0:
                label = getattr(row, "name", "") or ""
                size_fault = f"{path}: {kind} {label!r} declares a negative size ({row_size} bytes)"
            va = row.va
            if va == 0:
                continue
            if va in seen:
                label = getattr(row, "name", "") or ""
                raise CoverageTomlError(
                    f"{path}: {kind} {label!r} shares VA {va} with another {kind} row"
                )
            seen.add(va)
    if size_fault is not None:
        raise CoverageTomlError(size_fault)
    # verify_results is keyed by VA in ``server.verify_by_va`` (a dict
    # comprehension, last row wins) -- the same silent-overwrite the check
    # above refuses for functions/globals. A non-int ``va`` is skipped there
    # and cannot collide; two int rows at one VA serve whichever verdict
    # came last in the file, with no signal the document was corrupt.
    seen_verify: set[int] = set()
    for row in snapshot.verify_results:
        va = row.get("va")
        if not isinstance(va, int) or isinstance(va, bool) or va == 0:
            continue
        if va in seen_verify:
            raise CoverageTomlError(
                f"{path}: verify result shares VA {va} with another verify result row"
            )
        seen_verify.add(va)
    return snapshot


def _read_snapshot(path: Path, doc: dict[str, Any], target: str) -> CoverageSnapshot:
    # Preserve signed section addresses and offsets before Rebrew clamps them.
    # File-backed routes must still refuse an invalid offset.
    signed = {}
    sections = doc.get("sections")
    if isinstance(sections, dict):
        for name, section in sections.items():
            if not isinstance(section, dict):
                continue
            overrides = {}
            for field, attr in (("va", "va"), ("fileOffset", "file_offset")):
                value = section.get(field)
                if isinstance(value, int) and value < 0:
                    overrides[attr] = value
            if overrides:
                signed[name] = overrides
            for field in ("size", "unitBytes", "columns"):
                value = section.get(field)
                if isinstance(value, int) and value < 0:
                    unit = " bytes" if field != "columns" else ""
                    raise CoverageTomlError(
                        f"{path}: section {name!r} declares a negative {field} ({value}{unit})"
                    )

    snapshot = snapshot_from_document(path, doc, target)
    if signed:
        snapshot = replace(
            snapshot,
            sections=MappingProxyType(
                {
                    name: replace(section, **signed[name]) if name in signed else section
                    for name, section in snapshot.sections.items()
                }
            ),
        )
    return _check_unique_vas(path, _check_cells(path, snapshot))


def _load(path: Path, target: str, stat: _StatKey, old: _Doc | None) -> _Doc:
    if old is not None and old.stat == stat:
        return old
    try:
        data = path.read_bytes()
    except OSError as exc:
        # strerror, not str(exc): the OSError text repeats the absolute path,
        # and the reason is served (`/api/targets` unreadable[].error).
        raise CoverageTomlError(
            f"{path}: cannot read ({exc.strerror or type(exc).__name__})"
        ) from exc
    digest = hashlib.sha256(data).hexdigest()
    if old is not None and old.digest == digest:
        return replace(old, stat=stat)
    cached = _read_cached(path, digest)
    if cached is not None:
        try:
            snapshot = _read_snapshot(path, cached, target)
        except Exception as exc:
            # The cache is not the document.  A slot whose hash matches but whose
            # content rebrew refuses (hand-edited, or written by a build with a
            # bug) must not make a good document read as unreadable: the TOML
            # is parsed instead, and its own error, if any, is the one reported.
            _log.warning(
                "coverage cache: discarding the cached parse of %r: %r",
                metrics.log_safe(str(path)),
                metrics.log_safe(str(exc)),
                extra=metrics.log_fields(
                    event="document_cache_discarded",
                    path=str(path),
                    document=path.name,
                    error=f"{type(exc).__name__}: {exc}",
                ),
            )
        else:
            metrics.CACHES.hit(metrics.DOCUMENT_CACHE)
            return _Doc(stat, digest, snapshot)
    parsed = _parse_toml(path, data, digest)
    try:
        return _Doc(
            stat,
            digest,
            _read_snapshot(path, parsed, target),
        )
    except ArithmeticError as exc:
        # A document integer wider than a float (a cell size of 10**400, spelled
        # out digit for digit in the TOML) overflows the percentage fold rebrew
        # runs while building the snapshot, and that OverflowError is not a shape
        # violation: escaping here it misses _rebuild's unreadable arm, which
        # only files CoverageTomlError, and 500s every snapshot-keyed route
        # instead of answering 503 for one bad file.
        raise CoverageTomlError(f"{path}: {exc}") from exc


def _project_view(source: Path) -> ProjectCoverageView | None:
    from recoverage._paths import current_project_override
    from recoverage.config import snapshot_override

    override = snapshot_override()
    # An op's explicit project wins over the environment: RECOVERAGE_SNAPSHOTS
    # selects the dashboard's portable exports, not the project a request
    # names, so the same directory must still be read live.
    named = current_project_override()
    # Plain equality first: identical spellings (the common case -- the
    # override and the source are the same Path the caller handed both
    # spellings from) decide without two ``resolve()`` symlink walks
    # (~11 us a pair against ~0.1 us measured for ``==``, a one-off
    # reading on the development machine; no gate reads it, and it
    # decides nothing here -- the equality arm's justification is that
    # it cannot be wrong where the spellings already match); only
    # differing spellings pay the resolves that can still name one
    # directory
    # (``/tmp`` vs its ``/private/tmp`` target, a relative override).
    if (
        override is not None
        and named is None
        and (override == source or override.resolve() == source.resolve())
    ) or not (source / CONFIG_NAME).exists():
        return None
    try:
        return load_project_coverage(source)
    except ProjectCoverageError as exc:
        raise CoverageTomlError(str(exc)) from exc


def relative_text(text: str, root: Path) -> str:
    """*text* with every path under *root* written relative to it, *root* itself as ``.``.

    Rebrew's failure reasons name the absolute paths they read (the root-joined
    target binary, the file an ``OSError`` names); a served payload names paths
    inside the project only.  Both the given and the resolved spelling of *root*
    are rewritten, the longer first, so neither leaves a prefix of the other.
    A path under *root* is written with ``/`` on every platform (``src/fn.c:2``,
    not Windows' ``src\\fn.c:2``); it runs to the ``:`` rebrew writes after it,
    a quote or the end of the line.
    """
    patterns = _relative_patterns(root)
    # Almost every reason names no path under *root* (a parse error quoted
    # from the document, a refusal rebrew spells without one): skip both
    # scans for those spellings unless one actually occurs.  A spelling that
    # occurs still goes through the same substitutions in the same order.
    if not any(spelling in text for spelling, _child, _root in patterns):
        return text
    # One pass per spelling is not enough: a child match consumes the
    # separator after the root, so a second absolute spelling abutting
    # the first (``<root>/<root>/`` -- a path quoted inside a path, which
    # a hostile document's failure reason can spell) survives the pass
    # that rewrote its neighbour, still absolute in the served payload.
    # Repeat until a whole pass changes nothing: every rewrite strictly
    # shortens the text (a child group replaces root + separator, the
    # whole-root arm replaces the spelling with ``.``), so the loop
    # terminates, and on ordinary reasons the second pass is the no-op
    # check that ends it.
    while True:
        rewritten = text
        for _spelling, child, whole in patterns:
            rewritten = child.sub(lambda match: match.group(1).replace(os.sep, "/"), rewritten)
            rewritten = whole.sub(".", rewritten)
        if rewritten == text:
            return text
        text = rewritten


def load_all(db_dir: Path) -> Mapping[str, CoverageSnapshot]:
    """Every readable document in *db_dir*, keyed by target id.

    The contract of ``rebrew.coverage.toml.load_all_coverage_from``: ``{}`` for
    a directory with no document, one unreadable document skipped with a
    warning naming it, and THE SAME mapping for an unchanged directory.
    """
    return snapshot_set(db_dir)[0]


def snapshot_set(
    db_dir: Path,
) -> tuple[
    Mapping[str, CoverageSnapshot],
    tuple[tuple[str, str, str], ...],
    tuple[tuple[str, str, int], ...],
]:
    """One read of *db_dir*: snapshots, unreadable rows, content versions.

    The three readers below each re-read the directory state on their own:
    in live mode that is a ``load_project_coverage`` poll per call (stat of
    the config plus every input fingerprint walk), and in portable mode a
    ``glob`` plus ``stat`` per document per call.  A handler that needs two
    of the three (``/api/targets``, ``/api/health``) paid that walk two or
    three times per request for one build's data.  One call here returns all
    three from the same state, so the answers cannot straddle a rebuild.
    """
    project = _project_view(db_dir)
    if project is not None:
        # The live view is held to the same integrity rules the portable
        # reader enforces in ``_load``: overlapping or out-of-section cells
        # would double-count covered bytes, and two rows sharing a VA would
        # silently collapse in ``functions_by_va`` (last row wins).  Rebrew
        # derives the live snapshot from canonical inputs and can carry
        # neither only while its derivation stays sound, so a snapshot
        # failing either check is filed as that target's failure, never
        # served.  Validation is memoized per snapshot object: snapshots
        # are frozen and ``load_project_coverage`` returns the same view
        # (hence the same snapshot objects) until an input changes, so a
        # clean snapshot validates once per build rather than once per
        # request -- the cell walk is ~7 ms over a 40k-cell section, which
        # no route should pay per call.  A refused snapshot files its
        # reason once and is re-checked only if a new object arrives under
        # the same target.
        snapshots: dict[str, CoverageSnapshot] = {}
        failures: dict[str, str] = dict(project.failures)
        live_ids = {id(snap) for snap in project.snapshots.values()}
        # One lock around the sweep, the validations and the read-backs:
        # see :data:`_LIVE_CHECKED_LOCK`.
        with _LIVE_CHECKED_LOCK:
            _live_snapshots(project, db_dir, snapshots, failures, live_ids)
        return (
            # rebrew's view is frozen, but its ``snapshots`` mapping need not
            # be: the same shared-mutable-memo hazard as the portable slot
            # above, one dependency away.  Wrap the filtered copy here so
            # neither branch hands a caller a mapping it could mutate for
            # every other thread.  A clean view's copy is one dict over the
            # same snapshot objects, built per call like the portable
            # branch's rows below.
            MappingProxyType(snapshots),
            tuple(
                ("rebrew-project.toml", target, relative_text(reason, db_dir))
                for target, reason in sorted(failures.items())
            ),
            project.versions,
        )
    # The rows are precomputed at rebuild (``_rebuild``) and stored on the
    # state: an unchanged directory returns the same tuple here instead of
    # re-sorting ``failures`` and re-deriving every version spelling per
    # request.  ``_current`` guarantees the state matches ``db_dir``'s key.
    _dir, _key, _docs, snapshots, _failures, unreadable_rows, version_rows = _current(db_dir)
    return snapshots, unreadable_rows, version_rows


def _live_snapshots(
    project: ProjectCoverageView,
    db_dir: Path,
    snapshots: dict[str, CoverageSnapshot],
    failures: dict[str, str],
    live_ids: set[int],
) -> None:
    """File each live snapshot served or refused.  Caller holds the lock."""
    for stale in [key for key in _LIVE_CHECKED if key not in live_ids]:
        del _LIVE_CHECKED[stale]
    # The cap is trimmed AFTER this view's verdicts are filed below, not
    # only here: a pre-trim bounds what was held before the call, so one
    # large view filed every verdict past the cap and the memo held a
    # whole view over the ceiling until the next call trimmed it -- the
    # bound a long-lived process reads as its memory ceiling was off by
    # the largest view it had ever served.
    for target, snap in project.snapshots.items():
        path = db_dir / f"{_PREFIX}{target}{_SUFFIX}"
        key = id(snap)
        cached = _LIVE_CHECKED.get(key)
        # A hit counts only for the object it was filed under: a weakref
        # that no longer points at this snapshot is a recycled address
        # claiming another snapshot's verdict, so it revalidates below.
        if cached is None or cached[0]() is not snap:
            refused_reason = None
            try:
                _check_unique_vas(path, _check_cells(path, snap))
            except CoverageTomlError as exc:
                refused_reason = _reason(path, exc)
            except ArithmeticError as exc:
                # The portable arm files the same fault unreadable:
                # an integer wider than a float overflows the
                # percentage fold while a snapshot is built, and
                # escaping here it would 500 every route instead of
                # refusing one target.
                refused_reason = str(exc)
            cached = (weakref.ref(snap), refused_reason)
            _LIVE_CHECKED[key] = cached
            if refused_reason is not None:
                _log.warning(
                    "skipping unreadable live coverage target %r: %r",
                    target,
                    refused_reason,
                    extra=metrics.log_fields(
                        event="document_unreadable",
                        path=str(path),
                        document=path.name,
                        target=target,
                        reason=refused_reason,
                    ),
                )
        if cached[1] is not None:
            failures[target] = cached[1]
            continue
        snapshots[target] = snap
    while len(_LIVE_CHECKED) > _LIVE_CHECKED_MAX:
        del _LIVE_CHECKED[next(iter(_LIVE_CHECKED))]


def unreadable(db_dir: Path) -> tuple[tuple[str, str, str], ...]:
    """``(file name, target, reason)`` for every document in *db_dir* that failed to load.

    The documents :func:`load_all` skipped, name-sorted, read off the same
    state, so a document is in exactly one of the two answers.  The reason is
    the reader's error without the path it opens with: the file name already
    says which document, and the absolute path is not something a served
    payload names.  A live project's reasons are rebrew's, with every path
    under the project written relative to it (:func:`relative_text`).  It is
    document-derived text (a parse error can quote a
    value), so a caller renders it as text, never as markup.
    """
    return snapshot_set(db_dir)[1]


def refused(db_dir: Path) -> frozenset[str]:
    """Live targets whose failure is a source the person can correct (rebrew ``SourceRefusal``).

    Empty for portable exports: an unreadable document is not a request's to fix.
    """
    project = _project_view(db_dir)
    return frozenset(project.refused) if project is not None else frozenset()


def source_refusal(db_dir: Path, target: str) -> tuple[str, int | None] | None:
    """Rebrew's source path and line for a correctable live target failure."""
    project = _project_view(db_dir)
    return project.refused.get(target) if project is not None else None


def versions(db_dir: Path) -> tuple[tuple[str, str, int], ...]:
    """``(name, version, size)`` for every document in *db_dir*, name-sorted.

    The version is the sha256 of the document's bytes, so a rebuild that
    rewrites a document with the same bytes (rebrew's writer replaces every
    file on every run, and a run that changed nothing writes identical ones)
    leaves it alone.  A document that failed to load has no digest, and its
    version is its stat instead, so rewriting or removing it still moves the
    answer.  Read off the same state :func:`load_all` returns, so a version
    and the snapshot built from those bytes cannot come from two reads.
    """
    return snapshot_set(db_dir)[2]


def _current(db_dir: Path) -> _State:
    key = _stat_key(db_dir)
    state = _STATE
    if state is not None and state[0] == db_dir and state[1] == key:
        return state
    with _LOAD_LOCK:
        # The cyclic collector is paused for the rebuild: a load allocates one
        # frozen object per cell, none of them cyclic.  The figure that
        # introduced the pause (338 ms against 648 ms on 116k cells, one-off
        # on the development machine) is a wall-clock pair with no A/A run,
        # no interleaving and no saved samples, so it decides nothing on its
        # own and is kept only as the historical reason this pause exists.
        # What decides whether the pause still pays is a work
        # observation inside the rebuild: TestPausedGcGateReachesTheWork
        # in tests/test_server.py asserts zero collections over a planted
        # 60k-cell load AND that the same load collects when the collector
        # is forced enabled inside it (the A/A control), so the gate fails
        # if the pause is removed, dropped after entry, or the fixture
        # stops being large enough to decide. The entry-state spy it also
        # records names where the pause was lost; the count is the verdict.
        # Under the lock because gc.disable is process-wide, and two
        # overlapping loads restoring each other's state could leave it off.
        state = _STATE
        fresh_key = _stat_key(db_dir)
        if state is not None and state[0] == db_dir and state[1] == fresh_key:
            return state
        with _paused_gc():
            state = _rebuild(db_dir, fresh_key)
            # A document rewritten between ``fresh_key``'s stat and
            # ``_rebuild``'s read must not stay filed under the pre-read
            # stat: ``_rebuild`` pairs that stat's sizes with digests hashed
            # from the NEW bytes, and ``_load``'s stat arm would then hand
            # back the snapshot filed under it forever (the next key matches
            # the stale filing, never the file).  Re-stat after the read and
            # rebuild once on drift -- ``_load``'s digest arm re-files the
            # same snapshot under the new stat without a re-parse -- bounded
            # so a directory rewritten continuously still returns this
            # state and lets the next request retry.
            for _ in range(2):
                live_key = _stat_key(db_dir)
                if live_key == fresh_key:
                    break
                fresh_key = live_key
                state = _rebuild(db_dir, fresh_key)
        return state


def target_key(target: str) -> str:
    """The canonical identity of a target id, for every join between spellings.

    A target id reaches this package from two sources that are not required to
    agree on case: ``rebrew-project.toml`` spells it under ``[targets.<id>]``,
    and the last build spells it in ``db/coverage-<id>.toml``.  Nothing in
    either vocabulary constrains the case, so a project that configures
    ``[targets.game]`` and builds a target whose id is ``GAME`` carries two
    spellings of one target.

    On a case-sensitive filesystem those are two files, and the second is
    honestly a target that was never built.  On a case-INSENSITIVE one — macOS's
    default APFS and HFS+, every Windows volume — the coverage directory's glob
    returns the file ONCE, so the document-derived list holds only ``GAME`` and
    the config-derived list only ``game``.  Every join that compared the two
    with ``==`` then failed: ``coverage_for("game")`` missed the map and
    returned a snapshot with no sections, and ``/api/targets/game/stats``
    answered **200 with every figure zero** for a target whose coverage was on
    disk.  The data was unreachable by every id the dashboard listed, and the
    one a reader saw was indistinguishable from a fresh checkout.

    Folding both sides is what makes the answer the same on every host, and
    ``str.casefold`` rather than ``str.lower`` because this is the same folding
    ``server.fold_text`` applies to every name the SPA searches, and ``ß`` /
    ``SS`` is a target id the same way it is a symbol name.

    The identity is a COMPARISON key, never a displayed one:
    ``server.resolve_targets`` keeps emitting each id in its own spelling, so
    the target picker still shows what the config wrote and what the file is
    called.  Kept here beside the fold on spellings because ``documents``
    cannot import ``server`` (the level order the import-graph test pins
    forbids it); ``TestTargetIdentityFoldsCase`` holds the two together.
    """
    return unicodedata.normalize("NFC", target).casefold()


def section_key(name: str) -> str:
    """The canonical identity of a section name, for every join between spellings.

    A section name reaches this package from the coverage document (the PE
    image's spelling, as rebrew stored it) and from a query string (the
    reader's spelling, percent-decoded UTF-8).  Neither side is required to
    agree on normalization form: a document built on macOS can carry the NFD
    spelling of a name with combining marks while the SPA sends NFC, and
    byte equality then answers 404 for a section that is there.  NFC is the
    one composition both sides can be brought to without changing meaning;
    case is deliberately not folded, because section names are case-sensitive
    identifiers here (``.text`` and ``.TEXT`` are different rows), unlike
    target ids which join across two sources that spell case freely.

    Beside :func:`target_key`: both are folds on document spellings, and
    ``documents`` is the level that cannot import ``server``.
    """
    # ASCII is a fixed point of NFC (no ASCII sequence composes or
    # decomposes), so the common section name skips the normalize call;
    # a non-ASCII spelling takes the full path element for element.
    return name if name.isascii() else unicodedata.normalize("NFC", name)


def _target_collision_failures(key: tuple[_StatKey, ...]) -> dict[str, str]:
    """Map each file name to the reason it cannot be served, for collisions.

    ``snapshots`` is keyed by the filename's target under NFC composition
    (the spelling this module derives from the name), so two files naming one
    target under spellings that compose to the same target have no second
    slot: which one a read serves used to be directory order, and the other
    was silently dropped while ``versions`` still counted both bytes.  On a
    filesystem that normalizes names they are one file and this never sees a
    pair; on one that holds both, every file in a colliding group is
    unreadable by name, so neither spelling serves a target the operator
    wrote the other document for.  Case siblings are deliberately NOT
    collisions: ``GAME`` and ``game`` are two targets this reader serves
    side by side (``server.target_key`` folds them only when JOINING a
    config spelling to a document), so the fold here is composition alone.
    Collisions are judged on the spellings alone, before any parse, so a
    group whose documents are also broken reports the collision rather than
    two parse errors.
    """
    by_fold: dict[str, list[str]] = {}
    for stat in key:
        name = stat[0]
        by_fold.setdefault(
            unicodedata.normalize("NFC", name[len(_PREFIX) : -len(_SUFFIX)]), []
        ).append(name)
    refused: dict[str, str] = {}
    for group in by_fold.values():
        if len(group) < 2:
            continue
        ordered = sorted(group)
        for name in ordered:
            refused[name] = (
                "collides with "
                + ", ".join(repr(other) for other in ordered if other != name)
                + ": both spellings normalize to one target, and a coverage "
                "directory names each target once"
            )
    return refused


def _rebuild(db_dir: Path, key: tuple[_StatKey, ...]) -> _State:
    """Re-read what changed since the last load of *db_dir*.  Caller holds the lock."""
    global _STATE
    state = _STATE
    if state is not None and state[0] == db_dir and state[1] == key:
        # Another thread finished this load while this one waited for the lock.
        return state
    previous = state[2] if state is not None and state[0] == db_dir else {}
    docs: dict[str, _Doc] = {}
    snapshots: dict[str, CoverageSnapshot] = {}
    failures: dict[str, str] = {}
    collisions = _target_collision_failures(key)

    def unreadable(name: str, target: str, path: Path, reason: str) -> None:
        # %r, not %s: a filename can carry a line break (legal on ext4), and
        # the parse error quotes document values.  repr escapes every
        # character that ends a log line, the guarantee metrics.log_safe
        # gives every level that can import it.
        failures[name] = reason
        _log.warning(
            "skipping unreadable coverage document %r: %r",
            str(path),
            reason,
            extra=metrics.log_fields(
                event="document_unreadable",
                path=str(path),
                document=name,
                target=target,
                reason=reason,
            ),
        )

    for stat in key:
        name = stat[0]
        target = unicodedata.normalize("NFC", name[len(_PREFIX) : -len(_SUFFIX)])
        path = db_dir / name
        if name in collisions:
            unreadable(name, target, path, collisions[name])
            continue
        if stat[2] == -1:
            # The sentinel _stat_key files for a document it globbed but
            # could not stat: an unreadable row naming the file, never an
            # absent target.  The errno is read once, here at rebuild --
            # the per-request key carries only the sentinel.
            try:
                path.stat()
            except FileNotFoundError:
                continue
            except OSError as exc:
                stat_reason = f"cannot stat ({exc.strerror or exc})"
            else:
                # Stat-able again by rebuild time: load it; the next key
                # carries its real stat, so this state is rebuilt once.
                stat_reason = "cannot stat (stat recovered during load)"
                try:
                    doc = _load(path, target, stat, previous.get(name))
                except CoverageTomlError as exc:
                    stat_reason = _reason(path, exc)
                else:
                    docs[name] = doc
                    snapshots[target] = doc.snapshot
                    continue
            unreadable(name, target, path, stat_reason)
            continue
        try:
            doc = _load(path, target, stat, previous.get(name))
        except CoverageTomlError as exc:
            unreadable(name, target, path, _reason(path, exc))
            continue
        docs[name] = doc
        snapshots[target] = doc.snapshot
    handed_out: MappingProxyType[str, CoverageSnapshot] = MappingProxyType(dict(snapshots))
    # Precomputed beside the state they describe (see ``snapshot_set``): the
    # sort and the per-document version spelling happen once per rebuild,
    # not once per request that reads an unchanged directory.
    unreadable_rows = tuple(
        (name, unicodedata.normalize("NFC", name[len(_PREFIX) : -len(_SUFFIX)]), reason)
        for name, reason in sorted(failures.items())
    )
    version_rows = tuple(
        (
            name,
            doc.digest if doc else f"stat:{mtime_ns}:{size}:{ino}:{ctime_ns}",
            size,
        )
        for name, mtime_ns, size, ino, ctime_ns in key
        for doc in (docs.get(name),)
    )
    _STATE = (db_dir, key, docs, handed_out, failures, unreadable_rows, version_rows)
    return _STATE


def _reason(path: Path, exc: CoverageTomlError) -> str:
    """*exc*'s message without the ``<path>: `` both readers open it with."""
    return str(exc).removeprefix(f"{path}: ")
