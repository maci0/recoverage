"""Verified backup and restore of the coverage documents.

These helpers archive explicitly selected portable exports. Canonical project
identities, verdicts, history and verification belong to Rebrew's metadata owners
and project backups; these helpers never overwrite those stores. Archives retain
only their exported facts and evidence, not the original source/binary inputs.
Preserve old exported history through ``rebrew coverage import-history`` before
retiring exports. Portable parse caches and process memos are derived data.

An archive carries the ``coverage-*.toml`` documents and nothing else. A
document's ``metadata.paths`` (``originalDll``, ``sourceRoot``) name the
project's binary and source tree as project-relative paths; rebrew copies
neither into the export, and the server resolves them against the project
(``server.find_dll_path``), so they are backed up through the project's own
owners (``docs/RECOVERY.md``). :func:`write_backup` never opens them and
reports each non-empty one in :attr:`BackupInfo.left_out`, which ``recoverage
backup`` prints; a document that spells no ``sourceRoot`` also reports the
implied ``src/<target>`` tree the server serves for it. An archive an older
release wrote may still hold a referenced binary as a member;
:func:`restore_backup` puts it back like any member.

Four properties the format has, and why each is here:

* **Verified on write and on read.**  ``manifest.json`` carries the sha256 of
  every member, and :func:`verify_backup` re-reads each member's bytes and
  recomputes them.  A backup whose success is measured by its own exit code is
  a hypothesis; the check that makes it a backup is the same one a restore runs
  before it touches anything.
* **A failed restore rolls back.** Every member is verified and staged before
  publication. Original documents are kept until the last replacement succeeds
  and restored on a handled failure; a failed rollback retains them for manual
  recovery. Stop readers during restore: publication is per file, and a process
  or machine crash can leave an interrupted restore's staging directory behind:
  a rerun refuses while it stands, except a forced one, which discards it
  (warning by name) and converges on the archive's state — force already
  authorizes discarding the pre-restore originals it holds.
* **A restore will not roll coverage backwards silently.**  It refuses, before
  writing anything, when a document already in the coverage directory differs
  from the one the archive holds unless the caller passes ``force``.  Restoring
  an old archive replaces differing offline facts; canonical live verdicts and
  history are outside this operation.
* **The archive is plain tar.**  Documents and manifest, uncompressed, member
  order fixed, POSIX ``PAX`` format, so ``tar -tf`` lists it and an operator
  reaches into it with the tools they already have.

Where the archive goes is ``RECOVERAGE_BACKUP_DIR``, or the ``--to`` flag, or
:func:`default_backup_dir` — a ``backups/`` beside the coverage directory, never
inside it (a parent-tree destination warns: one deletion of that tree
takes data and backup together; see :func:`_require_outside_coverage_dir`).

* **Re-running backup is safe.**  An explicit ``--to`` file is a rolling
  slot the schedule owns (the ``--to nightly.tar`` in ``docs/RECOVERY.md``):
  a repeat run replaces it, but only after the new archive has been built
  to a temp name and verified, so the slot always holds the newest
  *verified* archive and never a half-published one; a failure before
  publication leaves the previous archive in place.  A default (stamped)
  name is never overwritten — it is retried under the next free suffix —
  so a cron retry or two runs in one instant still produce a verified
  archive instead of failing on, or replacing, the first run's file.
"""

from __future__ import annotations

import contextlib
import errno
import logging
import math
import tarfile
import threading
import unicodedata
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path, PureWindowsPath
lazy import hashlib
lazy import io
lazy import json
lazy import os
lazy import shutil
lazy import stat
lazy from collections.abc import Generator
lazy from typing import Any, Final

from recoverage.config import RecoError, json_depth_exceeds
lazy from recoverage import clock, metrics
lazy from recoverage._paths import stat_identity
lazy from recoverage.documents import COVERAGE_GLOB
lazy from recoverage.logging_setup import log_safe as _log_safe

__all__ = [
    "BACKUP_OVERDUE_HOURS",
    "DEFAULT_BACKUP_SUBDIR",
    "FORMAT_VERSION",
    "MANIFEST_NAME",
    "BackupError",
    "BackupInfo",
    "backup_dir_from_env",
    "check_backup_freshness",
    "default_backup_dir",
    "drill_restore",
    "newest_archive_age_hours",
    "restore_backup",
    "verify_all_backups",
    "verify_backup",
    "write_backup",
]

_log = logging.getLogger("recoverage")


def _name_key(name: str) -> str:
    """The case-folded identity of a flat member name: two spellings one name.

    Archives are flat and restored flat, so two members whose names differ only
    by case (or by an NFC/NFD spelling) are one file on a case-insensitive
    filesystem and must be refused as a collision everywhere, not written
    as two members that collide on the restore target.
    """
    return unicodedata.normalize("NFC", name).casefold()


#: Windows device stems: a member named for one (with any extension, any case)
#: opens the device instead of a file on a Windows restore target.
_WINDOWS_DEVICE_STEMS: Final = frozenset(
    {"con", "prn", "aux", "nul", "clock$"}
    | {f"com{i}" for i in range(1, 10)}
    | {f"lpt{i}" for i in range(1, 10)}
)


def _is_windows_safe_member_name(name: str) -> bool:
    """Whether *name* names an ordinary file on Windows as well as POSIX.

    ``PureWindowsPath(name).name`` only splits on separators: it passes
    ``CON``, ``con.txt`` (any extension names the device), and a name ending
    in a dot or space, which Win32 strips -- so ``coverage-x.toml.`` and
    ``coverage-x.toml`` are one file there, and a restore joining either
    would silently write the other.  A ``:`` would name an alternate data
    stream rather than the file.  Refusing here keeps a backup written on
    POSIX restorable on Windows (a claimed platform), instead of failing
    the restore with an opaque device/permission error.
    """
    if name != name.rstrip(" ."):
        return False
    if ":" in name or "\x00" in name:
        return False
    stem = name.split(".", 1)[0].casefold()
    return stem not in _WINDOWS_DEVICE_STEMS


#: The manifest's own name inside the archive.  Every other member is named by
#: :data:`COVERAGE_GLOB`, so a member that is neither is this one.
MANIFEST_NAME: Final = "manifest.json"

#: Archive format version, carried in the manifest and refused when it is one
#: this code does not know: a layout change bumps it, and a restore reading a
#: manifest it cannot interpret refuses rather than extracting whatever the
#: older layout happened to put in the tar.
FORMAT_VERSION: Final = 1

#: Directory a backup goes to when nothing names one.
DEFAULT_BACKUP_SUBDIR: Final = "backups"

#: Prefix and suffix of the stamped default archive name.  The stamp sorts the
#: directory chronologically, so the newest backup is the last name in it.
_ARCHIVE_PREFIX: Final = "coverage-"
_ARCHIVE_SUFFIX: Final = ".tar"

#: Bounds the concurrent, per-directory backup/restore operations in this process.
#: ``write_backup`` reads the coverage documents and ``restore_backup`` replaces
#: them; without coordination two in-process threads can interleave their reads
#: or double-publish a restore, while ``_atomic_write`` already makes each
#: individual file publish atomic.  The in-process lock alone cannot see another
#: process, so the critical sections below also take a cross-process advisory
#: lock beside the coverage directory (mirroring ``regen._project_lock``): a
#: cron retry and a CLI run over the same directory converge instead of
#: interleaving reads/publish/prune, and a killed holder releases it because
#: the lock is held on an open descriptor.  The drill takes the same lock
#: beside its drill directory through the restore it runs: two concurrent
#: drills into one directory serialize on it, and the second reads the
#: directory the first left and converges on the comparison rather than
#: racing two restores into it.
#: An RLock, not a Lock: ``_drill_into`` holds it across the check-and-
#: restore and ``restore_backup`` takes it again on that same thread, so a
#: plain Lock self-deadlocks there.
_BACKUP_LOCK = threading.RLock()

#: Name of the cross-process lock ``write_backup``/``restore_backup`` take
#: inside the coverage directory.  It is a dot-file so neither the coverage
#: glob nor a restore's doc removal ever treats it as a document.
_BACKUP_LOCK_NAME: Final = ".recoverage-backup.lock"

#: The one restore staging directory inside the coverage directory, named
#: rather than drawn from ``tempfile.mkdtemp``'s OS entropy: every restore
#: (and drill) into a directory runs under ``_BACKUP_LOCK`` plus that
#: directory's file lock, so no second run in this process or another can
#: be staging into the same directory at once, and a fixed name is what a
#: killed restore's leftover converges on -- the leftover scan reads
#: ``.restore-*`` either way, so a ``mkdtemp`` vintage and this name are
#: both found.  A random suffix made a replayed run's crash footprint
#: differ from the run it replays: same seed, same clock, different
#: surviving directory, and a diff that names the allocator rather than
#: the fault.  The ``_sweep_stale_candidates`` arm is the same refusal
#: for the backup candidates: one fixed name per destination, leftovers
#: swept under the archive-directory lock instead of drawn fresh.
_RESTORE_STAGING_NAME: Final = ".restore-staging"

#: How long a backup/restore waits for a sibling process's lock before
#: refusing.  The wait stays blocking -- a healthy sibling mid-write must
#: let a retry converge, not fail it -- but it used to be unbounded: a
#: sibling stopped with SIGSTOP (or a wedged NFS lock) parked the caller
#: forever with no signal, and a cron-driven backup hung silently rather
#: than failing where an operator could see it.  Five minutes is far past
#: any write this package makes (archive writes are seconds) and far
#: inside a cron interval, so a healthy sibling never trips it.  The
#: wait polls on ``clock`` so a patched clock drives the deadline.
_BACKUP_LOCK_TIMEOUT_SECONDS: Final = 300.0
_BACKUP_LOCK_POLL_SECONDS: Final = 0.05

#: The Windows arm locks the first byte of the file, so it must exist before
#: ``msvcrt.locking`` can lock it (the Microsoft CRT refuses to lock a byte
#: past end-of-file; ``regen._LOCK_BYTE`` is the same constant).
_BACKUP_LOCK_BYTE: Final = b"\x00"

#: The in-process half of the archive-directory lock (see
#: :func:`_archive_dir_lock`): serializes a directory's prune against its
#: verification sweeps across this process's threads.  One lock for every
#: archive directory rather than one per directory: the critical sections
#: are short directory walks and reads, and a per-directory registry would
#: itself need synchronization plus eviction. An RLock: a thread holding one
#: archive directory's lock that verifies an archive in another (nested dirs
#: are reachable through ``verify_backup``'s consult) must not re-block on
#: its own lock; cross-thread it still serializes exactly as a Lock did.
#: :func:`_archive_dir_lock` takes ``_BACKUP_LOCK`` OUTSIDE this lock (see
#: there): without that outer lock, two threads nesting opposite directory
#: pairs deadlock on the flocks themselves, each holding its first flock
#: and waiting for the other's.
_ARCHIVE_DIR_LOCK = threading.RLock()

#: Per-thread depth of :func:`_archive_dir_lock` holds, keyed by the resolved
#: archive directory. The lock itself (thread lock + flock) is not
#: reentrant, so :func:`verify_backup` -- called both freely and from
#: inside locked sweeps and the prune -- consults this instead of
#: re-acquiring: under a hold it runs its unlocked core, otherwise it
#: takes the lock itself.
_ARCHIVE_LOCK_TLS = threading.local()

#: Per-thread depth of :func:`_backup_file_lock` holds, keyed by the resolved
#: directory. A thread that already holds a directory's flock must not take
#: it again on a second descriptor: ``flock`` locks are per open-file-
#: description, so the same thread blocks on itself forever. That nesting is
#: reachable -- ``restore_backup`` holds the coverage directory's lock and
#: then takes the archive-directory lock, and when the archive lives in that
#: same directory the archive lock's file lock is the coverage lock again.
#: The second hold is a no-op yield while the depth says this thread owns it.
_FILE_LOCK_TLS = threading.local()


@contextlib.contextmanager
def _backup_file_lock(db_dir: Path, *, read_only_ok: bool = False) -> Generator[None]:
    """Hold the cross-process advisory lock for *db_dir* (blocking).

    Blocking (unlike the regen lock, which refuses): a backup/restore retry
    that must converge cannot fail merely because a healthy sibling is
    mid-write — it waits for that write, then finds the identical archive
    its dedup check names.  The lock is the open descriptor, so a crash
    releases it and the retry proceeds.  The wait is bounded by
    :data:`_BACKUP_LOCK_TIMEOUT_SECONDS`: past it the caller gets a
    :class:`BackupError` naming the directory and the lock file, because
    a sibling stopped with SIGSTOP (or a wedged NFS lock) previously
    parked the caller forever with no signal at all.

    The lock file is removed when the holder leaves (a stray one breaks the
    restore no-op/rollback exact-contents invariant and a later prune).  On
    POSIX the holder unlinks it while still holding the flock, and a waiter
    that then acquires the unlinked inode sees the path no longer names it and
    opens the path again, so it queues behind whoever created the new file.
    On Windows the file is removed after close; the removal fails while any
    other process has it open, so a waiter's file is never pulled from it.

    Reentrant for the holding thread (see :data:`_FILE_LOCK_TLS`): a nested
    hold on the same directory yields without a second descriptor, so the
    coverage lock and an archive lock on that same directory compose instead
    of self-deadlocking.

    ``read_only_ok`` is the arm for a directory the operation only reads
    (the backup's coverage directory): a read-only snapshot export --
    removable media mounted read-only, a copied-out tree staged beside
    its backups -- cannot hold a lock file, yet backing it up is exactly
    the operation that must not refuse.  The writer this lock serializes
    the read against (a restore into that directory) needs a writable
    directory to publish into at all, so on a directory no process can
    write there is no writer to exclude and the hold degrades to a
    no-op -- the same degradation :func:`_archive_dir_lock` already
    applies to a read-only archive directory.  A directory that is
    writable but cannot take the lock file (a transient error) still
    refuses: only the no-write-access case falls back, judged by
    :func:`os.access` exactly as the archive-directory arm judges it.
    Callers that publish into the directory never pass it: their refusal
    names the remedy instead (make the directory writable).
    """
    file_key = str(db_dir.resolve())
    # ``is None``, not ``or {}``: an empty depths dict is falsy, and
    # folding it to a fresh dict would orphan the object every other
    # holder on this thread checks.
    file_depths: dict[str, int] | None = getattr(_FILE_LOCK_TLS, "depths", None)
    if file_depths is None:
        file_depths = {}
    _FILE_LOCK_TLS.depths = file_depths
    if file_depths.get(file_key, 0) > 0:
        file_depths[file_key] += 1
        try:
            yield
        finally:
            file_depths[file_key] -= 1
            if file_depths[file_key] <= 0:
                del file_depths[file_key]
        return
    file_depths[file_key] = 1
    try:
        try:
            with _backup_file_lock_locked(db_dir):
                yield
        except BackupError:
            # The read-only arm (see the docstring): a directory no
            # process can write holds no lock file and can host no
            # writer to exclude, so the read proceeds under the
            # in-process locks alone.  Judged by `os.access`, never by
            # the error alone: a writable directory whose lock file
            # failed for a transient reason still refuses rather than
            # silently losing coordination.
            if not read_only_ok or os.access(db_dir, os.W_OK):
                raise
            yield
    finally:
        file_depths.pop(file_key, None)


@contextlib.contextmanager
def _backup_file_locks(
    *dirs: Path, read_only_dirs: frozenset[Path] = frozenset()
) -> Generator[None]:
    """Hold every directory's file lock, acquired in resolved-path order.

    Two-directory operations (backup: coverage dir + archive dir; restore:
    destination dir + archive dir) must take their two flocks in the SAME
    order in every process, or two processes running opposite operations on
    swapped directory pairs deadlock on blocking ``LOCK_EX``: one holds the
    coverage lock and waits for the archive lock while the other holds the
    archive lock and waits for the coverage lock, neither ever released
    (``_BACKUP_LOCK`` serializes only this process's threads).  Sorting the
    resolved spellings makes every pair acquire the lesser path first, so
    no cycle can form; the per-directory depth tracking in
    :func:`_backup_file_lock` makes a repeated directory a no-op hold
    rather than a second descriptor.  Callers that hold no other file lock
    for these directories use this instead of nesting two
    :func:`_backup_file_lock` holds by hand.
    """
    # Dedup and order on the resolved spelling computed once per dir: the
    # dict key IS that spelling, so sorting its items reuses it instead of
    # re-resolving every directory again in the sort key (two extra
    # resolve() walks per directory per lock).
    ordered = [d for _spelling, d in sorted({str(d.resolve()): d for d in dirs}.items())]
    with contextlib.ExitStack() as stack:
        for directory in ordered:
            # A caller-held read-only directory (the backup's coverage
            # dir: see `_backup_file_lock`'s `read_only_ok` arm) degrades
            # to a no-op hold when no process can write it; every other
            # directory keeps the refusing hard lock.
            stack.enter_context(
                _backup_file_lock(directory, read_only_ok=directory in read_only_dirs)
            )
        yield


@contextlib.contextmanager
def _backup_file_lock_locked(db_dir: Path) -> Generator[None]:
    """The one flock acquisition behind :func:`_backup_file_lock`."""
    try:
        db_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        # A path that is a file, or sits under one, or cannot be created:
        # the caller reports this as a backup failure naming the directory,
        # never as a bare traceback out of the lock acquisition.
        raise _cannot_use_backup_dir(db_dir, exc) from exc
    if not db_dir.is_dir():
        raise BackupError(f"cannot use {db_dir} as a backup directory: not a directory")
    lock_path = db_dir / _BACKUP_LOCK_NAME
    if os.name == "posix":
        import fcntl

        deadline = clock.monotonic() + _BACKUP_LOCK_TIMEOUT_SECONDS
        while True:
            try:
                # Binary, like regen.py's lock: a text open takes the locale
                # encoding, which is not UTF-8 on every host this runs on,
                # and the lock file's bytes are never text anyway.
                handle = lock_path.open("a+b")
            except OSError as exc:
                # An unwritable or root-owned directory: the same
                # caller-visible failure as the mkdir above, not a
                # traceback out of the acquisition.
                raise _cannot_use_backup_dir(db_dir, exc) from exc
            try:
                try:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    if clock.monotonic() >= deadline:
                        handle.close()
                        raise BackupError(
                            f"timed out after {_BACKUP_LOCK_TIMEOUT_SECONDS:g}s waiting for "
                            f"the backup lock {lock_path} (held by another process?)"
                        ) from None
                    clock.sleep(_BACKUP_LOCK_POLL_SECONDS)
                    handle.close()
                    continue
                held = os.fstat(handle.fileno())
                try:
                    current = lock_path.stat()
                except FileNotFoundError:
                    current = None
            except BaseException:
                handle.close()
                raise
            if current is not None and os.path.samestat(current, held):
                break
            handle.close()  # the holder before us unlinked this inode
        try:
            yield
        finally:
            try:
                with contextlib.suppress(OSError):
                    lock_path.unlink()
            finally:
                handle.close()  # closing the descriptor releases the flock
        return

    import msvcrt

    try:
        handle = lock_path.open("a+b")
    except OSError as exc:
        raise _cannot_use_backup_dir(db_dir, exc) from exc
    try:
        deadline = clock.monotonic() + _BACKUP_LOCK_TIMEOUT_SECONDS
        handle.seek(0)
        while True:
            try:
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
                break
            except OSError as exc:
                if exc.errno == errno.EINVAL:
                    # A fresh lockfile carries no first byte yet, which
                    # ``msvcrt.locking`` refuses; write it and lock the same
                    # byte (the ``regen._project_lock`` shape). The retry can
                    # still lose to a racer that seeded the byte and locked
                    # it between our first refusal and our write, so a busy
                    # refusal there falls through to the poll below rather
                    # than escaping as a raw OSError.
                    handle.write(_BACKUP_LOCK_BYTE)
                    handle.flush()
                    handle.seek(0)
                    continue
                if clock.monotonic() >= deadline:
                    raise BackupError(
                        f"timed out after {_BACKUP_LOCK_TIMEOUT_SECONDS:g}s waiting for "
                        f"the backup lock {lock_path} (held by another process?)"
                    ) from None
                clock.sleep(_BACKUP_LOCK_POLL_SECONDS)  # device lock is poll-based
        try:
            yield
        finally:
            handle.seek(0)
            try:
                msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
            except OSError as exc:
                _log.warning(
                    "Cannot unlock backup lock %r (%s: %s); closing the "
                    "descriptor still releases it",
                    str(lock_path),
                    type(exc).__name__,
                    exc,
                    extra=metrics.log_fields(
                        event="backup_lock_unlock_failed",
                        path=str(lock_path),
                        error=f"{type(exc).__name__}: {exc}",
                    ),
                )
    finally:
        handle.close()
        # Fails while another process holds the file open (Windows opens
        # files without delete sharing), which leaves it for the last holder.
        with contextlib.suppress(OSError):
            lock_path.unlink()


@contextlib.contextmanager
def _archive_dir_lock(archive_dir: Path) -> Generator[None]:
    """Hold the archive-directory lock for *archive_dir* (blocking).

    The archive directory needs the coordination the coverage directory
    already has, for the same reason: a prune deletes by name out of a
    listing an unlocked reader took moments before.  ``verify_all_backups``
    and ``check_backup_freshness`` list the directory and then open each
    archive by path; a concurrent ``write_backup``'s prune unlinking
    between the listing and the open made a healthy archive read as
    corrupt ("not a readable backup: No such file or directory") -- a
    false corruption alarm on the one monitor whose alarm must be
    believed -- and two processes pruning one directory from two listings
    could each delete the other's stale prefix.  The archive write itself
    is already atomic (``os.link`` fail-if-exists), so nothing here guards
    a publish; this serializes list-then-act sequences only.

    ``_BACKUP_LOCK`` and the coverage directory's file lock are NOT taken
    here: ``write_backup`` already holds both when it prunes.  Both are
    reentrant for the holding thread (``_BACKUP_LOCK`` is an ``RLock`` and
    :func:`_backup_file_lock` depth-tracks its flock), and this lock is
    itself reentrant per directory, so a caller already holding any of them
    for this same directory composes instead of self-deadlocking -- the
    archive-in-the-coverage-directory restore is that caller.  Callers
    holding two directories' file locks take them through
    :func:`_backup_file_locks`, which orders both by resolved path in
    every process, so this lock nesting on an already-held directory is a
    depth-tracked hold rather than a second acquisition.

    The lock file lives beside the archives under the same dot-name the
    coverage lock uses: ``_stamped_archives`` only counts files with this
    module's stamped name shape, so the lock file is invisible to every
    listing, the freshness age and the retention count.  Taking the lock
    creates the directory (``_backup_file_lock`` does the same); every
    caller here has already refused a missing directory before locking,
    so creation only fires on a directory a concurrent prune just removed
    -- the listing that follows then reads it empty, which is the refusal
    those callers already give an empty directory.
    """
    key = str(archive_dir.resolve())
    depths: dict[str, int] | None = getattr(_ARCHIVE_LOCK_TLS, "depths", None)
    if depths is None:
        depths = {}
    _ARCHIVE_LOCK_TLS.depths = depths
    if depths.get(key, 0) > 0:
        # Already held by this thread for this directory: the threading
        # lock and the flock below are not reentrant, and re-taking either
        # self-deadlocks. The hold this thread already owns is the lock.
        depths[key] += 1
        try:
            yield
        finally:
            depths[key] -= 1
            if depths[key] <= 0:
                del depths[key]
        return
    # ``_BACKUP_LOCK`` first, always, when not already held by this
    # thread: it is the one lock every two-directory nesting path must
    # share, and holding it from the first directory's acquisition makes
    # a second thread's opposite nesting queue on it before it takes
    # ANY flock -- so the two threads can never each hold one directory's
    # flock and wait for the other's (the flock-first order below alone
    # deadlocks exactly there: flock(A)->flock(B) against
    # flock(B)->flock(A), with the global thread lock held past the
    # first flock by the holder and waited on by the other).  The lock
    # is an RLock, so paths that already hold it (``write_backup`` /
    # ``restore_backup`` / the drill, whose flocks were taken canonically
    # by ``_backup_file_locks``) re-enter without blocking.
    #
    # Flock before the threading lock next, always: ``restore_backup``
    # and ``write_backup`` reach this lock already holding ``_BACKUP_LOCK``
    # and both directories' flocks while the prune / read-back inside
    # takes this lock, so the flock-first order they imply is the only
    # one that cannot invert against a free-standing verify taking both
    # halves here -- with the threading lock first, that verify holds it
    # while blocking on the flock the restore holds, and the restore
    # blocks on the threading lock the verify holds: a same-process
    # two-lock deadlock.  The threading lock is taken nowhere else, so
    # acquiring the flock first makes it innermost -- the last lock taken
    # on every path.  Total order, every path: ``_BACKUP_LOCK`` -> flock
    # -> ``_ARCHIVE_DIR_LOCK``.

    # A read-only archive directory (removable media mounted read-only, a
    # copied-out backup volume) cannot take the flock's lock file, yet the
    # read-only sweeps -- ``verify``, ``verify-backups``, ``check-backup``,
    # whose help promises "It writes nothing" -- are exactly the operations
    # an operator runs against one.  The coordination this lock buys is
    # against a concurrent prune, and a directory no process here can
    # write cannot be pruned in, so the sweep proceeds under the in-process
    # locks alone.  Writers keep the refusal: ``write_backup`` and restore
    # reach this lock only to mutate, and their own writes fail on the
    # same directory with the BackupError that names it.  Only the
    # acquisition failure falls back, and only where the directory itself
    # refuses writes -- a transient lock-file error on a writable
    # directory still refuses rather than silently losing coordination.
    stack = contextlib.ExitStack()
    with stack:
        stack.enter_context(_BACKUP_LOCK)
        stack.enter_context(_ARCHIVE_DIR_LOCK)
        try:
            stack.enter_context(_backup_file_lock(archive_dir))
        except BackupError:
            if os.access(archive_dir, os.W_OK):
                raise
        depths[key] = depths.get(key, 0) + 1
        try:
            yield
        finally:
            depths[key] -= 1
            if depths[key] <= 0:
                del depths[key]


#: How many stamped archives to keep in the backup directory.  Unbounded
#: growth is the silent failure mode of a nightly job: the volume fills
#: until the backup (and then the dashboard) fails.  30 keeps a month of
#: daily backups; older archives are deleted after a successful new one.
_RETENTION_COUNT: Final = 30

#: The tightest cadence a backup schedule may declare before it must name an
#: archive older than this as overdue. Independent of the coverage-staleness
#: bound in recoverage.config (which judges the data): a dashboard can serve
#: fresh documents while every backup job has silently stopped, and the only
#: signal is the newest archive's age. 25 hours is one missed nightly run
#: plus an hour of scheduling slack; a schedule that runs less often than
#: daily names its own threshold instead of inheriting this one.
BACKUP_OVERDUE_HOURS: Final = 25

#: Every member, including metadata, has the per-member ceiling. The aggregate
#: covers payload only, so the manifest cannot push an otherwise fitting archive
#: over the total payload budget.
_MAX_MEMBER_BYTES: Final = 1 << 30
_MAX_ARCHIVE_BYTES: Final = 1 << 30


class BackupError(RecoError, RuntimeError):
    """A backup could not be taken, verified, or restored.

    One class for both directions: the caller reports the message and exits
    non-zero, and every message here names the file and the reason rather than
    raising something a reader has to translate (a ``KeyError`` from a manifest
    field, an ``OSError`` from a tar member).
    """


def _no_backup_dir(directory: Path) -> BackupError:
    return BackupError(f"no backup directory at {directory}; no backup has been taken there")


def _no_stamped_backup(directory: Path) -> BackupError:
    return BackupError(f"no stamped backup in {directory}; no backup has been taken there")


def _cannot_list_backups(directory: Path, exc: OSError) -> BackupError:
    return BackupError(f"cannot list backups in {directory}: {exc}")


def _cannot_use_backup_dir(db_dir: Path, exc: OSError) -> BackupError:
    return BackupError(f"cannot use {db_dir} as a backup directory: {exc}; make it writable")


class _BoundedTarInfo(tarfile.TarInfo):
    """Bound hidden headers: stdlib reads extension data before returning members."""

    # Python 3.15 _fromtarfile calls _frombuf; _proc_member runs before extension reads.
    def _proc_member(self, archive: tarfile.TarFile) -> tarfile.TarInfo:
        """Refuse oversized extension data before normal header dispatch."""
        if self.type in (
            tarfile.XHDTYPE,
            tarfile.XGLTYPE,
            tarfile.GNUTYPE_LONGNAME,
            tarfile.GNUTYPE_LONGLINK,
        ) and (self.size < 0 or self.size > _MAX_MEMBER_BYTES):
            raise BackupError(
                f"archive extension {self.name!r} declares {self.size} bytes, "
                f"over the {_MAX_MEMBER_BYTES}-byte limit one member may hold"
            )
        return super()._proc_member(archive)  # ty: ignore[missing-attribute]  # stdlib per-header hook absent from typeshed


@dataclass(frozen=True)
class BackupInfo:
    """What a verified archive holds, and where it was read from."""

    path: Path
    created: str
    members: tuple[tuple[str, int, str], ...]
    total_bytes: int
    #: ``(document, metadata.paths key, path)`` the archive does not carry; set by
    #: :func:`write_backup` and recomputed by :func:`verify_backup` from the
    #: archived documents, so a verified archive names what it left out the
    #: same way the write that produced it did.
    left_out: tuple[tuple[str, str, str], ...] = ()


def _manifest_digests(path: Path) -> dict[str, str] | None:
    """The manifest's member digests in *path*, or None when it has none readable.

    Only the manifest member is read: the idempotency scan compares digests,
    and reading every member would pull up to ``_MAX_ARCHIVE_BYTES`` per
    candidate archive (30 retained) just to compare names against hashes
    already in the manifest.  A candidate is only returned to
    :func:`verify_backup` by the caller, which re-reads and checks every
    member, so a manifest that lies about its digests cannot smuggle a
    corrupt archive past verification.
    """
    try:
        with tarfile.open(path, mode="r:", tarinfo=_BoundedTarInfo) as tar:
            member = tar.getmember(MANIFEST_NAME)
            if member.size > _MAX_MEMBER_BYTES:
                return None
            handle = tar.extractfile(member)
            if handle is None:
                return None
            with handle:
                raw = handle.read(member.size + 1)
            if len(raw) > member.size or json_depth_exceeds(raw):
                return None
            manifest: Any = json.loads(raw.decode("utf-8"))
    except (BackupError, OSError, ValueError, tarfile.TarError, RecursionError, KeyError) as exc:
        _log.debug(
            "backup: manifest of %r unreadable (%s: %s); treating it as no identical archive",
            str(path),
            type(exc).__name__,
            exc,
        )
        return None
    if not isinstance(manifest, dict) or manifest.get("format") != FORMAT_VERSION:
        return None
    entries = manifest.get("members")
    if not isinstance(entries, list):
        return None
    have: dict[str, str] = {}
    for entry in entries:
        if not isinstance(entry, dict):
            return None
        name = entry.get("name")
        digest = entry.get("sha256")
        if not isinstance(name, str) or not isinstance(digest, str) or name in have:
            return None
        have[name] = digest
    return have


def _find_identical_archive(
    archive_dir: Path,
    members: list[tuple[str, bytes]],
    want: dict[str, str] | None = None,
) -> Path | None:
    """Newest stamped archive whose member digests match *members*, or None.

    Compares the manifest's member digests (never the archive bytes, whose
    ``created`` stamp differs per attempt). Unreadable/non-stamped entries
    are skipped. Bounded by _RETENTION_COUNT via the directory contents:
    no ledger grows without bound.

    *want* is the digest map the caller already built for its manifest;
    passing it skips re-hashing every member on this path.
    """
    if want is None:
        want = {name: _digest(data) for name, data in members}
    try:
        candidates = _stamped_archives(archive_dir)
    except OSError as exc:
        _log.warning(
            "backup: cannot list archives in %r to find an identical one: %r",
            str(archive_dir),
            str(exc),
            extra=metrics.log_fields(
                event="backup_idempotency_failed",
                path=str(archive_dir),
                error=f"{type(exc).__name__}: {exc}",
            ),
        )
        return None
    for _instant, _name, path in reversed(candidates):
        if _manifest_digests(path) == want:
            return path
    return None


def default_backup_dir(coverage_dir: Path) -> Path:
    """Where a backup goes when nothing names a directory: ``../backups``."""
    return coverage_dir.resolve().parent / DEFAULT_BACKUP_SUBDIR


def backup_dir_from_env(coverage_dir: Path) -> Path:
    """The backup directory: ``RECOVERAGE_BACKUP_DIR``, else the default.

    Read here rather than through :mod:`recoverage.config` because this is the
    one setting the backup commands take and nothing else in the package reads
    it.  A deployment that schedules ``recoverage backup`` from cron cannot
    pass a flag, so the environment is the only channel that reaches it there.

    The name is in ``config.KNOWN_VARS`` for the same reason the fuzz knobs
    are: that set is what ``check_unknown_vars`` validates against, so a cron
    line carrying this name would otherwise be refused by every command as a
    misspelling — which is the one way an operator finds out that the schedule
    is wrong, at the hour it runs.

    A set-but-blank value is a misconfiguration, not an unset one: unit
    files and cron environments spell "not configured" as ``""``, and silently
    falling back to the default would write the archive where the operator
    does not look. Raise :class:`BackupError` so the backup command reports it
    and exits non-zero instead.
    """
    raw = os.environ.get("RECOVERAGE_BACKUP_DIR")
    if raw is None:
        return default_backup_dir(coverage_dir)
    # ``config.path_setting_error`` is the shared blank/padded verdict, the
    # invisible edges included: a padded spelling names a directory with
    # spaces (or a BOM) in it, so the archive would land where no operator
    # looks.
    from recoverage.config import path_setting_error

    if path_setting_error(raw) == "empty":
        raise BackupError("RECOVERAGE_BACKUP_DIR: set but empty (unset it, or give it a path)")
    if path_setting_error(raw) == "padded":
        raise BackupError(
            f"RECOVERAGE_BACKUP_DIR: {raw!r} carries leading or trailing whitespace; "
            "unset it, or give it a path"
        )
    try:
        return Path(raw).expanduser()
    except RuntimeError:
        raise BackupError(
            f"RECOVERAGE_BACKUP_DIR: {raw!r} expands a home directory this host cannot determine"
        ) from None


_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)

#: Epoch second bounds for the same conversion.  ``datetime.fromtimestamp``
#: goes through the C runtime and raises OSError on Windows outside roughly
#: 1970-3000, so an instant is built from the epoch by integer arithmetic
#: instead.  An out-of-range wall clock (bad RTC, frozen replay) clamps to
#: the extreme rather than taking the backup down.
_MIN_WALL_SECONDS = -62_135_596_800  # 0001-01-01T00:00:00Z
_MAX_WALL_SECONDS = 253_402_300_799  # 9999-12-31T23:59:59Z


def _epoch_plus(seconds: float) -> datetime:
    """The UTC instant *seconds* after the epoch, without a C-runtime leap.

    ``datetime.fromtimestamp`` raises OSError on Windows for instants outside
    roughly 1970-3000.  Integer seconds plus a microsecond remainder keeps
    the conversion exact and off that path; out-of-range values clamp.
    """
    # A patched clock seam can hand back an int past the float range or a
    # non-number, where ``math.isfinite``/``divmod(..., 1.0)`` raise instead
    # of clamping -- the crash this helper exists to prevent, one step
    # earlier. An int is clamped on its exact value (no float round-trip);
    # anything deciding no instant reads as the epoch, beside ``nan``.
    if isinstance(seconds, bool) or not isinstance(seconds, (int, float)):
        return _EPOCH
    if isinstance(seconds, int):
        whole = min(max(seconds, _MIN_WALL_SECONDS), _MAX_WALL_SECONDS)
        return _EPOCH + timedelta(seconds=whole)
    if not math.isfinite(seconds):
        # A bad RTC or a frozen replay can hand back inf/nan; divmod on either
        # yields nan and int() on it raises, taking the backup down over a
        # stamp it was meant to clamp.  Pin to the extreme in the direction
        # the sign names, nan to the epoch.
        whole_int = _MAX_WALL_SECONDS if seconds > 0 else _MIN_WALL_SECONDS if seconds < 0 else 0
        return _EPOCH + timedelta(seconds=whole_int)
    whole_float, frac = divmod(seconds, 1.0)
    whole = min(max(int(whole_float), _MIN_WALL_SECONDS), _MAX_WALL_SECONDS)
    # Clamping the whole seconds must not carry the fraction past the
    # extreme either: an instant just below the minimum (divmod floors it
    # to one second under the bound, with the fraction still attached)
    # rendered half a second INSIDE the range instead of clamped to it,
    # and one just above the maximum would overflow ``datetime`` outright
    # once the fraction is added.  The clamp is on the instant, so the
    # fraction only counts when its whole second survived unclamped.
    #
    # The remainder is ROUNDED to the nearest microsecond, not truncated:
    # ``frac * 1_000_000`` in binary floating point lands a hair below the
    # integer for spellings like 1767225600.29 (289999.999...), and
    # ``int()`` then stamped the instant one microsecond early
    # (``.289999`` for a clock reading of ``.29``).  Rounding half-up on
    # the already-floored fraction keeps the microsecond the reading
    # names; a carry out of the rounding rolls into the whole second,
    # which the clamp above already bounds when it survived unclamped.
    if whole != int(whole_float):
        micros = 0
    else:
        micros = math.floor(frac * 1_000_000 + 0.5)
        if micros >= 1_000_000:
            whole += 1
            micros = 0
            whole = min(whole, _MAX_WALL_SECONDS)
    return _EPOCH + timedelta(seconds=whole, microseconds=micros)


def _stamp(now: float | None = None) -> str:
    """A UTC instant, ISO-8601, for the manifest and the default archive name.

    ``clock.wall_time`` rather than ``time.time``: every instant this package
    renders or names comes from that seam, so a replay of a backup run reads
    from one clock, and a restored archive's ``created`` is comparable with
    ``restored_at`` in the same run.  ``%f`` to microseconds and ``Z`` rather
    than ``+00:00``: the name has to survive a filename limit on every host, and
    a colon in a filename is a quote on Windows.

    UTC, never the host's local time, and fixed width — this name is the
    backup directory's index.  ``docs/RECOVERY.md`` has the operator pin their
    crontab to a stated zone, and the only way that promise holds on a host
    whose ``TZ`` changes (or that observes DST) is for the name to name an
    instant rather than a wall clock reading: a local name would step an hour
    against the crontab at every transition, and two such names sort wrong
    against each other.  ``sorted()`` over the directory is the "newest backup"
    every runbook step assumes, and fixed width is what makes it the same
    order.

    The fields are formatted arithmetically, not with ``strftime``: the C
    runtime's ``%Y`` is not zero-padded on every host this package runs on
    (Windows does not pad a year below 1000), and the clamped extremes a bad
    RTC produces are year 1, so an unpadded year would write a name its own
    reader refuses for its width — a backup the freshness and prune scans
    cannot see.
    """
    instant = _instant(now)
    return (
        f"{instant.year:04d}{instant.month:02d}{instant.day:02d}"
        f"T{instant.hour:02d}{instant.minute:02d}{instant.second:02d}"
        f".{instant.microsecond:06d}Z"
    )


def _created_stamp(now: float | None = None) -> str:
    """The manifest's ``created`` field: the same instant, ISO-8601.

    Formatted from the fields for the same reason :func:`_stamp` is: a
    platform ``strftime`` that does not zero-pad ``%Y`` would write a
    ``created`` its own verifier refuses, so a backup taken under a
    pre-1000 (clamped) clock would not verify on the host that wrote it.
    """
    instant = _instant(now)
    return (
        f"{instant.year:04d}-{instant.month:02d}-{instant.day:02d}"
        f"T{instant.hour:02d}:{instant.minute:02d}:{instant.second:02d}"
        f".{instant.microsecond:06d}Z"
    )


def _created_is_instant(value: Any) -> bool:
    """Whether *value* is a ``created`` spelling this writer emits.

    The manifest is untrusted input on every read: ``created`` is the one
    field no digest covers, and :func:`_verify_archive` copied it into
    :attr:`BackupInfo.created` unchecked, so an archive carrying a number,
    a list, a calendar-impossible date or a newline verified and put that
    text into the restore refusal prose (``the archive was taken ...``) and
    the CLI's output.  Accept exactly the writer's fixed-width UTC shape
    plus the ``+00:00`` spelling ``datetime.isoformat()`` produces (the
    shape archives and fixtures written outside ``_created_stamp`` carry):
    a real calendar instant, no offset other than UTC, no other text.
    ``strptime`` right-pads a short fraction, so the fixed width is checked
    before it, as ``_archive_stamp_instant`` already does for its stamp.
    """
    if not isinstance(value, str):
        return False
    text = value[:-1] + "+00:00" if value.endswith("Z") else value
    if len(text) == len("2026-01-01T00:00:00.000000+00:00"):
        fmt = "%Y-%m-%dT%H:%M:%S.%f+00:00"
    elif len(text) == len("2026-01-01T00:00:00+00:00"):
        fmt = "%Y-%m-%dT%H:%M:%S+00:00"
    else:
        return False
    try:
        datetime.strptime(text, fmt).replace(tzinfo=UTC)
    except ValueError:
        return False
    return True


def _instant(now: float | None = None) -> datetime:
    """The one instant a backup run names, read once from the clock seam."""
    return _epoch_plus(clock.wall_time() if now is None else now)


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _fsync_dir(path: Path) -> None:
    """fsync a directory so a rename inside it survives a power loss.

    POSIX only; Windows does not attempt directory sync (NTFS flushes
    directory metadata with the file's own sync, and there is no call to
    make). A failure is a durability failure, not a warning: without the
    sync the archive name can be lost after a crash even though its bytes
    are on disk, which is exactly the "the backup ran, there is nothing
    there" case this module exists to close. Logging it and returning
    success ack'd a write that was never durable -- a cron monitor saw
    exit 0 over a recovery point a power loss was free to discard. So the
    caller sees :class:`BackupError`, the same refusal a failed file
    fsync gets, and no backup or restore reports success on a directory
    entry it could not sync. The one arm that keeps log-and-continue is
    the retention prune, whose deletions already landed: there a failed
    sync at worst resurrects a pruned name the next prune re-lists, and
    trapping the verified new archive behind it would lose more than it
    saved (see :func:`_sync_pruned_dir`).
    """
    if os.name == "nt":
        return
    try:
        descriptor = os.open(path, os.O_RDONLY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
    except OSError as exc:
        _log.warning(
            "Cannot fsync directory %r for durability: %r",
            str(path),
            str(exc),
            extra=metrics.log_fields(
                event="backup_fsync_failed",
                path=str(path),
                error=f"{type(exc).__name__}: {exc}",
            ),
        )
        raise BackupError(
            f"cannot fsync directory {path} for durability ({type(exc).__name__}: {exc}); "
            "refusing to report success over a name a crash could lose"
        ) from exc


def _sync_pruned_dir(path: Path) -> None:
    """Best-effort directory sync after a retention prune; log, never raise.

    The prune's deletions already landed and the new archive beside them
    has verified, so a sync failure here costs at most a resurrected
    pruned name the next prune re-lists -- while trapping the verified
    backup behind it (the refusal :func:`_fsync_dir` owes a publish)
    would discard a good recovery point to protect a directory entry
    whose only effect is bookkeeping. This arm is scoped to the prune
    alone; every publish, replace, and restore sync goes through
    :func:`_fsync_dir` and fails on error.
    """
    try:
        _fsync_dir(path)
    except BackupError as exc:
        # _fsync_dir already warned; name what it was: a pruned name may
        # resurrect, which the next prune re-lists -- visible here only.
        _log.warning(
            "backup: directory sync after pruning %r failed (%s); after a crash the "
            "pruned archive may reappear until the next prune",
            str(path),
            exc,
            extra=metrics.log_fields(
                event="backup_prune_sync_failed",
                path=str(path),
                error=f"{type(exc).__name__}: {exc}",
            ),
        )


def _backup_exists(path: Path) -> BackupError:
    return BackupError(
        f"backup {path} already exists; refusing to overwrite it "
        "(a repeat run must not silently replace an earlier backup)"
    )


class _PublishedOverwriteError(Exception):
    """Control flow: an overwrite publish landed; skip failure cleanup."""


def _stage_verified_candidate(directory: Path, blob: bytes) -> Path:
    """Write *blob* to a staging file in *directory* and verify it there.

    The explicit-slot replacement in :func:`_write_backup` verifies the
    candidate *before* the slot is replaced, so a blob that fails
    verification never reaches the slot name.  The manifest's member
    digests are checked by :func:`_verify_backup_unlocked`; the digest
    comparison alone cannot smuggle a corrupt archive past, because the
    published slot is verified again after publication.
    """
    directory.mkdir(parents=True, exist_ok=True)
    _sweep_stale_candidates(directory)
    last_error: BackupError | None = None
    for attempt in range(1000):
        # Deterministic staging name: pid/thread-id in the name leaked the
        # host's process/thread identity into logs and the sweep surface,
        # so two replays of one seed named different files.  Callers hold
        # the archive-directory lock for the whole stage/publish window,
        # so one candidate name per directory is uncontended; ``attempt``
        # disambiguates a leftover a killed writer left in that window.
        candidate = directory / f".candidate-{attempt}.tar"
        try:
            _atomic_write(candidate, blob)
            break
        except BackupError as exc:
            last_error = exc
            continue
    else:
        raise BackupError(
            f"cannot stage a backup candidate in {directory}: {last_error}"
        ) from last_error
    try:
        _verify_backup_unlocked(candidate)
    except BackupError as exc:
        try:
            candidate.unlink(missing_ok=True)
        except OSError as cleanup_exc:
            _log.warning(
                "backup: cannot remove staged candidate %r after a failed "
                "verification (%s: %s); it remains beside the previous archive "
                "and must not be trusted as the new backup",
                str(candidate),
                type(cleanup_exc).__name__,
                cleanup_exc,
                extra=metrics.log_fields(
                    event="backup_cleanup_failed",
                    path=str(candidate),
                    archive=candidate.name,
                    error=f"{type(cleanup_exc).__name__}: {cleanup_exc}",
                ),
            )
        raise BackupError(
            f"staged backup candidate {candidate} failed verification ({exc}); "
            "the previous archive is unchanged"
        ) from exc
    return candidate


def _remove_staging(staging: Path) -> None:
    """Remove a staged candidate, warning rather than masking the publish.

    Called from the publish ``finally`` arms: a bare ``unlink`` there lets
    a cleanup ``OSError`` (EPERM on a read-only directory, a sharing
    violation) replace the write failure that brought us there, or turn a
    successful publish into a failed one at the last step.  The sweep in
    :func:`_sweep_stale_candidates` and the failed-verification arm in
    :func:`_stage_verified_candidate` already warn-and-continue on the
    same failure; this is that arm for the publish path.
    """
    try:
        staging.unlink(missing_ok=True)
    except OSError as exc:
        _log.warning(
            "backup: cannot remove staged candidate %r (%s: %s); "
            "it remains beside the archive and must not be trusted as the new backup",
            str(staging),
            type(exc).__name__,
            exc,
            extra=metrics.log_fields(
                event="backup_cleanup_failed",
                path=str(staging),
                archive=staging.name,
                error=f"{type(exc).__name__}: {exc}",
            ),
        )


def _sweep_stale_candidates(directory: Path) -> None:
    """Remove `.candidate-*` staging files a killed writer left behind.

    Callers hold `_archive_dir_lock` on this directory for the whole
    stage/publish window, so no live stager owns a candidate here while
    this runs. A candidate whose writer was killed between `_atomic_write`
    and the caller's `finally` unlink would otherwise sit beside the
    archives forever, one full archive copy per killed run. Best-effort:
    a failed removal warns and names the file; it must not block the
    write the sweep precedes.
    """
    try:
        with os.scandir(directory) as entries:
            stale = [
                Path(entry.path)
                for entry in entries
                if entry.name.startswith(".candidate-") and entry.name.endswith(_ARCHIVE_SUFFIX)
            ]
    except OSError as exc:
        # The listing is the sweep's only input: an unreadable directory
        # (permissions, a racing rmdir) must not block the write the sweep
        # precedes — the write itself will surface the same failure with
        # its own context if the directory is truly unusable.  Warn with
        # the directory named so a stranded candidate is diagnosable, the
        # same ruling the per-file removal below holds.
        _log.warning(
            "backup: cannot list %r to sweep stale staging files (%s: %s); "
            "continuing without the sweep",
            str(directory),
            type(exc).__name__,
            exc,
            extra=metrics.log_fields(
                event="backup_cleanup_failed",
                path=str(directory),
                error=f"{type(exc).__name__}: {exc}",
            ),
        )
        return
    for path in stale:
        try:
            path.unlink()
        except OSError as exc:
            _log.warning(
                "backup: cannot remove stale staging file %r (%s: %s); remove it by hand",
                str(path),
                type(exc).__name__,
                exc,
                extra=metrics.log_fields(
                    event="backup_cleanup_failed",
                    path=str(path),
                    archive=path.name,
                    error=f"{type(exc).__name__}: {exc}",
                ),
            )


def _verify_published_backup(
    destination: Path, left_out: tuple[tuple[str, str, str], ...], previous: bytes
) -> BackupInfo:
    """Verify a just-replaced explicit slot; restore *previous* on failure.

    Caller holds the archive-directory lock.  A failed verify restores the
    previous bytes (the slot's last verified archive) by the same atomic
    overwrite, so the slot is never left holding an unverified archive
    under its final name -- which a freshness monitor reading mtime alone
    would call fresh while it cannot be restored.
    """
    try:
        info = _verify_backup_unlocked(destination)
    except BackupError as exc:
        try:
            _atomic_write(destination, previous, overwrite=True)
        except BaseException as rollback_exc:
            # The rollback IS the recovery: a failure here leaves the
            # unverified archive under its final name, which a freshness
            # monitor reading mtime alone calls fresh.  Chaining from the
            # rollback failure alone would hide the verify failure that
            # forced it, and letting the rollback error escape bare would
            # hide both causes behind one OSError — so the refusal names
            # both and chains from the rollback error, with the verify
            # failure in the message and the log.
            _log.warning(
                "backup: replacement at %r failed verification (%s) and "
                "restoring the previous archive also failed (%s: %s); the "
                "slot now holds the unverified archive and must not be "
                "trusted as a recovery point",
                str(destination),
                exc,
                type(rollback_exc).__name__,
                rollback_exc,
                extra=metrics.log_fields(
                    event="backup_verify_failed_rollback_failed",
                    path=str(destination),
                    archive=destination.name,
                    error=f"{type(exc).__name__}: {exc}",
                ),
            )
            raise BackupError(
                f"replacement at {destination} failed verification ({exc}) "
                f"and restoring the previous archive failed "
                f"({type(rollback_exc).__name__}: {rollback_exc}); the slot "
                "holds the unverified archive and must not be trusted as a "
                "recovery point"
            ) from rollback_exc
        _log.warning(
            "backup: replacement at %r failed verification (%s); "
            "restored the previous verified archive",
            str(destination),
            exc,
            extra=metrics.log_fields(
                event="backup_verify_failed_restored_previous",
                path=str(destination),
                archive=destination.name,
                error=f"{type(exc).__name__}: {exc}",
            ),
        )
        raise
    return replace(info, left_out=left_out)


# One definition: clock.replace_with_retry carries the retry arithmetic
# (see recoverage.clock); this name keeps the call sites below in the
# module-local spelling they already use.
_replace_with_retry = clock.replace_with_retry  # noqa: TID255 -- alias resolves at load, by design


def _atomic_write(path: Path, data: bytes, *, overwrite: bool = False) -> None:
    """Publish *data* at *path* through a temp file in the same directory.

    With ``overwrite=False`` (the default) the publish is fail-if-exists: a
    repeat at a stamped name is refused rather than overwriting the earlier
    backup.  With ``overwrite=True`` -- the explicit rolling slot a schedule
    owns (``--to nightly.tar``; see :func:`_write_backup`) -- the temp file
    lands by ``os.replace``, atomic on POSIX and NTFS, so a reader sees the
    previous archive or the complete new one, never a torn name.

    A half-written backup is the one artifact this whole module exists to
    prevent, so nothing is ever created in place: it lands by ``os.replace``,
    which is atomic on POSIX and on NTFS, and a reader either sees the previous
    archive or the complete new one.  The temp file is a sibling so the replace
    stays inside one filesystem, and both the file and the directory are fsynced
    before the name is published — a rename whose bytes were never flushed is a
    name pointing at nothing after a crash.

    Repeatability: unless ``overwrite``, a repeat with the same name is
    refused rather than overwriting -- ``tmp.replace(path)`` would silently
    replace an archive an earlier run wrote (the same stamp from a
    frozen/patched clock, a cron retry inside one microsecond, or a
    deliberate re-run at the same output path), losing the earlier backup.
    The fail-if-exists publish uses ``os.link`` + unlink so the check and
    the publish are one step, not a check-then-replace race between two
    backup runs.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    if not overwrite and path.exists():
        raise _backup_exists(path)
    # A deterministic temp name, exclusive-created: ``mkstemp`` drew the
    # name from OS entropy, so a replayed run's stranded temp (named in
    # the cleanup-failure warning, swept by the stale-candidate arm)
    # differed from the run it replays with no fault to diff.  Every
    # caller here holds ``_BACKUP_LOCK`` or the archive-directory lock
    # for the whole publish window, so the first name is normally free;
    # the attempt suffix only disambiguates a leftover a killed writer
    # left at the first name, and the attempt count is a function of
    # that leftover state alone -- the same convention the candidate
    # staging in ``_stage_candidate`` already holds.  ``O_EXCL`` is
    # what keeps a leftover (or a racer outside the locks) from being
    # truncated under its writer.
    fd: int | None = None
    tmp: Path | None = None
    for attempt in range(1000):
        suffix = ".tmp" if attempt == 0 else f".{attempt}.tmp"
        candidate_tmp = path.parent / f".{path.name}{suffix}"
        try:
            fd = os.open(candidate_tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            continue
        tmp = candidate_tmp
        break
    if fd is None or tmp is None:
        raise BackupError(
            f"cannot stage a temporary file for {path} in {path.parent}: "
            "1000 leftover temp names already exist there"
        )
    dst_partial = False
    try:
        try:
            fh = os.fdopen(fd, "wb")
        except BaseException:
            with contextlib.suppress(OSError):
                os.close(fd)
            raise
        with fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        if overwrite:
            _replace_with_retry(tmp, path)
            # The temp name no longer exists: it IS *path* now. Mark it
            # consumed (None, not a fabricated absolute path) so neither
            # cleanup arm unlinks a name this publish never owned. A
            # sentinel spelling such as ``/nonexistent/.replaced`` is the
            # wrong shape twice over: on Windows it resolves drive-relative
            # against the current directory's drive, and on POSIX a
            # suppress(OSError) unlink still issues a syscall at a path
            # outside the backup directory.
            tmp = None
            raise _PublishedOverwriteError
        try:
            os.link(tmp, path)
        except FileExistsError as exc:
            raise _backup_exists(path) from exc
        except OSError:
            # Windows: hard links need privilege / share the volume and
            # fail with PermissionError (EPERM) on some filesystems.
            # Fall back to an atomic exclusive create: open the
            # destination with "xb" so a repeat run still fails if a
            # winner landed first, then copy the temp bytes in.
            if os.name != "nt":
                raise
            try:
                dst = path.open("xb")
            except FileExistsError as exists_exc:
                raise _backup_exists(path) from exists_exc
            # From here *path* exists because this call created it: any
            # failure below must remove it (in the outer handler), or a
            # crash/ENOSPC mid-copy leaves a truncated archive under the
            # final name that every later run refuses as "already exists".
            dst_partial = True
            with dst, tmp.open("rb") as src_fh:
                # Streamed, not ``tmp.read_bytes()`` wholesale: the
                # archive is already held whole as ``data``, so a
                # second whole-file copy in memory doubled the peak
                # for the bytes the temp file already holds on disk.
                shutil.copyfileobj(src_fh, dst)
                dst.flush()
                os.fsync(dst.fileno())
    except _PublishedOverwriteError:
        tmp = None  # the temp name now names *path*; nothing to unlink
        try:
            _fsync_dir(path.parent)
        except BackupError:
            # The publish landed but its name is not durable, so reporting
            # success would ack a backup a crash can take.  *path* holds
            # bytes this run published (the rolling slot's previous
            # archive is already replaced) and nothing here can un-publish
            # it, so the refusal names the file for the operator instead
            # of deleting the only copy it just wrote.
            raise BackupError(
                f"cannot fsync directory {path.parent} after publishing {path}; "
                "the archive is on disk but its name is not durable: a crash could lose it. "
                "Treat this run as failed and re-run the backup"
            ) from None
        return
    except BaseException:
        # Cleanup must not mask the failure that brought us here, but a
        # failed unlink is not silent either: a partial destination left
        # under its final name is read by every later run as "already
        # exists" (the hazard dst_partial exists to prevent), and a
        # stranded temp accumulates in the backup directory.  Log both
        # before re-raising, mirroring the success-path temp unlink below.
        if dst_partial:
            try:
                path.unlink()
            except FileNotFoundError:
                pass
            except OSError as exc:
                _log.warning(
                    "backup: cannot remove partial archive %r after a failed "
                    "write: %r; it remains under its final name and every "
                    "later run will refuse it as already existing",
                    str(path),
                    str(exc),
                    extra=metrics.log_fields(
                        event="backup_cleanup_failed",
                        path=str(path),
                        error=f"{type(exc).__name__}: {exc}",
                    ),
                )
        if tmp is not None:
            try:
                tmp.unlink()
            except FileNotFoundError:
                pass
            except OSError as exc:
                _log.warning(
                    "backup: cannot remove temp file %r after a failed write: %r",
                    str(tmp),
                    str(exc),
                    extra=metrics.log_fields(
                        event="backup_cleanup_failed",
                        path=str(tmp),
                        error=f"{type(exc).__name__}: {exc}",
                    ),
                )
        raise
    if tmp is None:
        return
    try:
        tmp.unlink()
    except OSError as exc:
        _log.warning(
            "backup: cannot remove temp file %r after publish: %r",
            str(tmp),
            str(exc),
            extra=metrics.log_fields(
                event="backup_cleanup_failed",
                path=str(tmp),
                error=f"{type(exc).__name__}: {exc}",
            ),
        )
    try:
        _fsync_dir(path.parent)
    except BackupError:
        # As on the overwrite arm: the publish landed, so *path* is the
        # only copy of this run's archive.  Deleting it to report a clean
        # failure would leave nothing to retry from; naming it for the
        # operator keeps the bytes and fails the run honestly.
        raise BackupError(
            f"cannot fsync directory {path.parent} after publishing {path}; "
            "the archive is on disk but its name is not durable: a crash could lose it. "
            "Treat this run as failed and re-run the backup"
        ) from None


def _default_archive_path(directory: Path, now: float | None = None) -> Path:
    """A stamped archive name in *directory* that does not yet exist.

    The stamp alone is not a unique key: a frozen/patched clock, a cron
    retry inside one microsecond, or two runs in the same instant name the
    same file, and the fail-if-exists publish then refuses the retry — the
    first backup survives but the retry reports failure.  Probing for the
    next free suffix keeps the default path retryable: the publish still
    fails if a winner lands between probe and link, so the probe only
    picks which name to attempt, never whether to publish.
    """
    base = f"{_ARCHIVE_PREFIX}{_stamp(now)}{_ARCHIVE_SUFFIX}"
    candidate = directory / base
    if not candidate.exists():
        return candidate
    stem, dot, suffix = base.rpartition(".")
    for n in range(2, 1000):
        candidate = directory / f"{stem}-{n}{dot}{suffix}"
        if not candidate.exists():
            return candidate
    # The stamp has 10^6 subdivisions per second; a thousand collisions
    # in one instant means the directory is being written by many
    # concurrent schedulers.  Let the publish fail-if-exists and report
    # it rather than probing forever.
    return directory / base


def _document_token(db_dir: Path) -> tuple[tuple[str, int, int, int, int, int, int], ...]:
    """``(name, ino, size, mtime_ns, ctime_ns, dev, mode)`` per document.

    The identity a member read is pinned to: a rebuild that replaces a
    document (rebrew writes a fresh inode every run) or rewrites one in
    place moves at least one field, and a document added or removed moves
    the tuple's shape. Used only to tell "the directory held still for the
    whole read" from "it moved underneath it"; the bytes themselves are
    still the cap-checked read in :func:`_members`. A document that cannot
    be statted contributes no row here -- the read loop refuses it by name.
    """
    rows: list[tuple[str, int, int, int, int, int, int]] = []
    for path in sorted(db_dir.glob(COVERAGE_GLOB), key=lambda p: p.name):
        try:
            info = path.lstat()
        except OSError:
            continue
        if not stat.S_ISREG(info.st_mode):
            continue
        rows.append(
            (
                path.name,
                stat_identity(info, str(path)),
                info.st_size,
                info.st_mtime_ns,
                info.st_ctime_ns,
                info.st_dev,
                info.st_mode,
            )
        )
    return tuple(rows)


def _members(db_dir: Path) -> list[tuple[str, bytes]]:
    """``(name, bytes)`` for every coverage document in *db_dir*, name-sorted.

    An unreadable document is a refusal, not a skip: a backup that silently
    omits one target verifies cleanly yet restores to a dashboard missing
    that target — the gap is invisible until the restore that needs it.
    A scheduled job hitting a transient read error must fail loudly (and
    alert on the non-zero exit) rather than record a partial archive as
    the night's good backup.

    One backup, one snapshot: the directory's document token
    (:func:`_document_token`, names plus each file's stat identity) is
    taken before the reads and again after them, and a directory that
    moved in between -- a document replaced by a rebuild, one added, one
    removed -- is refused rather than archived. Without the second read, a
    backup overlapping an export archives half of one build and half of
    the next, and a target added mid-read is missed altogether; both
    verify cleanly (every member is a valid document, the manifest digests
    the bytes read), so the gap is invisible until a restore serves a
    mixed set. There is no snapshot pin for a portable directory -- the
    reader's one-snapshot guarantee names in-memory sets
    (:mod:`recoverage.documents`) -- so the refusal is the pin: the
    scheduled job fails loud and the next run, against a settled
    directory, archives the whole build.
    """
    before = _document_token(db_dir)
    out: list[tuple[str, bytes]] = []
    seen: dict[str, str] = {}
    total = 0
    for path in sorted(db_dir.glob(COVERAGE_GLOB)):
        # Refused before the read: a symlinked document must not be followed
        # out of the coverage directory (a dangling link is refused by name,
        # not as a read error), and a FIFO or device would block the read or
        # never end it.
        # One ``lstat`` decides symlink, kind and size: ``is_symlink()``
        # stats once to follow nothing, then ``stat()`` stats again to
        # follow the link only to refuse it -- two syscalls per document
        # where the mode bits of the single lstat carry both answers.
        try:
            info = path.lstat()
            if stat.S_ISLNK(info.st_mode):
                raise BackupError(f"coverage document {path} is a symlink; refusing to follow it")
            if not stat.S_ISREG(info.st_mode):
                raise BackupError(f"coverage document {path} is not a regular file")
            if info.st_size > _MAX_MEMBER_BYTES:
                raise BackupError(
                    f"coverage document {path} holds {info.st_size} bytes, over the "
                    f"{_MAX_MEMBER_BYTES}-byte limit one member may hold"
                )
            # The stat above is only the fast refusal; the cap is re-checked
            # on the bytes actually read.  A document a rebuild is rewriting
            # (or a writer appending between the stat and the read) can grow
            # past the stale size, and ``read_bytes()`` would hold all of it
            # in memory before anyone looked at its length.  Reading one
            # byte past the ceiling refuses the growth at the ceiling
            # instead of after allocating it.
            #
            # The running total gets the same treatment against
            # ``_MAX_ARCHIVE_BYTES``: the reader refuses an archive whose
            # members together pass that total before allocating their
            # bytes, so a write whose documents sum past it could only
            # produce an archive this package itself refuses to restore.
            # Refusing here, member by member as the total crosses, keeps
            # write and read on one ceiling and stops the read loop at the
            # first member that crosses it rather than after every
            # document is held in memory and the tar is built.
            remaining = max(min(_MAX_MEMBER_BYTES, _MAX_ARCHIVE_BYTES - total), 0)
            with path.open("rb") as handle:
                data = handle.read(remaining + 1)
            if len(data) == remaining + 1:
                if info.st_size > _MAX_MEMBER_BYTES or len(data) > _MAX_MEMBER_BYTES:
                    raise BackupError(
                        f"coverage document {path} holds {info.st_size} bytes, over the "
                        f"{_MAX_MEMBER_BYTES}-byte limit one member may hold"
                    )
                raise BackupError(
                    f"coverage documents in {db_dir} exceed the "
                    f"{_MAX_ARCHIVE_BYTES}-byte total limit one archive may hold; "
                    f"{path} crosses it"
                )
            total += len(data)
        except OSError as exc:
            raise BackupError(f"cannot read coverage document {path}: {exc}") from exc
        # Two documents whose names differ only by case are one file on a
        # case-insensitive filesystem (macOS APFS, Windows): the archive is
        # flat, so a second member with the folded name would overwrite the
        # first on restore. Refuse here rather than archive both.
        key = _name_key(path.name)
        if key in seen:
            raise BackupError(
                f"coverage documents {seen[key]!r} and {path.name!r} collide on a "
                "case-insensitive filesystem; the archive names members once"
            )
        seen[key] = path.name
        out.append((path.name, data))
    if _document_token(db_dir) != before:
        raise BackupError(
            "coverage documents changed while the backup was being read; "
            "refusing to archive a mixture of two builds. Re-run the backup "
            "when nothing is writing to the snapshot directory"
        )
    return out


def _serving_target(name: str) -> str:
    """The target id ``documents`` serves *name* under: its file-name stem.

    ``documents._rebuild`` folds the stem out of ``coverage-<target>.toml``
    (the :data:`COVERAGE_GLOB` pair) under NFC and keys the snapshot by it;
    the serving callers hand that id to ``contained_source_base``. A name
    outside the glob has no serving target and implies no tree. The pair
    is spelled literally here rather than read off ``documents``' private
    constants, the same way :func:`_is_coverage` spells it.
    """
    if not _is_coverage(name):
        return ""
    return unicodedata.normalize("NFC", name[len("coverage-") : -len(".toml")])  # fmt: skip


def _metadata_paths(
    documents: list[tuple[str, bytes]],
) -> list[tuple[str, dict[str, str], str]]:
    """Every document's ``metadata.paths`` table, as stored.

    A document that does not parse is refused rather than read as naming
    nothing: the backup would archive it and report no project input left
    out. Non-string values are refused for the same reason - the reader that
    serves them expects a path spelling.
    """
    import tomllib

    out: list[tuple[str, dict[str, str], str]] = []
    for name, data in documents:
        try:
            # ``utf-8-sig``: a BOM'd document parses here exactly as the
            # serving reader parses it, instead of the backup refusing a
            # document the dashboard read fine.
            doc = tomllib.loads(data.decode("utf-8-sig"))
        except (UnicodeError, ValueError, RecursionError) as exc:
            raise BackupError(f"cannot parse coverage document {name}: {exc}") from exc
        metadata = doc.get("metadata", {})
        if not isinstance(metadata, dict):
            raise BackupError(f"{name}: metadata is not a table")
        paths = metadata.get("paths", {})
        if not isinstance(paths, dict):
            raise BackupError(f"{name}: metadata paths is not a table")
        for key, value in paths.items():
            if not isinstance(value, str):
                raise BackupError(f"{name}: metadata.paths.{key} is {value!r}, not a path")
        # The serving target, for the implied source root ``_left_out``
        # names when the document spells no ``sourceRoot``. ``documents``
        # keys a snapshot by the NFC-folded file-name stem
        # (``coverage-<target>.toml``), and every serving caller passes
        # THAT id -- ``snapshot.target`` -- into ``contained_source_base``,
        # whose fall-back is ``src/<target>``. The document's own
        # ``target`` field is not that id: a document whose field disagrees
        # with its file name serves its sources from the file-name tree,
        # so reporting the field's tree named a project input nothing
        # reads and left the tree actually served unreported -- the
        # archive read as covering a tree the restore serves from.
        target = _serving_target(name)
        out.append((name, paths, target))  # fmt: skip
    return out


def _left_out(documents: list[tuple[str, bytes]]) -> tuple[tuple[str, str, str], ...]:
    """``(document, key, path)`` for every project input the archive does not carry.

    Every non-empty ``metadata.paths`` value, plus the source tree the server
    implies when a document names none: ``server.contained_source_base`` reads
    the fall-back ``src/<target>`` with the serving target -- the snapshot's
    file-name stem, not the document's ``target`` field (see
    :func:`_serving_target`) -- so a path-less document leaves that tree out
    exactly as one spelling ``sourceRoot`` does -- and naming nothing reported
    nothing, which read as "the archive is complete" beside the ``/src`` and
    ``/files`` panes that serve from it. The binary has no such fall-back in portable mode
    (``server.find_dll_path`` answers ``None`` without ``originalDll``), so a
    document that names none leaves no binary out to report. The implied
    entry spells key ``sourceRoot (implied)`` so a restore that re-derives
    nothing from it still names the tree to back up with the project.
    """
    left_out: list[tuple[str, str, str]] = []
    for name, paths, target in _metadata_paths(documents):
        left_out.extend((name, key, value) for key, value in sorted(paths.items()) if value)
        if not paths.get("sourceRoot") and target:
            left_out.append((name, "sourceRoot (implied)", f"/src/{target}"))
    return tuple(left_out)


def _tar_bytes(members: list[tuple[str, bytes]], manifest: dict[str, Any]) -> bytes:
    """The archive bytes: every member then the manifest, in that fixed order.

    Written into a buffer because the archive is digested whole and then
    digested again, and a buffer is what makes that second pass a re-encode of
    the same bytes rather than a second walk of the directory.
    """
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for name, data in members:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            # 0600 and a zero mtime: a coverage document holds a project's
            # symbol table, and a backup must not be the copy in a directory
            # someone else can list.  The zero stamp is what makes two backups
            # of identical documents byte-identical.
            info.mode = 0o600
            info.mtime = 0
            tar.addfile(info, io.BytesIO(data))
        body = json.dumps(manifest, indent=2, sort_keys=True).encode("utf-8")
        info = tarfile.TarInfo(MANIFEST_NAME)
        info.size = len(body)
        info.mode = 0o600
        info.mtime = 0
        tar.addfile(info, io.BytesIO(body))
    return buf.getvalue()


def _manifest(members: list[tuple[str, bytes]], created: str) -> dict[str, Any]:
    """The manifest every verify and restore is read against.

    Member digests are over the member's own bytes, so a single rewritten
    member is named rather than failing the whole archive as "corrupt".
    """
    return {
        "format": FORMAT_VERSION,
        "created": created,
        "members": [
            {"name": name, "size": len(data), "sha256": _digest(data)} for name, data in members
        ],
    }


def _require_outside_coverage_dir(db_dir: Path, destination: Path) -> None:
    """Refuse a backup whose archive lands inside the directory it backs up.

    The archive is a tar file, not a ``coverage-*.toml`` member, so a later
    backup would not copy it as a document — but leaving an archive inside
    the snapshot tree mixes backup storage with the data it protects (one
    directory delete destroys both) and puts a file a reader's glob
    directory holds that is not a document.

    A destination inside the coverage directory's PARENT is warned about
    but admitted: the default ``backups/`` sits there, and the documented
    ``/srv/backups`` layout is a sibling too, so refusing it would break
    every existing schedule. But one recursive deletion of that parent
    tree takes snapshots and backups together — the same failure-domain
    concentration, one level up — so the warning names the separate-volume
    / offsite remedy (``docs/RECOVERY.md``) on every such write instead of
    letting a sibling backup read as covered.
    """
    try:
        db_resolved = db_dir.resolve()
        resolved = destination.resolve()
    except OSError as exc:
        # Fail closed: an unresolvable destination (dangling symlink, loop,
        # permission) cannot be proven outside the coverage directory, so
        # admitting it risks the archive landing inside the data it protects.
        raise BackupError(f"cannot resolve backup destination {destination}: {exc}") from exc
    if resolved.is_relative_to(db_resolved):
        raise BackupError(
            f"backup destination {destination} is inside the coverage directory {db_dir}; "
            "backups must live outside the directory they back up, "
            "or a later restore reads its own archive as a document and one "
            "deletion removes data and backup together"
        )
    parent = db_resolved.parent
    if resolved.is_relative_to(parent):
        _log.warning(
            "backup destination %s is inside %s, the directory containing the "
            "coverage directory %s: one deletion of that tree removes data and "
            "backup together. Copy the archive to a separate volume or "
            "failure domain (see docs/RECOVERY.md)",
            _log_safe(str(destination)),
            _log_safe(str(parent)),
            _log_safe(str(db_dir)),
            extra=metrics.log_fields(
                event="backup_shares_failure_domain",
                path=str(destination),
                directory=str(parent),
            ),
        )


def _prune_old_archives(archive_dir: Path) -> None:
    """Delete stamped archives beyond _RETENTION_COUNT, oldest first.

    Only names this module writes (prefix+suffix+timestamp shape) are
    considered, so an operator's other files in the directory are never
    removed. Order is the stamped instant, not the lexicographic name:
    ``_default_archive_path`` appends ``-2``..``-999`` for same-microsecond
    collisions, so ``coverage-…000000Z-2.tar`` and ``coverage-…000000Z.tar``
    share one instant and must not be ordered by name alone when pruning.
    Best-effort: a deletion failure is logged, not raised —
    the new backup already verified and must not be reported as failed
    because the old ones could not be pruned.

    Pruning is itself a deletion path, and the oldest archive it deletes
    is the recovery point for a logical corruption discovered later
    (``docs/RECOVERY.md``: restore the newest archive that predates it).
    A prune that deletes against a directory whose retained set contains
    an unreadable survivor turns recoverable corruption into total loss,
    so every survivor is verified before any non-survivor is deleted; a
    survivor that does not verify skips the prune (logged, not raised)
    and lets the freshness monitor surface the corruption instead.
    """
    try:
        candidates = _stamped_archives(archive_dir)
    except OSError as exc:
        _log.warning(
            "backup: cannot list archives in %r to prune old ones: %r",
            str(archive_dir),
            str(exc),
            extra=metrics.log_fields(
                event="backup_prune_failed",
                path=str(archive_dir),
                error=f"{type(exc).__name__}: {exc}",
            ),
        )
        return
    if len(candidates) <= _RETENTION_COUNT:
        return
    keep = candidates[-_RETENTION_COUNT:]
    stale = [p for _instant, _name, p in candidates[:-_RETENTION_COUNT]]
    # Verify every survivor before deleting anything.  The oldest retained
    # archive is the edge a logical-corruption restore reaches for first,
    # but a corrupt survivor anywhere in the window is a recovery point
    # that restore would eventually need; pruning past it while the older
    # archives are deleted would discard the only pre-corruption copies.
    # Skip the prune and let the freshness monitor surface it instead.
    # Verifying the newest survivor instead would let a corrupt edge pass
    # the gate while the prune deletes the only archives that predate it.
    for _instant, _name, path in keep:
        try:
            # The sole caller holds the archive-directory lock; verify_backup
            # sees the thread-local depth that lock records and runs its
            # unlocked core instead of re-acquiring a non-reentrant flock.
            verify_backup(path)
        except BackupError as exc:
            _log.warning(
                "backup: skipping prune of %d archive(s) in %r: %r does not verify (%r)",
                len(stale),
                str(archive_dir),
                str(path),
                str(exc),
                extra=metrics.log_fields(
                    event="backup_prune_skipped",
                    path=str(archive_dir),
                    archive=path.name,
                    error=f"{type(exc).__name__}: {exc}",
                ),
            )
            return
    pruned: list[Path] = []
    for stale_archive in stale:
        try:
            stale_archive.unlink()
            pruned.append(stale_archive)
        except OSError as exc:
            _log.warning(
                "backup: cannot prune old archive %r: %r",
                str(stale_archive),
                str(exc),
                extra=metrics.log_fields(
                    event="backup_prune_failed",
                    path=str(stale_archive),
                    archive=stale_archive.name,
                    error=f"{type(exc).__name__}: {exc}",
                ),
            )
    if pruned:
        # The deletions are directory entries too: without the sync a
        # crash resurrects the pruned names over the retained set the
        # prune just measured (or drops a survivor's link), so the next
        # prune re-lists archives this one already counted as gone; the
        # freed names are flushed before the prune reports done.
        _sync_pruned_dir(archive_dir)
        # A retention deletion is a recovery-point deletion, and the
        # closeout is the one line an operator (or a monitor grepping
        # for it) can audit against the count check-backup later
        # refuses on. Without it the oldest pre-corruption copies
        # vanish with no record naming what was deleted.
        _log.info(
            "backup: pruned %d archive(s) beyond the %d retained in %r: %s",
            len(pruned),
            _RETENTION_COUNT,
            str(archive_dir),
            ", ".join(p.name for p in pruned),
            extra=metrics.log_fields(
                event="backup_pruned",
                path=str(archive_dir),
                count=len(pruned),
                retained=_RETENTION_COUNT,
            ),
        )


def _chunks_match(fh: Any, blob: bytes) -> bool:
    """Whether the open *fh* holds exactly *blob*, chunk by chunk.

    ``memoryview(blob)`` is sliced without copying: the previous
    ``blob[offset : offset + len(chunk)]`` materialised a fresh 1 MiB
    bytes per chunk beside *blob* itself.  The view shares *blob*'s
    storage, so chunk-wise compares allocate only the chunk just read.
    """
    view = memoryview(blob)
    offset = 0
    while True:
        chunk = fh.read(1 << 20)
        if not chunk:
            break
        if chunk != view[offset : offset + len(chunk)]:
            return False
        offset += len(chunk)
    return offset == len(blob)


def _bytes_equal(path: Path, blob: bytes) -> bool:
    """Whether *path* holds exactly *blob*, raising OSError on a read failure.

    For callers that must refuse
    an unreadable existing file rather than treat it as merely different:
    a restore that reads a clash as "differs, overwrite under --force"
    would rewrite a file it could not read. One chunk stays live, so a
    member at ``_MAX_MEMBER_BYTES`` costs a bounded buffer instead of a
    second whole-file copy beside the archive's in-memory members.

    The size guard and the open are one shape: a non-regular file whose
    stat size happens to match *blob* (a FIFO reports 0) would otherwise
    block forever in ``open("rb")`` waiting for a writer, and a symlink
    would silently compare as its target after a caller classified the
    entry itself. Both are refused as OSError here, the read failure
    they are, so no caller verdict rides on a followed link or a hang.
    """
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode):
        raise OSError(f"not a regular file: {path}")
    if info.st_size != len(blob):
        return False
    with path.open("rb") as fh:
        return _chunks_match(fh, blob)


def write_backup(db_dir: Path, destination: Path | None = None) -> BackupInfo:
    """Copy every coverage document in *db_dir* into one verified archive.

    *destination* is the file to write when it names one, else the directory
    the stamped default name lands in.  The archive is read back and verified
    through :func:`verify_backup` before this returns, so a reported backup has
    been read once already; the cost is one pass over bytes in memory.

    A directory holding no document raises :class:`BackupError` rather than
    writing an empty archive.  An empty archive verifies, and restoring it
    empties the coverage directory, which is a restore that destroys the state
    it was taken from.  The schedule that produced it wants an alert, not a
    green run.  A destination inside *db_dir* is refused for the same reason
    the default is beside it: an archive inside the tree it archives shares
    its failure domain.
    """
    if not db_dir.is_dir():
        # Refused before the lock, which creates the directory: a mistyped
        # RECOVERAGE_SNAPSHOTS left behind empty is served as a project.
        raise _nothing_to_back_up(db_dir)
    # Both directories' file locks, in canonical (resolved-path) order: a
    # concurrent restore pairing these same two directories oppositely
    # would otherwise deadlock cross-process (see _backup_file_locks).
    # The archive directory is the one _write_backup resolves the
    # destination into, derived here from the same spellings it uses.
    if destination is None:
        archive_dir = backup_dir_from_env(db_dir)
    elif destination.is_dir():
        archive_dir = destination
    else:
        archive_dir = destination.parent
    # The coverage directory is only read here, so it may be read-only
    # (snapshot media mounted read-only beside its backups): its hold
    # degrades to a no-op where no process can write it, and the archive
    # directory -- the one this operation publishes into -- keeps the
    # refusing hard lock.
    with _BACKUP_LOCK, _backup_file_locks(db_dir, archive_dir, read_only_dirs=frozenset((db_dir,))):
        return _write_backup(db_dir, destination)


def _nothing_to_back_up(db_dir: Path) -> BackupError:
    return BackupError(
        f"no {COVERAGE_GLOB} document in {db_dir}; nothing to back up. "
        "Run 'rebrew coverage export --output <directory>' first, then select that "
        "directory with RECOVERAGE_SNAPSHOTS."
    )


def _write_backup(db_dir: Path, destination: Path | None = None) -> BackupInfo:
    members = _members(db_dir)
    left_out = _left_out(members)
    if not members:
        raise _nothing_to_back_up(db_dir)
    # Resolve the destination before writing anything, so a blank backup
    # directory fails before the archive is built.  One instant names both
    # the file and the manifest field inside it, so the two cannot straddle
    # a clock step (an NTP correction between the calls would otherwise
    # name the archive by one instant and date it by another).
    now = clock.wall_time()
    stamped_default = destination is None or destination.is_dir()
    if destination is None:
        destination = _default_archive_path(backup_dir_from_env(db_dir), now)
    elif destination.is_dir():
        destination = _default_archive_path(destination, now)
    created = _created_stamp(now)
    manifest = _manifest(members, created)
    _require_outside_coverage_dir(db_dir, destination)
    # Idempotency: a retry (cron redelivery, replayed drill) whose documents
    # have not changed must converge, never mint a duplicate the retention
    # prune then spends a distinct recovery point on.  When the identical
    # archive is still the newest, returning it is the convergent form: the
    # directory after two runs is the directory after one, and freshness
    # (which judges the stamped NAME and the manifest ``created``, never
    # mtime) still reads it as the run that completed.  Below capacity an
    # identical-but-older retry republishes fresh under this run's stamp;
    # at capacity it would prune a distinct older survivor, so it refuses
    # there instead (a distinct backup is what capacity allows).  Compare
    # member digests, never blob bytes (``created`` differs per attempt),
    # and scan under the archive-directory lock so a concurrent prune
    # cannot unlink between listing, manifest read, and verify.
    if stamped_default:
        with _archive_dir_lock(destination.parent):
            found = _find_identical_archive(
                destination.parent,
                members,
                {entry["name"]: entry["sha256"] for entry in manifest["members"]},
            )
            newest = _newest_stamped_archive(destination.parent)
            # Converge only while the identical archive is still inside
            # the freshness bound a monitor would accept: an identical
            # retry days later that returns the stale archive exits 0
            # while ``check-backup`` refuses it as overdue, so the
            # schedule reads green over a backup no monitor accepts.
            # Past the bound it falls through and publishes fresh
            # (subject to the capacity refusal below).
            if found is not None and newest == found:
                found_instant = _archive_stamp_instant(found.name)
                clamped = _epoch_plus(now)
                fresh = (
                    found_instant is not None
                    and 0 <= _age_hours(clamped, found_instant) <= BACKUP_OVERDUE_HOURS
                )
                if fresh:
                    return replace(_verify_backup_unlocked(found), left_out=left_out)
        # An identical archive exists but is no longer the newest: fall
        # through and publish fresh below capacity -- unless at capacity,
        # where the fresh publish would prune a distinct older recovery
        # point a single run would have kept.  Refuse there.  With no
        # identical archive the documents are a new recovery point, which
        # is what retention makes room for.
        if newest is not None:
            try:
                _count = len(_stamped_archives(destination.parent))
            except OSError as exc:
                # Fail closed: an uncountable archive directory cannot be
                # proven below capacity, so publishing fresh would risk
                # pruning a distinct older recovery point on a guess.
                # Refuse by name instead of assuming the count is zero.
                raise BackupError(
                    f"cannot list backups in {destination.parent} to check "
                    f"retention capacity ({type(exc).__name__}: {exc}); "
                    "refusing to publish a fresh archive that could prune "
                    "a distinct older recovery point"
                ) from exc
            if _count >= _RETENTION_COUNT and found is not None and found != newest:
                raise BackupError(
                    f"identical backup is no longer the newest in {destination.parent}; "
                    "refusing to publish it fresh and prune a distinct older archive "
                    f"(retention keeps {_RETENTION_COUNT})"
                )
    blob = _tar_bytes(members, manifest)
    # The stamped-default probe above ran outside the archive-directory
    # lock, and this process holds only its own coverage directory's file
    # lock: two backup runs of DIFFERENT coverage directories sharing one
    # archive directory (or one run racing a same-instant retry the
    # identical-archive scan already passed) can both probe the same free
    # name, and the fail-if-exists publish then refuses the loser even
    # though the next suffix is free.  Re-probe and retry under that lock
    # (innermost, the order the prune below uses), bounded by the probe's
    # own suffix range; an explicit destination keeps the fail-if-exists
    # refusal, since its name was chosen, not probed.
    # Held for explicit destinations too: its identical-digests re-read
    # below otherwise races a concurrent prune unlinking between the exists
    # check and the read, and a reader of the just-published archive is
    # owed the same list-then-open exclusion verify_backup takes.
    publish_lock = _archive_dir_lock(destination.parent)
    publish_lock.__enter__()
    try:
        for _attempt in range(1000):
            try:
                _atomic_write(destination, blob)
                break
            except BackupError as publish_error:
                # A durability refusal is not a name collision: the archive
                # landed but its directory entry could not be synced, so
                # there is nothing to converge on and re-probing a fresh
                # stamped name would mint more non-durable names over the
                # same failure.  It propagates untouched -- the published
                # file stays on disk for the operator, and the run fails.
                if "not durable" in str(publish_error):
                    raise
                # An explicit destination is a rolling slot (``--to
                # nightly.tar`` in docs/RECOVERY.md): a repeat run over
                # identical member digests converges on the existing
                # archive instead of re-publishing it, and the digest
                # read cannot smuggle a corrupt archive past
                # verification -- the caller re-reads and checks every
                # member below.  Identity is the member digests, not the
                # archive bytes: the manifest's ``created`` stamp is
                # minted per attempt, so a byte compare refuses every
                # real retry whose clock moved.
                if not stamped_default and destination.is_file():
                    try:
                        identical = _manifest_digests(destination) == {
                            entry["name"]: entry["sha256"] for entry in manifest["members"]
                        }
                    except OSError as exc:
                        raise BackupError(
                            f"cannot read existing backup {destination} to check a repeat: {exc}"
                        ) from exc
                    if identical:
                        # Converge only while the existing slot is still
                        # fresh: past the overdue bound
                        # ``check-backup`` ages this slot by its manifest
                        # ``created`` and refuses it, so returning it
                        # unchanged would exit 0 nightly over a backup no
                        # monitor accepts -- the same arm the stamped
                        # default takes above.  A stale identical slot
                        # falls through and is republished fresh (its
                        # members are unchanged, so only ``created``
                        # moves); no retention point is spent, because an
                        # explicit slot is one file with no retained set.
                        existing = _verify_backup_unlocked(destination)
                        existing_dt = _manifest_created_dt(existing.created)
                        age = (
                            _age_hours(_epoch_plus(now), existing_dt)
                            if existing_dt is not None
                            else None
                        )
                        if age is not None and 0 <= age <= BACKUP_OVERDUE_HOURS:
                            return replace(existing, left_out=left_out)
                        previous = destination.read_bytes()
                        staging = _stage_verified_candidate(destination.parent, blob)
                        try:
                            _atomic_write(destination, staging.read_bytes(), overwrite=True)
                        finally:
                            _remove_staging(staging)
                        _fsync_dir(destination.parent)
                        return _verify_published_backup(destination, left_out, previous)
                    # Different bytes: this run owns the slot.  The new
                    # blob is verified at a staging name before the
                    # replace, and the previous bytes are restored if
                    # the published archive then fails verification, so
                    # the slot always holds the newest *verified*
                    # archive and never a half-published one.
                    previous = destination.read_bytes()
                    staging = _stage_verified_candidate(destination.parent, blob)
                    try:
                        _atomic_write(destination, staging.read_bytes(), overwrite=True)
                    finally:
                        _remove_staging(staging)
                    _fsync_dir(destination.parent)
                    return _verify_published_backup(destination, left_out, previous)
                if not stamped_default:
                    raise
                destination = _default_archive_path(destination.parent, now)
            except OSError as exc:
                raise BackupError(f"cannot write backup {destination}: {exc}") from exc
        else:
            raise BackupError(
                f"cannot write backup {destination}: every stamped name in "
                f"{destination.parent} was taken during this write"
            )
    finally:
        publish_lock.__exit__(None, None, None)
    # The verify and its cleanup run under the archive-directory lock
    # (re-acquired here): releasing the publish lock first let a concurrent
    # prune unlink the just-published archive between publish and verify,
    # failing a sound backup as unreadable -- and the cleanup unlink below
    # then ran with no lock against a concurrent reader's open.  The lock
    # is depth-tracked, so verify_backup/prune inside it run their unlocked
    # cores instead of re-acquiring.
    with _archive_dir_lock(destination.parent):
        return _verify_and_prune(destination, left_out)


def _verify_and_prune(destination: Path, left_out: tuple[tuple[str, str, str], ...]) -> BackupInfo:
    """Verify the just-published archive, clean it up on failure, then prune.

    Caller holds the archive-directory lock (see ``_write_backup``).
    """
    try:
        info = verify_backup(destination)
    except BackupError:
        # A failed verify must not leave the unverified archive behind: it
        # becomes the newest file in the backup directory, and a freshness
        # monitor reading mtime alone would call it fresh while it cannot
        # be restored. Remove it (best effort) so the directory holds only
        # archives that were read back once. The directory fsync already
        # happened inside ``_atomic_write`` before the name was published;
        # this second fsync covers the removal.  A removal that itself
        # fails is logged rather than swallowed: the unverified archive
        # stays behind under the final name, which is exactly the
        # fresh-but-unrestorable shape the removal exists to prevent, and
        # a silent failure here leaves the operator believing the
        # directory holds only verified archives.  The original verify
        # failure is still the one raised.
        try:
            destination.unlink()
        except OSError as exc:
            _log.warning(
                "backup: cannot remove unverified archive %r after a failed "
                "verify (%s: %s); it remains under its final name and must "
                "not be trusted as a recovery point",
                str(destination),
                type(exc).__name__,
                exc,
                extra=metrics.log_fields(
                    event="backup_cleanup_failed",
                    path=str(destination),
                    archive=destination.name,
                    error=f"{type(exc).__name__}: {exc}",
                ),
            )
        # The verify failure above is the one that must reach the
        # caller; a sync failure covering its cleanup unlink would
        # replace it with a second refusal and hide why the archive
        # was removed.  ``_fsync_dir`` already logged it.
        with contextlib.suppress(BackupError):
            _fsync_dir(destination.parent)
        raise
    # Prune only after fsync+verify: retention deletes the oldest archives,
    # so a crash before the new one's directory entry is durable must not
    # have already discarded a previous good backup.  The caller holds the
    # archive-directory lock across this too: a cross-process verifier
    # listing this directory holds the same lock across its list-then-open
    # sweep, so the prune's unlinks cannot land between its listing and
    # its opens.  (Depth-tracked: this nested hold is a no-op beyond the
    # caller's.)
    with _archive_dir_lock(destination.parent):
        _prune_old_archives(destination.parent)
    return replace(info, left_out=left_out)


def _read_archive(path: Path) -> tuple[dict[str, Any], dict[str, bytes]]:
    """The manifest and every member's bytes, or raise :class:`BackupError`.

    ONE pass over the archive: every member is pulled into memory first, and
    the manifest is read out of that same map.  Two passes over the tar (the
    manifest, then the members it names) read every member's bytes off the
    archive twice, and a restore that verifies through one pass and extracts
    through another writes the copy it did not check.

    The pull-in is BOUNDED, and the bound is checked against the tar HEADERS
    before any member's bytes are read.  ``extractfile().read()`` trusts the
    length a header declares, so an archive recoverage did not write hands the
    reader whatever size it claims to hold; a member's bytes are in memory here
    and a member the manifest never names is in memory for no reason at all.
    :data:`_MAX_MEMBER_BYTES` and :data:`_MAX_ARCHIVE_BYTES` are where that
    stops, and both refusals name the member rather than leaving a traceback in
    a scheduled job's mail.  The total is summed over the headers first because
    a per-member check alone still lets the reader hold the whole cap in memory
    before it notices the next member would cross it; the header pass reads
    fixed 512-byte blocks and no member data, so it costs nothing against the
    data pass that follows.

    Nothing is written anywhere: this is the pass a restore runs before it
    touches the coverage directory, so every refusal it can make is made before
    the first file is replaced.
    """
    members: dict[str, bytes] = {}
    try:
        with tarfile.open(path, mode="r:", tarinfo=_BoundedTarInfo) as tar:
            # Header pass: every member's declared size, no member data read.
            # Refuse an oversized member or an over-cap total here, before the
            # data pass allocates anything.
            declared: list[tarfile.TarInfo] = []
            total = 0
            for member in tar.getmembers():
                if not member.isfile():
                    continue
                if member.size < 0 or member.size > _MAX_MEMBER_BYTES:
                    raise BackupError(
                        f"{path}: member {member.name!r} declares {member.size} bytes, "
                        f"over the {_MAX_MEMBER_BYTES}-byte limit one member may hold"
                    )
                if member.name == MANIFEST_NAME:
                    declared.append(member)
                    continue
                total += member.size
                if total > _MAX_ARCHIVE_BYTES:
                    raise BackupError(
                        f"{path}: archive declares more than the {_MAX_ARCHIVE_BYTES}-byte "
                        f"total limit once {member.name!r} is counted"
                    )
                declared.append(member)

            for member in declared:
                handle = tar.extractfile(member)
                if handle is None:  # pragma: no cover - getmembers/isfile agree
                    continue
                # extractfile returns a file-like (ExFileObject) that is not
                # closed by leaving the tar; closing it releases the archive's
                # underlying descriptor on this cold CLI path per member.
                with handle:
                    payload = handle.read(_MAX_MEMBER_BYTES + 1)
                # The header sized the read above; a member that delivers more
                # than it declared is a truncated-then-appended stream, and
                # taking only the declared count would verify a prefix of the
                # member and write a file the manifest never described.
                if len(payload) > member.size:
                    raise BackupError(
                        f"{path}: member {member.name!r} holds more bytes than its header "
                        f"declares ({member.size}); the archive is malformed"
                    )
                # A tar may carry the same name twice; the map would keep the
                # last and the digest would be checked against a member whose
                # predecessor was never compared with anything.  Refuse it
                # rather than pick one.
                if member.name in members:
                    raise BackupError(
                        f"{path}: member {member.name!r} appears twice; "
                        "a recoverage backup names each member once"
                    )
                members[member.name] = payload
    except (OSError, tarfile.TarError) as exc:
        raise BackupError(f"{path} is not a readable backup: {exc}") from exc

    manifest_raw = members.get(MANIFEST_NAME)
    if manifest_raw is None:
        raise BackupError(f"{path} holds no {MANIFEST_NAME}; it is not a recoverage backup")
    try:
        if json_depth_exceeds(manifest_raw):
            raise ValueError("manifest JSON nests too deeply")
        manifest: Any = json.loads(manifest_raw.decode("utf-8"))
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise BackupError(f"{path}: {MANIFEST_NAME} is not readable JSON: {exc}") from exc

    if not isinstance(manifest, dict) or manifest.get("format") != FORMAT_VERSION:
        found = manifest.get("format") if isinstance(manifest, dict) else "?"
        raise BackupError(
            f"{path}: manifest format {found!r} is not version {FORMAT_VERSION}; "
            "a backup written by another recoverage is not restored by this one"
        )
    created = manifest.get("created")
    if not _created_is_instant(created):
        raise BackupError(
            f"{path}: manifest created {created!r} is not an ISO-8601 UTC instant; "
            "a backup this package wrote stamps it, one that does not is not trusted"
        )
    entries = manifest.get("members")
    if not isinstance(entries, list) or not entries:
        raise BackupError(f"{path}: manifest names no members")
    # The manifest is the member list's primary key: a name listed twice (or
    # under two spellings one filesystem folds to one file) would double-count
    # its bytes and, on restore, publish the second copy over the first. The
    # tar pass above refuses a name carried twice; this refuses the same
    # collision spelled in the manifest, which is the editable half.
    seen_members: dict[str, str] = {}
    manifest_names: set[str] = set()
    has_coverage = False
    documents: dict[str, bytes] = {}
    try:
        for entry in entries:
            # A non-text name keeps the original refusal precedence: it
            # raises "not a safe flat member name" ahead of the
            # duplicate/fold checks the merged loop folds in.
            if not isinstance(entry, dict) or not isinstance(entry.get("name"), str):
                if isinstance(entry, dict):
                    raise BackupError(
                        f"{path}: member name {entry.get('name')!r} is not a safe flat member name"
                    )
                raise BackupError(f"{path}: manifest member {entry!r} is not an object")
            name = entry["name"]
            folded = _name_key(name)
            if folded in seen_members:
                raise BackupError(
                    f"{path}: manifest names {seen_members[folded]!r} and {name!r} "
                    "as separate members, but they are one name on a case-insensitive "
                    "filesystem; a recoverage backup names each member once"
                )
            seen_members[folded] = name
            manifest_names.add(name)
            has_coverage = has_coverage or _is_coverage(name)
            # Names come from the archive's editable manifest. Refuse path
            # components in either platform's spelling before joining the destination.
            if (
                Path(name).name != name
                or PureWindowsPath(name).name != name
                or not _is_windows_safe_member_name(name)
                or name == MANIFEST_NAME
            ):
                raise BackupError(f"{path}: member name {name!r} is not a safe flat member name")
            data = members.get(name)
            if data is None:
                raise BackupError(f"{path}: member {name} is not a regular file")
            documents[name] = data
    except (KeyError, TypeError) as exc:
        raise BackupError(f"{path} cannot be read: {exc}") from exc

    # An archive's manifest is the COMPLETE member list, not a subset:
    # a tar member the manifest never names is bytes no digest covers,
    # and a restore that silently ignores it proves less than it claims.
    # Refuse rather than verify a subset and restore around the rest.
    unlisted = sorted(
        name for name in members if name != MANIFEST_NAME and name not in manifest_names
    )
    if unlisted:
        raise BackupError(
            f"{path}: member(s) not in {MANIFEST_NAME}: {', '.join(unlisted)}; "
            "the archive is not a recoverage backup as written"
        )
    # A manifest with no coverage document restores to an empty
    # dashboard; a referenced binary alone is not coverage.
    if not has_coverage:
        raise BackupError(
            f"{path}: manifest names no {COVERAGE_GLOB} document; "
            "a backup with no coverage document restores to an empty dashboard"
        )
    return manifest, documents


def _is_coverage(name: str) -> bool:
    """Whether *name* is spelled the way rebrew spells a coverage document.

    :data:`recoverage.documents.COVERAGE_GLOB` matched with :mod:`fnmatch`, so
    this is the same rule ``documents._stat_key`` applies to the directory and
    one glob cannot describe a member one way and read it another.
    """
    # COVERAGE_GLOB is "coverage-*.toml": for a bare filename the ``*`` has
    # no separator to exclude, so prefix+suffix is the same test fnmatchcase
    # makes, without translating the pattern on every call.
    return name.startswith("coverage-") and name.endswith(".toml")


def _verify_archive(path: Path) -> tuple[BackupInfo, dict[str, bytes]]:
    """:func:`verify_backup` and the member bytes, from ONE read of *path*.

    The bytes are returned beside the description so a restore does not open
    the archive a second time: two reads of one tar parsed twice is the same
    fact held in two places, and a member's bytes a restore then compared
    against a freshly read copy is the copy, not what :func:`verify_backup`
    just checked.
    """
    manifest, members = _read_archive(path)
    described: list[tuple[str, int, str]] = []
    for entry in manifest["members"]:
        if not isinstance(entry, dict):
            raise BackupError(f"{path}: manifest member {entry!r} is not an object")
        name = entry.get("name")
        if not isinstance(name, str):
            raise BackupError(f"{path}: manifest member name {name!r} is not text")
        data = members.get(name)
        if data is None:
            raise BackupError(f"{path}: manifest names {name}, which the archive does not hold")
        if "size" not in entry or "sha256" not in entry:
            raise BackupError(f"{path}: member {name} is missing size or sha256 in the manifest")
        size = entry["size"]
        # Size first: a length mismatch is decided by one ``len`` and needs no
        # digest pass over bytes the manifest already misdescribes; hashing
        # them anyway would pay the full member cost for a refusal one
        # comparison reaches.
        if not isinstance(size, int) or isinstance(size, bool) or len(data) != size:
            raise BackupError(f"{path}: {name} is {len(data)} bytes, manifest says {size!r}")
        digest = _digest(data)
        expected_sha = entry["sha256"]
        if not isinstance(expected_sha, str) or digest != expected_sha:
            raise BackupError(
                f"{path}: {name} does not match its manifest digest "
                f"({digest[:12]}…, manifest {str(expected_sha)[:12]}…); the backup is corrupt"
            )
        described.append((str(name), len(data), digest))
    # The same left-out report ``write_backup`` computes from the documents
    # it archived (``_left_out(members)`` at write time): derived here from
    # the verified member bytes, so an archive read back by ``verify`` names
    # the project paths it does not carry instead of an empty tuple that
    # reads as "nothing was left out".  Only coverage documents name such
    # paths (``_left_out`` parses each member it is given, and a binary
    # member is not a TOML document), so the coverage subset is the input.
    # A member that is not a parseable document (a one-byte ``coverage-x``
    # payload in a bounds fixture, for example) is digest-verified above but
    # names no paths -- the same refusal ``_metadata_paths`` applies at write
    # time, kept local to this derivation so verification of a digest-sound
    # archive is not failed by a document it never had to parse.
    coverage_documents = [
        (name, members[name]) for name, _size, _digest in described if _is_coverage(name)
    ]
    try:
        left_out = _left_out(coverage_documents)
    except BackupError as exc:
        # The archive verified digest-sound above; only the left-out
        # derivation failed (a coverage member whose metadata.paths is
        # malformed). Reading that as "nothing left out" would tell the
        # operator the archive is self-contained when it is not, so name
        # the failure instead of answering an empty tuple.
        _log.warning(
            "backup: cannot derive left-out paths for %r (%s: %s); "
            "the archive still verifies, but its project paths are unreported",
            str(path),
            type(exc).__name__,
            exc,
            extra=metrics.log_fields(
                event="backup_left_out_unreported",
                path=str(path),
                archive=path.name,
                error=f"{type(exc).__name__}: {exc}",
            ),
        )
        left_out = ()
    info = BackupInfo(
        path=path,
        created=str(manifest.get("created", "")),
        members=tuple(described),
        total_bytes=sum(size for _n, size, _d in described),
        left_out=left_out,
    )
    return info, members


def _verify_backup_unlocked(path: Path) -> BackupInfo:
    """One unlocked verify pass; callers that already hold the archive lock use this."""
    info, _members = _verify_archive(path)
    return info


def verify_backup(path: Path) -> BackupInfo:
    """Check every member of *path* against its manifest; describe what it holds.

    Raises :class:`BackupError` naming the member whose bytes do not match, so a
    corrupted archive is one named file rather than a restore that half works.
    This is the function a scheduled job calls after taking a backup, and the
    one :func:`write_backup` calls on its own output — a job that only wrote an
    archive has measured its own exit code, which is not a restore.

    The read runs under the archive-directory lock when the directory
    exists: without it a concurrent ``write_backup`` prune in another
    process could unlink *path* between here and the last member read,
    failing a healthy archive as corrupt (the false alarm the locked
    sweeps in :func:`verify_all_backups` already avoid). A caller that
    already holds that lock for *path*'s directory (the prune, the
    sweeps) runs the unlocked core instead, since the lock is not
    reentrant; ``_ARCHIVE_LOCK_TLS`` is how it knows.
    """
    depths: dict[str, int] | None = getattr(_ARCHIVE_LOCK_TLS, "depths", None)
    if depths is None:
        depths = {}
    if depths.get(str(path.parent.resolve())):
        return _verify_backup_unlocked(path)
    if path.parent.is_dir():
        with _archive_dir_lock(path.parent):
            return _verify_backup_unlocked(path)
    return _verify_backup_unlocked(path)


def _archive_stamp_instant(name: str) -> datetime | None:
    """The instant the stamped archive *name* names, or None when it names none.

    The name is ``coverage-<stamp>.tar`` as :func:`_stamp` wrote it, with an
    optional ``-<n>`` collision suffix (see :func:`_default_archive_path`).
    Only names that parse as that shape count as stamped archives, so an
    operator's other ``coverage-*.tar`` file is never mistaken for the
    backup index this module writes.
    """
    if not (name.startswith(_ARCHIVE_PREFIX) and name.endswith(_ARCHIVE_SUFFIX)):
        return None
    inner = name[len(_ARCHIVE_PREFIX) : -len(_ARCHIVE_SUFFIX)]
    if "-" in inner:
        inner, _, _suffix = inner.rpartition("-")
        if not _suffix.isascii() or not _suffix.isdigit():
            return None
        # ``_default_archive_path`` writes only ``-2`` .. ``-999`` with no
        # leading zero, and the retry number is the sort key that orders
        # same-instant archives: ``-0`` would sort before the unsuffixed
        # archive it follows, ``-1`` would tie it (leaving "newest" to
        # directory order), and ``-007``/``-1000`` are spellings no writer
        # here emits.  Refuse them like the short fraction below rather
        # than count a hand-made name as the backup index.  The length
        # bound keeps ``int()`` off an arbitrarily long digit string.
        if len(_suffix) > 3 or _suffix.startswith("0") or int(_suffix) < 2:
            return None
    # ``_stamp`` always writes a fixed-width stamp (``%f`` is six digits), and
    # ``strptime``'s ``%f`` accepts one to six, right-padding a short fraction
    # (``.99999`` reads as 999990 microseconds).  A shorter fraction is a name
    # this module never wrote, so refuse it rather than count an operator's
    # hand-made archive as the backup index.
    if len(inner) != 23 or inner[8] != "T" or inner[15] != "." or inner[22] != "Z":
        return None
    if not inner[:8].isascii() or not inner[:8].isdigit():
        return None
    if not inner[9:15].isascii() or not inner[9:15].isdigit():
        return None
    if not inner[16:22].isascii() or not inner[16:22].isdigit():
        return None
    try:
        # The fields are already known ASCII digits at known offsets, so the
        # constructor reads them directly: ``strptime`` re-parses the format
        # string per call on a listing that runs per backup/freshness
        # probe.  The constructor validates
        # the same ranges (including day-of-month and leap years), so a
        # calendar-impossible stamp refuses exactly as before.
        return datetime(
            int(inner[0:4]),
            int(inner[4:6]),
            int(inner[6:8]),
            int(inner[9:11]),
            int(inner[11:13]),
            int(inner[13:15]),
            int(inner[16:22]),
            tzinfo=UTC,
        )
    except ValueError:
        return None


def _archive_retry_number(name: str) -> int:
    """1 for ``coverage-<stamp>.tar``, *n* for its ``-<n>`` same-instant retry.

    *name* is one :func:`_archive_stamp_instant` accepted.  The number, not the
    name, orders retries: ``-`` sorts before ``.`` and ``-10`` before ``-2``.
    """
    inner = name[len(_ARCHIVE_PREFIX) : -len(_ARCHIVE_SUFFIX)]
    _stamp_part, dash, number = inner.rpartition("-")
    return int(number) if dash else 1


def _stamped_archives(directory: Path) -> list[tuple[datetime, str, Path]]:
    """Regular stamped archives in *directory*, oldest first by stamped instant."""
    # One ``scandir`` pass with the stamp parsed before any filesystem test:
    # ``glob`` + ``is_file()`` + ``is_symlink()`` stat'ed every match and
    # every non-stamped ``coverage-*.tar`` besides, and this listing runs on
    # every backup, freshness probe and prune.  ``is_file()`` with no
    # following (a symlink is not a regular file here) plus the explicit
    # symlink refusal reproduce the ``is_file() and not is_symlink()`` pair
    # in one ``d_type`` check the kernel already has.  A directory that
    # cannot be listed propagates its ``OSError`` to the callers that
    # already handle it, exactly as ``glob`` did.
    entries: list[tuple[datetime, str, Path]] = []
    with os.scandir(directory) as scan:
        for entry in scan:
            instant = _archive_stamp_instant(entry.name)
            if instant is None:
                continue
            if entry.is_symlink() or not entry.is_file(follow_symlinks=False):
                continue
            entries.append((instant, entry.name, Path(entry.path)))
    # The name is the final tiebreak: two spellings of one instant and
    # retry number (`-02` and `-2`, both carved from a directory listing
    # whose order no run controls) would otherwise order by scandir
    # order, and `_newest_stamped_archive` returns the last entry -- so
    # which file counts as newest, and which archive a freshness probe
    # verifies, would differ between two runs of one directory.
    entries.sort(key=lambda entry: (entry[0], _archive_retry_number(entry[1]), entry[1]))
    return entries


def _manifest_created_dt(created: str) -> datetime | None:
    """The instant a manifest ``created`` attests, or None when it is not one.

    Exactly the spellings :func:`_created_is_instant` accepts (the writer's
    fixed-width ``Z`` plus the ``+00:00`` isoformat spelling), so the
    freshness arm cannot age an archive the verifier refused: a
    ``strptime``-lenient spelling (``2026-1-1...``, a 1-digit fraction)
    attests no instant here either.
    """
    if not _created_is_instant(created):
        return None
    text = created[:-1] + "+00:00" if created.endswith("Z") else created
    fmt = (
        "%Y-%m-%dT%H:%M:%S.%f+00:00"
        if len(text) == len("2026-01-01T00:00:00.000000+00:00")
        else "%Y-%m-%dT%H:%M:%S+00:00"
    )
    try:
        return datetime.strptime(text, fmt).replace(tzinfo=UTC)
    except ValueError:
        return None


def _unstamped_archives(directory: Path) -> list[Path]:
    """Every regular unstamped ``*.tar`` slot in *directory*, name order.

    A symlink is not a slot, matching :func:`_stamped_archives`.  An
    unreadable directory propagates its ``OSError`` to the caller that
    already names it, exactly as a stamped listing does.
    """
    unstamped: list[Path] = []
    with os.scandir(directory) as scan:
        for entry in scan:
            if not entry.name.endswith(_ARCHIVE_SUFFIX):
                continue
            if _archive_stamp_instant(entry.name) is not None:
                continue
            if entry.is_symlink() or not entry.is_file(follow_symlinks=False):
                continue
            unstamped.append(Path(entry.path))
    unstamped.sort(key=lambda p: p.name)
    return unstamped


def _newest_unstamped_archive(directory: Path) -> Path | None:
    """Newest regular non-stamped ``*.tar`` archive, or None.

    The explicit-``--to`` fallback for :func:`check_backup_freshness`: a
    schedule writing ``nightly.tar`` produces no name a stamp can age, so
    its freshness is read off the manifest ``created`` instead.  Newest is
    the manifest instant, not the mtime -- a touched or copied file must
    not read as a just-taken backup.  Only a file whose manifest parses as
    this package's format proves it is a backup; a format-matching archive
    that fails verification still counts when no verifiable one does, so
    the caller's verify pass names the corrupt explicit archive rather
    than reporting an empty directory.  When nothing parses, the sole
    regular ``.tar`` is that candidate -- a backup directory holds
    archives, so its one ``.tar`` is the explicit schedule's file, corrupt
    or not -- and more than one unverifiable ``.tar`` with nothing aged is
    no backup this monitor can judge.  A symlink
    is not a backup, matching :func:`_stamped_archives`.
    """
    try:
        with os.scandir(directory) as scan:
            entries = list(scan)
    except OSError as exc:
        # Same rule as :func:`_newest_stamped_archive`: an unreadable
        # directory is not an empty one.  Returning None here would let
        # ``check_backup_freshness`` report "no stamped backup" for a
        # permission loss, and the refusal would name the wrong fault.
        _log.warning(
            "Cannot list backup directory %r for unstamped archives: %r",
            str(directory),
            str(exc),
            extra=metrics.log_fields(
                event="backup_list_failed",
                path=str(directory),
                error=f"{type(exc).__name__}: {exc}",
            ),
        )
        raise BackupError(f"cannot list backup directory {directory}: {exc}") from exc
    best: tuple[datetime, Path] | None = None
    fallback: Path | None = None
    sole: Path | None = None
    sole_count = 0
    for entry in entries:
        name = entry.name
        if not name.endswith(_ARCHIVE_SUFFIX):
            continue
        if _archive_stamp_instant(name) is not None:
            continue
        if entry.is_symlink() or not entry.is_file(follow_symlinks=False):
            continue
        path = Path(entry.path)
        sole = path
        sole_count += 1
        try:
            info = verify_backup(path)
        except BackupError as exc:
            with_digest = _manifest_digests(path) is not None
            _log.debug(
                "backup: unstamped archive %r does not verify (%s: %s)%s",
                str(path),
                type(exc).__name__,
                exc,
                "; kept as digest-only fallback" if with_digest and fallback is None else "",
            )
            if with_digest and fallback is None:
                fallback = path
            continue
        created_dt = _manifest_created_dt(info.created)
        if created_dt is None:
            continue
        # The name breaks an equal-instant tie, so the winner is a function
        # of the directory's contents alone: ``scandir`` order is the
        # filesystem's, and a strict ``>`` kept whichever of two equally
        # new archives it met first -- the same directory listing in a
        # different order answered a different newest backup, which a
        # replay from a seed cannot reproduce.  The greatest name wins,
        # matching the stamped arm's sort, where the stamp is the name.
        if best is None or (created_dt, path.name) > (best[0], best[1].name):
            best = (created_dt, path)
    if best is not None:
        return best[1]
    if fallback is not None:
        return fallback
    return sole if sole_count == 1 else None


def _check_explicit_backup_freshness_locked(
    directory: Path, archive: Path, max_age_hours: float
) -> None:
    """Freshness for a directory holding only explicit-``--to`` archives.

    The manifest ``created`` is the age index here because the name carries
    no stamp; it is never trusted alone -- the archive is read back first,
    so a corrupt newest refuses by name like the stamped arm.  Only the
    newest explicit archive gates: retention pruning covers stamped names
    only, and an explicit destination is one operator-chosen file, so
    there is no retained set to re-prove (``verify <archive>`` proves any
    other explicit copy).
    """
    try:
        info = _verify_backup_unlocked(archive)
    except BackupError as exc:
        raise BackupError(
            f"newest backup {archive} in {directory} does not verify and cannot be restored: {exc}"
        ) from exc
    clamped = _epoch_plus(clock.wall_time())
    created_dt = _manifest_created_dt(info.created)
    if created_dt is None:
        raise BackupError(
            f"newest backup {archive} in {directory} does not verify and cannot be "
            f"restored: manifest created {info.created!r} is not an ISO-8601 UTC instant"
        )
    created_age = _age_hours(clamped, created_dt)
    if created_age < 0:
        raise BackupError(
            f"newest backup {archive} in {directory} is stamped {-created_age:.1f}h in "
            "the future; the system clock or the archive cannot be trusted"
        )
    if created_age > max_age_hours:
        raise BackupError(
            f"newest backup {archive} in {directory} was taken {created_age:.1f}h ago "
            f"(manifest created {info.created}), past the {max_age_hours}h overdue "
            "bound; the backup schedule may have stopped"
        )


def _newest_stamped_archive(directory: Path) -> Path | None:
    """The newest stamped archive file in *directory*, or None.

    Only regular files with this module's own name shape count: a symlink
    pointing at an archive is not itself a backup (the prune path and the
    document reader both refuse symlinks), and counting it let a link named
    like a fresh archive pass a freshness monitor for bytes nobody wrote.

    Newest is the instant the NAME stamps, not the file's mtime.  The name
    is a UTC instant :func:`_stamp` wrote; a clock step (an NTP correction,
    a manual change, a host restored from a snapshot) moves the filesystem
    mtime of the next write with it, so keying on mtime let an older-named,
    later-written archive outrank the newest one the name indexes — the
    freshness monitor then read the wrong archive, twice over (its age, and
    the archive ``check_backup_freshness`` verifies).  A name that does not
    parse as a stamp is skipped, so a hand-made ``coverage-*.tar`` never
    becomes "newest" by carrying a fresh mtime.
    """
    try:
        stamped = _stamped_archives(directory)
    except OSError as exc:
        _log.warning(
            "Cannot list backup directory %r for newest archive: %r",
            str(directory),
            str(exc),
            extra=metrics.log_fields(
                event="backup_list_failed",
                path=str(directory),
                error=f"{type(exc).__name__}: {exc}",
            ),
        )
        raise BackupError(f"cannot list backup directory {directory}: {exc}") from exc
    if not stamped:
        return None
    return stamped[-1][2]


def newest_archive_age_hours(directory: Path) -> float | None:
    """Age in hours of the newest stamped archive in *directory*, or None.

    None when the directory holds no stamped archive: no backup has ever
    run there, which is the loudest missing-backup signal and the one a
    scheduled-job monitor must not confuse with a fresh one.  An unreadable
    directory raises :class:`BackupError` via :func:`_newest_stamped_archive`
    rather than reading as "no backup taken", so a permission loss cannot
    masquerade as an empty directory.
    Only names this module writes are considered, so an operator's other
    files never count as a backup. Read through the clock seam so a test
    drives the overdue crossing from a patched clock.

    The listing runs under the archive-directory lock when the directory
    exists -- the same lock ``check_backup_freshness`` and
    ``verify_all_backups`` hold for theirs -- so a concurrent
    ``write_backup`` prune cannot unlink the newest archive between the
    listing and the age read below and make a healthy directory read as
    having no backup (or a torn age basis).  A missing directory keeps
    the unlocked read, which refuses as unreadable exactly as before.
    """
    if directory.is_dir():
        with _archive_dir_lock(directory):
            return _newest_archive_age_hours_locked(directory)
    return _newest_archive_age_hours_locked(directory)


def _age_hours(clamped: datetime, instant: datetime) -> float:
    """Hours from *instant* to *clamped*, in exact integer nanoseconds.

    ``total_seconds()`` returns a float whose spacing at a year-9999
    span (~3e11 s) is tens of microseconds, so an age one microsecond
    past a bound at that magnitude rounds onto the bound and passes.
    The timedelta fields are exact ints for every span ``datetime``
    spans; the division by the nanoseconds in an hour is the one float
    conversion.
    """

    def _ns(moment: datetime) -> int:
        delta = moment - _EPOCH
        return (delta.days * 86400 + delta.seconds) * 1_000_000_000 + delta.microseconds * 1000

    return (_ns(clamped) - _ns(instant)) / 3_600_000_000_000


def _newest_archive_age_hours_locked(directory: Path) -> float | None:
    """``newest_archive_age_hours`` under (or without) the archive-directory lock."""
    newest = _newest_stamped_archive(directory)
    if newest is None:
        return None
    instant = _archive_stamp_instant(newest.name)
    if instant is None:
        return None
    # ``_epoch_plus`` on the same clock reading: ``divmod``/``int`` on a
    # non-finite float raises ``ValueError`` (nan/inf), and ``seconds``
    # alone at present-day magnitudes rounds the sub-second remainder
    # away, which is what the split exists to avoid.  The clamped
    # instant keeps a frozen/bad wall clock comparable instead of
    # taking the freshness probe down with it.
    clamped = _epoch_plus(clock.wall_time())
    age = _age_hours(clamped, instant)
    # Same future-stamp refusal as the freshness monitor: a negative age
    # is not a measurement, and clamping it to 0.0 reads a clock ahead of
    # real time as a just-taken backup. The None this returns is second
    # duty (no stamped archive, an unparseable stamp, a future stamp), so
    # say which one fired: a caller reading None as "no backup has ever
    # run" must not also swallow a clock ahead of real time silently.
    if age >= 0:
        return age
    _log.warning(
        "newest backup in %r is stamped %.1fh in the future; "
        "its age is not checked (the system clock or the archive name cannot be trusted)",
        str(directory),
        -age,
        extra=metrics.log_fields(
            event="backup_future_stamp",
            path=str(directory),
            future_hours=-age,
        ),
    )
    return None


def check_backup_freshness(directory: Path, *, max_age_hours: float = BACKUP_OVERDUE_HOURS) -> None:
    """Raise BackupError when *directory* holds no fresh stamped archive.

    The silent-failure arm a scheduled backup needs: a job that stops
    running still exits nothing, so the directory records it as the newest
    archive ageing past the cadence. A missing directory or an empty one
    is the same refusal, naming the directory so a cron alert says where
    the backup was expected rather than that a file was absent.

    A bound that is not a finite, non-negative number is refused rather
    than compared: ``inf`` and ``nan`` compare False against every age, so
    a monitor handed either reads a stale backup as fresh and exits 0
    forever — the one failure this command exists to catch, masked by its
    own argument. A negative bound fails every archive, including a fresh
    one, which is a false alarm from the same unguarded spelling. A bool, a
    non-number, or an int past the float range (``10**400``) raises inside
    ``math.isfinite`` instead of answering False; the CLI already refuses a
    wider-than-float bound at parse time, so the same refusal here keeps a
    direct caller from crashing the monitor or reading ``True`` as a
    one-hour bound.
    """
    bound: float | None = None
    if isinstance(max_age_hours, (int, float)) and not isinstance(max_age_hours, bool):
        try:
            bound = float(max_age_hours)
        except OverflowError:
            bound = None
    if bound is None or not math.isfinite(bound) or bound < 0:
        raise BackupError(
            f"invalid --max-age-hours {max_age_hours!r}: "
            "must be a finite, non-negative number of hours"
        )
    max_age_hours = bound
    if not directory.is_dir():
        raise _no_backup_dir(directory)
    # The listing, the age and the read-back run under the archive-
    # directory lock: a concurrent ``write_backup`` in another process
    # prunes by name out of its own listing, and pruning the newest
    # archive between this listing and the verify below read as
    # corruption in the backup that is not corrupt.
    with _archive_dir_lock(directory):
        return _check_backup_freshness_locked(directory, max_age_hours)


def _check_backup_freshness_locked(directory: Path, max_age_hours: float) -> None:
    # One listing serves both the age and the newest path: listing twice
    # (``newest_archive_age_hours`` then ``_newest_stamped_archive``) re-globs
    # and re-parses every stamp for one filename.  The empty-listing and
    # unreadable-directory arms are _newest_stamped_archive's own, so the
    # refusals stay word-for-word what they were.
    newest = _newest_stamped_archive(directory)
    if newest is None:
        # An explicit ``--to nightly.tar`` schedule writes no stamped name,
        # so a stamped-only monitor refuses a directory whose backup is in
        # fact fresh -- and an operator following the runbook would learn
        # to ignore the monitor.  Fall back to the newest regular
        # ``*.tar`` archive the manifest can age; a directory with
        # neither is the same refusal as an empty stamped set.
        newest = _newest_unstamped_archive(Path(directory))
        if newest is None:
            raise _no_stamped_backup(directory)
        _check_explicit_backup_freshness_locked(Path(directory), newest, max_age_hours)
        return
    instant = _archive_stamp_instant(newest.name)
    if instant is None:
        raise _no_stamped_backup(directory)
    # Same non-finite guard ``newest_archive_age_hours`` takes via
    # ``_epoch_plus``: ``divmod``/``int`` on nan/inf raises ValueError, which
    # escaped this monitor as a traceback instead of a BackupError refusal
    # (a bad RTC must read as an overdue/unverifiable backup, not a crash
    # with no message naming the directory).
    clamped = _epoch_plus(clock.wall_time())
    age = _age_hours(clamped, instant)
    if age < 0:
        # A stamp ahead of the wall clock (bad RTC run ahead, a restored
        # tree from a later date) names no measured age: clamping it to
        # 0.0 read a future verdict as a fresh backup forever, because
        # the clamp stays at 0.0 until the clock catches the stamp. The
        # monitor must refuse rather than pass an unchanged schedule.
        raise BackupError(
            f"newest backup in {directory} is stamped {-age:.1f}h in the future; "
            "the system clock or the newest archive name cannot be trusted"
        )
    if age > max_age_hours:
        raise BackupError(
            f"newest backup in {directory} is {age:.1f}h old, past the "
            f"{max_age_hours}h overdue bound; the backup schedule may have stopped"
        )
    # Age alone is not freshness: a corrupt or truncated newest archive is the
    # backup that will fail the restore, and it must fail this monitor too.
    # The check that makes a backup a backup is reading it back. The whole
    # retention set is read back, not only the newest: the oldest retained
    # archive is the recovery point a logical-corruption restore reaches
    # for (``docs/RECOVERY.md``), and a monitor that passes while it is
    # corrupt reports fresh backups with no usable recovery point.
    try:
        info = _verify_backup_unlocked(newest)
    except BackupError as exc:
        raise BackupError(
            f"newest backup in {directory} does not verify and cannot be restored: {exc}"
        ) from exc
    try:
        stamped = _stamped_archives(directory)
    except OSError as exc:
        raise _cannot_list_backups(directory, exc) from exc
    for _instant, _name, archive in stamped:
        if archive == newest:
            continue
        try:
            _verify_backup_unlocked(archive)
        except BackupError as exc:
            raise BackupError(
                f"backup {archive} in {directory} does not verify and cannot be restored: {exc}"
            ) from exc
    # A mixed directory -- a stamped schedule plus an explicit rolling slot
    # an operator also restores from -- needs the same read-back for the
    # slot, or a corrupt ``nightly.tar`` passes this monitor beside a
    # healthy stamped set and fails only at its restore.  Age still reads
    # the stamped arm alone: the fallback's manifest-age verdict gates a
    # directory with no stamped archive only, so a fresh slot cannot
    # mask an overdue stamped set, and an old slot beside a fresh stamped
    # set is a stale copy, not a stopped schedule.
    try:
        unstamped = _unstamped_archives(directory)
    except OSError as exc:
        raise _cannot_list_backups(directory, exc) from exc
    for archive in unstamped:
        try:
            _verify_backup_unlocked(archive)
        except BackupError as exc:
            raise BackupError(
                f"backup {archive} in {directory} does not verify and cannot be restored: {exc}"
            ) from exc
    # The filename stamp is the age index above, but it is only a name:
    # a restored or renamed archive whose bytes are weeks old under a
    # fresh-looking stamp passed this monitor as a just-taken backup
    # while the schedule had stopped.  The manifest's own ``created``
    # (written from the same instant as the stamp) is the second
    # reading of the same fact, so a created age past the bound
    # refuses even when the name reads fresh.  Only the stale
    # direction refuses: an explicit destination may legitimately be
    # named otherwise, and a created ahead of the patched/real clock
    # is the future-stamp arm's business, not this one's.
    created_text = info.created[:-1] + "+00:00" if info.created.endswith("Z") else info.created
    created_dt: datetime | None = None
    for _fmt in ("%Y-%m-%dT%H:%M:%S.%f+00:00", "%Y-%m-%dT%H:%M:%S+00:00"):
        try:
            created_dt = datetime.strptime(created_text, _fmt).replace(tzinfo=UTC)
            break
        except ValueError:
            continue
    if created_dt is None:
        raise BackupError(
            f"newest backup in {directory} does not verify and cannot be restored: "
            f"manifest created {info.created!r} is not an ISO-8601 UTC instant"
        )
    created_age = _age_hours(clamped, created_dt)
    if created_age > max_age_hours:
        raise BackupError(
            f"newest backup in {directory} was taken {created_age:.1f}h ago "
            f"(manifest created {info.created}), past the {max_age_hours}h overdue "
            "bound, though its filename reads fresh; the backup schedule may "
            "have stopped"
        )
    # The oldest retained archive is the other recovery edge: a logical
    # corruption discovered late is restored from the oldest archive that
    # predates it, which may sit unread for the whole retention window
    # while this monitor passes on the newest alone.  Verify it here so
    # the archive the worst incident needs is re-proved daily, not at
    # that incident.
    stamped = _stamped_archives(directory)
    survivors = stamped[-_RETENTION_COUNT:] if stamped else []
    if len(survivors) > 1:
        oldest = survivors[0][2]
        try:
            _verify_backup_unlocked(oldest)
        except BackupError as exc:
            raise BackupError(
                f"oldest retained backup in {directory} does not verify and "
                f"cannot be restored: {exc}"
            ) from exc


def verify_all_backups(directory: Path) -> list[Path]:
    """Verify every stamped archive in *directory*; return their paths.

    The one-pass monitor :func:`check_backup_freshness` verifies every
    stamped archive in the retention set, newest and oldest included.
    Retention keeps 30: ``check-backup`` already reads back every one of
    them, so this command is the explicit proof a drill or a scheduled
    re-proof runs on its own, rather than the monitor's only coverage of
    the archives between the newest and the oldest retained one; a corrupt
    archive in that middle range fails here instead of surfacing at the
    restore that reaches for it (``docs/RECOVERY.md``: restore the newest
    archive that predates the corruption), after the next backup's prune can
    delete the good archives around it.

    An explicit-``--to`` schedule writes no stamped name, so a directory
    holding only unstamped ``*.tar`` archives verifies those instead
    (each regular one must verify); a directory holding both verifies
    both, so a corrupt rolling slot cannot hide behind a healthy
    stamped set.  A directory with neither keeps the stamped refusal
    that names it.
    """
    if not directory.is_dir():
        raise _no_backup_dir(directory)
    # The listing and every open run under the archive-directory lock: a
    # concurrent prune unlinking an archive between the listing and its
    # open read as corruption in a healthy backup, the false alarm this
    # monitor exists to avoid raising.
    with _archive_dir_lock(directory):
        try:
            stamped = _stamped_archives(directory)
        except OSError as exc:
            raise _cannot_list_backups(directory, exc) from exc
        try:
            unstamped = _unstamped_archives(directory)
        except OSError as exc:
            raise _cannot_list_backups(directory, exc) from exc
        if not stamped and not unstamped:
            raise _no_stamped_backup(directory)
        for _instant, _name, archive in stamped:
            _verify_backup_unlocked(archive)
        for archive in unstamped:
            _verify_backup_unlocked(archive)
        return [archive for _instant, _name, archive in stamped] + unstamped


def drill_restore(archive: Path, drill_dir: Path) -> tuple[list[Path], BackupInfo]:
    """Restore *archive* into a fresh *drill_dir*; return its paths and info.

    The info is the verified archive the drill read -- the same
    :func:`_verify_archive` pull the restore publishes from -- so its
    ``left_out`` is the project-input scope the drill proved, named in
    the CLI's JSON and text verdicts. A drill that reported only bytes
    landing let an archive whose scope had drifted (a renamed binary,
    a repointed source root) pass green while the inputs beside the
    project it no longer covered went unnamed.

    The drill-only restore: like :func:`restore_backup` the archive is
    verified in full before anything is written, and the drill directory
    must be empty, so a drill can never overwrite the live snapshot
    directory it was pointed at by mistake. A non-empty drill directory
    is refused rather than merged, so a drill dirtied by a previous run
    reads as a hygiene error instead of silently re-proving a stale set.
    The restored bytes go through the same atomic publish
    :func:`restore_backup` uses.

    Repeatability: the rerun of a completed drill (a scheduled drill
    replayed by its scheduler, a retry after the first answer was lost)
    converges when the directory already holds exactly this archive's
    members byte for byte — the proof the operator asked for is still
    true, and the first run already landed it. The rerun of a drill
    killed mid-publish converges too: a strict subset of the archive's
    members, each already holding the archive's bytes, is a partial
    first run, and the restore below publishes only the missing
    members (the matching ones stay untouched by the idempotent-skip
    in :func:`_restore_backup`), leaving the directory holding exactly
    the archive's members — the same state one uninterrupted run
    reaches, so a crash-restarted drill is indistinguishable from one
    that never died. Any other entry, or a document whose bytes differ
    from the archive's, is refused as a dirty drill: converging on a
    subset of the directory by deleting what a retry did not write
    could drop an operator's files, so the refusal stays the answer
    for everything but the converged and partial states.
    """
    # Verify here, once: the comparison below needs the archive's member
    # bytes, and the restore reuses this verified pull instead of opening
    # the archive a second time.  The pull holds the archive's directory
    # lock: a prune of that directory (a concurrent ``write_backup``)
    # unlinking the archive between the open and the last member read
    # would otherwise fail a healthy drill as corrupt.  The restore runs
    # under the drill directory's locks, which do not include this one:
    # a second, unlocked verify there read the same prune window the
    # first pull closed, failing a healthy drill as corrupt.
    if archive.parent.is_dir():
        with _archive_dir_lock(archive.parent):
            info, members = _verify_archive(archive)
    else:
        # No directory to lock (the lock would create it): the read fails
        # as not-readable exactly as it did unlocked.
        info, members = _verify_archive(archive)
    return _drill_into(archive, drill_dir, info, members), info


def _drill_into(
    archive: Path, drill_dir: Path, info: BackupInfo, members: dict[str, bytes]
) -> list[Path]:
    """The emptiness/converged check and the restore it guards, under one lock.

    The check and the restore must hold ``_BACKUP_LOCK`` and the advisory
    file lock together: ``restore_backup`` takes both, but a drill restoring
    into an EMPTY directory releases them between the emptiness check here
    and the restore's own lock, and a second drill into the same directory
    can land its documents in that window. The first drill then proceeds
    under its lock over a directory it saw empty -- silently re-proving
    over the other's set -- or, when the other set differs, its restore
    hits the clashing/rollback refusal for a directory the first drill
    never chose to roll over. Holding the locks across check-and-restore
    serializes concurrent drills into one directory: the second waits,
    then sees the converged state the first left and converges on the
    comparison, exactly as a rerun does. ``restore_backup`` re-acquires
    the same locks, so the restore runs under :func:`_restore_backup`
    directly rather than re-taking them.
    """
    with _BACKUP_LOCK, _backup_file_lock(drill_dir):
        return _drill_under_lock(archive, drill_dir, info, members)


def _drill_under_lock(
    archive: Path, drill_dir: Path, info: BackupInfo, members: dict[str, bytes]
) -> list[Path]:
    if drill_dir.exists():
        if not drill_dir.is_dir():
            raise BackupError(
                f"refusing to drill into {drill_dir}: not a directory; "
                "point the drill at a fresh directory"
            )
        try:
            # The file lock taken above lives in this directory while held;
            # it is this drill's own lock file, not an entry a previous run
            # left, so it neither dirties the directory nor breaks convergence.
            entries = sorted(
                entry for entry in drill_dir.iterdir() if entry.name != _BACKUP_LOCK_NAME
            )
        except OSError as exc:
            raise BackupError(f"cannot list drill directory {drill_dir}: {exc}") from exc
        if entries:
            if _is_converged_drill(entries, members):
                return [drill_dir / name for name in sorted(members)]
            if _is_partial_drill(entries, members):
                # A first run killed mid-publish (its process died
                # between two member renames): it landed a strict
                # subset, byte for byte. Fall through to the restore,
                # which skips the members already holding the archive's
                # bytes and publishes only the missing ones, so the
                # rerun converges on exactly the state one run leaves.
                return _restore_backup(archive, drill_dir, info=info, members=members)
            listed = ", ".join(str(p) for p in entries[:5])
            more = "" if len(entries) <= 5 else f", and {len(entries) - 5} more"
            raise BackupError(
                f"refusing to drill into {drill_dir}: it already holds {len(entries)} "
                f"entr(ies) ({listed}{more}); a drill needs a fresh directory so a "
                "stale set cannot pass as restored"
            )
    else:
        try:
            drill_dir.mkdir(parents=True)
        except OSError as exc:
            raise BackupError(f"cannot create drill directory {drill_dir}: {exc}") from exc
    return _restore_backup(archive, drill_dir, info=info, members=members)


def _drill_entries_match_members(entries: list[Path], members: dict[str, bytes]) -> bool:
    """Whether every *entry* is a regular file holding its *members* bytes.

    The shared body of the converged and partial drill verdicts: a
    symlink or a directory is not a document this restore writes, and a
    differing or unreadable byte is a dirty drill, not a match. Callers
    settle the name set first (exact for converged, non-empty strict
    subset for partial), so this only answers the bytes.
    """
    for entry in entries:
        if entry.is_symlink() or not entry.is_file():
            return False
        want = members[entry.name]
        try:
            if not _bytes_equal(entry, want):
                return False
        except OSError:
            return False
    return True


def _is_converged_drill(entries: list[Path], members: dict[str, bytes]) -> bool:
    """Whether *entries* are exactly *members*, byte for byte.

    The rerun of a finished drill converges only on the state the first
    run left: the same names and the same bytes. A differing document is
    a dirty drill the refusal must still catch — a stale set edited
    after the first drill must not re-prove the archive — and any extra
    entry is one a drill cannot adopt. Only regular files count;
    a symlink or a directory is not a document this restore writes.
    """
    if {entry.name for entry in entries} != set(members):
        return False
    return _drill_entries_match_members(entries, members)


def _is_partial_drill(entries: list[Path], members: dict[str, bytes]) -> bool:
    """Whether *entries* are a non-empty strict subset of *members*, byte for byte.

    The state a drill killed between two member renames leaves: some
    members landed, the rest never did, every landed one unmodified
    since (a tampered or extra entry is a dirty drill, not a partial
    one). Exactly one shape qualifies — no extra names, no differing
    bytes, nothing missing from the archive's side — so adopting it
    can only complete a publish the archive itself defines, never
    merge a foreign file into the proof. The empty directory is not
    partial (it is the fresh drill the caller already allows), and the
    full set is :func:`_is_converged_drill`'s case, checked first.
    """
    if not entries or not {entry.name for entry in entries} < set(members):
        return False
    return _drill_entries_match_members(entries, members)


def restore_backup(archive: Path, db_dir: Path, *, force: bool = False) -> list[Path]:
    """Put every verified member of *archive* into *db_dir*; return the paths.

    Archive and destination validation finish before publication. Files are
    published one at a time; handled failures attempt rollback. If rollback
    fails, the error identifies the retained originals for manual recovery.

    ``force`` permits replacing differing archived files and removing stale
    coverage documents. A corrupt archive, an unsafe member name and an
    unreadable file are still refusals. Archived members can include original
    binaries as well as coverage documents.

    A leftover staging directory from a killed restore (process or machine
    crash between publication steps) is refused rather than overwritten —
    except under ``force``, where the interrupted run's outcome is already
    decided: the caller has asked for the archive's state over whatever
    differs in *db_dir*, and the pre-restore originals in ``previous/`` are
    exactly what ``force`` discards everywhere else. A forced rerun
    therefore converges straight through the leftover instead of demanding
    a manual clear that discards the same bytes, naming the retained
    directory in a warning. Without ``force`` the refusal stands: its
    ``previous/`` files may be the only copy of the pre-restore state, and
    a non-forced rerun must never silently destroy it. The error names the
    directory; recovery is to inspect ``previous/`` and retry after it is
    cleared by hand, or re-run with ``--force`` to discard it.

    Coverage documents in *db_dir* the archive does not hold are removed
    (under ``force``) as part of the restore: the restored set is the
    archive's set, so a target deleted from the source or added by a bad
    build does not survive. Non-coverage files absent from the archive are
    untouched.
    """
    # Both directories' file locks, in canonical (resolved-path) order:
    # a concurrent backup pairing these same two directories oppositely
    # would otherwise deadlock cross-process (see _backup_file_locks).
    # _restore_backup's own archive-directory lock is then a depth-tracked
    # no-op hold on the flock already taken here.
    with _BACKUP_LOCK, _backup_file_locks(db_dir, archive.parent):
        return _restore_backup(archive, db_dir, force=force)


def _restore_backup(
    archive: Path,
    db_dir: Path,
    *,
    force: bool = False,
    info: BackupInfo | None = None,
    members: dict[str, bytes] | None = None,
) -> list[Path]:
    if db_dir.is_dir():
        for leftover in sorted(db_dir.glob(".restore-*")):
            if not leftover.is_dir():
                continue
            if not force:
                raise BackupError(
                    f"refusing to restore: {leftover} from an interrupted restore is "
                    f"still present in {db_dir}; its previous/ files are the only copy "
                    "of the pre-restore documents. Inspect it, restore those files "
                    "by hand if needed, then remove it and retry, or re-run with "
                    "--force to discard it"
                )
            # A forced rerun of a killed restore converges through the
            # leftover: force already authorizes discarding every
            # pre-restore original in db_dir, and previous/ holds those
            # same originals for members the killed run had already
            # replaced — but not for the members it died before reaching,
            # whose originals still sit in db_dir itself and are replaced
            # (and saved) by this run. Dropping the whole leftover here is
            # therefore the same discard a completed forced restore
            # performs, and the only way the rerun the refusal's own
            # message points at (--force) can ever succeed. Named in a
            # warning, because the discarding is the one irreversible
            # step and the bytes it drops are the only copy that remains
            # of the pre-restore documents the killed run had moved.
            _log.warning(
                "Discarding interrupted-restore staging %r under --force: "
                "its previous/ originals are replaced by %r",
                str(leftover),
                str(archive),
                extra=metrics.log_fields(
                    event="restore_leftover_discarded",
                    path=str(leftover),
                    error="forced rerun discards pre-restore originals",
                ),
            )
            try:
                shutil.rmtree(leftover)
            except OSError as exc:
                raise BackupError(
                    f"cannot discard interrupted-restore staging {leftover}: {exc}"
                ) from exc
            # The rmtree above removed the staging entry from its parent:
            # sync that removal before the publish below, or a crash
            # resurrects the ``.restore-*`` name and resurrects the
            # ``previous/`` the crash also discarded with it -- the forced
            # rerun that finally discarded the only copy of the
            # pre-restore documents would report success over a directory
            # a crash then reads as an interrupted restore again.
            _fsync_dir(db_dir)
    if members is None or info is None:
        # Under the archive-directory lock (innermost, after the
        # caller's destination locks -- the same order write_backup's
        # prune uses): a concurrent prune unlinking the archive
        # mid-read would otherwise fail a healthy restore as corrupt.
        # Else: caller already verified this archive under its directory
        # lock (drill_restore) and hands over its info and bytes.
        if archive.parent.is_dir():
            with _archive_dir_lock(archive.parent):
                info, members = _verify_archive(archive)
        else:
            info, members = _verify_archive(archive)
    existing = {name: (db_dir / name) for name, _s, _d in info.members}
    # One lstat per document classifies it below: regular (compare bytes),
    # anything else that exists (refuse), missing (write). The earlier
    # shape stat'ed present files again in the compare loop -- and in the
    # redundant inner re-check that loop alone needed -- so a restore over
    # N documents paid 2N+ stats before reading a byte.
    present: set[str] = set()
    for name, path in existing.items():
        try:
            kind = path.lstat().st_mode
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise BackupError(f"cannot stat {path}: {exc}") from exc
        if not stat.S_ISREG(kind):
            raise BackupError(f"cannot restore over {path}: not a regular document")
        present.add(name)
    # Stale documents the archive does not hold are part of the restored
    # set, not neighbours of it: a document deleted from the source between
    # backups, or written by a bad build after the archive, must not
    # survive a restore that claims to re-establish the snapshot. Only
    # coverage-shaped members are in scope — other files in the directory
    # (inventory, operator notes) are not the archive's to delete.
    stale: list[Path] = []
    if db_dir.is_dir():
        try:
            stale = sorted(
                path
                for path in db_dir.glob(COVERAGE_GLOB)
                if _is_coverage(path.name) and path.name not in existing
            )
        except OSError as exc:
            raise BackupError(f"cannot list coverage documents in {db_dir}: {exc}") from exc
        for path in stale:
            # ``lstat``, not ``is_file()``: that follows the link, so a
            # dangling symlink (a stale name a rebuild's cleanup left
            # behind) read as "not a regular document" and refused the
            # restore before ``--force`` was even consulted -- and no
            # amount of force could then clear it. The publish below moves
            # a stale entry aside with ``replace``, which moves the link
            # itself and never its target, so a symlink is removable here;
            # a directory or special file would make that move a tree, so
            # it stays a refusal (named before the force check, as a
            # directory at a member name is).
            try:
                kind = path.lstat().st_mode
            except OSError as exc:
                raise BackupError(f"cannot stat {path}: {exc}") from exc
            if not (stat.S_ISREG(kind) or stat.S_ISLNK(kind)):
                raise BackupError(f"cannot restore over {path}: not a regular document")
    if stale and not force:
        listed = ", ".join(str(p) for p in stale)
        raise BackupError(
            f"refusing to restore: {len(stale)} coverage document(s) in {db_dir} are "
            f"not in {archive} and would be removed: {listed}. "
            "Re-run with --force if removing them is what you want."
        )
    # One read per existing document serves both decisions below: the
    # non-force clash check and the idempotent-skip set. Reading each
    # document twice (up to _MAX_MEMBER_BYTES apiece) doubled the restore's
    # disk I/O on the common path for no extra safety.
    unchanged: set[str] = set()
    clashing: list[Path] = []
    for name in present:
        path = existing[name]
        # Presence and size came from the lstat above; the compare is
        # chunked so a grown-past-the-member document is refused by size
        # before its growth is allocated.
        want = members[name]
        try:
            equal = _bytes_equal(path, want)
        except OSError as exc:
            raise BackupError(f"cannot read {path} to compare it: {exc}") from exc
        if equal:
            unchanged.add(name)
        elif not force:
            clashing.append(path)
    if clashing:
        listed = ", ".join(str(p) for p in sorted(clashing))
        raise BackupError(
            f"refusing to roll coverage back over {len(clashing)} document(s) that "
            f"differ from {archive}: {listed}. The archive was taken {info.created}, and "
            "'recoverage regen' cannot recover what a rollback discards. "
            "Re-run with --force if the rollback is what you want."
        )
    # Naturally idempotent: a destination already holding the archive's
    # bytes is left untouched, so a rerun (retry, replayed drill, cron
    # redelivery) converges instead of rewriting every document and moving
    # its mtime, which downstream freshness checks read as a new build.
    # The check runs for every member before any write, so a partial
    # match still publishes the differing members atomically below.
    if len(unchanged) == len(existing) and not stale:
        _log.info(
            "backup: restore of %r into %r is a no-op (already restored)",
            str(archive),
            str(db_dir),
            extra=metrics.log_fields(
                event="backup_restored", path=str(db_dir), documents=len(existing)
            ),
        )
        return list(existing.values())
    staging = db_dir / _RESTORE_STAGING_NAME
    try:
        db_dir.mkdir(parents=True, exist_ok=True)
        # The fixed staging name (see ``_RESTORE_STAGING_NAME``): both
        # callers hold ``_BACKUP_LOCK`` and this directory's file lock
        # across the whole restore, and the leftover scan above has
        # already refused (or, under ``force``, discarded) any
        # ``.restore-*`` survivor, so this name is free by construction
        # -- a pre-existing entry here is some other writer's, and the
        # refusal below names it rather than staging over it.
        staging.mkdir()
    except FileExistsError as exc:
        raise BackupError(
            f"refusing to restore: restore staging directory {staging} already "
            f"exists in {db_dir}; inspect it, clear it by hand if it is safe, "
            "or re-run with --force to discard it"
        ) from exc
    except OSError as exc:
        raise BackupError(f"cannot stage restore in {db_dir}: {exc}") from exc
    written: list[Path] = []
    published: list[Path] = []
    saved: list[Path] = []
    keep_staging = False
    previous = staging / "previous"
    try:
        previous.mkdir()
        # The staging entry and its ``previous/`` are directory entries
        # too: sync where they were created before the first original is
        # moved into ``previous/``, or a crash loses the staging name and
        # the only copy that held it, and the pre-restore document moved
        # into a directory whose own entry never reached disk reads as
        # published-over-then-gone rather than recoverable. The per-file
        # sync the loop repeats after each save proves the file's link is
        # durable; this one proves the directory holding it is.
        _fsync_dir(db_dir)
        _fsync_dir(staging)
        # Finish every allocation before replacing any original document.
        for name, data in members.items():
            if name not in unchanged:
                _atomic_write(staging / name, data)
        for name, destination in existing.items():
            if name in unchanged:
                written.append(destination)
                continue
            if destination.exists() or destination.is_symlink():
                _replace_with_retry(destination, previous / name)
                saved.append(destination)
                # Sync the saved link before publishing over its old name:
                # a crash between the two renames must not lose the only
                # copy of the pre-restore document with it.
                _fsync_dir(previous)
            _replace_with_retry(staging / name, destination)
            published.append(destination)
            written.append(destination)
            _fsync_dir(db_dir)
        for destination in stale:
            _replace_with_retry(destination, previous / destination.name)
            saved.append(destination)
            _fsync_dir(previous)
        _fsync_dir(db_dir)
    except BaseException as exc:
        rollback_errors: list[str] = []
        for destination in reversed(published):
            if destination in saved:
                continue
            try:
                destination.unlink()
            except OSError as rollback_error:
                rollback_errors.append(str(rollback_error))
        for destination in reversed(saved):
            try:
                _replace_with_retry(previous / destination.name, destination)
                _fsync_dir(previous)
            except OSError as rollback_error:
                rollback_errors.append(str(rollback_error))
            except BackupError as rollback_error:
                # A failed sync during rollback is a rollback failure, not
                # a second exception escaping the handler: record it with
                # the others so the staging originals are retained and the
                # raised error names them.
                rollback_errors.append(str(rollback_error))
        try:
            _fsync_dir(db_dir)
        except BackupError as rollback_error:
            rollback_errors.append(str(rollback_error))
        if rollback_errors:
            keep_staging = True
            raise BackupError(
                f"restore failed; rollback incomplete; original files retained in {previous}: "
                + "; ".join(rollback_errors)
            ) from exc
        if isinstance(exc, OSError):
            raise BackupError(f"cannot restore {db_dir}: {exc}") from exc
        raise
    finally:
        staging_removed = False
        if not keep_staging:
            try:
                shutil.rmtree(staging)
                staging_removed = True
            except OSError as exc:
                _log.warning(
                    "Cannot remove restore staging directory %r: %r",
                    str(staging),
                    str(exc),
                    extra=metrics.log_fields(
                        event="restore_cleanup_failed",
                        path=str(staging),
                        error=f"{type(exc).__name__}: {exc}",
                    ),
                )
        if staging_removed:
            # The staging entry is a directory entry too: without the
            # sync a crash resurrects ``.restore-*`` over a completed
            # restore, and the next restore refuses on a leftover
            # whose ``previous/`` the crash also discarded. A sync that
            # fails here must not fail a restore whose documents already
            # landed and cannot be un-landed; it is logged by
            # ``_fsync_dir`` and swallowed so the cleanup tail neither
            # masks the outcome above nor strands the staging removal.
            with contextlib.suppress(BackupError):
                _fsync_dir(db_dir)
    _log.info(
        "backup: restored %r into %r (%d document(s))",
        str(archive),
        str(db_dir),
        len(written),
        extra=metrics.log_fields(event="backup_restored", path=str(db_dir), documents=len(written)),
    )
    return written
