"""Resolve a live project or an explicitly selected portable snapshot directory."""

from __future__ import annotations

import contextlib
import contextvars
import threading
lazy from collections.abc import Generator
lazy from pathlib import Path

lazy from rebrew.workspace import CONFIG_NAME, find_root, read_config

lazy from recoverage import config

#: The project a dispatched op named, for the duration of that call.  An op
#: carries the absolute ``project_dir`` it answers for, and it must win over
#: ``RECOVERAGE_SNAPSHOTS``: the environment selects portable exports for the
#: dashboard's readers, not for a request that names a live project.  A
#: ContextVar keeps that scope per request instead of a module global the next
#: call would inherit.
_project_override: contextvars.ContextVar[Path | None] = contextvars.ContextVar(
    "recoverage_project_override", default=None
)


def current_project_override() -> Path | None:
    """The project a running op named, or None outside one."""
    return _project_override.get()


@contextlib.contextmanager
def project_override(root: Path) -> Generator[None]:
    """Resolve coverage from *root* while the block runs, ignoring snapshots."""
    token = _project_override.set(root)
    try:
        yield
    finally:
        _project_override.reset(token)


def config_fingerprint(root: Path) -> tuple[int, int, int, int] | None:
    """``(mtime_ns, size)`` of ``rebrew-project.toml`` under *root*, None if absent.

    The one change token every config-derived memo keys on: this one, the
    parsed target config and the DLL byte cache in :mod:`recoverage.server`.
    Editing the file is a write that reaches no server code and moves no
    coverage document, so the stat is the only invalidation signal there is,
    and naming the same token in every key is what keeps those memos from
    disagreeing about whether the config changed.
    """
    try:
        st = (root / CONFIG_NAME).stat()
    except OSError:
        return None
    return (st.st_mtime_ns, st.st_size, st.st_ctime_ns, st.st_ino)


_VALIDATED: tuple[Path, int, int, int, int] | None = None
#: Guards _VALIDATED: coverage_source() runs on every request thread, so a
#: check-then-act over the global without it validated one config once per
#: concurrent caller.
_VALIDATED_LOCK = threading.Lock()

#: Guards _CACHED_ROOT and _CACHED_OVERRIDE: both are checked, evicted and
#: published from every request thread without it, so a cold herd re-walks
#: ``find_root`` once per caller and a thread holding a stale stamp evicts
#: (``_CACHED_ROOT = None``) a fresh entry another thread just published.
#: The lock is held only across the tuple publish/evict, never across
#: ``find_root``/``resolve``/``read_config`` (filesystem I/O); the evict arm
#: re-checks the tuple it read still is the cached one before clearing.
_CACHED_LOCK = threading.Lock()

#: The resolved live root for the cwd it was found from, valid while the
#: config stat in its key still matches: ``(cwd, root, mtime_ns, ctime_ns,
#: size, ino)``.  ``coverage_source`` runs on every request thread and
#: ``find_root`` re-walks and re-resolves the cwd on every call (~13-48 µs,
#: the walk growing with depth below the root), so the walk is paid once per
#: (cwd, config stamp) instead of once per request.  Only the
#: cwd-is-the-root shape is cached -- the shape ``serve`` runs in -- because
#: there the root config's own stamp proves no nearer config can have
#: appeared: a cwd below the root keeps today's per-call walk.  The stat
#: still runs on every call, so a replaced or deleted config misses and
#: re-walks (or raises) exactly as before.
_CACHED_ROOT: tuple[str, Path, int, int, int, int] | None = None

#: The resolved portable override for the raw value it was resolved from:
#: ``(raw, resolved)``.  ``Path.resolve`` walks and stats every ancestor (and,
#: on a path through a symlink, re-reads the link), and ``coverage_source``
#: runs on every request thread, so a portable deployment paid that walk per
#: request to resolve the one string the environment names.  The entry is
#: replaced whole when the raw value differs, so a changed
#: ``RECOVERAGE_SNAPSHOTS`` re-resolves exactly once and a symlink retargeted
#: to a new directory under the same spelling is -- like the live root above,
#: whose validity is its config stat -- not re-read per request.  Keyed on the
#: raw string rather than on a stat: the override is a directory the operator
#: names, and its contents are versioned by their own digests downstream.
_CACHED_OVERRIDE: tuple[Path, Path] | None = None


def coverage_source() -> Path:
    """Use the containing project by default; offline snapshots require an override.

    A running op's explicit project wins over both: it names the project it
    answers for, and an environment setting cannot redirect that call.
    """
    global _VALIDATED, _CACHED_ROOT, _CACHED_OVERRIDE
    named = current_project_override()
    if named is not None:
        return named
    override = config.snapshot_override()
    if override is not None:
        with _CACHED_LOCK:
            cached_override = _CACHED_OVERRIDE
        if cached_override is not None and cached_override[0] == override:
            return cached_override[1]
        resolved = override.resolve()
        with _CACHED_LOCK:
            _CACHED_OVERRIDE = (override, resolved)
        return resolved
    cwd = str(Path.cwd())
    with _CACHED_LOCK:
        cached = _CACHED_ROOT
    if cached is not None and cached[0] == cwd:
        try:
            stamp = (cached[1] / CONFIG_NAME).stat()
        except OSError:
            stamp = None
        if (
            stamp is not None
            and stamp.st_mtime_ns == cached[2]
            and stamp.st_ctime_ns == cached[3]
            and stamp.st_size == cached[4]
            and stamp.st_ino == cached[5]
        ):
            return cached[1]
        with _CACHED_LOCK:
            if _CACHED_ROOT is cached:
                _CACHED_ROOT = None
    root = find_root()
    stamp = (root / CONFIG_NAME).stat()
    key = (root, stamp.st_mtime_ns, stamp.st_ctime_ns, stamp.st_size, stamp.st_ino)
    if key != _VALIDATED:
        with _VALIDATED_LOCK:
            if key != _VALIDATED:
                read_config(root)
                _VALIDATED = key
    if str(root) == cwd:
        with _CACHED_LOCK:
            _CACHED_ROOT = (
                cwd,
                root,
                stamp.st_mtime_ns,
                stamp.st_ctime_ns,
                stamp.st_size,
                stamp.st_ino,
            )
    return root
