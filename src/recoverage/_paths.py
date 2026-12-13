"""Resolve a live project or an explicitly selected portable snapshot directory."""

from __future__ import annotations

import contextlib
import contextvars
import hashlib
import os
import struct
import threading
lazy from collections.abc import Generator
lazy from pathlib import Path

lazy from rebrew.workspace import CONFIG_NAME, WorkspaceNotFound, find_root, read_config

lazy from recoverage import config

#: The project a dispatched op named, for the duration of that call.  An op
#: carries the absolute ``project_dir`` it answers for, and it must win over
#: ``RECOVERAGE_SNAPSHOTS``: the environment selects portable exports for the
#: dashboard's readers, not for a request that names a live project.  A
#: ContextVar keeps that scope per request instead of a module global the next
#: call would inherit.
__all__ = [
    "coverage_source",
    "current_project_override",
    "project_dir",
    "project_override",
    "reset_override_cache",
    "stat_identity",
]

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


def project_dir() -> Path:
    """The containing project root, or the cwd resolved when none contains it.

    The one resolution every containment base, the config fingerprint and
    the regen lock root read: this module already owns ``coverage_source``'s
    live walk, so the cwd fallback spelling lives beside it rather than in
    ``server`` (which routes every module's import through it).  A consumer
    that needs the patched-resolver seam rebinds it under its own
    ``_project_dir`` name.

    The cwd-is-the-root shape reads the same ``_CACHED_ROOT`` memo
    :func:`coverage_source` publishes: ``find_root`` re-walks and
    re-resolves the cwd on every call, and ``project_dir`` runs on every
    binary-serving request (through ``find_dll_path``/``load_dll``) to
    resolve that walk again for a root the previous request already
    named.  The memo is keyed on the cwd and validated by the same four
    config-stat fields on every call, so a replaced or deleted config
    misses and re-walks exactly as before; a cwd below the root keeps
    today's per-call walk, as there the root config's stamp cannot prove
    no nearer config appeared.  The no-project fallback is not cached:
    there is no config stat to validate it against.
    """
    global _CACHED_ROOT, _CACHE_GENERATION
    cwd = os.getcwd()  # noqa: PTH109  # hot-path spelling, see coverage_source
    with _CACHED_LOCK:
        cached = _CACHED_ROOT
        root_generation = _CACHE_GENERATION
    if cached is not None and cached[0] == cwd:
        try:
            stamp = os.stat(cached[2])  # noqa: PTH116  # hot-path spelling, see config_fingerprint
        except OSError:
            stamp = None
        if (
            stamp is not None
            and stamp.st_mtime_ns == cached[3]
            and stamp.st_ctime_ns == cached[4]
            and stamp.st_size == cached[5]
            and stat_identity(stamp, cached[2]) == cached[6]
            and stamp.st_dev == cached[7]
        ):
            return cached[1]
        with _CACHED_LOCK:
            if _CACHED_ROOT is cached:
                _CACHED_ROOT = None
                _CACHE_GENERATION += 1
    try:
        root = find_root()
    except WorkspaceNotFound:
        return Path.cwd().resolve()
    if str(root) == cwd:
        joined = os.path.join(str(root), CONFIG_NAME)  # noqa: PTH118  # hot-path spelling, see coverage_source
        try:
            root_stamp = os.stat(joined)  # noqa: PTH116  # hot-path spelling, see config_fingerprint
        except OSError:
            return root
        with _CACHED_LOCK:
            # Same publish rule as coverage_source: only over the entry this
            # caller read, at the generation it read it under.
            if _CACHED_ROOT is cached and root_generation == _CACHE_GENERATION:
                _CACHED_ROOT = (
                    cwd,
                    root,
                    str(root / CONFIG_NAME),
                    root_stamp.st_mtime_ns,
                    root_stamp.st_ctime_ns,
                    root_stamp.st_size,
                    stat_identity(root_stamp, joined),
                    root_stamp.st_dev,
                )
                _CACHE_GENERATION += 1
    return root


def stat_identity(st: os.stat_result, path: str) -> int:
    """The identity field of a file stamp, portable across platforms.

    ``st_ino`` is 0 on Windows (``Path.stat``/``os.stat`` never report a
    real inode there; only ``DirEntry.inode()`` asks the filesystem, see
    ``documents._unlink_if_unchanged``), so a stamp keyed on it collides:
    two different files with the same size and timestamps read as one
    unchanged file.  When no inode is reported, the path's own spelling
    stands in -- distinct files then never collide, and an unchanged
    file's stamp is still stable.  The spelling folds through a digest,
    never the builtin ``hash()``: ``hash(str)`` is seeded per process
    (``PYTHONHASHSEED`` is pinned only where this tree's own Makefile/CI
    export it, not by an installed wheel), so a ``hash()`` arm made the
    fingerprint differ between two processes reading one unchanged file.
    ``st_dev`` (carried beside this in every stamp) separates mounts,
    whose inode numbers are only unique per-device (the
    ``ops._stat_stamp`` rule).
    """
    if st.st_ino:
        return st.st_ino
    return _path_identity(path)


# Signed 64-bit range -- the width ``hash()`` returned on this platform and
# the range every stem here already spans, so a consumer's memo key, its
# int-typed slots and its equality arm read these exactly as they read the
# ``st_ino`` above.  A value past it would widen a tuple a test (or a
# serialized key) spells at this width.
_IDENTITY_INT64 = struct.Struct(">q")

#: Domain tag for the identity digest below.  A fixed literal, not a
#: process, host or version value: the identity is a pure function of the
#: path spelling, and any input from the environment would be the leak
#: named in :func:`_path_identity` wearing a different coat.
_PATH_IDENTITY_SALT = b"recoverage:path-identity:v1\x00"


def _path_identity(path: str) -> int:
    """A stable signed-64 identity for *path*, for a stat with no inode.

    Windows reports ``st_ino`` as 0 in some shapes (a file opened through a
    path the shell has not resolved, a network share, a FAT volume), and the
    identity above is what memo keys, the binary stamp and the config
    fingerprint compare on: 0 there filed every such file under one identity,
    so two distinct paths read as one file -- the same collision the
    dev-and-ctime companions exist to stop, at the root instead of beside it.

    The value is the first eight bytes of a SHA-256 over a fixed domain tag
    and the path's own bytes (``os.fsencode`` -- the inverse of the decode a
    filename arrived through, so an undecodable byte hashes apart instead of
    raising, the rule ``server.fs_text_bytes`` holds for every filename
    digest).  It is deliberately NOT ``hash(path)``: CPython seeds ``hash(str)``
    from ``PYTHONHASHSEED`` once at startup, so the identity moved per process
    and the same run replayed under another seed filed the same file under a
    different key -- a divergence with no input difference behind it, which a
    seeded replay cannot tell from a real change.  A salted process hash and
    a fixed digest answer apart even where both are stable within one
    process, and only the digest is a function of the path alone.

    Eight bytes, read signed: a collision needs two paths sharing a 64-bit
    prefix, and the stamp this feeds always rides beside ``st_dev``, the
    mtimes and the size, so a prefix collision alone decides nothing -- the
    same accepted bound ``server.snapshot_db_mtime`` states for its digest.
    """
    digest = hashlib.sha256(_PATH_IDENTITY_SALT + os.fsencode(path)).digest()
    return _IDENTITY_INT64.unpack(digest[: _IDENTITY_INT64.size])[0]


def config_fingerprint(root: Path) -> tuple[int, int, int, int, int] | None:
    """``(mtime_ns, size, ctime_ns, dev, ino)`` of ``rebrew-project.toml``.

    ``(0, 0, 0, 0, 0)`` when the file is absent (``FileNotFoundError``,
    including a missing root), so absence is a memoizable state;
    ``None`` when the stat fails for any other reason (permission, I/O
    error), which proves nothing about the file and must never be served
    from a memo filed under it -- callers guard their hit checks on
    ``fingerprint is not None``.

    The one change token every config-derived memo keys on: this one, the
    parsed target config and the DLL byte cache in :mod:`recoverage.server`.
    Editing the file is a write that reaches no server code and moves no
    coverage document, so the stat is the only invalidation signal there is,
    and naming the same token in every key is what keeps those memos from
    disagreeing about whether the config changed.  The device rides
    beside the inode (inodes are per-device) and the inode arm falls
    back to the path spelling where ``st_ino`` is 0 (Windows): see
    :func:`stat_identity`.
    """
    # ``os.path.join`` of the root's own spelling is the path
    # ``root / CONFIG_NAME`` names; the same joined string is the
    # identity fallback, so no second spelling is built.
    joined = os.path.join(str(root), CONFIG_NAME)  # noqa: PTH118  # hot-path spelling, see above
    try:
        # ``os.stat`` on a joined string, not ``Path.stat``: the same fields.
        # (A local best-of-three once put the string form ahead;
        # no gate holds that figure and it decides nothing here -- the
        # spelling is kept because it avoids a ``Path`` construction on
        # the request path, and correctness is pinned by the fingerprint
        # tests, not by a clock.)
        st = os.stat(joined)  # noqa: PTH116  # hot-path spelling, see above
    except FileNotFoundError:
        return (0, 0, 0, 0, 0)
    except OSError:
        return None
    return (st.st_mtime_ns, st.st_size, st.st_ctime_ns, st.st_dev, stat_identity(st, joined))


_VALIDATED: tuple[Path, int, int, int, int, int] | None = None
#: Guards _VALIDATED: coverage_source() runs on every request thread, so a
#: check-then-act over the global without it validated one config once per
#: concurrent caller.
_VALIDATED_LOCK = threading.Lock()

#: Publication generation for the two memos under ``_CACHED_LOCK``, bumped on
#: every publish and every eviction to ``None``. Identity alone cannot tell
#: "still empty, nobody published" from "published fresh, then evicted back
#: to empty": both read ``None``, so a thread that resolved under an old
#: ``HOME``/config stamp, paused, and resumed after a fresh publish was
#: evicted would pass the ``is cached`` check against ``None`` and file its
#: stale path under the fresh key. The generation is captured under the same
#: lock as the lookup and re-checked at publish, so any publish or eviction
#: in between -- even one that ends back at ``None`` -- refuses the stale
#: entry. It only ever moves forward, under ``_CACHED_LOCK``.
_CACHE_GENERATION = 0

#: Guards _CACHED_ROOT and _CACHED_OVERRIDE: both are checked, evicted and
#: published from every request thread without it, so a cold herd re-walks
#: ``find_root`` once per caller and a thread holding a stale stamp evicts
#: (``_CACHED_ROOT = None``) a fresh entry another thread just published.
#: The lock is held only across the tuple publish/evict, never across
#: ``find_root``/``resolve``/``read_config`` (filesystem I/O); the evict arm
#: re-checks the tuple it read still is the cached one before clearing.
_CACHED_LOCK = threading.Lock()

#: The resolved live root for the cwd it was found from, valid while the
#: config stat in its key still matches: ``(cwd, root, config_path,
#: mtime_ns, ctime_ns, size, ino)`` -- ``config_path`` is ``cwd`` joined with
#: the config name as a plain string, the spelling the per-call ``os.stat``
#: reads, so a hit pays no ``Path`` construction for the path it stats
#: nor for the cwd it compares.  ``coverage_source``
#: runs on every request thread and
#: ``find_root`` re-walks and re-resolves the cwd on every call
#: (the walk growing with depth below the root; a local micro-timing
#: once put it at ~13-48 µs -- no gate holds that figure and it
#: decides nothing), so the walk is paid once per
#: (cwd, config stamp) instead of once per request.  Only the
#: cwd-is-the-root shape is cached -- the shape ``serve`` runs in -- because
#: there the root config's own stamp proves no nearer config can have
#: appeared: a cwd below the root keeps today's per-call walk.  The stat
#: still runs on every call, so a replaced or deleted config misses and
#: re-walks (or raises) exactly as before.
_CACHED_ROOT: tuple[str, Path, str, int, int, int, int, int] | None = None

#: The resolved portable override for the raw value it was resolved from:
#: ``(raw, expanded, resolved, ticket)``.  ``Path.resolve`` walks and stats every
#: ancestor (and, on a path through a symlink, re-reads the link), and
#: ``coverage_source`` runs on every request thread, so a portable deployment
#: paid that walk per request to resolve the one string the environment
#: names.  The entry is replaced whole when the raw value differs, so a
#: changed ``RECOVERAGE_SNAPSHOTS`` re-resolves exactly once and a symlink
#: retargeted to a new directory under the same spelling is -- like the live
#: root above, whose validity is its config stat -- not re-read per request.
#: Keyed on the raw string rather than on a stat: the override is a directory
#: the operator names, and its contents are versioned by their own digests
#: downstream.
#:
#: The cache sits on the RAW environ string, read here rather than through
#: ``config.snapshot_override()``: that reader builds a fresh ``Path`` and
#: runs ``expanduser`` per call (a local micro-timing once put the
#: environ read at ~0.2 µs against ~2.4 µs for the expansion; no gate
#: holds either figure and they decide nothing), and ``coverage_source``
#: runs on every request thread, so
#: the memo below still paid the expansion the resolve cache exists to skip.
#: Only the comparison is against the raw string: on a miss the expansion,
#: its refusals (empty value, ``~`` with no home) and the resolve all run
#: through ``config.snapshot_override`` exactly as before, so this path and
#: that reader name one answer and one error wording.  A monkeypatched
#: ``snapshot_override`` is not the seam this memo reads, so a test that
#: stubs it (rather than the environment) must clear this cache too.
_CACHED_OVERRIDE: tuple[str | None, Path, Path, int] | None = None
#: Ticket each override miss mints under ``_CACHED_LOCK`` before it resolves,
#: stored in the entry above.  Identity cannot order two publishers that
#: both missed on the same empty cache: whichever resumed first filed (the
#: ``is None`` arm), and the peer resuming second -- resolved under a newer
#: ``HOME`` -- saw a live entry it never read and skipped, so the stale
#: first publication won forever.  A publisher files only over an entry
#: minted earlier than its own miss, so the newest resolver wins in either
#: resume order.  Tests reset it beside the cache.
_OVERRIDE_TICKET = 0


def coverage_source() -> Path:
    """Use the containing project by default; offline snapshots require an override.

    A running op's explicit project wins over both: it names the project it
    answers for, and an environment setting cannot redirect that call.
    """
    global _VALIDATED, _CACHED_ROOT, _CACHED_OVERRIDE, _OVERRIDE_TICKET, _CACHE_GENERATION
    named = current_project_override()
    if named is not None:
        return named
    # Keyed on the raw environ string, read directly: a hit skips both the
    # ``Path`` + ``expanduser`` in ``config.snapshot_override`` and the
    # ``resolve`` walk, which is the per-request cost this cache exists to
    # avoid.  A miss runs that reader (and its refusals) unchanged.
    raw_override = os.environ.get("RECOVERAGE_SNAPSHOTS")
    if raw_override is not None:
        with _CACHED_LOCK:
            cached_override = _CACHED_OVERRIDE
            override_generation = _CACHE_GENERATION
            if cached_override is not None and cached_override[0] == raw_override:
                return cached_override[2]
            _OVERRIDE_TICKET += 1
            ticket = _OVERRIDE_TICKET
        expanded = config.snapshot_override()
        # ``snapshot_override`` re-reads the environ at its own start, so a
        # peer flipping the variable between the read above and that one
        # (or during its ``expanduser``) makes ``expanded`` the NEW value
        # while ``raw_override`` still names the OLD spelling.  Re-reading
        # the environ here and keying the publish on THAT spelling is not
        # a fix: the flip can also land between the reader's own read and
        # this re-read, which publishes the old directory under the new
        # key -- and the hit arm above trusts the key alone, so every
        # later caller reads the wrong directory forever.  The only
        # spelling this caller can honestly key on is the one it read
        # first, and only while the environ still holds it: a flip during
        # the call then merely skips the publish (the next caller
        # re-resolves the value the environ now holds) instead of
        # poisoning the entry.  ``expanded`` may be a value a peer's flip
        # resolved; it is still returned below, as this call's own answer.
        if expanded is None:
            with _CACHED_LOCK:
                # Evict only the entry this caller read: an unconditional
                # clear drops a fresh entry another thread just published
                # for the value the environ now holds.
                if _CACHED_OVERRIDE is cached_override:
                    _CACHED_OVERRIDE = None
                    _CACHE_GENERATION += 1
        elif os.environ.get("RECOVERAGE_SNAPSHOTS") != raw_override:
            # The environ moved during the resolve: ``expanded`` may be
            # either spelling's directory, so publish under neither.
            # This call still answers with what it resolved; the next
            # caller re-reads the value the environ now holds.
            return expanded.resolve()
        else:
            resolved = expanded.resolve()
            with _CACHED_LOCK:
                # Publish only while the environ still spells the raw value
                # this entry was resolved from, and only over the entry
                # this caller read, an empty cache, a different spelling,
                # or an entry minted before this call's ticket: a thread
                # paused in ``resolve`` while the environ flipped (and a
                # peer re-resolved the new value), or a peer publishing a
                # fresher resolution under the same spelling while this
                # thread was paused, must not clobber the fresh entry with
                # its stale one.  The ticket orders two publishers that
                # both missed on the same empty cache, so the newest
                # resolver wins in either resume order.  The generation
                # covers what the ticket cannot: a fresh entry published
                # and evicted back to an empty cache since this miss
                # moved it, and identity alone reads that ``None`` as the
                # still-empty cache this caller read, so the identity arm
                # also requires the generation captured at the miss and a
                # publish over ``None`` after it moved is refused.
                # The return below still answers this call's own read; the
                # next caller re-resolves the current value.
                if (
                    (
                        _CACHED_OVERRIDE is cached_override
                        and override_generation == _CACHE_GENERATION
                    )
                    or (
                        _CACHED_OVERRIDE is not None
                        and (_CACHED_OVERRIDE[0] != raw_override or _CACHED_OVERRIDE[3] < ticket)
                    )
                ) and os.environ.get("RECOVERAGE_SNAPSHOTS") == raw_override:
                    _CACHED_OVERRIDE = (raw_override, expanded, resolved, ticket)
                    _CACHE_GENERATION += 1
            return resolved
    # ``os.getcwd()``, not ``str(Path.cwd())``: the same string (the cwd the
    # ``find_root`` walk below starts from) without a ``Path`` construction,
    # paid on every request thread that reaches the live arm.  (A local
    # micro-timing once favoured it ~0.25 µs against ~0.75 µs; no gate
    # holds the figure and it decides nothing.)
    cwd = os.getcwd()  # noqa: PTH109  # hot-path spelling, see above
    stamp: os.stat_result | None = None
    with _CACHED_LOCK:
        cached = _CACHED_ROOT
        root_generation = _CACHE_GENERATION
    if cached is not None and cached[0] == cwd:
        try:
            # The joined spelling published with the entry, statted as a
            # string: see :func:`config_fingerprint` for why the string
            # spelling stands (no clock decides it).
            stamp = os.stat(cached[2])  # noqa: PTH116  # hot-path spelling, see config_fingerprint
        except OSError:
            stamp = None
        if (
            stamp is not None
            and stamp.st_mtime_ns == cached[3]
            and stamp.st_ctime_ns == cached[4]
            and stamp.st_size == cached[5]
            and stat_identity(stamp, cached[2]) == cached[6]
            and stamp.st_dev == cached[7]
        ):
            return cached[1]
        with _CACHED_LOCK:
            if _CACHED_ROOT is cached:
                _CACHED_ROOT = None
                _CACHE_GENERATION += 1
    root = find_root()
    # The stamp the cached entry's key was just checked against (when the
    # cwd check above ran) is this same file's: ``find_root`` returned
    # ``root`` for this cwd, so ``root / CONFIG_NAME`` stats the same inode
    # the joined spelling named, and the four fields read there need no
    # second ``os.stat`` on this per-request arm.  A cache miss above left
    # ``stamp`` None, and a different cwd never reached the check.
    if stamp is None:
        stamp = (root / CONFIG_NAME).stat()
    key = (
        root,
        stamp.st_mtime_ns,
        stamp.st_ctime_ns,
        stamp.st_size,
        stat_identity(stamp, str(root / CONFIG_NAME)),
        stamp.st_dev,
    )
    # The compare is inside the lock, not a fast-path read of ``_VALIDATED``
    # before it: CPython names are not atomic, so a thread paused between
    # the outer compare and the lock can re-enter ``read_config`` under a
    # key a peer already published (the herd this lock exists to stop
    # paying twice), and a peer publishing a NEWER key in between leaves
    # this thread filing its older key over it -- the next caller then
    # re-validates a config the file already validated.  Inside the lock
    # the double-checked compare alone decides, and a stale key only
    # files when no newer one is current.
    with _VALIDATED_LOCK:
        if key != _VALIDATED:
            current = _VALIDATED
            if current is None or current[0] != key[0] or current[1:] <= key[1:]:
                read_config(root)
                _VALIDATED = key
    if str(root) == cwd:
        with _CACHED_LOCK:
            # Publish only over the entry this caller read (identity, as
            # the evict arm above): a thread paused in ``find_root``
            # while a peer published a fresher stamp must not overwrite
            # it with the stamp it statted before the pause.  The entry
            # it built is still returned below; it is simply not cached.
            # No ``is None`` arm here (unlike the ticket arm of the
            # override publish above, which orders publishers by ticket
            # over a live entry): a peer evicting to ``None`` after
            # publishing fresher means this caller's stamp is stale, and
            # the next caller re-walks rather than trusting it on its
            # stat alone -- a stale stamp stat-matches the file it
            # statted, so the hit arm would serve it as current until
            # the config moved.  The generation re-check is the same
            # refusal for a cache published-and-evicted since this
            # caller read it.
            if _CACHED_ROOT is cached and root_generation == _CACHE_GENERATION:
                _CACHED_ROOT = (
                    cwd,
                    root,
                    str(root / CONFIG_NAME),
                    stamp.st_mtime_ns,
                    stamp.st_ctime_ns,
                    stamp.st_size,
                    stat_identity(stamp, str(root / CONFIG_NAME)),
                    stamp.st_dev,
                )
                _CACHE_GENERATION += 1
    return root


def reset_override_cache() -> None:
    """Drop the override memo under ``_CACHED_LOCK``, ticket reset beside it.

    The same race as ``config.reset_snapshot_override_cache``: a bare
    assignment races a publisher paused in ``resolve`` that files when it
    resumes.  One critical section clears entry and ticket together.
    """
    global _CACHED_OVERRIDE, _OVERRIDE_TICKET
    with _CACHED_LOCK:
        _CACHED_OVERRIDE = None
        _OVERRIDE_TICKET = 0
