"""Explicitly refresh the live coverage view without writing coverage files.

``POST /api/regen`` is serialized in-process by ``_REGEN_LOCK``; that lock
cannot see another process, and ``recoverage regen``, ``serve --regen`` and
``POST /api/regen`` all run :func:`run_regen`. It takes a cross-process
advisory lock (``.recoverage-regen.lock`` beside ``rebrew-project.toml``) for
the whole pipeline, so a cron job and a running ``serve`` process cannot run
two pipelines over the same project at once: a second execution converges to
a refusal naming the holder instead of interleaving, and the lock is held on
an open descriptor so a killed run releases it. The only file written is that
lock file; the refresh itself derives an in-memory view from canonical
project inputs.
"""

from __future__ import annotations

import errno
import logging
import os
import threading
from collections.abc import Generator
from contextlib import contextmanager
lazy from pathlib import Path

from recoverage.config import RecoError

__all__ = [
    "RegenBusyError",
    "RegenError",
    "run_regen",
]

_log = logging.getLogger("recoverage")


class RegenError(RecoError, RuntimeError):
    """A live coverage refresh could not produce every configured target."""

    def __init__(self, message: str, exit_code: int = 1, *, precondition: bool = False) -> None:
        super().__init__(message)
        self.exit_code = exit_code
        self.precondition = precondition


class RegenBusyError(RegenError):
    """Another recoverage process is refreshing the same project.

    Recovery is to re-run this command after that process finishes; a second
    concurrent pipeline is never started here.
    """

    def __init__(self, message: str) -> None:
        super().__init__(message, exit_code=1)
        self.precondition = True


#: The Windows arm locks the first byte of the file, so it must exist before
#: ``msvcrt.locking`` can lock it (the Microsoft CRT refuses to lock a byte
#: past end-of-file). One byte is the whole lock; the file stays beside the
#: config for the next rebuild, which reopens it for the same byte.
_LOCK_BYTE = b"\x00"

#: Per-thread nesting depth of :func:`_project_lock` holds, keyed by the
#: resolved lock path. ``flock``/``msvcrt.locking`` locks are per
#: open-file-description, so a second hold by the SAME thread on a new
#: descriptor is refused as busy: a ``run_regen`` caller whose pipeline
#: re-enters ``run_regen`` on its own thread would get a false busy
#: refusal naming another process. The depth makes the nested hold a
#: no-op yield while this thread owns the lock; another thread or
#: process still refuses. Each thread's dict is touched only by that
#: thread, so it needs no lock of its own.
_PROJECT_LOCK_TLS = threading.local()


@contextmanager
def _project_lock(root: Path) -> Generator[None]:
    """Hold an exclusive, non-blocking lock for *root* across processes.

    ``POST /api/regen`` is serialized in-process by ``_REGEN_LOCK``; that lock
    cannot see another process. A ``recoverage regen`` cron job and a running
    ``serve`` process therefore run two pipelines at once unless the CLI path
    also takes a cross-process lock. The lock is the file itself and is held
    via ``flock`` (POSIX) or ``msvcrt.locking`` (Windows) for the whole
    pipeline, so a crash releases it and a retry converges.
    """
    root.mkdir(parents=True, exist_ok=True)
    lock_path = root / ".recoverage-regen.lock"
    key = lock_path.resolve()
    # ``is None``, not ``or {}``: an empty depths dict is falsy, and
    # folding it to a fresh dict would orphan the object every other
    # holder on this thread checks.
    depths: dict[Path, int] | None = getattr(_PROJECT_LOCK_TLS, "depths", None)
    if depths is None:
        depths = {}
    _PROJECT_LOCK_TLS.depths = depths
    if depths.get(key, 0) > 0:
        depths[key] += 1
        try:
            yield
        finally:
            depths[key] -= 1
        return
    handle = lock_path.open("a+b")
    try:
        if os.name == "posix":
            import fcntl

            try:
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as exc:
                busy = f"another recoverage regen is running for {root}; wait for it to finish"
                raise RegenBusyError(busy) from exc
            depths[key] = 1
            try:
                yield
            finally:
                depths.pop(key, None)
                try:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
                except OSError as exc:
                    # Closing the descriptor below releases the flock in
                    # any case; a failed explicit unlock must not replace
                    # the pipeline's own outcome or go unrecorded.
                    from recoverage import metrics as _metrics

                    _log.warning(
                        "regen lock unlock for %s failed (%s: %s); the close below releases it",
                        str(lock_path),
                        type(exc).__name__,
                        exc,
                        extra=_metrics.log_fields(
                            event="regen_lock_unlock_failed",
                            path=str(lock_path),
                            error=f"{type(exc).__name__}: {exc}",
                        ),
                    )
        else:
            import msvcrt

            handle.seek(0)
            try:
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            except OSError as exc:
                busy = f"another recoverage regen is running for {root}; wait for it to finish"
                if exc.errno == errno.EINVAL:
                    # A fresh lockfile carries no first byte yet, which
                    # ``msvcrt.locking`` refuses; write it and lock the same
                    # byte, so the file's length never changes the result.
                    # The retry can still lose to a racer that seeded the
                    # byte and locked it between our first refusal and our
                    # write, so a busy refusal there is the same busy
                    # refusal, not a raw OSError escaping the lock: callers
                    # chain on RegenBusyError for the 429/exit contract.
                    handle.write(_LOCK_BYTE)
                    handle.flush()
                    handle.seek(0)
                    try:
                        msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
                    except OSError as retry_exc:
                        raise RegenBusyError(busy) from retry_exc
                else:
                    raise RegenBusyError(busy) from exc
            depths[key] = 1
            try:
                yield
            finally:
                depths.pop(key, None)
                try:
                    msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
                except OSError as exc:
                    _log.warning(
                        "Cannot unlock project lock %r (%s: %s); closing the "
                        "descriptor still releases it, but the failed unlock "
                        "is named here",
                        str(lock_path),
                        type(exc).__name__,
                        exc,
                    )
    finally:
        handle.close()


def run_regen(root: Path) -> None:
    """Refresh canonical project inputs; sole file written is the regen lock."""
    from rebrew.coverage.project import ProjectCoverageError, load_project_coverage

    from recoverage.config import snapshot_override

    if snapshot_override() is not None:
        raise RegenError(
            "Portable snapshots are read-only; unset RECOVERAGE_SNAPSHOTS to refresh a project.",
            2,
            precondition=True,
        )
    with _project_lock(root):
        try:
            view = load_project_coverage(root, refresh=True)
        except ProjectCoverageError as exc:
            raise RegenError(str(exc)) from exc
        if view.failures:
            raise RegenError(
                "; ".join(f"{target}: {reason}" for target, reason in view.failures.items())
            )
        if not view.snapshots:
            raise RegenError("No configured coverage targets")
