"""Shared cross-process lock beside a file a generator publishes over.

Used by ``gen_full_fold.py`` and ``flatten_rikalabs_strict.py``: two
cooperating publishers of a checked-in file must not interleave
read-check-rename, or the second rename silently overwrites the first's
publish (each payload is built from text read before waiting). The lock
is the open descriptor, so a crashed holder releases it. On POSIX the
holder unlinks the lock path while still holding the flock (the
``backup._backup_file_lock`` shape) and a waiter that acquires the
unlinked inode re-opens the path, so it queues behind the new file
rather than racing the publish it waited for. On Windows the file is
removed after close, best effort: removal fails while any peer has it
open, so a waiter's file is never pulled from it. Stamp checks in the
callers stay: they are what refuses a NON-cooperating editor, which
never takes this lock.
"""

from __future__ import annotations

import contextlib
import os
import pathlib
import time
from collections.abc import Generator


@contextlib.contextmanager
def publish_lock(target: pathlib.Path) -> Generator[None]:
    """Hold an advisory lock beside *target* for one publish."""
    lock_path = target.parent / f".{target.name}.lock"
    if os.name == "posix":
        import fcntl

        while True:
            handle = lock_path.open("a+")
            try:
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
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

    handle = lock_path.open("a+")
    try:
        while True:
            try:
                msvcrt.locking(handle.fileno(), msvcrt.LK_LOCK, 1)  # type: ignore[attr-defined]
                break
            except OSError:
                time.sleep(0.05)  # device lock is poll-based on Windows
        try:
            yield
        finally:
            with contextlib.suppress(OSError):
                msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)  # type: ignore[attr-defined]
    finally:
        handle.close()
        with contextlib.suppress(OSError):
            lock_path.unlink()
