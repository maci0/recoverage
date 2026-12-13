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
import errno
import os
import pathlib
import time
from collections.abc import Generator

#: The Windows arm locks the first byte of the file, so it must exist before
#: ``msvcrt.locking`` can lock it (the Microsoft CRT refuses to lock a byte
#: past end-of-file; ``regen._LOCK_BYTE`` is the same constant). One byte is
#: the whole lock; the file is removed after close on Windows, so every
#: acquisition on a fresh tree seeds it.
_LOCK_BYTE = b"\x00"

#: Windows refuses a rename onto a target another process still holds open
#: (the destination is briefly locked by an editor, AV scanner or a reader),
#: and the refusal clears when that handle closes. POSIX renames over an
#: open file unconditionally, so a bare ``Path.replace`` is a race on ``nt``
#: that was already retried in ``bundled_js_inventory.py`` alone.
_NT_REPLACE_ATTEMPTS = 10
_NT_REPLACE_BACKOFF_SECONDS = 0.05


def replace_with_retry(src: pathlib.Path, dst: pathlib.Path) -> None:
    """Rename *src* over *dst*, retrying the transient Windows refusal.

    On non-Windows this is one ``Path.replace``. On Windows a
    ``PermissionError`` (sharing violation / access denied from
    ``MoveFileEx``) is retried with a short backoff; any other error, and
    the last refusal, propagates unchanged so a real permission problem
    still fails loudly instead of spinning.
    """
    for attempt in range(_NT_REPLACE_ATTEMPTS):
        try:
            src.replace(dst)
        except PermissionError:
            if os.name != "nt" or attempt == _NT_REPLACE_ATTEMPTS - 1:
                raise
            time.sleep(_NT_REPLACE_BACKOFF_SECONDS * (attempt + 1))
        else:
            return


@contextlib.contextmanager
def publish_lock(target: pathlib.Path) -> Generator[None]:
    """Hold an advisory lock beside *target* for one publish."""
    lock_path = target.parent / f".{target.name}.lock"
    if os.name == "posix":
        import fcntl

        while True:
            # Binary, like the Windows arm below and the regen/backup
            # locks: a text open takes the locale encoding, which is not
            # UTF-8 on every host this runs on, and the lock file's bytes
            # are never text anyway.
            handle = lock_path.open("a+b")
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

    # Binary, like the regen/backup locks: the lock file's bytes are never
    # text. A text open on Windows also opens with no read access on some
    # builds, which ``msvcrt.locking`` refuses.
    handle = lock_path.open("a+b")
    try:
        handle.seek(0)
        while True:
            try:
                msvcrt.locking(handle.fileno(), msvcrt.LK_LOCK, 1)
                break
            except OSError as exc:
                if exc.errno == errno.EINVAL:
                    # A fresh lockfile carries no first byte yet, which
                    # ``msvcrt.locking`` refuses; write it and lock the same
                    # byte (the ``regen._project_lock`` shape). The retry can
                    # still lose to a racer that seeded the byte and locked
                    # it between our first refusal and our write, so a
                    # busy refusal there loops below rather than escaping.
                    handle.write(_LOCK_BYTE)
                    handle.flush()
                    handle.seek(0)
                    continue
                time.sleep(0.05)  # device lock is poll-based on Windows
        try:
            yield
        finally:
            handle.seek(0)
            with contextlib.suppress(OSError):
                msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
    finally:
        handle.close()
        with contextlib.suppress(OSError):
            lock_path.unlink()
