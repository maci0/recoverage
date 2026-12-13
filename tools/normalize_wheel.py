"""Rewrite built wheels so member modes and timestamps are pinned.

``bdist_wheel`` records each member with the mode it finds on disk and a
zip timestamp from that same source, so a shell exporting ``umask 002``
ships ``RECORD`` at 0o664 and a rebuild minutes later ships different
bytes under one ``SOURCE_DATE_EPOCH``. The sdist has a normalizer for
exactly this variance; the wheel had only the recipe's ``umask 022``
pin, which a direct ``uv build`` never sees. This pins every regular
member to 0o644 (directories to 0o755) and every timestamp to
``SOURCE_DATE_EPOCH`` (clamped to the zip epoch range), rewriting
``RECORD`` hashes for members whose compressed bytes moved so the
wheel stays installable. Like the sdist twin it also pins the fields
``zipfile`` otherwise inherits from the build host: members are written
in sorted order (``bdist_wheel`` walks the tree, so its order follows
the filesystem's), ``RECORD`` rows sort with them, ``create_system`` is
3 (Unix) rather than the host's 0-or-3 default, and deflate runs at
one fixed level rather than the ``ZipFile`` default. Without those, one wheel normalized on Windows
and one on POSIX under the same epoch still hashed differently. A
wheel carrying a member twice is refused rather than collapsed: the
payload dict would keep the last copy and ship it as the only one.
Stdlib only.

Usage::

    SOURCE_DATE_EPOCH=1700000000 python tools/normalize_wheel.py dist
"""

from __future__ import annotations

import base64
import contextlib
import csv
import datetime as dt
import hashlib
import io
import os
import re
import sys
import tempfile
import zipfile
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _publish_lock import replace_with_retry

_ASCII_EPOCH = re.compile(r"\A-?[0-9]+\Z")
# Zip stores DOS dates: 1980-01-01 through 2107-12-31.
_ZIP_MIN_EPOCH = 315532800  # 1980-01-01T00:00:00 (as UTC)
_ZIP_MAX_EPOCH = 4354819198  # 2107-12-31T23:59:58 approx; clamped below
_FILE_MODE = 0o100644
_DIR_MODE = 0o40755
#: ``zipfile`` stamps a fresh ``ZipInfo`` with the host's ``create_system``
#: (0 on Windows, 3 on POSIX) and deflates at the ``ZipFile`` default level
#: (6) unless told otherwise, so the normalized bytes named the machine
#: that normalized them. Pinned like the sdist twin's gzip level.
_CREATE_SYSTEM = 3
_DEFLATE_LEVEL = 9


_EPOCH = dt.datetime(1970, 1, 1, tzinfo=dt.UTC)


def _zip_datetime(epoch: int) -> tuple[int, int, int, int, int, int]:
    clamped = min(max(epoch, _ZIP_MIN_EPOCH), _ZIP_MAX_EPOCH)
    # Epoch arithmetic, not ``fromtimestamp``: that goes through the C
    # runtime, whose range (and, on some hosts, local-time handling) the
    # pinned stamp must not inherit -- the same refusal ``backup`` and the
    # sdist twin already make. The clamped range is inside ``datetime``,
    # so the addition cannot overflow.
    when = _EPOCH + dt.timedelta(seconds=clamped)
    return (when.year, when.month, when.day, when.hour, when.minute, when.second - when.second % 2)


def _record_hash(data: bytes) -> str:
    digest = hashlib.sha256(data).digest()
    return "sha256=" + base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def normalize_wheel(path: Path, epoch: int) -> None:
    with zipfile.ZipFile(path) as src:
        infos = src.infolist()
        payloads: dict[str, bytes] = {}
        for info in infos:
            if info.is_dir():
                continue
            # A name written twice: the dict below would keep the last copy
            # and ship it as the only one, so the duplicate the wheel
            # checker refuses would normalize away instead of failing.
            if info.filename in payloads:
                raise zipfile.BadZipFile(f"{path}: member {info.filename!r} appears more than once")
            payloads[info.filename] = src.read(info.filename)
        record_name = next(
            (i.filename for i in infos if i.filename.endswith(".dist-info/RECORD")), None
        )
    stamp = _zip_datetime(epoch)
    out_payloads: dict[str, bytes] = {}
    for name, data in payloads.items():
        if name == record_name:
            continue
        out_payloads[name] = data
    if record_name is not None:
        rows = list(csv.reader(io.StringIO(payloads[record_name].decode("utf-8"))))
        fixed = []
        for original in rows:
            row = original
            if row and row[0] in out_payloads and len(row) >= 2:
                row = [row[0], _record_hash(out_payloads[row[0]]), row[2] if len(row) > 2 else ""]
            fixed.append(row)
        # RECORD rows in sorted order, like the members beside them: wheel
        # builders walk the tree, so the incoming row order follows the
        # filesystem's, and a second build that enumerated it differently
        # would ship a different RECORD under identical members. The members
        # above already sort; the rows are the one place the enumeration
        # order survived into the normalized bytes. RECORD's own hash-less
        # row sorts lexicographically with the rest, like any other row.
        fixed.sort(key=lambda row: row[0] if row else "")
        buf = io.StringIO()
        csv.writer(buf, lineterminator="\n").writerows(fixed)
        out_payloads[record_name] = buf.getvalue().encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    tmp = Path(tmp_name)
    try:
        try:
            raw = os.fdopen(fd, "wb")
        except BaseException:
            # ``os.fdopen`` failing leaves the raw descriptor open; the
            # outer arm unlinks the temp name but not the fd, so one
            # descriptor strands per failed normalize.
            with contextlib.suppress(OSError):
                os.close(fd)
            raise
        with (
            raw,
            zipfile.ZipFile(raw, "w", zipfile.ZIP_DEFLATED, compresslevel=_DEFLATE_LEVEL) as dst,
        ):
            # Sorted like the sdist twin: ``bdist_wheel`` walks the tree, so
            # the incoming order follows the filesystem's, and installers
            # read members by name, so the sort changes no meaning.
            for info in sorted(infos, key=lambda i: i.filename):
                is_dir = info.is_dir()
                new = zipfile.ZipInfo(info.filename, date_time=stamp)
                new.create_system = _CREATE_SYSTEM
                new.compress_type = zipfile.ZIP_DEFLATED if not is_dir else zipfile.ZIP_STORED
                new.external_attr = (_DIR_MODE if is_dir else _FILE_MODE) << 16
                if is_dir:
                    dst.writestr(new, b"")
                else:
                    dst.writestr(new, out_payloads[info.filename])
        tmp.chmod(0o644)
        replace_with_retry(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp.unlink(missing_ok=True)
        raise


def main(argv: list[str]) -> int:
    raw = os.environ.get("SOURCE_DATE_EPOCH", "")
    if not raw:
        print(
            "SOURCE_DATE_EPOCH is unset, so the wheel would stay nondeterministic.",
            file=sys.stderr,
        )
        print(
            "Build through `make build`, which sets it to the commit's own date.", file=sys.stderr
        )
        return 2
    if not _ASCII_EPOCH.match(raw):
        print(f"SOURCE_DATE_EPOCH={raw!r} is not a Unix timestamp.", file=sys.stderr)
        return 2
    try:
        epoch = int(raw)
    except ValueError:
        print(f"SOURCE_DATE_EPOCH={raw!r} is not a Unix timestamp.", file=sys.stderr)
        return 2
    roots = [Path(arg) for arg in argv[1:]] or [Path("dist")]
    targets = sorted(p for root in roots if root.is_dir() for p in root.glob("*.whl"))
    if not targets:
        print(f"no wheel (*.whl) under {[str(r) for r in roots]}", file=sys.stderr)
        return 1
    failed = 0
    for target in targets:
        try:
            normalize_wheel(target, epoch)
        except (OSError, zipfile.BadZipFile, zlib.error) as exc:
            failed += 1
            print(f"cannot normalize {target}: {exc}", file=sys.stderr)
            continue
        print(f"normalized {target}")
    if failed:
        print(f"{failed} of {len(targets)} wheel(s) left unnormalized", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
