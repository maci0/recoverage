"""Rewrite built sdists so two builds of one commit are byte-identical.

``setuptools`` honors ``SOURCE_DATE_EPOCH`` for the wheel (``bdist_wheel``)
but not for the sdist: its ``sdist`` archive keeps the working tree's file
mtimes, writes ``PKG-INFO`` and ``setup.cfg`` with the current time, records
the building user in every member header, and lets ``tarfile`` stamp the gzip
wrapper with the wall clock. Four sources of nondeterminism in one archive,
which is why ``diffoscope`` between two builds of the same commit reports
differing mtimes, uid/gid and a gzip header and nothing else.

This normalizes the members after the fact: one timestamp from the
environment, no owner, fixed permissions, entries in sorted order, and a gzip
header carrying no name and no time. Stdlib only, and portable: GNU tar's
``--sort=name --mtime=... --owner=0 --group=0 --numeric-owner`` would do the
same, but not with the BSD tar macOS ships and not without unpacking first.

Usage::

    SOURCE_DATE_EPOCH=1700000000 python tools/normalize_sdist.py dist

Every ``*.tar.gz`` under the given directories is rewritten in place.
"""

from __future__ import annotations

import re
import sys
lazy import contextlib
lazy import gzip
lazy import os
lazy import tarfile
lazy import tempfile
lazy import zlib
lazy from pathlib import Path

#: Modes a normalized member is recorded with, by path alone. Reading the
#: executable bit off the incoming member made the sdist bytes a function of
#: the checkout's file modes: the same tree extracted under a different mask,
#: or a builder that made a source file executable, shipped different bytes
#: for identical contents (the wheel masks this, because setuptools records
#: 0644 there regardless). Only a tracked executable script is recorded
#: executable -- `git ls-files -s` is that record, and the tree today has
#: exactly one file with that bit (`uv_sync.sh`, which the sdist does not
#: carry today but a future include might); an unlisted file is data.
DIR_MODE = 0o755
FILE_MODE = 0o644
EXEC_MODE = 0o755
_EXECUTABLE_PATHS = frozenset({".github/actions/uv-sync/uv_sync.sh"})

#: Fixed so two runs of one input compress identically, rather than leaving
#: the level to whatever the toolchain defaults to.
GZIP_LEVEL = 9

#: A Unix timestamp is an ASCII decimal run.  ``str.isdigit`` is not that test:
#: it accepts every Unicode decimal digit, so a value mangled by a non-ASCII
#: locale pastes as ``int()`` parses it (an Arabic-Indic run silently becomes a
#: different epoch, and every member of the archive is stamped with it), and it
#: accepts superscripts, which ``int()`` then refuses with a ValueError traceback
#: instead of the refusal below.  Same rule as ``config._ASCII_INT`` and
#: ``server.parse_ascii_int``; spelled out here because this script is stdlib
#: only and imports neither.
_ASCII_EPOCH = re.compile(r"\A[0-9]+\Z")


def normalized(member: tarfile.TarInfo, epoch: int) -> tarfile.TarInfo:
    """Return *member* with every field that varies between builds pinned."""
    out = tarfile.TarInfo(member.name)
    out.type = member.type
    out.linkname = member.linkname
    out.size = member.size
    out.mtime = epoch
    rel = member.name.split("/", 1)[1] if "/" in member.name else member.name
    if member.isdir() or rel in _EXECUTABLE_PATHS:
        out.mode = DIR_MODE if member.isdir() else EXEC_MODE
    else:
        out.mode = FILE_MODE
    out.uid = out.gid = 0
    out.uname = out.gname = ""
    # tarfile's PAX_FORMAT headers carry the per-member mtime as a float
    # string even when the ustar mtime is pinned, so a rebuild's bytes move
    # under the same epoch.  Clear them the same way the header fields are.
    out.pax_headers = {}
    return out


def normalize_archive(path: Path, epoch: int) -> None:
    """Rewrite the sdist at *path* in place, deterministically.

    A second (or concurrent) run must not corrupt the first.  The temp file
    is unique per run (`mkstemp`, O_EXCL): a deterministic ``<name>.tmp``
    shared by two runs interleaves / truncates the other's output, and a
    retry after a crash reuses the half-written temp left behind.  A unique
    temp plus atomic `replace` makes rerun converge to the same bytes.
    """
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    tmp = Path(tmp_name)
    try:
        with (
            gzip.open(path, "rb") as src,
            os.fdopen(fd, "wb") as raw,
            gzip.GzipFile(
                filename="", mode="wb", fileobj=raw, compresslevel=GZIP_LEVEL, mtime=0
            ) as dst,
            # "r:" rather than "r|": the entries are sorted, so each member's
            # bytes are read out of order, which a stream cannot do. A gzip
            # file object seeks.
            tarfile.open(fileobj=src, mode="r:") as tar_in,
            tarfile.open(fileobj=dst, mode="w|", format=tarfile.PAX_FORMAT) as tar_out,
        ):
            for member in sorted(tar_in, key=lambda m: m.name):
                payload = tar_in.extractfile(member) if member.isreg() else None
                tar_out.addfile(normalized(member, epoch), payload)
    except BaseException:
        # Best effort, and it must not REPLACE what is unwinding: an OSError out
        # of the unlink (a directory the build user cannot write, a filesystem
        # that went read-only mid-build) would surface as this tool's failure and
        # hide the tarfile or gzip error that explains it.  The half-written
        # temp file beside the archive is the smaller problem next to an
        # operator reading the wrong cause.
        with contextlib.suppress(OSError):
            tmp.unlink(missing_ok=True)
        raise
    tmp.replace(path)


def _refuse(raw: str) -> None:
    """Say what is wrong with a SOURCE_DATE_EPOCH that is not a timestamp."""
    print(f"SOURCE_DATE_EPOCH={raw!r} is not a Unix timestamp.", file=sys.stderr)


def main(argv: list[str]) -> int:
    raw = os.environ.get("SOURCE_DATE_EPOCH", "")
    if not raw:
        print(
            "SOURCE_DATE_EPOCH is unset, so the archive would stay nondeterministic.",
            file=sys.stderr,
        )
        print(
            "Build through `make build`, which sets it to the commit's own date.", file=sys.stderr
        )
        return 2
    if not _ASCII_EPOCH.match(raw):
        _refuse(raw)
        return 2
    try:
        epoch = int(raw)
    except ValueError:  # more digits than CPython's int() accepts
        _refuse(raw)
        return 2
    if epoch > 253_402_300_799:  # 9999-12-31T23:59:59Z, datetime's maximum
        # tarfile writes an mtime past that span back as a float, so the
        # pinned seconds decay to the double that holds them and two
        # builds of one commit stop hashing alike -- the reproducibility
        # this script exists to provide.  Refuse it like the non-numeric
        # spellings rather than ship an archive whose stamp is a rounding.
        print(f"SOURCE_DATE_EPOCH={raw!r} is past the representable date range.", file=sys.stderr)
        return 2

    roots = [Path(arg) for arg in argv[1:]] or [Path("dist")]
    targets = sorted(p for root in roots if root.is_dir() for p in root.glob("*.tar.gz"))
    if not targets:
        print(f"no sdist (*.tar.gz) under {[str(r) for r in roots]}", file=sys.stderr)
        return 1
    failed = 0
    for target in targets:
        try:
            normalize_archive(target, epoch)
        except (OSError, tarfile.TarError, EOFError, zlib.error) as exc:
            # A truncated or corrupt deflate stream raises tarfile.ReadError /
            # EOFError / zlib.error out of tarfile.open, not OSError: catching
            # only OSError let it escape main as a bare traceback naming
            # neither archive, while every OSError failure here reports its
            # file and the loop continues. Same refusal, same exit -- spelled.
            # Per archive, and the run continues: one corrupt tar or an
            # unwritable dist/ ended the loop with a traceback naming neither
            # the archive nor the errno, after the sdists already normalized
            # were reported and the ones that were not were not.  `make build`
            # is the caller and reads a non-zero exit as the whole step failing,
            # so the failure is reported with its name and every archive that
            # can be normalized still is.
            failed += 1
            print(f"cannot normalize {target}: {exc}", file=sys.stderr)
            continue
        print(f"normalized {target}")
    if failed:
        print(f"{failed} of {len(targets)} sdist(s) left unnormalized", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
