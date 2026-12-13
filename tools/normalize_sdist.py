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
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
lazy import contextlib
lazy import gzip
lazy import io
lazy import os
lazy import tarfile
lazy import tempfile
lazy import zlib

from _publish_lock import replace_with_retry

#: Modes a normalized member is recorded with, by path alone. Reading the
#: executable bit off the incoming member made the sdist bytes a function of
#: the checkout's file modes: the same tree extracted under a different mask,
#: or a builder that made a source file executable, shipped different bytes
#: for identical contents (the wheel masks this, because setuptools records
#: 0644 there regardless). Only a tracked executable script is recorded
#: executable -- `git ls-files -s` is that record, and the tree today has
#: exactly two outside tests/ (`uv_sync.sh`, which the sdist carries, and
#: `gen_full_fold.py`, the invoked generator); an unlisted file is data.
#: The sibling `tools/ci_clone_rebrew.sh` is mode 100644 in git and runs
#: as `bash tools/ci_clone_rebrew.sh` (`make clone-rebrew`), so it stays
#: data. The compiled test fixture is tracked executable too but the
#: sdist prunes `tests/`, so it never arrives here.
DIR_MODE = 0o755
FILE_MODE = 0o644
EXEC_MODE = 0o755
_EXECUTABLE_PATHS = frozenset({".github/actions/uv-sync/uv_sync.sh", "tools/gen_full_fold.py"})

#: Fixed so two runs of one input compress identically, rather than leaving
#: the level to whatever the toolchain defaults to.
GZIP_LEVEL = 9


#: Members setuptools writes into the sdist AFTER MANIFEST.in is read, so no
#: `exclude`/`prune` rule there can reach them: the one-line generated
#: `setup.cfg` (`[egg_info]\ntag_date = 0`) at the archive root, and the
#: `src/<pkg>.egg-info/SOURCES.txt` listing under the pruned egg-info dir.
#: Both are generated build metadata a rebuild regenerates, and shipping
#: them puts a second, stale file list in an archive that already carries
#: the same facts in PKG-INFO/pyproject.toml. Stripped here, where the
#: archive is already rewritten member by member; `MANIFEST.in` names the
#: same two paths so the rule that cannot reach them is stated next to the
#: prune that does.
def _is_generated_sdist_member(rel: str) -> bool:
    """Whether *rel* (member path below the sdist root) is generated metadata.

    `setup.cfg` only at the root: a package shipping its own `setup.cfg`
    data file deeper in the tree is not metadata. `SOURCES.txt` only under
    an `.egg-info` directory, the one place setuptools writes it, and that
    directory's own entry: stripping the file alone left an empty
    `.egg-info` directory behind in every normalized sdist, the generated
    tree the prune in MANIFEST.in was meant to keep out.
    """
    if rel == "setup.cfg":
        return True
    parts = rel.split("/")
    if parts[-1].endswith(".egg-info"):
        return True
    return len(parts) >= 2 and parts[-1] == "SOURCES.txt" and parts[-2].endswith(".egg-info")


#: A Unix timestamp is an ASCII decimal run.  ``str.isdigit`` is not that test:
#: it accepts every Unicode decimal digit, so a value mangled by a non-ASCII
#: locale pastes as ``int()`` parses it (an Arabic-Indic run silently becomes a
#: different epoch, and every member of the archive is stamped with it), and it
#: accepts superscripts, which ``int()`` then refuses with a ValueError traceback
#: instead of the refusal below.  Same rule as ``config._ASCII_INT`` and
#: ``server.parse_ascii_int``; spelled out here because this script is stdlib
#: only and imports neither.  A leading ``-`` is admitted (and a ``+`` refused,
#: as before) so a pre-1970 commit stamp corroborates the range check in
#: ``main`` instead of dying on the spelling test: ``bundled_js_inventory``'s
#: parser admits the sign and the full ``datetime`` range, and the two tools
#: must not disagree on whether the same ``SOURCE_DATE_EPOCH`` is a timestamp.
#: tarfile writes a negative member mtime fine (the pre-epoch arm of the
#: zero-padded-stamp test proves it), so the range, not the sign, is the
#: refusal here.
_ASCII_EPOCH = re.compile(r"\A-?[0-9]+\Z")

#: The seconds either side of the epoch range ``datetime`` spans.  A stamp
#: outside it is the same refusal as one that is not a number: a value past
#: the top decays to the double that holds it once tarfile writes it back as
#: a float, and one below the floor names no calendar instant at all.  Same
#: bounds ``bundled_js_inventory`` refuses by.
_MIN_EPOCH = -62_135_596_800  # 0001-01-01T00:00:00Z
_MAX_EPOCH = 253_402_300_799  # 9999-12-31T23:59:59Z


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
    # Decompress once, then read members out of the in-memory tar.  Seeking
    # a gzip stream backwards rewinds to byte 0 and re-decompresses from the
    # start, so reading the sorted members out of order from the compressed
    # stream costs O(n^2) decompression: reading the sorted members
    # out of order rewinds and re-decompresses from byte 0 per member,
    # so the read count grows with the square of the member count while
    # the in-memory read is one linear pass.  No wall-clock figure is
    # claimed for the trade.  An sdist is one small archive (its
    # uncompressed tar is held whole), so the memory trade buys linear time
    # and no worse bytes.  Read before the temp file is created, so a corrupt
    # archive fails with no descriptor or temp left behind.
    raw_tar = gzip.decompress(path.read_bytes())
    members: list[tuple[tarfile.TarInfo, bytes | None]] = []
    with tarfile.open(fileobj=io.BytesIO(raw_tar), mode="r:") as tar_in:
        for member in tar_in:
            handle = tar_in.extractfile(member) if member.isreg() else None
            # extractfile's handle is not closed by the tar's exit; close it
            # per member so one descriptor per file does not linger to GC.
            if handle is None:
                payload = None
            else:
                with handle:
                    payload = handle.read()
            rel = member.name.split("/", 1)[1] if "/" in member.name else member.name
            if _is_generated_sdist_member(rel):
                continue
            members.append((member, payload))
    # Refuse a verdict over no cases: an archive holding no members, or
    # none with a regular-file payload, normalizes to an equally empty
    # archive and `main` reports it normalized -- a build whose sdist
    # came out empty would pass the reproducibility step having
    # normalized nothing, while deciding nothing (the same refusal
    # vendor_manifest.py makes over a tree with no rule files). A
    # truncated member already fails at the read above; this covers
    # the well-formed empty archive a broken build step leaves behind.
    # Refuse through TarError, the refusal `main` already reports per
    # archive, before any temp file exists.
    if not any(payload is not None for _member, payload in members):
        raise tarfile.TarError(
            f"{path} holds no members with file payload; there is no sdist to normalize: "
            "archive carries no file payload to normalize"
        )
    members.sort(key=lambda item: item[0].name)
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
            gzip.GzipFile(
                filename="", mode="wb", fileobj=raw, compresslevel=GZIP_LEVEL, mtime=0
            ) as dst,
            tarfile.open(fileobj=dst, mode="w|", format=tarfile.PAX_FORMAT) as tar_out,
        ):
            for member, payload in members:
                tar_out.addfile(
                    normalized(member, epoch),
                    io.BytesIO(payload) if payload is not None else None,
                )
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
    # mkstemp creates 0o600; the rename would publish the sdist at that mode
    # while the wheel beside it lands 0o644 under the recipe's pinned umask.
    # The bytes are normalized either way; the file's own mode was not, so a
    # consumer or a `make build` rerun read a mode no other dist file has.
    tmp.chmod(0o644)
    replace_with_retry(tmp, path)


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
    if not _MIN_EPOCH <= epoch <= _MAX_EPOCH:
        # tarfile writes an mtime past that span back as a float, so the
        # pinned seconds decay to the double that holds them and two
        # builds of one commit stop hashing alike -- the reproducibility
        # this script exists to provide.  Refuse it like the non-numeric
        # spellings rather than ship an archive whose stamp is a rounding.
        # The floor is the same refusal a pre-1970 value used to meet at the
        # spelling test: one below the floor names no instant ``datetime``
        # spans, and admitting it here would stamp members with a second no
        # reader can name back.
        print(
            f"SOURCE_DATE_EPOCH={raw!r} is outside the representable date range.", file=sys.stderr
        )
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
