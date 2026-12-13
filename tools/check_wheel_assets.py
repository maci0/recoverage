"""Check the assets a built wheel actually carries.

``make build`` checks ``BUNDLE_ASSETS`` against the bundle DIRECTORY before
``uv build`` runs, which catches contamination in the source tree and nothing
else. The wheel is the artifact a consumer installs, and it is built from the
sdist through ``[tool.setuptools.package-data]``: a glob, an sdist file list
and a MANIFEST.in rule all sit between the checked directory and the shipped
members, and none of them is the check. A member that stops being packaged
passes every gate here and is discovered by a user who installs the wheel and
gets a dashboard that serves nothing.

This is the one place the shipped list is read off the artifact itself, in
both directions: a declared asset the wheel does not carry, and a carried
asset nobody declared. The declared list comes from the command line, so the
Makefile's ``BUNDLE_ASSETS`` stays the only place it is written down.

Usage::

    python tools/check_wheel_assets.py dist --asset app.js --asset style.css
"""

from __future__ import annotations

import sys
lazy import argparse
lazy import zipfile
lazy from collections import Counter
lazy from pathlib import Path

#: Where `[tool.setuptools.package-data]`'s `assets/*` glob puts the bundle in
#: the wheel: the package directory plus the directory name itself.
ASSET_PREFIX = "recoverage/assets/"

#: Members outside the bundle that the wheel must carry for its install to be
#: complete, and that no asset check was reading: the man page a system
#: prefix is promised (`[tool.setuptools.data-files]`'s `share/man/man1`, in
#: the wheel's `.data/data/` tree), the license files PEP 639 names
#: (`license-files`), and the PEP 561 marker. Each is spelled out by a
#: different pyproject table and carried by a different MANIFEST.in rule, so
#: a member can stop being packaged while every config-string check still
#: passes -- the same gap this checker exists to close for the bundle.
#: Matched as suffixes, because the versioned `.dist-info`/`.data` directory
#: names carry the release: `recoverage-11.3.0.dist-info/licenses/LICENSE`.
REQUIRED_SUFFIXES = (
    "recoverage/py.typed",
    ".data/data/share/man/man1/recoverage.1",
    ".dist-info/licenses/LICENSE",
    ".dist-info/licenses/NOTICE",
)


def wheel_assets(path: Path) -> set[str]:
    """Return the bundle file names a wheel carries.

    A directory entry (``recoverage/assets/`` itself, which some builders
    write) is not a carried file: its suffix is empty and no declared asset
    is ever empty, so counting it fails a wheel that ships everything it
    should. The set also collapses duplicate members, which a wheel must
    never carry twice: refuse them by name rather than leaving the last
    copy to win silently.
    """
    with zipfile.ZipFile(path) as archive:
        names = archive.namelist()
    asset_names = [
        name[len(ASSET_PREFIX) :]
        for name in names
        if name.startswith(ASSET_PREFIX) and name[len(ASSET_PREFIX) :]
    ]
    top_level = [name for name in asset_names if "/" not in name]
    duplicated = sorted(name for name, count in Counter(top_level).items() if count > 1)
    if duplicated:
        raise ValueError(f"{path}: carries {duplicated} more than once")
    return set(top_level)


def check(wheel: Path, declared: set[str]) -> list[str]:
    """Return the reasons *wheel* fails its asset contract, empty when it holds.

    An unreadable wheel -- not a zip, or gone between the ``*.whl`` glob and
    the open -- is a reason like any other, not an exception escaping
    ``check``: the caller asked for reasons, and a ``BadZipFile`` traceback
    decides nothing about the asset contract while reading as a checker bug.

    An empty *declared* set refuses too: with nothing declared, both set
    differences are empty and an asset-less wheel passes having checked
    nothing -- the same empty-run pass ``main`` already refuses for a missing
    ``--asset``, one level down where every caller of ``check`` reads it.
    """
    if not declared:
        return [f"{wheel}: no asset was declared, so there is nothing to check it carries"]
    try:
        carried = wheel_assets(wheel)
    except (ValueError, OSError, zipfile.BadZipFile) as exc:
        return [f"{wheel}: cannot be read as a wheel ({exc})"]
    reasons = []
    if carried - declared:
        reasons.append(f"{wheel}: ships {sorted(carried - declared)} which nothing declares")
    if declared - carried:
        reasons.append(
            f"{wheel}: does not ship {sorted(declared - carried)}, which the server reads by name"
        )
    with zipfile.ZipFile(wheel) as archive:
        infos = archive.infolist()
        names = archive.namelist()

    # Member modes are the wheel half of the reproducibility contract the
    # recipe pins with `umask 022`: `bdist_wheel` records each member with
    # the mode it finds on disk, so a builder under another umask ships
    # members at that mode (0o664 RECORD under 002, 0o600 under 077)
    # while the pinned recipe ships 0o644 for every regular file. Gate
    # the bits, not the exact mode: a setuid/setgid/world-writable member
    # or one readable only by its owner breaks a system install on
    # another machine, and the group-write bit is what drifted here.
    def _loose(info: zipfile.ZipInfo) -> bool:
        mode = (info.external_attr >> 16) & 0o7777
        # setuid/setgid, any execute bit, group/other write: never on a
        # shipped data/module file. Owner-unreadable is the absence of
        # 0o400, so it cannot join the mask.
        return mode & (0o6000 | 0o111 | 0o022) != 0 or not mode & 0o400

    loose = sorted(info.filename for info in infos if not info.is_dir() and _loose(info))
    if loose:
        reasons.append(
            f"{wheel}: ships {loose} with modes outside 0o644 (group/other"
            " write or execute, setuid/setgid, owner-unreadable)"
        )
    for suffix in REQUIRED_SUFFIXES:
        if suffix.startswith("recoverage/"):
            present = suffix in names
        else:
            present = any(name.endswith(suffix) for name in names)
        if not present:
            reasons.append(f"{wheel}: does not ship a member ending {suffix!r}")
    return reasons


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path, help="directory holding the built wheel(s)")
    parser.add_argument(
        "--asset",
        action="append",
        default=[],
        metavar="NAME",
        help="a declared bundle asset, once per member of BUNDLE_ASSETS",
    )
    args = parser.parse_args(argv[1:])

    declared = set(args.asset)
    if not declared:
        print("no --asset was given, so there is nothing the wheel has to carry", file=sys.stderr)
        return 2
    if len(args.asset) != len(declared):
        print(
            "a --asset flag repeats a name, so the declared list does not name "
            "what BUNDLE_ASSETS holds; pass each asset once",
            file=sys.stderr,
        )
        return 2
    wheels = sorted(args.root.glob("*.whl")) if args.root.is_dir() else []
    if not wheels:
        print(f"no wheel (*.whl) under {args.root}", file=sys.stderr)
        return 1

    reasons = [reason for wheel in wheels for reason in check(wheel, declared)]
    if reasons:
        print("\n".join(reasons), file=sys.stderr)
        print(
            "pyproject.toml's package data is the glob 'assets/*' and MANIFEST.in decides "
            "what the sdist carries, so the wheel is built from a list this check never read.",
            file=sys.stderr,
        )
        return 1
    for wheel in wheels:
        print(f"{wheel} carries {', '.join(sorted(declared))}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
