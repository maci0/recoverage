"""Regenerate tools/oxlint/anti-slop.manifest.json for the vendored plugin.

`tools/oxlint/anti-slop/` is a copy of dmmulroy/anti-slop's oxlint plugin,
so the grant that comes with it is the only record of where the code came
from.  Nothing in package.json or uv.lock covers a tree that lives in the
repository rather than in node_modules, and a reviewer reading a diff of
rule files cannot tell an upstream re-vendor from a local edit.

The manifest is that record: every file the tree ships with its sha256, the
upstream the copy was taken from, and the paths deliberately left out.  A
test (tests/test_supply_chain.py) compares the tree against it, so an edit,
a deletion or a re-vendor that skipped this file fails the suite instead of
landing unnoticed.

To re-vendor: replace the directory from upstream, run this script
(`make vendor-manifest`), then `make web-lint` to confirm the rule set still
passes.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import TypedDict

sys.path.insert(0, str(Path(__file__).resolve().parent))
lazy import argparse
lazy import contextlib
lazy import fnmatch
lazy import hashlib
lazy import json
lazy import os
lazy import tempfile

from _publish_lock import replace_with_retry

REPO_ROOT = next(p for p in Path(__file__).resolve().parents if (p / "pyproject.toml").is_file())
TOOLS_DIR = REPO_ROOT / "tools"
TREE = TOOLS_DIR / "oxlint" / "anti-slop"
MANIFEST = TOOLS_DIR / "oxlint" / "anti-slop.manifest.json"

UPSTREAM_URL = "https://github.com/dmmulroy/anti-slop"
UPSTREAM_LICENSE = "MIT"
#: Paths left out of the copy, each with the reason.  A key is a glob matched
#: (fnmatch, so `**` is a plain prefix wildcard) against the path relative to
#: the tree root.  The upstream rule tests import `oxlint/plugins-dev`, a
#: subpath no declared dependency provides, and nothing in this tree runs
#: TypeScript tests: the rules are exercised by `bun run lint:js` over the SPA.
EXCLUDED: dict[str, str] = {
    "**/*.test.ts": (
        "upstream rule tests; they import oxlint/plugins-dev, which no declared "
        "dependency provides, and no runner in this tree executes them"
    ),
}


def is_excluded(rel: str) -> bool:
    return any(fnmatch.fnmatch(rel, pattern) for pattern in EXCLUDED)


class Manifest(TypedDict):
    """The shape of anti-slop.manifest.json, and of :func:`build_manifest`."""

    upstream: str
    license: str
    tree: str
    excluded: dict[str, str]
    files: dict[str, str]


def build_manifest() -> Manifest:
    """The manifest body for the tree as it stands on disk."""
    # Sorted by the RECORD's key, not by the Path: PurePath ordering is
    # case-folded on Windows and byte-wise on POSIX, so the same tree would
    # serialize its keys in a different order per platform and --check would
    # report a manifest mismatch for a tree that did not change.
    # One relative spelling per entry, computed beside the file test that
    # needs it: the comprehension this replaces spelled every path twice
    # (once for the sort key, once for the dict key) and stat-ed the
    # directories the walk yields as well as the files.
    records: list[tuple[str, Path]] = []
    for path in TREE.rglob("*"):
        if not path.is_file():
            continue
        rel = path.relative_to(TREE).as_posix()
        if not is_excluded(rel):
            records.append((rel, path))
    records.sort(key=lambda record: record[0])
    files = {rel: hashlib.sha256(path.read_bytes()).hexdigest() for rel, path in records}
    return {
        "upstream": UPSTREAM_URL,
        "license": UPSTREAM_LICENSE,
        "tree": TREE.relative_to(TOOLS_DIR).as_posix(),
        "excluded": EXCLUDED,
        "files": files,
    }


def render(manifest: Manifest | None = None) -> str:
    return json.dumps(manifest if manifest is not None else build_manifest(), indent=2) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check",
        action="store_true",
        help="exit non-zero when the manifest does not match the tree",
    )
    args = parser.parse_args(argv)

    if not TREE.is_dir():
        print(f"{TREE} is not a directory; the vendored tree has moved", file=sys.stderr)
        return 1
    if not (TREE / "LICENSE").is_file():
        print(f"{TREE / 'LICENSE'} is missing; the grant has to travel with the code")
        return 1

    manifest = build_manifest()
    _recorded_roots = {
        name.split("/", 1)[0] + "/" if "/" in name else name for name in manifest["files"]
    }
    # Refuse a verdict over fewer cases than the tree claims: the tree is
    # the anti-slop plugin, whose rules live under ``rules/``, so a manifest
    # recording none of them describes a tree with no lint rules in it — and
    # ``--check`` against a manifest regenerated over that tree would read
    # "up to date" while deciding nothing. A re-vendor that lost the rules
    # must fail here, not be recorded.
    if not any(name.startswith("rules/") for name in manifest["files"]):
        print(
            f"{TREE} records no rule files under rules/; "
            "the manifest would describe a vendored tree with no rules in it",
            file=sys.stderr,
        )
        return 1
    # Same refusal, second rule tree: the opt-in Effect plugin lives under
    # effect/rules/, not rules/, so the check above passed over a tree (and
    # a manifest regenerated over it) that had lost effect/ entirely --
    # "up to date" while deciding nothing about the Effect rules. And the
    # shared/ helpers rules/ imports are load-bearing the same way: refuse
    # a record missing any of the plugin's roots (entry point, rules/,
    # effect/, shared/) as a whole, not only the empty one.
    _missing_roots = {"index.ts", "rules/", "effect/", "shared/"} - _recorded_roots
    if _missing_roots:
        print(
            f"{TREE} records no files under {sorted(_missing_roots)}; "
            "the manifest would describe a vendored tree missing part of the plugin",
            file=sys.stderr,
        )
        return 1
    body = render(manifest)
    if args.check:
        current = MANIFEST.read_text(encoding="utf-8", newline="") if MANIFEST.is_file() else ""
        if current != body:
            print(f"{MANIFEST} does not match the tree; run tools/vendor_manifest.py")
            return 1
        print(f"{MANIFEST.relative_to(REPO_ROOT)}: up to date")
        return 0

    # The write is the last step and the only one that can fail on the
    # filesystem: `make vendor-manifest` and every re-vendor run writes here, and
    # an unwritable tools/oxlint (a read-only mount, a permissions change) raised
    # OSError out of main as a traceback after a full tree walk, so the operator
    # read a stack instead of the file and the errno that says which of the two
    # it was.  Non-zero, and it names the file, matching the refusals above.
    try:
        # Atomic publish, mirroring tools/bundled_js_inventory.py: a sibling
        # mkstemp (unique per run, so two concurrent re-vendors never share
        # a staging file), fsynced, then renamed over the manifest. An
        # in-place write_text truncates first, so a crash or a second
        # concurrent run mid-write leaves a truncated manifest with no
        # rollback, and tests/test_supply_chain.py then reads corrupt JSON.
        # newline="" because the body is LF by construction (json.dumps
        # with a trailing "\n"): text mode's default translates every \n
        # to os.linesep, so a run on Windows would rewrite the manifest
        # with CRLF line endings.
        handle, tmp_name = tempfile.mkstemp(
            dir=MANIFEST.parent, prefix=".anti-slop.manifest.", suffix=".tmp"
        )
        tmp = Path(tmp_name)
        try:
            out = os.fdopen(handle, "w", encoding="utf-8", newline="")
        except BaseException:
            # ``os.fdopen`` failing leaves the raw descriptor open; the
            # except arm below unlinks the temp name but not the fd, so
            # one descriptor strands per failed write.
            with contextlib.suppress(OSError):
                os.close(handle)
            raise
        try:
            with out:
                out.write(body)
                out.flush()
                os.fsync(out.fileno())
            tmp.chmod(0o644)
            replace_with_retry(tmp, MANIFEST)
        except BaseException:
            with contextlib.suppress(OSError):
                tmp.unlink(missing_ok=True)
            raise
    except OSError as exc:
        print(f"cannot write {MANIFEST} ({exc.strerror or exc})", file=sys.stderr)
        return 1
    print(f"{MANIFEST.relative_to(REPO_ROOT)}: {len(manifest['files'])} files recorded")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
