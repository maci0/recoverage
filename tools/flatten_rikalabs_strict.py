"""Regenerate tools/oxlint/rikalabs-strict.json from the installed
@rikalabs/oxlint-standards package.

The Rika-Labs presets reference a handful of rules that the currently
installed oxlint does not implement, and oxlint rejects a config
that mentions an unknown rule even when set to "off" — so the preset chain
cannot be consumed via `extends` until those rules land in oxlint. This
script flattens the `strict` preset chain into a single checked-in JSON that
drops the missing rules. The one whose intent survives, oxc/no-new-buffer, is
dropped here and re-enabled by hand as unicorn/no-new-buffer in
`oxlint.config.ts`.

A drop is unenforced strictness, so every dropped rule is printed and a
MISSING_IN_OXLINT entry that the preset no longer needs fails the run; a
preset cannot lose rules silently on a bump.

To bump: `bun add -d @rikalabs/oxlint-standards`, then run
`make regen-oxlint` (which installs the package this script reads and runs it
through the locked interpreter) and re-run `make web-lint`.
"""

from __future__ import annotations

import contextlib
import os
import sys
import tempfile
from pathlib import Path
lazy import json
lazy from typing import Any, cast

# ``tools/`` is on ``sys.path`` when run as a script but not when loaded by
# file location; insert our own dir so the sibling import resolves either way.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from _publish_lock import publish_lock, replace_with_retry

REPO_ROOT = next(p for p in Path(__file__).resolve().parents if (p / "pyproject.toml").is_file())
TOOLS_DIR = REPO_ROOT / "tools"
PACKAGE_DIR = REPO_ROOT / "node_modules" / "@rikalabs" / "oxlint-standards"
PRESET_DIR = PACKAGE_DIR / "presets"
OUT = TOOLS_DIR / "oxlint" / "rikalabs-strict.json"
# The oxlint version is reported next to every dropped rule so a reader can see
# which oxlint the checked-in preset was flattened against. It is read from
# package.json rather than repeated here: a constant would keep printing a
# confident claim about a version the tree no longer installs.
_PACKAGE_JSON = REPO_ROOT / "package.json"
# The preset content is copied into this repo, so its grant ships with the
# repo. A license change on a bump is a compliance change nobody reviews by
# reading a diff of rule names, so it has to fail the regeneration instead.
EXPECTED_LICENSE = "MIT"

# Rules referenced by the Rika-Labs presets that do not exist in the
# currently published oxlint. Drop them here; do not try to set them "off" —
# oxlint rejects unknown rule names outright.
MISSING_IN_OXLINT = {
    "import/no-extraneous-dependencies",
    "import/no-reexport",
    "import/no-unresolved",
    "oxc/no-map-object-keys",
    "oxc/no-new-buffer",
    "unicorn/prefer-logical-operator-over-short-circuit",
}
# oxc/no-new-buffer exists in oxlint under unicorn; the consuming config
# enables unicorn/no-new-buffer to preserve the preset's intent. There is
# no remap entry here: a dropped rule is skipped before any rename, so a
# rename table entry for one would never fire and would read as if the
# flattened preset carried the intent itself.


def load(path: Path) -> dict[str, Any]:
    with path.open(encoding="utf-8") as fh:
        return cast("dict[str, Any]", json.load(fh))


def oxlint_version() -> str:
    """The oxlint this tree lints with, taken from the manifest that owns it."""
    return cast(str, load(_PACKAGE_JSON)["devDependencies"]["oxlint"])


def main() -> int:
    with publish_lock(OUT):
        return _run()


def _run() -> int:
    if not PRESET_DIR.is_dir():
        print(f"error: {PRESET_DIR} not found; run `bun install` first", file=sys.stderr)
        return 1

    manifest = load(PACKAGE_DIR / "package.json")
    if manifest.get("license") != EXPECTED_LICENSE:
        print(
            f"error: @rikalabs/oxlint-standards {manifest.get('version')} is licensed "
            f"{manifest.get('license')!r}, not {EXPECTED_LICENSE!r}; the preset copied "
            f"into {OUT.name} would change terms. Record the new license in the "
            f"README vendored-assets table before regenerating.",
            file=sys.stderr,
        )
        return 1

    merged: dict[str, Any] = {"plugins": set(), "categories": {}, "rules": {}, "overrides": []}
    visited: set[str] = set()
    dropped: set[str] = set()

    def walk(name: str) -> None:
        if name in visited:
            return
        visited.add(name)
        for key, val in load(PRESET_DIR / name).items():
            if key not in {"extends", "plugins", "categories", "rules", "overrides"}:
                print(
                    f"error: preset {name} carries unhandled key {key!r}; "
                    "the flattener would drop it silently and publish a "
                    "weaker preset than the bump installed. Teach this "
                    "script the key, or record why it decides nothing.",
                    file=sys.stderr,
                )
                raise SystemExit(1)
            if key == "extends":
                for child in val:
                    walk(child)
            elif key == "plugins":
                merged["plugins"].update(val)
            elif key == "categories":
                # A category named twice at different severities is the
                # preset chain disagreeing with itself: `update` would let
                # visitation order pick the winner silently, and a bump
                # reordering `extends` would flip a whole category's
                # strictness with no diff naming the rule. Refuse it the
                # same way an unhandled key is refused. (Rules may be
                # overridden deliberately -- strict-ts turns four hard-mode
                # rules off after its extends -- so only categories, which
                # no preset in the chain overrides, are held to one voice.
                # Recorded conflicts fail here instead of passing silently.)
                for category, sev in val.items():
                    prior = merged["categories"].get(category)
                    if prior is not None and prior != sev:
                        print(
                            f"error: preset {name} sets category {category!r} to "
                            f"{sev!r}, already set to {prior!r} by an earlier preset "
                            "in the chain; the flattener would keep whichever it "
                            "visited last. Resolve the conflict in the preset, or "
                            "record why order decides it here.",
                            file=sys.stderr,
                        )
                        raise SystemExit(1)
                    merged["categories"][category] = sev
            elif key == "rules":
                for rule, sev in val.items():
                    if rule in MISSING_IN_OXLINT:
                        dropped.add(rule)
                        continue
                    merged["rules"][rule] = sev
            elif key == "overrides":
                merged["overrides"].extend(val)

    walk("strict.json")

    # A dropped rule is unenforced strictness, so MISSING_IN_OXLINT must not
    # outlive the gap it records: once oxlint or the preset implements a rule,
    # the entry goes stale and would keep that rule unenforced. Fail rather
    # than write a silently weaker preset. (The other direction needs no
    # check: a rule kept in the output that oxlint cannot parse is rejected
    # by oxlint itself when the config loads.)
    stale = MISSING_IN_OXLINT - dropped
    if stale:
        print(
            f"error: MISSING_IN_OXLINT entries no longer dropped by the preset: "
            f"{sorted(stale)}; remove them",
            file=sys.stderr,
        )
        return 1
    # Hoisted verbatim: the version is read from package.json once, not
    # re-read (and re-parsed) once per dropped rule.
    version = oxlint_version()
    for rule in sorted(dropped):
        print(f"dropped (not in oxlint {version}): {rule}", file=sys.stderr)

    tsgolint = [r for r in merged["rules"] if "tsgolint" in r]
    if tsgolint:
        print(f"warning: type-aware rules require oxlint-tsgolint: {tsgolint}", file=sys.stderr)

    # Every mapping is emitted in sorted key order, not in the order `walk`
    # happened to visit the preset chain. The chain's own order is an input a
    # preset bump may legitimately change, and an unsorted dict would then
    # rewrite every line after the moved rule in a committed file whose rules
    # did not change, so a reviewer reads a whole-file diff for one added
    # rule. `plugins` was already sorted; `categories` and `rules` were not.
    # `overrides` is a list, so it is left in chain order: sorting it would
    # change which override wins where two name the same file.
    out = {
        "options": {"typeAware": False},
        "plugins": sorted(merged["plugins"]),
        "categories": {key: merged["categories"][key] for key in sorted(merged["categories"])},
        "rules": {key: merged["rules"][key] for key in sorted(merged["rules"])},
        "overrides": merged["overrides"],
    }
    # Publish through a temp sibling and an atomic rename, never in place: opening
    # OUT with "w" truncates the checked-in preset before a byte is written,
    # so a crash, a full disk or a second concurrent run mid-dump leaves a
    # half-written preset that `make web-lint` then reads as the config.  The
    # temp is unique per run (mkstemp, O_EXCL) so two runs cannot interleave
    # into one file, and the replace is atomic: a reader sees the previous
    # preset or the complete new one, and a failed dump deletes its temp and
    # leaves OUT untouched (the same shape backup._atomic_write publishes by).
    # newline="" because the body is LF by construction (the trailing fh.write
    # below): text mode's default translates every \n to os.linesep, so a run on
    # Windows would rewrite the committed generated file with CRLF line endings.
    fd, tmp_name = tempfile.mkstemp(dir=OUT.parent, prefix=f".{OUT.name}.", suffix=".tmp")
    tmp = Path(tmp_name)
    try:
        fh = os.fdopen(fd, "w", encoding="utf-8", newline="")
    except BaseException:
        # ``os.fdopen`` failing leaves the raw descriptor open; the
        # except arm below unlinks the temp name but not the fd, so
        # one descriptor strands per failed write.
        with contextlib.suppress(OSError):
            os.close(fd)
        raise
    try:
        with fh:
            json.dump(out, fh, indent=2)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        # mkstemp creates 0o600; publishing it would silently make the
        # committed preset private to its builder (`git` keeps only the
        # exec bit, so status stays clean while the mode flips).
        tmp.chmod(0o644)
        replace_with_retry(tmp, OUT)
    except BaseException:
        # Best effort, and it must not REPLACE what is unwinding: an OSError
        # out of the unlink would hide the dump error that explains it.  The
        # half-written temp beside the preset is the smaller problem next to
        # an operator reading the wrong cause (normalize_sdist's same rule).
        with contextlib.suppress(OSError):
            tmp.unlink(missing_ok=True)
        raise
    print(f"wrote {OUT}: {len(out['rules'])} rules, {len(out['plugins'])} plugins")
    return 0


if __name__ == "__main__":
    sys.exit(main())
