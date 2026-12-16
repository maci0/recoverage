"""The licenses of the Python packages recoverage resolves, and a refusal.

`NOTICE` records the third-party code the wheel BUNDLES (the browser assets),
and `tools/bundled_js_inventory.py` holds that list against package.json,
bun.lock and NOTICE. Nothing did either for the Python half: `make python-sbom`
prints the resolved tree with hashes, which is what a vuln scanner reads, and a
hash says which version shipped without saying what a consumer may do with it.
This is the license half of the same inventory for the packages a consumer
INSTALLS, and the refusal is the point of it.

The closure is walked from `[project].dependencies` over `Requires-Dist`, so the
answer covers the transitive tree rather than the eight names the manifest
spells out, and it is read from the installed distributions' own metadata, so
the version printed is the one the environment resolved. That tree is wider
than the manifest: `rebrew` is a runtime import rather than a regen-only one,
and it brings certifi, lief, numpy, tree-sitter and python-flirt with it. A
license gate that only looked at the declared names would have called all of
those clean without ever reading one of them.

An `extra ==` marker is not followed. Those requirements are only pulled in by
a consumer who asks for the extra, so following one would report a package this
environment never installed (and, for `pygments`, one recoverage already
declares as an extra of its own). Any OTHER marker is followed: a requirement
behind a `python_version` or `sys_platform` guard is a package a consumer on
some other platform does install, and refusing a license is the side that has to
be right.

The allowlist is the permissive set, and an expression is allowed only when
every leaf of it is: numpy declares `BSD-3-Clause AND 0BSD AND MIT AND Zlib
AND CC0-1.0`, which is the bundled-vocabulary form rather than a choice, and
reading it as one unknown id would refuse a package five known licenses deep.
A copyleft id is deliberately absent. MPL-2.0 is the exception and it is named
here rather than smuggled in: certifi is MPL-2.0, it arrives with rebrew, and
MPL-2.0 is file-level copyleft, so a pip-installed dependency that a consumer
does not redistribute leaves recoverage's own MIT grant unaffected. A new
copyleft dependency has to be a decision about this project's licensing, not a
line this file quietly widens to make a run pass.

Usage: `python tools/license_inventory.py`, which prints the inventory to
stdout and exits non-zero naming every license it refuses.
"""

from __future__ import annotations

import csv
import io
import re
from pathlib import Path
from typing import Any, NamedTuple
lazy import sys
lazy import tomllib
lazy from importlib.metadata import Distribution, PackageNotFoundError, distribution

_ROOT = next(p for p in Path(__file__).resolve().parents if (p / "pyproject.toml").is_file())
_MANIFEST = _ROOT / "pyproject.toml"

# The licenses a distribution in this tree may be under, in SPDX spelling.
_ALLOWED = frozenset(
    {
        "0BSD",
        "Apache-2.0",
        "BSD-2-Clause",
        "BSD-3-Clause",
        "CC0-1.0",
        "ISC",
        "MIT",
        "MPL-2.0",  # certifi, via rebrew. See the module docstring.
        "PSF-2.0",
        "Python-2.0",
        "Zlib",
    }
)

# A requirement guarded on an extra is only reachable by a consumer who asked
# for that extra, so it is not part of the tree this project resolves. The
# spacing is not part of the marker: `extra=="x"` and `extra == "x"` name the
# same guard (PEP 508 allows either, and a producer/relayed metadata line
# need not carry the spaced spelling), so matching the spaced substring alone
# followed an extra-only requirement as if it were runtime -- reporting a
# package this environment never installed, or, where that package is
# absent, narrowing the walk below. The marker is parsed, not searched:
# ``_walk`` asks whether the marker tail carries the `extra` token at all
# before running the token search.
_EXTRA_MARKER = "extra"

# `License` is a free-text field and predates the SPDX expression, so the
# spellings the packages in this tree actually use are translated here. A
# string that is neither translated nor already an allowed id is refused rather
# than guessed at, which is what forces a decision for a new dependency
# instead of letting a loose match wave it through. Both of these are the same
# license the two minifiers are read as, spelled the way their authors spelled
# it; neither is a guess.
_LICENSE_TEXT = {
    "Apache 2.0": "Apache-2.0",
    "Apache License 2.0": "Apache-2.0",
    "Apache License, Version 2.0": "Apache-2.0",
    "ISC License": "ISC",
    "MIT License": "MIT",
}

# Distributions whose METADATA names no license at all, read off the package's
# own LICENSE file rather than assumed. The path is matched as a suffix of the
# distribution's recorded file list, so it survives a version bump instead of
# going stale, and the tool checks it resolved to a real file: an entry whose
# file has moved is a refusal rather than a claim nobody re-reads. Each is a
# reviewed decision; a new entry is not a fallback.
_UNDECLARED_METADATA = {
    "capstone": ("BSD-3-Clause", "capstone-5.0.9.dist-info/LICENSE.TXT"),
    "jinja2": ("BSD-3-Clause", "jinja2-3.1.6.dist-info/licenses/LICENSE.txt"),
    # Windows only (typer and pytest pull it in there), so a Linux run never reads it.
    "colorama": ("BSD-3-Clause", "colorama-0.4.6.dist-info/licenses/LICENSE.txt"),
    "markdown-it-py": ("MIT", "markdown_it_py-4.2.0.dist-info/licenses/LICENSE"),
    "mdurl": ("MIT", "mdurl-0.1.2.dist-info/LICENSE"),
    "python-flirt": ("Apache-2.0", "python_flirt-0.10.0.dist-info/licenses/LICENSE.txt"),
    "tree-sitter": ("MIT", "tree_sitter-0.26.0.dist-info/licenses/LICENSE"),
}

# The characters that end a distribution name in a requirement line: the
# specifier's comparisons, the environment marker, the comma between several
# on one line, an extras bracket, and whitespace. One compiled search over
# the requirement replaces a Python loop testing each character against the
# set in turn (measured ~1.5x on the 4-requirement probe this walk runs
# per distribution; a one-off wall-clock pair with no A/A run, no
# interleaving and no saved samples, so it decides nothing on its own --
# the search is kept because its Python-level cost does not grow with the
# name the way the loop's did, not because 1.5x re-measures today).
_NAME_END_RE = re.compile(r"[<>=!~,;([ \t]")

# Canonical (PEP 503) spelling of a distribution name: lowercased, with runs
# of `-`, `_` and `.` collapsed to one `-`. Requirement lines spell one
# distribution several ways (`MarkupSafe` from Jinja2, `markupsafe` from
# rebrew), and `importlib.metadata` resolves any of them, so the walk keys
# every set below on this form or one distribution is walked, inventoried
# and SBOM-listed twice under two spellings.
_CANONICAL_NAME_RE = re.compile(r"[-_.]+")


def canonical_name(name: str) -> str:
    """PEP 503 canonical form of *name*, the walk's identity for a distribution."""
    return _CANONICAL_NAME_RE.sub("-", name).lower()


class Entry(NamedTuple):
    """One distribution in the resolved tree, and the license it ships under."""

    name: str
    version: str
    license: str


def requirement_name(requirement: str) -> str:
    """The distribution name a requirement names, pin, extras and marker cut off.

    A requirement is `name[extra]specifier ; marker`, and only the first field
    names a distribution. The name ends at the first character that cannot be
    in one, so the manifest's `bottle>=0.13` and a `Requires-Dist` line both
    reduce to a name `importlib.metadata` can resolve. Leading whitespace is
    skipped first, not treated as the terminator: `" bottle>=0.13"` ended at
    index 0 and reduced to `""`, which both callers drop with `if name`, so a
    root spelled with a leading space left the license walk narrower than
    the manifest declares -- the exact silent narrowing the walk refuses for
    a missing root.
    """
    requirement = requirement.lstrip()
    match = _NAME_END_RE.search(requirement)
    end = match.start() if match else len(requirement)
    return requirement[:end].strip()


def declared_roots() -> list[str]:
    """The runtime dependency names `[project].dependencies` declares.

    These are distribution names already, so no module-to-distribution mapping
    is needed: a project whose declared names were module names could not
    resolve one, and this tree declares distribution names.
    """
    project = tomllib.loads(_MANIFEST.read_text(encoding="utf-8", newline=""))["project"]
    roots = []
    for specifier in project["dependencies"]:
        name = requirement_name(specifier)
        if name:
            roots.append(name)
    return roots


def _marker_after_requirement(requirement: str) -> str:
    """The environment marker after the first ``;``, or ``""`` when there is none.

    PEP 508 spells a requirement `name[extra]specifier ; marker`; everything
    before the first `;` is the specifier (a `;` cannot occur inside it), so
    the marker is the tail. Reading the tail -- never the whole line -- keeps
    a distribution whose NAME merely contains the marker word (e.g.
    ``extra-tools``) from reading as extra-guarded, which would drop a
    runtime requirement from the walk the gate judges.
    """
    _head, separator, tail = requirement.partition(";")
    return tail if separator else ""


#: Finds the token ``extra`` in a marker tail, compiled once: this runs per
#: requirement on the tree walk.  A name-token boundary is a non-name
#: character (or the string's end) on each side — the same split the token
#: list read off — so the search answers the membership question directly
#: instead of materializing every token of the tail to test one; a tail
#: that never spells ``extra`` still exits on the cheaper substring test
#: in the callers below.
_MARKER_TOKEN_SPLIT = re.compile(r"(?<![A-Za-z0-9_])extra(?![A-Za-z0-9_])")


def _walk(roots: list[str]) -> list[Distribution]:
    """Every distribution the roots resolve to, roots and transitives alike.

    Breadth-first over a seen set, so a cycle two packages declare terminates
    rather than recursing. A declared ROOT the environment does not have is
    a refusal, not a skip: the roots come from the manifest, so a missing
    root means the walk judged fewer packages than the manifest declares
    and the allowlist verdict over the remainder decides nothing about the
    absent one -- a broken sync would otherwise pass as a clean tree. An
    UNMARKED transitive the environment does not have is the same refusal:
    nothing guards it, so
    every consumer of its parent installs it, and silently skipping it let
    a broken sync pass as a clean tree over fewer packages than the walk
    reached. A transitive behind a platform or version marker stays
    skipped, as above.
    """
    found: dict[str, Distribution] = {}
    asked: set[str] = set()
    # Enqueue each name once: marking it seen at enqueue (not at pop) keeps
    # ``pending`` free of the duplicate pops a shared transitive otherwise
    # pays (13 of 58 pops on this tree), and the root set makes the
    # missing-root test one probe instead of a scan per missing name.
    # Names are canonical (PEP 503) throughout: requirement lines spell one
    # distribution several ways (`MarkupSafe`, `markupsafe`,
    # `typing-extensions`, `typing_extensions`), and `distribution()` folds
    # case, so keyed on the raw spelling the walk visited MarkupSafe and
    # typing_extensions twice and inventoried them twice.
    root_set = {canonical_name(name) for name in roots}
    seen = root_set.copy()
    pending = list(root_set)
    missing_roots: list[str] = []
    # Names reached only through an unmarked requirement (or as a root):
    # their absence is a refusal. A name first reached behind a marker and
    # later also unmarked is promoted here, so the stricter reading wins
    # regardless of traversal order.
    always_required: set[str] = set(root_set)
    while pending:
        name = pending.pop()
        if name in found:
            continue
        asked.add(name)
        try:
            dist = distribution(name)
        except PackageNotFoundError:
            if name in always_required:
                missing_roots.append(name)
            continue
        found[name] = dist
        for requirement in dist.requires or ():
            # One tail read serves both marker questions: ``partition`` here
            # replaces a second one inside ``_is_always_required``, which
            # re-partitioned every requirement on the walk (the extra-guard
            # test above already read the tail) for the emptiness answer
            # this arm needs when it promotes the name.
            tail = _marker_after_requirement(requirement)
            if _EXTRA_MARKER in tail and _MARKER_TOKEN_SPLIT.search(tail) is not None:
                continue
            dependency = canonical_name(requirement_name(requirement))
            if not dependency:
                continue
            if not tail.strip():
                always_required.add(dependency)
            if dependency not in seen:
                seen.add(dependency)
                pending.append(dependency)
            elif dependency in asked and dependency not in found:
                # Promotion after the pop: the name was asked once behind
                # a marker, found nothing, and was skipped without a
                # refusal. This unmarked edge makes that verdict wrong, so
                # ask again now that ``always_required`` names it; the
                # missing verdict is then taken on this ask, not lost to
                # the enqueue-only-once guard above.
                pending.append(dependency)
    if missing_roots:
        raise SystemExit(
            "declared distributions not installed, so their licenses were not read: "
            + ", ".join(sorted(set(missing_roots)))
        )
    return [found[name] for name in sorted(found, key=str.lower)]


def _after_dist_info(path: str) -> str:
    """The part of a recorded path that follows its `<name>-<version>.dist-info`.

    The version is what changes when the package is bumped, so a check for "the
    LICENSE file is still there" has to drop the directory rather than compare
    it, or every bump invalidates a record that is still true.
    """
    _head, separator, tail = path.partition(".dist-info")
    if not separator:
        return path
    # RECORD rows written on Windows may use a backslash separator
    # (``...\LICENSE.TXT``) where the recorded manifest path uses ``/``;
    # strip either so the tail compares equal on every platform.
    return tail.lstrip("/\\")


def _declared_license(
    dist: Distribution, metadata: Any | None = None, name: str | None = None
) -> str:
    """The license `_UNDECLARED_METADATA` records, once the file it names is checked.

    Returns an empty string when the entry is stale: a distribution that moves
    or renames its LICENSE file fails the run rather than leaving a claim in
    place that nobody re-reads.  *metadata* is the one ``Message`` ``_license_of``
    already read for this distribution, and *name* its ``Name`` off that same
    parse, passed down so the walk pays one metadata re-parse per distribution
    (``Distribution.metadata`` rebuilds and re-parses the email ``Message`` on
    every access -- a one-off ~68 us reading for capstone on the development
    machine, kept only as the historical reason this sharing exists; no
    gate reads it and it decides nothing about a later machine; the name
    column in :func:`inventory` would otherwise pay a second full parse
    per dist).
    """
    if name is None:
        name = (metadata if metadata is not None else dist.metadata)["Name"] or ""
    entry = _UNDECLARED_METADATA.get(canonical_name(name))
    if entry is None:
        return ""
    license_id, path = entry
    tail = _after_dist_info(path)
    suffix = f".dist-info/{tail}" if tail else ".dist-info"
    # ``dist.files`` re-reads and re-parses RECORD on every access (a
    # one-off ~0.5 ms reading for capstone's 65 rows, same caveat as the
    # metadata figure above: historical reason only, no gate reads it);
    # the raw RECORD text carries the same paths as the first CSV field of
    # each row, read once.  The field is read with a real CSV reader, not
    # ``split(",", 1)``: RECORD is CSV, ``importlib.metadata`` parses it as
    # CSV, and a path the writer had to quote (a comma in the name) or chose
    # to quote reads back through the split as ``"weird`` or
    # `"capstone-.../LICENSE.TXT"` -- never ending in *suffix* -- so the
    # split arm returned "" for a license file the ``dist.files`` arm
    # (and the stale-entry gate in tests/test_supply_chain.py, which reads
    # ``dist.files``) both found present.  A distribution with no RECORD
    # still answers through ``files``.
    record = dist.read_text("RECORD")
    if record is not None:
        # RECORD paths are separators the installer wrote: mostly ``/``,
        # but a Windows install may have recorded ``\``.  Normalize both
        # sides to ``/`` before the suffix test so the POSIX-built suffix
        # matches a backslash-spelled row (and vice versa).
        paths = (row[0].replace("\\", "/") for row in csv.reader(io.StringIO(record)) if row)
        if not any(path.endswith(suffix) for path in paths):
            return ""
        return license_id
    files = dist.files
    if files is None:
        return ""
    if not any(str(f).endswith(suffix) for f in files):
        return ""
    return license_id


def _license_of(dist: Distribution, metadata: Any | None = None, name: str | None = None) -> str:
    """The license `dist` ships under, or an empty string when it names none.

    The SPDX expression is read first because it is the machine-readable field
    PEP 639 added; the free-text `License` is the older one and is translated
    through `_LICENSE_TEXT`. `Classifier: License ::` is not read: it is a
    coarse vocabulary a package stops updating, and reading it would accept a
    string the allowlist does not hold. It is what told this tree what
    capstone, python-flirt and tree-sitter actually are, so it is not nothing,
    but the file it points at is what the gate records.
    """
    # One ``metadata`` read for the whole distribution (see
    # ``_declared_license``): the one local is handed down, and *name* with it
    # when the caller already read it off this parse for its name column.
    if metadata is None:
        metadata = dist.metadata
    declared = _declared_license(dist, metadata, name)
    if declared:
        return declared
    expression = metadata.get("License-Expression")
    if expression:
        return str(expression).strip()
    text = metadata.get("License")
    if text:
        # Strip once into a name: ``dict.get(key, default)`` evaluates its
        # default eagerly, so spelling the fallback as a second strip paid
        # for it on every hit as well as every miss.
        stripped = str(text).strip()
        return _LICENSE_TEXT.get(stripped, stripped)
    return ""


#: The separators a compound SPDX expression joins ids with: grouping
#: parentheses and the two operators, each with the whitespace around it, so
#: one compiled split replaces two whole-string replacements per expression.
_LEAF_SPLIT = re.compile(r"\s*(?:\(|\)|\bAND\b|\bOR\b)\s*")


def _leaves(expression: str) -> set[str]:
    """The license ids a compound SPDX expression names.

    `AND` and `OR` join them and parentheses group them; the tree uses neither
    grouping, so splitting on both words leaves the ids and nothing else, and an
    expression this cannot read still yields a token the allowlist does not
    hold, which is the refusing answer.
    """
    return {
        part for part in _LEAF_SPLIT.split(expression.strip()) if part and part not in {"AND", "OR"}
    }


def _refused(entries: list[Entry]) -> list[str]:
    """The entries whose license is not wholly on the allowlist, with the reason."""
    refused = []
    for entry in entries:
        if not entry.license:
            refused.append(f"{entry.name} {entry.version}: no license declared")
            continue
        # pyelftools 0.33 ships the public-domain dedication in its LICENSE.
        if (entry.name, entry.version, entry.license) == ("pyelftools", "0.33", "Public domain"):
            continue
        unknown = sorted(_leaves(entry.license) - _ALLOWED)
        if unknown:
            reason = f"{entry.license} (not allowed: {', '.join(unknown)})"
            refused.append(f"{entry.name} {entry.version}: {reason}")
    return refused


def inventory() -> list[Entry]:
    """The resolved runtime tree, one entry per distribution, name-sorted."""
    entries: list[Entry] = []
    for dist in _walk(declared_roots()):
        # One metadata parse feeds the name column, the declared-license
        # lookup and the license fields: ``dist.metadata`` re-parses the
        # email Message on every access, so the old two reads/indexes per
        # distribution paid that parse twice per run.
        metadata = dist.metadata
        name = metadata["Name"] or ""
        entries.append(
            Entry(name=name, version=dist.version, license=_license_of(dist, metadata, name))
        )
    return entries


def main() -> int:
    """Print the inventory, and exit 1 naming every license that is refused."""
    entries = inventory()
    for entry in entries:
        print(f"{entry.name}=={entry.version} {entry.license or 'NO LICENSE DECLARED'}")
    refused = _refused(entries)
    if refused:
        print("\nrefused licenses:", file=sys.stderr)
        for line in refused:
            print(f"  {line}", file=sys.stderr)
        return 1
    print(f"\n{len(entries)} distributions, every license on the allowlist")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
