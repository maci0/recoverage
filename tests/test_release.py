"""Tests for the release contract: version, changelog, and declared floors.

The suite cannot see git history, so these pin the invariants a release can
break without any code changing: a version bump with no changelog section (or
the reverse), and a raised dependency floor nobody wrote down.
"""

from __future__ import annotations

import ast
import collections
import copy
import functools
import json
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from itertools import pairwise
from pathlib import Path

import pytest
from conftest import skip_or_fail_without_bun as _skip_or_fail_without_bun
from packaging.version import Version

from recoverage import __version__

# Walk up for the manifest rather than assuming a parent depth: the suite runs
# from the repo root, from tests/, and from an installed package's sdist.
_MANIFEST = (
    next(p for p in Path(__file__).resolve().parents if (p / "pyproject.toml").is_file())
    / "pyproject.toml"
)
_CHANGELOG = _MANIFEST.parent / "CHANGELOG.md"
_MAN_PAGE = _MANIFEST.parent / "man" / "recoverage.1"
_INIT = _MANIFEST.parent / "src" / "recoverage" / "__init__.py"
_PACKAGE = _MANIFEST.parent / "src" / "recoverage"

#: The public module-level surface as of the last release that shipped with no
#: unrecorded removal, read by `TestPublicSurfaceChangesAreRecorded`.
_PUBLIC_SURFACE = _MANIFEST.parent / "tests" / "public_surface.txt"

#: The declared dependency floors at the last release whose notes recorded
#: every raise, read by `TestDeclaredFloorsAreRecorded`. The reverse arm
#: cannot run history-wide -- floors predating the changelog's recording
#: habit carry no entry -- so a raise is judged against this baseline the
#: same way a removed public name is: the release commit that records the
#: raise rewrites the baseline beside the entry.
_DECLARED_FLOORS = _MANIFEST.parent / "tests" / "public_floors.txt"

#: The documents that restate the shipped version: the supported-versions table
#: in `SECURITY.md` and the scope line in `docs/THREAT_MODEL.md`. Both name a
#: release a reader is being asked to judge a vulnerability against, so a
#: version bump has to carry them.
_VERSION_DOCS = (_MANIFEST.parent / "SECURITY.md", _MANIFEST.parent / "docs" / "THREAT_MODEL.md")

#: A `src/recoverage/__init__.py:40` style pointer at where the version is
#: written, and a `__version__ = "3.0.0"` literal quoting its value.
_VERSION_LOCATION_RE = re.compile(r"`src/recoverage/__init__\.py:(?P<line>\d+)`")
_VERSION_QUOTE_RE = re.compile(r'`__version__ = "(?P<version>[^"]+)"`')
_VERSION_TAG_RE = re.compile(r"`v(?P<version>\d+\.\d+\.\d+)`")

#: The `.TH` header's version field: `.TH RECOVERAGE 1 "date" "recoverage X.Y.Z" "User Commands"`.
_TH_VERSION_RE = re.compile(
    r'^\.TH\s+\S+\s+\d+\s+"[^"]*"\s+"recoverage\s+(?P<version>[^"]+)"', re.MULTILINE
)


# `## [1.6.0] - 2026-09-27` or `## [1.6.0]`, with or without an Unreleased.
_SECTION_RE = re.compile(r"^## \[(?P<version>[^\]]+)\](?: - (?P<date>[\d-]+))?$", re.MULTILINE)

# Keep a Changelog's impact groups, in the order a reader wants them: what is
# new, what breaks, what moved, what was wrong, what is gone. A release with
# two `### Changed` headings splits one group in two, and a release with
# `Breaking` below `Fixed` buries it.
_CANONICAL_GROUPS = (
    "Added",
    "Breaking",
    "Changed",
    "Deprecated",
    "Fixed",
    "Removed",
    "Security",
)
# O(1) rank/membership lookup for `_groups_are_canonical` and the Unreleased
# gates: `tuple.index`/`in` scan all seven names per heading per section.
_CANONICAL_RANK = {name: rank for rank, name in enumerate(_CANONICAL_GROUPS)}
_GROUP_HEADING_RE = re.compile(r"^### (.+)$", re.MULTILINE)
_REMOVAL_GROUP_RE = re.compile(
    r"^### (?:Removed|Breaking)\s*$.*?(?=^### |\Z)", re.DOTALL | re.MULTILINE
)
# Whole words of the removal prose: the token set `_removal_tokens` matches.
_WORD_RE = re.compile(r"\w+")
_UPGRADE_HEADING_RE = re.compile(r"^## \[([^\]]+)\]$", re.MULTILINE)
# Dependency-floor spellings read once per gate. Hoisted so the patterns
# compile once instead of being re-parsed per dep/classifier.
_DEP_FLOOR_RE = re.compile(r"([\w.-]+)>=([\w.]+)")
_DEP_DIRECT_RE = re.compile(
    r"([\w.-]+) @ https://github\.com/[^ ]+/archive/refs/tags/v(\d+\.\d+\.\d+)"
    r"\.tar\.gz#sha256=[a-f0-9]{64}"
)
_CLASSIFIER_RE = re.compile(r"Programming Language :: Python :: (\d+)\.(\d+)")
# No closing-backtick anchor: a bounded spelling (`capstone>=5.0.9,<6`)
# puts a comma after the version, so anchoring on the backtick left every
# bounded claim uncounted and the gate judged only bare rebrew floors.
_CLAIMED_FLOOR_RE = re.compile(r"`([\w.-]+)>=([\w.]+)")
_SUPPORTED_LINE_RE = re.compile(r"current release line is `(?P<major>\d+)\.x`")
_FLOOR_VERSION_RE = re.compile(r">=\s*(\d+\.\d+)")
_REQUIRES_PYTHON_RE = re.compile(r">=\s*(\d+)\.(\d+)")


@functools.cache
def _manifest_project_cached() -> dict[str, object]:
    project = tomllib.loads(_MANIFEST.read_text(encoding="utf-8"))["project"]
    assert isinstance(project, dict)
    return project


def _manifest_project() -> dict[str, object]:
    """Parsed `[project]` of pyproject.toml, read once for the whole run.

    Four gates re-parsed the full manifest (read + TOML decode) each; the
    file is constant within a test run (same reason as :func:`_changelog`).
    A deep copy is returned so a caller cannot drop a key from the cache
    -- the shallow `dict(project)` it used to leave the nested `dependencies`
    / `classifiers` lists shared, so one gate mutating a list poisoned the
    verdict of every later gate in the same run (and, under a parallel test
    runner, every other thread sharing this cache).
    """
    return copy.deepcopy(_manifest_project_cached())


# The changelog is read by ~25 tests and parsed (sections, groups) by most of
# them; the file is ~258 KB, so each uncached read+scan was a few ms of pure
# repetition and the suite paid it dozens of times. Nothing in this process
# writes the file, so the text is constant for the run. Returned as the
# cached string itself (immutable), so callers cannot poison it.
@functools.cache
def _changelog() -> str:
    return _CHANGELOG.read_text(encoding="utf-8")


# The other shipped documents these gates read are constant within a run for
# the same reason as the changelog, and the version gates read SECURITY.md
# four times between them (the quoted-version scan, both policy tests, the
# pointer test) plus THREAT_MODEL.md twice. One cached read per path, keyed on
# the path itself so a gate naming a new document needs no new helper.
@functools.cache
def _doc_text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


@functools.cache
def _released_versions() -> tuple[str, ...]:
    """Changelog section versions, newest first, excluding Unreleased.

    Derived from :func:`_release_sections` so the run pays one regex scan of
    the changelog, not two: the section parse already enumerates every
    shipped heading in order, and re-scanning the 258 KB text for the same
    headings was a second pass whose only product was the versions the
    first pass had just built.
    """
    return tuple(version for version, _body in _release_sections())


@functools.cache
def _section_headings() -> tuple[tuple[str, str | None, int, int], ...]:
    """Every section heading as `(version, date, start, end)`, in order.

    The one `_SECTION_RE` scan of the changelog, shared by
    `_release_sections` (which slices bodies between headings) and the
    dated-sections gate (which reads only the dates): each re-scanned the
    263 KB text for the same headings, so both now derive from this
    single cached pass.
    """
    return tuple(
        (match["version"], match["date"], match.start(), match.end())
        for match in _SECTION_RE.finditer(_changelog())
    )


@functools.cache
def _release_sections() -> tuple[tuple[str, str], ...]:
    """Every shipped section as `(version, body)`, newest first.

    The body starts at the end of the heading line, so `## [` in an entry's
    prose cannot end one section early, and it excludes the next heading.
    """
    text = _changelog()
    headings = _section_headings()
    sections = []
    for index, (version, _date, _start, end) in enumerate(headings):
        if version == "Unreleased":
            continue
        body_end = headings[index + 1][2] if index + 1 < len(headings) else len(text)
        sections.append((version, text[end:body_end]))
    return tuple(sections)


# Cached like the changelog reads above: the descending-versions gate parses
# every heading once, `_breaking_in_non_major` parses each major twice (as
# `version` and as the next pair's `previous`), and the floor gates re-parse
# the same spellings.
@functools.cache
def _version_key(value: str) -> Version:
    """Comparable form of a version, so 2.10.0 sorts above 2.9.0.

    ``packaging``'s PEP 440 ordering, not a digit tuple: padding to three
    components made ``15.0`` equal ``15.0.0`` and dropping trailing zeroes
    past the third made ``15.0.0.0`` the same floor, but the tuple also read
    ``1.0.0-alpha`` as ``(1, 0, 0)`` — the release itself, because the
    prerelease word contributed no digits — and ``1.0a1`` as ``(1, 0, 1)``,
    ABOVE ``1.0``. A changelog claiming ``pkg>=1.0`` against a manifest
    floor of ``1.0a1`` therefore passed a floor it does not meet. ``Version``
    keeps every spelling the tuple normalised (``15.0`` == ``15.0.0`` ==
    ``15.0.0.0``, 2.10 above 2.9) and ranks a prerelease below its release.
    """
    return Version(value)


_ZERO_VERSION = Version("0")


def _major(value: str) -> int:
    """The SemVer major of a release section heading."""
    return _version_key(value).major


def _breaking_in_non_major(sections: tuple[tuple[str, str], ...]) -> list[str]:
    """Shipped versions whose `Breaking` group did not come with a major bump.

    The oldest section has no predecessor to bump from, so it is not compared.
    """
    return [
        version
        for (version, body), (previous, _) in pairwise(sections)
        if "### Breaking" in body and _major(version) <= _major(previous)
    ]


def _groups_are_canonical(body: str) -> bool:
    """Keep a Changelog group headings: known names, once each, in impact order.

    A repeated heading splits one group in two, and a reader's tool, and the
    `Breaking` marker a release is gated on, only see the first one.
    """
    headings = _GROUP_HEADING_RE.findall(body)
    if any(h not in _CANONICAL_RANK for h in headings):
        return False
    if len(headings) != len(set(headings)):
        return False
    return headings == sorted(headings, key=_CANONICAL_RANK.__getitem__)


class TestChangelogTracksVersion:
    def test_unreleased_is_the_newest_section(self) -> None:
        """Unreleased sits above the shipped notes, so a pending entry is findable."""
        assert _changelog().index("## [Unreleased]") < _changelog().index("## [1.")

    def test_newest_released_section_is_the_package_version(self) -> None:
        """__version__ and the top shipped section cannot disagree.

        The failure this catches is a release commit that bumps one without the
        other: a package published as 1.7.0 whose notes still stop at 1.6.0,
        or notes for 1.7.0 against a package that still says 1.6.0.
        """
        assert _released_versions()[0] == __version__

    def test_every_released_version_appears_once(self) -> None:
        versions = _released_versions()
        # Normalized, not raw: `_version_key` already holds that `1.5` and
        # `1.5.0` are one version (PEP 440 equality), so a duplicate spelled
        # two ways passed a raw-string check while naming one release twice.
        assert len(versions) == len({_version_key(v) for v in versions})

    def test_released_versions_are_descending(self) -> None:
        """A release appended above a newer one misreports the release order.

        ``_version_key``, not a raw split: (1, 5) ranks below (1, 5, 0) though
        the two spellings are one version, so a two-component heading filed
        under its three-component release read as out of order.
        """
        keys = [_version_key(v) for v in _released_versions()]
        assert keys == sorted(keys, reverse=True)

    def test_released_sections_are_dated(self) -> None:
        """Keep a Changelog's `- YYYY-MM-DD` on every shipped section."""
        undated = [
            version
            for version, date, _start, _end in _section_headings()
            if version != "Unreleased" and not date
        ]
        assert undated == []

    def test_no_entry_opens_a_blockquote(self) -> None:
        """Every entry is a list item, so a reader's parser sees it as one.

        A stray `>` in front of a bullet makes the whole entry quoted prose: it
        renders as a continuation of the entry above it and disappears from the
        release notes, which is where a reader looks for what to change.
        """
        quoted = [n for n, line in enumerate(_changelog().splitlines(), 1) if line.startswith(">")]
        assert quoted == [], f"changelog line(s) opening a blockquote: {quoted}"


class TestShippedArtifactsNameTheVersion:
    """The man page carries the version in its `.TH` header, and it is the
    only documentation a package index hands an installed copy. Nothing kept it
    with `__version__`, so a release that bumps the package and forgets the
    header ships a wheel whose man page names the release before it.
    """

    def test_the_man_page_names_the_package_version(self) -> None:
        match = _TH_VERSION_RE.match(_doc_text(_MAN_PAGE))
        assert match, "no .TH header naming a version, so man(1) renders none"
        assert match["version"] == __version__, (
            f"man page names recoverage {match['version']}, the package is {__version__}"
        )

    def test_the_gate_fires_on_a_header_one_release_behind(self) -> None:
        """A guard nothing has seen fail is not known to work."""
        stale = '.TH RECOVERAGE 1 "2026-09-29" "recoverage 1.0.0" "User Commands"\n.SH NAME\n'
        stale_match = _TH_VERSION_RE.match(stale)
        assert stale_match is not None
        assert stale_match["version"] == "1.0.0"
        assert _TH_VERSION_RE.match(".SH NAME\n") is None


class TestBreakingEntriesMatchTheVersionBump:
    """A `Breaking` group and the version that ships it cannot disagree.

    The group is the only record a consumer gets that an upgrade needs
    migration, and the version is what they pin against. A `Breaking` entry
    shipped in a minor or patch tells them a release is safe to take when it
    is not: `server.resolve_targets` losing an element of its return tuple
    raises `ValueError` at import time in the consumer, not a warning.

    The policy this enforces is in `AGENTS.md` (Releases): a change to a
    public HTTP response field, a CLI flag, or a function another module
    imports needs a major. 1.5.0 shipped a dropped response field
    (`cells.id`) under `Changed`, and this class would not have seen it,
    because the mislabel is invisible here; what it does pin is the
    invariant from then on.
    """

    def test_a_breaking_entry_lands_in_a_major_bump(self) -> None:
        offenders = _breaking_in_non_major(_release_sections())
        assert offenders == [], f"Breaking entries in a non-major bump: {offenders}"

    def test_the_gate_fires_on_a_minor_that_ships_a_breaking_entry(self) -> None:
        """A guard nothing has seen fail is not known to work."""
        breaking = "\n\n### Breaking\n\n- a response field went.\n"
        fixed = "\n\n### Fixed\n\n- a fix.\n"
        # A minor and a patch carrying a Breaking group, and a major carrying one.
        assert _breaking_in_non_major((("1.7.0", breaking), ("1.6.0", fixed))) == ["1.7.0"]
        assert _breaking_in_non_major((("1.6.1", breaking), ("1.6.0", fixed))) == ["1.6.1"]
        assert _breaking_in_non_major((("2.0.0", breaking), ("1.6.0", fixed))) == []
        assert _breaking_in_non_major((("1.7.0", fixed), ("1.6.0", fixed))) == []


class TestSingleVersionSource:
    """`__version__` is the one place a recoverage version is written.

    A second declaration is a second answer: `package.json` carried
    `1.0.0` beside a package at `3.0.0`, and nothing read it, so it stayed
    behind through every release. The root manifest is private tooling that is
    never published, so it declares no version at all rather than one that can
    only drift.
    """

    def test_the_python_manifest_takes_its_version_from_the_package(self) -> None:
        project = _manifest_project()
        assert project.get("dynamic") == ["version"], "pyproject no longer reads __version__"
        assert "version" not in project, "a literal version in pyproject is a second source"

    def test_the_frontend_manifest_declares_no_version(self) -> None:
        manifest = json.loads(_doc_text(_MANIFEST.parent / "package.json"))
        assert "version" not in manifest, (
            f"package.json declares version {manifest.get('version')!r}, which the wheel "
            f"does not carry: __version__ is {__version__}"
        )


class TestDocumentedVersionTracksThePackage:
    """The documents that restate the version are read by someone deciding
    whether a release is in scope, and a release bump does not touch them.

    `SECURITY.md` answers "which versions get fixes" and `docs/THREAT_MODEL.md`
    answers "which build was reviewed"; both name a version literal, and both
    point at the line in `__init__.py` that holds it. Every release so far
    moved `__version__` and the changelog and left these three numbers behind,
    so they are read here against the package instead.
    """

    def test_the_quoted_version_is_the_package_version(self) -> None:
        quoted: list[str] = []
        for doc in _VERSION_DOCS:
            quoted += _VERSION_QUOTE_RE.findall(_doc_text(doc))
        assert quoted, f"no document quotes the `__version__` line: {_VERSION_DOCS}"
        assert set(quoted) == {__version__}, (
            f"a document quotes __version__ {sorted(set(quoted))}, the package is {__version__}"
        )

    def test_the_tag_named_is_the_shipped_release(self) -> None:
        policy = _doc_text(_MANIFEST.parent / "SECURITY.md")
        tags = _VERSION_TAG_RE.findall(policy)
        assert tags == [__version__], (
            f"SECURITY.md names the released tag v{tags}, the package is {__version__}"
        )

    def test_the_supported_line_is_the_current_major(self) -> None:
        policy = _doc_text(_MANIFEST.parent / "SECURITY.md")
        match = _SUPPORTED_LINE_RE.search(policy)
        assert match, "SECURITY.md no longer states the supported release line"
        assert match["major"] == __version__.split(".", 1)[0], (
            f"SECURITY.md supports the {match['major']}.x line, the package is {__version__}"
        )

    def test_the_pointer_lands_on_the_assignment(self) -> None:
        """Each `_VERSION_DOCS` document names where `__version__` lives.

        No document spells the `:LINE` pointer this test was written for
        (`__version__` in ``src/recoverage/__init__.py``), so the loop
        checked nothing: a doc could stop naming the assignment entirely
        and pass. Pin, per document, that it names the file AND that a
        `:LINE` pointer, when present, lands on the assignment. The line
        count is the doc's own claim checked against the source, so a
        stale pointer fails instead of the loop quietly emptying.
        """
        source = _doc_text(_INIT).splitlines()
        assignment = next(
            i for i, line in enumerate(source, 1) if line.startswith("__version__ = ")
        )
        for doc in _VERSION_DOCS:
            text = _doc_text(doc)
            assert "`src/recoverage/__init__.py`" in text, (
                f"{doc.name} no longer names where __version__ lives"
            )
            for line in _VERSION_LOCATION_RE.findall(text):
                assert int(line) == assignment, (
                    f"{doc.name} points at src/recoverage/__init__.py:{line}, "
                    f"the assignment is at line {assignment}"
                )


class TestDeclaredFloorsAreRecorded:
    """A raised floor drops consumers on upgrade; the notes have to say so."""

    def test_python_floor_appears_in_the_changelog(self) -> None:
        floor = _manifest_project()["requires-python"]
        assert isinstance(floor, str), f"requires-python is not a string: {floor!r}"
        version = _FLOOR_VERSION_RE.search(floor)
        assert version, f"unreadable requires-python: {floor!r}"
        assert version[1] in _changelog()

    def test_documented_dependency_floors_match_the_manifest(self) -> None:
        """A release note naming `name>=X` must not understate the manifest's floor.

        The changelog records only the floors a release changed, so the check
        runs in the direction that can fail: every `name>=X` the notes claim has
        to be met or beaten by what pyproject actually requires.
        """
        project = _manifest_project()
        # Every declared floor, not only the runtime list: an extra floor
        # raise (`capstone>=5.0.9`) is a breaking change for whoever installs
        # that extra, so the notes owe it the same entry.  Runtime-only
        # collection left the capstone claim compared against a zero floor.
        deps: list[str] = []
        dep_groups = [project["dependencies"]]
        extras = project.get("optional-dependencies")
        if isinstance(extras, dict):
            dep_groups.extend(v for v in extras.values())
        manifest = tomllib.loads(_MANIFEST.read_text(encoding="utf-8"))
        groups = manifest.get("dependency-groups") if isinstance(manifest, dict) else None
        if isinstance(groups, dict):
            dep_groups.extend(v for v in groups.values())
        for group in dep_groups:
            assert isinstance(group, list) and all(isinstance(d, str) for d in group), (
                f"a dependency group is not a string list: {group!r}"
            )
            deps.extend(group)
        # A prefix match, not fullmatch: every registry dep carries an upper
        # bound ("bottle>=0.13,<1"), which fullmatch excluded wholesale, so a
        # claimed floor for one compared against () and failed a manifest
        # that met it.  Only the ``>=`` floor is read; the bound after ","
        # is not part of the claim.
        declared: dict[str, Version] = {}
        declared_floors: dict[str, Version] = {}
        for d in deps:
            m = _DEP_FLOOR_RE.match(d)
            if m is not None:
                declared[m[1]] = max(declared.get(m[1], _ZERO_VERSION), _version_key(m[2]))
                declared_floors[m[1]] = max(
                    declared_floors.get(m[1], _ZERO_VERSION), _version_key(m[2])
                )
        # Direct GitHub release tag archives declare an exact version instead of a registry floor.
        for dependency in deps:
            direct = _DEP_DIRECT_RE.fullmatch(dependency)
            if direct:
                declared[direct[1]] = _version_key(direct[2])
        changelog = _changelog()
        # The highest floor the notes ever claim is the one to check, and no
        # claim may exceed what the manifest declares.
        claimed: dict[str, Version] = {}
        for name, floor in _CLAIMED_FLOOR_RE.findall(changelog):
            claimed[name] = max(claimed.get(name, _ZERO_VERSION), _version_key(floor))
        assert claimed, "no dependency floor recorded in the changelog"
        assert [n for n, v in claimed.items() if declared.get(n, _ZERO_VERSION) < v] == []
        # The reverse arm, judged against the recorded baseline: a floor
        # raised above `tests/public_floors.txt` must be recorded in
        # [Unreleased] at its declared value.  History-wide the arm cannot
        # run -- floors predating the recording habit carry no entry -- so
        # the baseline is the last release whose notes recorded every raise,
        # and the release commit that records a raise rewrites it beside
        # the entry (the public-surface gate's move).
        baseline = {
            name: _version_key(floor)
            for name, floor in (
                line.split(">=", 1)
                for line in _DECLARED_FLOORS.read_text(encoding="utf-8").splitlines()
                if line.strip() and not line.startswith("#")
            )
        }
        unreleased_claimed = {
            name: _version_key(floor) for name, floor in _CLAIMED_FLOOR_RE.findall(_unreleased())
        }
        # Direct pins (`rebrew @ https://.../vX.Y.Z.tar.gz`) carry no `>=`
        # floor: an upgrade is recorded by the supply-chain pin gate, not
        # by a floor entry, so the reverse arm reads floors only.
        for name, floor in declared_floors.items():
            if baseline.get(name, _ZERO_VERSION) >= floor:
                continue
            assert unreleased_claimed.get(name) == floor, (
                f"{name}>={floor} is declared above the recorded floor "
                f"{baseline.get(name, _ZERO_VERSION)} but no [Unreleased] entry "
                "records it; a raised floor is a breaking change and needs "
                "its entry (and a baseline rewrite in the release commit)"
            )

    def test_requires_python_matches_the_classifiers(self) -> None:
        """A floor above a claimed classifier, or a classifier below it, misdirects install."""
        project = _manifest_project()
        requires_python = project["requires-python"]
        assert isinstance(requires_python, str), (
            f"requires-python is not a string: {requires_python!r}"
        )
        floor = _REQUIRES_PYTHON_RE.search(requires_python)
        assert floor, f"unreadable requires-python: {requires_python!r}"
        minor = int(floor[2])
        classifiers = project["classifiers"]
        assert isinstance(classifiers, list) and all(isinstance(c, str) for c in classifiers), (
            f"classifiers is not a string list: {classifiers!r}"
        )
        assert f"Programming Language :: Python :: {floor[1]}" in classifiers
        assert f"Programming Language :: Python :: {floor[1]}.{minor}" in classifiers
        for classifier in classifiers:
            claimed = _CLASSIFIER_RE.fullmatch(classifier)
            if claimed:
                assert (int(claimed[1]), int(claimed[2])) >= (int(floor[1]), minor)

    def test_unreleased_uses_canonical_section_headings(self) -> None:
        """Keep a Changelog headings, so a reader's tool groups the entries.

        A release moves every entry into the shipped section, so an empty
        Unreleased block is the steady state, not a missing group.
        """
        unreleased = _unreleased()
        headings = _GROUP_HEADING_RE.findall(unreleased)
        for heading in headings:
            assert heading in _CANONICAL_RANK

    def test_unreleased_groups_appear_once_and_in_canonical_order(self) -> None:
        """One heading per group, in impact order.

        A repeated heading silently splits a group: a reader's tool, and the
        `Breaking` marker a release is gated on, only see the first one. The
        shipped Unreleased section carried two `### Changed` blocks, the
        second holding the asset-ETag and palette notes.
        """
        unreleased = _unreleased()
        headings = _GROUP_HEADING_RE.findall(unreleased)
        duplicates = sorted(h for h, n in collections.Counter(headings).items() if n > 1)
        assert duplicates == [], f"repeated changelog group(s): {duplicates}"
        assert headings == sorted(headings, key=_CANONICAL_RANK.__getitem__)


class TestShippedSectionsUseCanonicalGroups:
    """A release moves the Unreleased entries into a section; that is the step
    that can drop a group name, repeat one, or reorder them, and it is the only
    place the move happens. Nothing checked the result: the two Unreleased
    checks above read the block a release is about to empty.
    """

    def test_shipped_sections_group_their_entries_the_same_way(self) -> None:
        offenders = [
            version for version, body in _release_sections() if not _groups_are_canonical(body)
        ]
        assert offenders == [], f"non-canonical group headings in: {offenders}"

    def test_the_gate_fires_on_a_split_and_a_misordered_group(self) -> None:
        """A guard nothing has seen fail is not known to work."""
        good = "\n\n### Added\n\n- a.\n\n### Breaking\n\n- b.\n\n### Fixed\n\n- c.\n"
        assert _groups_are_canonical(good) is True
        split = "\n\n### Changed\n\n- a.\n\n### Changed\n\n- b.\n"
        assert _groups_are_canonical(split) is False
        misordered = "\n\n### Fixed\n\n- a.\n\n### Added\n\n- b.\n"
        assert _groups_are_canonical(misordered) is False
        unknown = "\n\n### Miscellaneous\n\n- a.\n"
        assert _groups_are_canonical(unknown) is False


@functools.cache
def _upgrade_guide() -> str:
    return (_MANIFEST.parent / "docs" / "UPGRADING.md").read_text(encoding="utf-8")


@functools.cache
def _unreleased() -> str:
    """The `[Unreleased]` block, without the next section heading.

    Cached on `_changelog`'s result, like `_changelog` itself: the block is
    derived from that cached text alone, nothing in this process writes the
    file, and three gates re-split the 261 KB changelog for the same 4.6 KB
    block (the two Unreleased gates plus the upgrade-guide gate each re-split
    the whole changelog to reach it). No test monkeypatches `_changelog`, so
    the cache cannot stale within a run (the file is read once at import of
    the suite) and cannot file one test's changelog under another's.
    """
    return _changelog().split("## [Unreleased]", 1)[1].split("\n## [", 1)[0]


class TestUpgradeGuideCoversEveryMajor:
    """A `Breaking` group with no upgrade note is a release nobody can take.

    The changelog says what changed; it is read release by release, and a
    reader arriving at a deployment to do an upgrade wants the before, the
    after and the thing to change, gathered in one place. Three majors had
    shipped and nothing carried that, and a fourth breaking release was already
    staged. `docs/UPGRADING.md` is that place, and this class is the gate that
    keeps it one: a major that ships a `Breaking` group and has no section
    there fails the suite rather than shipping an upgrade path nobody wrote.
    """

    def test_the_guide_sections_the_breaking_releases(self) -> None:
        breaking = {version for version, body in _release_sections() if "### Breaking" in body}
        assert breaking, "no shipped section carries a Breaking group to check"
        headings = set(_upgrade_guide_sections())
        assert breaking <= headings, (
            f"docs/UPGRADING.md has no section for {sorted(breaking - headings)}, "
            "whose changes break a consumer"
        )

    def test_the_gate_fires_on_a_major_with_no_section(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A guard nothing has seen fail is not known to work.

        Driven through `_upgrade_guide_sections`, the parser the gate above
        reads.  Re-deriving the headings with a second regex in this test
        would leave the parser untested: loosening it to match the guide's
        prose headings passes the copy and fails the gate.
        """
        guide = "## Before upgrading\n\n## [2.0.0]\n\n- one\n\n## [3.0.0]\n\n- two\n"
        monkeypatch.setattr(sys.modules[__name__], "_upgrade_guide", lambda: guide)
        try:
            _upgrade_guide_sections.cache_clear()
            headings = set(_upgrade_guide_sections())
            # The prose heading names no release, so it is not one of these.
            assert headings == {"2.0.0", "3.0.0"}
            assert ({"2.0.0", "4.0.0"} - headings) == {"4.0.0"}
        finally:
            # monkeypatch restored `_upgrade_guide` but not this cache: the fake
            # guide's headings would be filed under the real guide for every
            # later gate in the process (verdict on the wrong workload). In a
            # `finally`, so a failed assertion above -- the failure this test
            # exists to report -- still clears it instead of poisoning them.
            _upgrade_guide_sections.cache_clear()

    def test_the_pending_change_is_in_the_guide_before_it_ships(self) -> None:
        """The Unreleased block is the release being prepared, not a draft.

        Its `Breaking` entries are the ones a reader is about to meet, and the
        guide is the only place that gathers the before and the after. Notes
        written after the tag are notes nobody reads, so the section has to
        exist while the changes are still staged.
        """
        if "### Breaking" not in _unreleased():
            return
        assert "Unreleased" in _upgrade_guide_sections(), (
            "the Unreleased section carries a Breaking group and docs/UPGRADING.md "
            "has no section for it"
        )

    def test_every_pending_breaking_entry_has_an_upgrade_note(self) -> None:
        """One guide subsection per staged breaking entry, not per release.

        The check above only asks that an Unreleased section exists, so a
        later breaking entry could ship with no before/after note of its
        own while an earlier entry's subsection satisfied the gate. The
        count is the contract: every entry under Unreleased `Breaking`
        gets its own `###` subsection in the guide's Unreleased section.
        """
        if "### Breaking" not in _unreleased():
            return
        uncovered = _uncovered_breaking(_unreleased(), _upgrade_guide())
        assert uncovered == 0, (
            f"docs/UPGRADING.md [Unreleased] leaves {uncovered} staged Breaking "
            "entr" + ("y" if uncovered == 1 else "ies") + " without its own note; "
            "each Breaking entry needs a before/after subsection"
        )

    def test_the_count_gate_fires_on_an_unwritten_entry(self) -> None:
        """A guard nothing has seen fail is not known to work.

        Driven through the same parsers the count gate above reads: two
        Breaking entries against one guide subsection must be reported,
        and the matched pair must not.
        """
        breaking = "\n\n### Breaking\n\n- one break.\n- another break.\n"
        one_note = "## [Unreleased]\n\n### one break\n\nBefore: x.\n"
        two_notes = one_note + "\n### another break\n\nBefore: y.\n"
        assert _uncovered_breaking(breaking, one_note) == 1
        assert _uncovered_breaking(breaking, two_notes) == 0
        assert _uncovered_breaking("\n\n### Fixed\n\n- a fix.\n", one_note) == 0


def _breaking_entries(body: str) -> tuple[str, ...]:
    """The `- ` entries under a `### Breaking` group in *body*.

    A group with no Breaking heading, or an empty one, yields nothing: the
    next `###` ends it, as it ends every group above.
    """
    if "### Breaking" not in body:
        return ()
    group = body.split("### Breaking", 1)[1].split("\n### ", 1)[0]
    return tuple(line for line in group.splitlines() if line.startswith("- "))


def _guide_unreleased_subsections(guide: str) -> tuple[str, ...]:
    """The `###` subsection titles in the guide's `[Unreleased]` section."""
    if "## [Unreleased]" not in guide:
        return ()
    section = guide.split("## [Unreleased]", 1)[1].split("\n## [", 1)[0]
    return tuple(_GROUP_HEADING_RE.findall(section))


def _uncovered_breaking(changelog_body: str, guide: str) -> int:
    """Staged Breaking entries with no upgrade note of their own.

    The difference between the entry count and the subsection count,
    floored at zero: a guide carrying extra notes (a subsection split
    for readability) is not a break. Exposed as a function of its two
    texts so the self-test above drives the same arithmetic the gate
    reads, rather than a second implementation of it.
    """
    return max(
        0, len(_breaking_entries(changelog_body)) - len(_guide_unreleased_subsections(guide))
    )


@functools.cache
def _upgrade_guide_sections() -> tuple[str, ...]:
    """The release headings the upgrade guide carries, in document order.

    The guide writes its per-release headings the way the changelog does, so
    the same parser reads both and a release can be checked against its
    section by version. The guide's own prose headings (`## Before
    upgrading`) are not bracketed and so are not one: matching them here would
    let a heading that names no release satisfy the gate.

    Cached like `_upgrade_guide` itself: the gates above call it three
    times, and each call re-scanned the 23 KB guide for the same 13
    headings. A test that monkeypatches `_upgrade_guide`
    must clear this cache, or it reads the real guide's headings.
    """
    return tuple(_UPGRADE_HEADING_RE.findall(_upgrade_guide()))


@functools.cache
def _recorded_public_surface() -> frozenset[str]:
    """The `module::NAME` lines of the checked-in baseline, comments dropped."""
    return frozenset(
        line
        for line in _PUBLIC_SURFACE.read_text(encoding="utf-8").splitlines()
        if line and not line.startswith("#")
    )


# One walk of the package sources, shared by the two surface gates below:
# each used to re-read and re-parse every module and the suite
# called them a dozen times. The trees are immutable sets, cached behind a
# frozenset so a caller cannot mutate the shared result (the surface gate
# subtracts from it; subtraction builds a new set either way).
@functools.cache
def _package_trees() -> tuple[tuple[ast.Module, str], ...]:
    trees: list[tuple[ast.Module, str]] = []
    for path in sorted(_PACKAGE.rglob("*.py")):
        parts = list(path.relative_to(_PACKAGE.parent).with_suffix("").parts)
        if parts[-1] == "__init__":
            parts.pop()
        trees.append((ast.parse(path.read_text(encoding="utf-8")), ".".join(parts)))
    return tuple(trees)


@functools.cache
def _defined_public_surface() -> frozenset[str]:
    """Every module-level name in the package that does not start with `_`.

    Read from the sources with `ast` rather than imported, so it answers for a
    tree the suite has not imported yet and for one an editable install points
    elsewhere. Functions, classes and module-level assignments count: those are
    what another module reaches by importing them, so a name that vanishes from
    one of them is a consumer's `ImportError`.
    """
    defined: set[str] = set()
    for tree, module in _package_trees():
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                if not node.name.startswith("_"):
                    defined.add(f"{module}::{node.name}")
                continue
            targets: list[ast.expr]
            if isinstance(node, ast.Assign):
                targets = list(node.targets)
            elif isinstance(node, ast.AnnAssign):
                targets = [node.target]
            else:
                continue
            for target in targets:
                for name in ast.walk(target):
                    if isinstance(name, ast.Name) and not name.id.startswith("_"):
                        defined.add(f"{module}::{name.id}")
    return frozenset(defined)


def _undocumented_in(tree: ast.Module, module: str) -> set[str]:
    """The public functions and classes of one parsed module with no docstring.

    The per-file half of `_undocumented_public_callables`, over an `ast` tree
    rather than a path, so the self-test can drive it with a synthetic module
    instead of only against the tree (which is documented, and therefore
    cannot make the gate fail).
    """
    undocumented: set[str] = set()
    for node in tree.body:
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        if not node.name.startswith("_") and ast.get_docstring(node) is None:
            undocumented.add(f"{module}::{node.name}")
    return undocumented


@functools.cache
def _undocumented_public_callables() -> frozenset[str]:
    """`module::NAME` for every public function or class with no docstring.

    The same walk `_defined_public_surface` makes, keeping only the two node
    kinds that are callable, and reading the sources with `ast` so it answers
    for the tree rather than for whichever modules the suite imported first.
    A module-level assignment is not in scope: a constant is read at the call
    site, where a comment reaches and a docstring does not.
    """
    undocumented: set[str] = set()
    for tree, module in _package_trees():
        undocumented |= _undocumented_in(tree, module)
    return frozenset(undocumented)


def _removal_tokens(changelog: str) -> frozenset[str]:
    """Every whole word in the prose of every `Removed`/`Breaking` group.

    The gate matches against this rather than the whole changelog, so a
    removal is recorded by an entry that NAMES the symbol. Reading the whole
    file for a `### Removed` heading anywhere made one recorded removal silence
    the gate for every other one: 4.0.0 recorded six `FILTER_*` pill caps, and
    4.1.0 then removed `PANEL_HDR_PNG`, `SCANLINE_PNG` and `TOPBAR_SVG` under
    the same heading's long shadow, with nothing naming them.

    Tokenized once per gate run: the previous per-name
    `(?<![\\w])NAME(?![\\w])` search re-scanned the whole removal prose
    (13 KB at the last count) for each gone name, compiling a fresh pattern
    per name besides. A `\\w+` token IS that lookbehind/lookahead pair --
    `FOO` inside `xFOO` or `FOO2` belongs to a longer token, never to `FOO`
    alone -- so set membership answers the same question in O(1).
    """
    recorded = "\n".join(m[0] for m in _REMOVAL_GROUP_RE.finditer(changelog))
    return frozenset(_WORD_RE.findall(recorded))


def _names_a_removal(entry: str, recorded_tokens: frozenset[str]) -> bool:
    """Whether a `Removed`/`Breaking` entry records this baseline name.

    Matched on the bare name, because the notes use both spellings: a
    whole-module removal is written as a module's names, and a one-off as the
    constant. Matching the whole `module::NAME` would let
    `recoverage.potato::TOPBAR_SVG` go unrecorded because the entry said
    `` `TOPBAR_SVG` ``. `recorded_tokens` is `_removal_tokens`' word set, so a
    longer name ending in the bare one (`xTOPBAR_SVG`) or extending it
    (`TOPBAR_SVG2`) forms a different token and does not record it.
    """
    bare = entry.partition("::")[2]
    return bool(bare) and bare in recorded_tokens


def _unrecorded_removals(baseline: frozenset[str] | set[str], changelog: str) -> list[str]:
    """Baseline names the package no longer defines, with no entry naming them.

    The gate reads every `Removed` and `Breaking` entry rather than the
    pending block, so a release that has already recorded its removals keeps
    passing afterwards without the baseline being rewritten under it.
    """
    gone = baseline - _defined_public_surface()
    if not gone:
        return []
    recorded_tokens = _removal_tokens(changelog)
    if not recorded_tokens:
        return sorted(gone)
    return sorted(name for name in gone if not _names_a_removal(name, recorded_tokens))


class TestPublicSurfaceChangesAreRecorded:
    """A public name that leaves the package is a release-note question.

    `CONTRIBUTING.md` asks for a changelog entry for a change a user of the
    dashboard or the CLI can see, and says a refactor does not get one. That
    is the rule that hid a removal: six module-level constants in
    `recoverage.potato` were deleted as duplicates of the section tabs' own,
    the commit read as a refactor, and nothing recorded that an importer of
    `recoverage.potato` now gets an `AttributeError`. `tests/public_surface.txt`
    is the surface as of the last release that shipped with no unrecorded
    removal, and this class is the gate: the removal is legal, and it is not
    legal to ship it unwritten.

    The gate matches per symbol. An earlier version cleared every name as soon
    as the file held one `### Removed` or `### Breaking` group anywhere, so the
    six `FILTER_*` caps recorded in 4.0.0 covered the three asset constants
    4.1.0 removed under their shadow.
    """

    def test_a_removed_public_name_is_written_down(self) -> None:
        unrecorded = _unrecorded_removals(_recorded_public_surface(), _changelog())
        assert unrecorded == [], (
            "public name(s) removed from the package with no `Removed` or "
            f"`Breaking` entry in CHANGELOG.md: {unrecorded}"
        )

    def test_an_added_public_name_is_not_a_removal(self) -> None:
        """Adding to the surface is what a minor release does, so it is silent.

        The gate reads one direction on purpose: a baseline that also had to
        carry every new name would fail on each addition and stop being read.
        """
        added = _defined_public_surface() - _recorded_public_surface()
        assert added, (
            "the package defines nothing the baseline predates, so this test can "
            "no longer tell an addition from a removal"
        )
        reported = _unrecorded_removals(_recorded_public_surface(), "")
        assert not set(reported) & added, f"an addition was reported as a removal: {reported}"

    def test_the_baseline_claims_no_private_name(self) -> None:
        """A baseline naming everything would gate nothing.

        A leading underscore is the spelling that says a name is not part of
        the surface, so a baseline line carrying one is a line that would
        never be able to report a removal.
        """
        private = {
            name for name in _recorded_public_surface() if name.split("::")[1].startswith("_")
        }
        assert private == set(), f"private name(s) in the baseline: {sorted(private)}"

    def test_the_gate_fires_on_an_unrecorded_removal(self) -> None:
        """A guard nothing has seen fail is not known to work."""
        gone = "recoverage.potato::FILTER_ACT_MID"
        assert gone not in _defined_public_surface(), "the self-test needs a name the package lacks"
        assert _unrecorded_removals({gone}, "") == [gone]
        assert (
            _unrecorded_removals({gone}, "### Removed\n\n- the `FILTER_ACT_MID` pill cap.\n") == []
        )

    def test_one_recorded_removal_does_not_silence_another(self) -> None:
        """A `Removed` group is per symbol, not a blanket clearance.

        The gate used to return nothing whenever the file held a `### Removed`
        or `### Breaking` group anywhere, so the six `FILTER_*` caps recorded
        in 4.0.0 covered `PANEL_HDR_PNG`, `SCANLINE_PNG` and `TOPBAR_SVG`,
        which 4.1.0 removed and wrote nothing about. That is the hole the
        class exists to close, so it is driven here rather than left to the
        next removal.
        """
        recorded = (
            "### Removed\n\n"
            "- The six duplicate pill-cap images in `recoverage.potato`\n"
            "  for `FILTER_ACT_L`, `FILTER_ACT_R`, `FILTER_ACT_MID`,\n"
            "  `FILTER_INACT_L`, `FILTER_INACT_R`, `FILTER_INACT_MID`.\n"
        )
        baseline = {
            "recoverage.potato::FILTER_ACT_MID",
            "recoverage.potato::PANEL_HDR_PNG",
            "recoverage.potato::SCANLINE_PNG",
            "recoverage.potato::TOPBAR_SVG",
        }
        assert _unrecorded_removals(baseline, recorded) == [
            "recoverage.potato::PANEL_HDR_PNG",
            "recoverage.potato::SCANLINE_PNG",
            "recoverage.potato::TOPBAR_SVG",
        ], "an entry naming six names must not record a seventh that shares the group"
        # And the group the notes wrote is honoured, so recording the three
        # clears the gate without the baseline being rewritten under it.
        plus = recorded + "- The brand's `TOPBAR_SVG`, `PANEL_HDR_PNG` and `SCANLINE_PNG`.\n"
        assert _unrecorded_removals(baseline, plus) == []

    def test_a_longer_name_does_not_record_a_shorter_one(self) -> None:
        """The match is a whole word, so `TOPBAR_SVG2` is not `TOPBAR_SVG`."""
        svg2 = _removal_tokens("### Removed\n\n- `TOPBAR_SVG2`\n")
        assert not _names_a_removal("recoverage.potato::TOPBAR_SVG", svg2)
        assert _names_a_removal(
            "recoverage.potato::TOPBAR_SVG", _removal_tokens("### Removed\n\n- `TOPBAR_SVG`\n")
        )
        # A longer name ending in the bare one is a different token too, the
        # lookbehind half of the whole-word match the token set preserves.
        prefixed = _removal_tokens("### Removed\n\n- `xTOPBAR_SVG`\n")
        assert not _names_a_removal("recoverage.potato::TOPBAR_SVG", prefixed)


class TestPublicCallablesAreDocumented:
    """A public name a reader cannot look up is half a surface.

    `tests/public_surface.txt` says which module-level names the package
    promises a consumer. This reads the same set out of the sources and
    requires every function and class among them to carry a docstring: the
    package ships `py.typed`, so a consumer's editor offers these names with
    no other channel of documentation. The set is read with `ast` like
    `_defined_public_surface`, so it answers for the tree rather than for
    whichever modules the suite happened to import first.
    """

    def test_every_public_function_and_class_has_a_docstring(self) -> None:
        undocumented = _undocumented_public_callables()
        assert not undocumented, (
            "public callable(s) with no docstring, so `help()` and an editor's "
            f"hover have nothing to show a consumer: {sorted(undocumented)}"
        )

    def test_the_gate_fires_on_a_bare_def(self) -> None:
        """A guard nothing has seen fail is not known to work.

        The tree is documented, so it can only ever make this pass. The
        synthetic module carries one documented callable, one bare public
        function, one bare public class and one private function: the gate has
        to report the two bare public names and neither of the other two.
        """
        synthetic = ast.parse(
            '"""Module."""\n'
            "def documented() -> None:\n"
            '    """What it does."""\n'
            "def bare() -> None:\n"
            "    pass\n"
            "class BareClass:\n"
            "    pass\n"
            "def _private() -> None:\n"
            "    pass\n"
        )
        assert _undocumented_in(synthetic, "pkg") == {
            "pkg::bare",
            "pkg::BareClass",
        }


class TestPayloadBudgetRefusesADegradedShell:
    """The payload-budget tool must refuse a shell whose measured work was
    never done.

    ``ui._build_index_payload`` substitutes ``""`` for an unreadable
    ``style.css``/``app.js`` (a usable page, not a measurable one), so a tool
    that measured that degraded payload reported a passing budget on a
    truncated workload: the bundle that would bust the budget was left out,
    and the sizes came back small.  Runs accepted though they did not do the
    work must be refused, not passed.
    """

    def test_a_missing_bundle_is_refused_not_passed(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        import importlib.util

        from recoverage import ui

        tool_path = _MANIFEST.parent / "tools" / "payload_budget.py"
        spec = importlib.util.spec_from_file_location("payload_budget_tool", tool_path)
        assert spec is not None and spec.loader is not None
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)

        assets = tmp_path / "assets"
        assets.mkdir()
        (assets / "index.html").write_text("<html></html>", encoding="utf-8")
        (assets / "style.css").write_text("body{}", encoding="utf-8")
        # app.js deliberately absent: the degraded arm inlines "" for it.
        monkeypatch.setattr(ui, "assets_dir", lambda: assets)

        assert tool.main() == 1
        assert "REFUSED (app.js)" in capsys.readouterr().err

    def test_a_css_that_minifies_to_empty_is_refused_not_passed(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        import importlib.util

        from recoverage import ui

        tool_path = _MANIFEST.parent / "tools" / "payload_budget.py"
        spec = importlib.util.spec_from_file_location("payload_budget_tool_css", tool_path)
        assert spec is not None and spec.loader is not None
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)

        assets = tmp_path / "assets"
        assets.mkdir()
        (assets / "index.html").write_text(
            "<html><!-- INJECT_CSS --><!-- INJECT_JS --></html>", encoding="utf-8"
        )
        (assets / "style.css").write_text("/* only a comment */", encoding="utf-8")
        (assets / "app.js").write_text("var x=1;" * 5000, encoding="utf-8")
        monkeypatch.setattr(ui, "assets_dir", lambda: assets)

        assert tool.main() == 1
        assert "style.css" in capsys.readouterr().err

    def test_a_dropped_encoding_is_refused_not_passed(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """A run judging fewer encodings than the served cases passes nothing.

        Every supported encoding is a served case, so a variant dropped from
        ``compress_static_bodies`` would shrink the judged set to the sizes
        that still fit and the tool would exit 0 over a subset of the cases
        it claims to judge.  The drop is planted below the tool's own count
        check: ``ui._build_index_payload`` runs first and its budget check
        indexes every supported encoding, so either refusal is the verdict
        this gate needs -- never a pass naming the shell measured.
        """
        import importlib.util

        from recoverage import server

        tool_path = _MANIFEST.parent / "tools" / "payload_budget.py"
        spec = importlib.util.spec_from_file_location("payload_budget_tool_dropped", tool_path)
        assert spec is not None and spec.loader is not None
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)

        real = server.compress_static_bodies

        def dropped(body: bytes) -> dict[str, bytes]:
            bodies = real(body)
            bodies.pop("gzip")
            return bodies

        monkeypatch.setattr(server, "compress_static_bodies", dropped)
        # ui imported the same function object into its own namespace at load
        # time; the payload build inside the tool reaches it through there.
        from recoverage import ui

        monkeypatch.setattr(ui, "compress_static_bodies", dropped)

        with pytest.raises(Exception, match="gzip"):
            tool.main()

    def test_a_shell_that_changes_under_the_checks_is_refused_not_passed(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """A rebuild landing between the tool's reads refuses the run.

        ``main`` reads the three shell assets, checks them, then
        ``_build_index_payload`` reads them again; a ``make web-build``
        landing in between would measure a splice of two shells and report
        a budget verdict on a shell that never existed at one instant.
        The swap is planted by rewriting ``app.js`` from inside the build
        path the tool calls, so the first reads see the old bundle and the
        payload built at the end carries the new one: the refusal is the
        verdict, never a pass.
        """
        import importlib.util

        from recoverage import ui

        tool_path = _MANIFEST.parent / "tools" / "payload_budget.py"
        spec = importlib.util.spec_from_file_location("payload_budget_tool_changed", tool_path)
        assert spec is not None and spec.loader is not None
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)

        assets = tmp_path / "assets"
        assets.mkdir()
        (assets / "index.html").write_text(
            "<html><!-- INJECT_CSS --><!-- INJECT_JS --></html>", encoding="utf-8"
        )
        (assets / "style.css").write_text("body{color:red}", encoding="utf-8")
        (assets / "app.js").write_text("var x=1;" * 5000, encoding="utf-8")
        monkeypatch.setattr(ui, "assets_dir", lambda: assets)

        real_build = ui._build_index_payload

        def rebuild_planted() -> bytes:
            # A concurrent web-build finishing while this tool measures.
            (assets / "app.js").write_text("var y=2;" * 5000, encoding="utf-8")
            return real_build()

        monkeypatch.setattr(ui, "_build_index_payload", rebuild_planted)

        assert tool.main() == 1
        assert "changed during the measurement" in capsys.readouterr().err

    def test_the_intact_shell_still_measures(self, capsys: pytest.CaptureFixture[str]) -> None:
        """The refusal is for the degraded run only; the real shell passes."""
        import importlib.util

        tool_path = _MANIFEST.parent / "tools" / "payload_budget.py"
        spec = importlib.util.spec_from_file_location("payload_budget_tool_intact", tool_path)
        assert spec is not None and spec.loader is not None
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)

        assert tool.main() == 0
        assert "inlined shell:" in capsys.readouterr().out


# `_skip_or_fail_without_bun` lives in conftest (imported as the alias
# above): the flag is captured there at import, before the autouse fixture
# drops RECOVERAGE_* from the test environment. The bun drivers below
# are the only rerunnable proof that the capped search sort, the
# cell-index scan and the inspector-text spelling keep their output (a
# proof made once by hand misses the next edit); RECOVERAGE_REQUIRE_BUN=1,
# set by `make test`/`make test-one` and the CI test job, turns their
# skip into a failure so a gate target cannot pass on zero cases. A
# plain skip reads as covered in a suite summary, so a checkout without
# bun passes them without running them; a bare `pytest tests/` keeps the
# skip, which is what lets a clean clone without bun collect.


_WEB_APP = _MANIFEST.parent / "web" / "app"


class TestSearchResultRowsMatchTheFullSort:
    """`searchResultRows` keeps only the `limit` smallest rows by VA, then
    name, discarding the rest against the current worst without allocating
    them. The served list is exact output -- the row Enter jumps to is its
    first element -- so the cap must not change which rows survive or their
    order. Executes the shipped function over seeded random match sets
    (duplicate VAs, names that collate equal at base sensitivity, missing
    index entries, unreadable VAs, fractional/empty caps) and requires
    agreement with the collect-then-sort-then-slice reference on every case.
    A planted fault -- inserting at the binary-search lower bound instead
    of the upper bound -- fails here. Skipped without bun, except that
    ``RECOVERAGE_REQUIRE_BUN=1`` (set by the gate target) turns the skip
    into a failure: CI installs bun, so a missing bun there is a broken
    gate, and a skipped equivalence proof must not read as a pass.
    """

    def test_search_result_rows_match_the_full_sort_on_every_lane(self) -> None:
        bun = shutil.which("bun")
        if bun is None:
            _skip_or_fail_without_bun()
            bun = ""  # unreachable: the skip above always raises
        driver = (
            "const { searchResultRows } = await import("
            + json.dumps((_WEB_APP / "components" / "SearchResults.tsx").resolve().as_uri())
            + ");\n"
            + "const { toVa } = await import("
            + json.dumps((_WEB_APP / "lib" / "format.ts").resolve().as_uri())
            + ");\n"
            + "const coll = new Intl.Collator(undefined, { sensitivity: 'base' });\n"
            + "function ref(names, index, sectionOf, limit) {\n"
            + "  const cap = Math.trunc(limit);\n"
            + "  if (!(cap > 0)) return [];\n"
            + "  const rows = [];\n"
            + "  for (const name of names) {\n"
            + "    const entry = index[name];\n"
            + "    if (entry === undefined) continue;\n"
            + "    const va = toVa(entry.va);\n"
            + "    if (!Number.isFinite(va)) continue;\n"
            + "    rows.push({ name, symbol: entry.symbol ?? null, va, section: null });\n"
            + "  }\n"
            + "  rows.sort((a, b) => a.va !== b.va ? (a.va < b.va ? -1 : 1)"
            + " : coll.compare(a.name, b.name));\n"
            + "  const shown = rows.slice(0, cap);\n"
            + "  for (const r of shown) r.section = sectionOf(r.va);\n"
            + "  return shown;\n"
            + "}\n"
            + "let seed = 1234567;\n"
            + "const rnd = () => { seed = (Math.imul(seed, 1103515245) + 12345) & 0x7fffffff;"
            + " return seed / 0x80000000; };\n"
            + "const vas = ['0x10','0x20','0x10','10','0XFF','-0x10','0x0','bad','',"
            + "'0x20000000000000','0x20000000000001'];\n"
            + "const stems = ['a','A','b','B','\\u00e1','init','Init','INIT','x',"
            + "'\\u00b5','\\u03bc','\\u017f','s','\\u00df','ss','f1','f2'];\n"
            + "const limits = [0,1,2,3,5,20,2.5,-1,NaN,Infinity];\n"
            + "const secOf = (va) => va >= 0x20 ? '.text' : null;\n"
            + "let failures = 0;\n"
            + "let cases = 0;\n"
            + "for (let trial = 0; trial < 3000; trial++) {\n"
            + "  cases += 1;\n"
            + "  const names = new Set(); const index = {};\n"
            + "  const n = Math.floor(rnd() * 30);\n"
            + "  for (let i = 0; i < n; i++) {\n"
            + "    const nm = stems[Math.floor(rnd() * stems.length)]"
            + " + (rnd() < 0.3 ? String(Math.floor(rnd() * 3)) : '');\n"
            + "    names.add(nm);\n"
            + "    index[nm] = { va: vas[Math.floor(rnd() * vas.length)],"
            + " symbol: rnd() < 0.5 ? nm + '_s' : undefined };\n"
            + "  }\n"
            + "  for (const nm of [...names]) if (rnd() < 0.1) delete index[nm];\n"
            + "  const limit = limits[Math.floor(rnd() * limits.length)];\n"
            + "  const got = searchResultRows(names, index, secOf, limit);\n"
            + "  const want = ref(names, index, secOf, limit);\n"
            + "  if (JSON.stringify(got) !== JSON.stringify(want)) {\n"
            + "    failures += 1;\n"
            + "    if (failures === 1) {\n"
            + "      console.error('FAIL limit', limit);\n"
            + "      console.error(' got ', JSON.stringify(got));\n"
            + "      console.error(' want', JSON.stringify(want));\n"
            + "    }\n"
            + "  }\n"
            + "}\n"
            + "if (failures > 0) process.exit(1);\n"
            # Counted per comparison, not restated: a hard-coded count
            # passes while a shortened loop compares nothing.
            + "console.log('cases=' + cases);\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "rows.ts"
            script.write_text(driver, encoding="utf-8")
            proc = subprocess.run(
                [
                    bun,
                    "run",
                    "--tsconfig-override",
                    str(_MANIFEST.parent / "web" / "tsconfig.json"),
                    str(script),
                ],
                capture_output=True,
                text=True,
                timeout=120,
                check=False,
            )
        assert proc.returncode == 0, f"searchResultRows harness failed: {proc.stdout} {proc.stderr}"
        assert proc.stdout.strip() == "cases=3000"


class TestCellIndexMemoSurvivesInPlaceMutation:
    """`cellIndexForVa` must answer the linear reference on a mutated array.

    Identity alone proved nothing about the current elements: replacing an
    element object or pushing a cell kept the identity, unsorted the array,
    and the binary search then answered -1 where the linear reference
    answers the covering cell -- a search jump opening nothing, from a fast
    path whose equivalence proof (`tests/test_documents.py`) only ever
    called it on fresh, unmutated arrays, twice each. A length/first/last
    fingerprint memo then filed verified arrays, but a mid-array swap
    keeping length and both endpoints passed it and still read -1 (the
    same stale hit, one lane narrower). The memo is dropped, and so is
    the per-lookup verification scan that replaced it: that shape walked
    every cell on every lookup before trusting a binary search over the
    same array, so it paid the linear scan it existed to skip plus
    O(log n) after it -- strictly dominated, its speed claim never
    materializing. `cellIndexForVa` is now the single linear scan on
    the array actually handed in, every lookup; this driver still pins
    the mutated-array answer the scan must give.
    This driver mutates an array in place (endpoint element swap, push,
    zero-width equal-start spelling, and a mid-array swap keeping length
    and endpoints) and requires the linear answer after every mutation.
    Planted faults: filing by identity alone (the old `WeakSet`) fails the
    first mutated lane; the length/first/last fingerprint fails the
    mid-array lane; an inclusive `end` fails the boundary lanes. Skipped without bun, except that
    ``RECOVERAGE_REQUIRE_BUN=1`` turns the skip into a failure (see
    `_skip_or_fail_without_bun`).
    """

    def test_a_mutated_verified_array_reverifies(self) -> None:
        bun = shutil.which("bun")
        if bun is None:
            _skip_or_fail_without_bun()
            bun = ""  # unreachable: the skip above always raises
        web_app = _MANIFEST.parent / "web" / "app"
        driver = (
            "const { cellIndexForVa } = await import("
            + json.dumps((web_app / "hooks" / "useSelection.ts").resolve().as_uri())
            + ");\n"
            + "function ref(section, va) {\n"
            + "  const rel = va - section.va;\n"
            + "  return section.cells.findIndex((c) => rel >= c.start && rel < c.end);"
            + "}\n"
            + "let failures = 0;\n"
            + "let cases = 0;\n"
            + "function check(label, section, va) {\n"
            + "  cases += 1;\n"
            + "  const got = cellIndexForVa(section, va);\n"
            + "  const want = ref(section, va);\n"
            + "  if (got !== want) { failures += 1;"
            + " console.error('FAIL', label, got, want); }\n"
            + "}\n"
            + "const cells = [{start:0,end:16},{start:16,end:24}];\n"
            + "const sec = { va: 0x1000, cells };\n"
            + "check('before', sec, 0x1008);\n"
            + "cells[0] = {start:16,end:24}; cells[1] = {start:0,end:16};\n"
            + "check('swapped-rel8', sec, 0x1008);\n"
            + "check('swapped-rel20', sec, 0x1014);\n"
            + "cells[0] = {start:0,end:2}; cells[1] = {start:0,end:0};\n"
            + "check('zero-width-equal-start', sec, 0x1001);\n"
            + "cells.push({start:2,end:4});\n"
            + "check('pushed', sec, 0x1003);\n"
            + "check('pushed-rel1', sec, 0x1001);\n"
            + "const midCells = [{start:0,end:16},{start:16,end:24},"
            + "{start:24,end:32},{start:32,end:40}];\n"
            + "const midSec = { va: 0x1000, cells: midCells };\n"
            + "check('mid-before', midSec, 0x1014);\n"
            + "const midTmp = midCells[1]; midCells[1] = midCells[2]; midCells[2] = midTmp;\n"
            + "check('mid-swapped-rel20', midSec, 0x1014);\n"
            + "check('mid-swapped-rel28', midSec, 0x101C);\n"
            + "if (failures > 0) process.exit(1);\n"
            + "console.log('cases=' + cases);\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "cell_memo.ts"
            script.write_text(driver, encoding="utf-8")
            proc = subprocess.run(
                [
                    bun,
                    "run",
                    "--tsconfig-override",
                    str(_MANIFEST.parent / "web" / "tsconfig.json"),
                    str(script),
                ],
                capture_output=True,
                text=True,
                timeout=120,
                check=False,
            )
        assert proc.returncode == 0, (
            f"cellIndexForVa mutation harness failed: {proc.stdout} {proc.stderr}"
        )
        assert proc.stdout.strip() == "cases=9"


class TestInspectorTextMatchesTheUnmemoizedSpelling:
    """`inspectorText` spells the unmemoized join on every call.

    The text is what Copy/Open hands the reader, so a stale hit files the
    previous slice's readings under the new selection's label. The
    identity-plus-full-fingerprint memo that once spelled it walked every
    row comparing label/value pairs on a hit -- the same pass, at the
    same size, as the join it existed to skip -- so it was strictly
    dominated and is dropped: there is no filed text left to go stale.
    Executes the shipped function under bun over fresh, repeated and
    in-place-mutated arrays (element replaced, row pushed, field edited
    in place) and requires agreement with the unmemoized join on every
    case, plus the empty cases. Planted fault: filing by identity alone,
    or fingerprinting only length/first/last, fails the mid-array
    mutation lane. Skipped without bun, except that
    ``RECOVERAGE_REQUIRE_BUN=1`` turns the skip into a failure (see
    `_skip_or_fail_without_bun`).
    """

    def test_inspector_text_matches_the_reference_on_every_lane(self) -> None:
        bun = shutil.which("bun")
        if bun is None:
            _skip_or_fail_without_bun()
            bun = ""  # unreachable: the skip above always raises
        driver = (
            "const { inspectorText } = await import("
            + json.dumps((_WEB_APP / "components" / "DataInspector.tsx").resolve().as_uri())
            + ");\n"
            + "function ref(items) {\n"
            + "  if (items === null || items.length === 0) return '';\n"
            + "  return items.map((it) => it.label + ': ' + it.value).join('\\n');\n"
            + "}\n"
            + "let failures = 0;\n"
            + "let cases = 0;\n"
            + "function check(label, items) {\n"
            + "  cases += 1;\n"
            + "  const got = inspectorText(items);\n"
            + "  const want = ref(items);\n"
            + "  if (got !== want) { failures += 1;"
            + " console.error('FAIL', label, JSON.stringify(got), JSON.stringify(want)); }\n"
            + "}\n"
            + "check('null', null);\n"
            + "check('empty', []);\n"
            + "const rows = [\n"
            + "  {label:'u32', value:'1'}, {label:'u16', value:'2'}, {label:'u8', value:'3'}];\n"
            + "check('fresh', rows);\n"
            + "check('repeat-hit', rows);\n"
            + "rows[1] = {label:'u16', value:'CHANGED'};\n"
            + "check('mid-replaced', rows);\n"
            + "rows[0].value = 'EDITED';\n"
            + "check('field-edited-in-place', rows);\n"
            + "rows.push({label:'s', value:'x'});\n"
            + "check('pushed', rows);\n"
            + "check('pushed-repeat', rows);\n"
            + "const other = [{label:'a', value:'b'}];\n"
            + "check('other-array', other);\n"
            + "check('first-again', rows);\n"
            + "if (failures > 0) process.exit(1);\n"
            + "console.log('cases=' + cases);\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "inspector_text.ts"
            script.write_text(driver, encoding="utf-8")
            proc = subprocess.run(
                [
                    bun,
                    "run",
                    "--tsconfig-override",
                    str(_MANIFEST.parent / "web" / "tsconfig.json"),
                    str(script),
                ],
                capture_output=True,
                text=True,
                timeout=120,
                check=False,
            )
        assert proc.returncode == 0, f"inspectorText harness failed: {proc.stdout} {proc.stderr}"
        assert proc.stdout.strip() == "cases=10"


class TestGenFullFoldWriteRefusesAConcurrentEdit:
    """`gen_full_fold --write` must not publish over an edit it never saw.

    The payload is built from the text read at the top of `main`; two checks
    guard the publish -- a re-read must still equal that text, and the file's
    stat fingerprint must still equal the one taken from it. The fingerprint
    was statted AFTER the re-read, so an edit landing between the re-read and
    the stat was captured AS the expected stamp: both checks passed on the
    newer file, the payload still carried the older text, and the rename
    silently deleted the edit while reporting a rewrite. Statting before the
    re-read closes that ordering: an edit between stat and read fails the
    comparison, an edit after the read fails the stamp check.

    Driven as a subprocess with a stubbed fold table (the real `casefold`
    scan is 1.1M code points) and a `pathlib.Path.read_text` wrapper that
    lands the edit deterministically after the validating re-read -- the
    interleaving under test, with no sleeps. Planted fault: stamping after
    the re-read exits 0 and the edit is gone.
    """

    def test_an_edit_landing_after_the_reread_is_refused_not_overwritten(
        self, tmp_path: Path
    ) -> None:
        gen = _MANIFEST.parent / "tools" / "gen_full_fold.py"
        # A staleness-inducing stub table: --write must want to rewrite, and
        # the payload it builds is irrelevant to the refusal under test.
        driver = "\n".join(
            [
                "import importlib.util, pathlib, sys",
                f"spec = importlib.util.spec_from_file_location('gff', {str(gen)!r})",
                "mod = importlib.util.module_from_spec(spec)",
                "spec.loader.exec_module(mod)",
                f"target = pathlib.Path({str(tmp_path / 'format.ts')!r})",
                # newline='' on both writes: the generator reads LF bytes
                # (newline=''), and a text-mode write is CRLF on Windows.
                "text = mod._FORMAT_TS.read_text(encoding='utf-8')",
                "target.write_text(text, encoding='utf-8', newline='')",
                "mod._FORMAT_TS = target",
                "mod._ROOT = target.parent",
                "mod.full_fold_table = lambda: {'x': 'x'}",
                "real_read = pathlib.Path.read_text",
                "reads = {'n': 0}",
                "def patched(self, *a, **k):",
                "    text = real_read(self, *a, **k)",
                "    if self == target:",
                "        reads['n'] += 1",
                "        if reads['n'] == 2:",
                "            target.write_text(",
                "                text + '\\n// concurrent edit\\n', encoding='utf-8', newline='',",
                "            )",
                "    return text",
                "pathlib.Path.read_text = patched",
                "sys.exit(mod.main(['--write']))",
                "",
            ]
        )
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "concurrent_edit.py"
            script.write_text(driver, encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, str(script)],
                capture_output=True,
                text=True,
                timeout=120,
                check=False,
            )
        assert proc.returncode == 1, (
            f"gen_full_fold --write should refuse a concurrent edit: {proc.stdout} {proc.stderr}"
        )
        assert "changed since it was read" in proc.stderr
        assert "// concurrent edit" in (tmp_path / "format.ts").read_text(encoding="utf-8")


class TestVaArithmeticPastTheSafeBound:
    """A VA delta widened twice stops naming the global past 2^53.

    `vaDeltaFromSection` subtracts a string global VA in `bigint`, but the
    caller then added the file offset in doubles. Widening the delta first
    and adding second rounds twice: a delta of `2^53 + 1` at file offset 1
    reads `2^53`, where the exact sum is `2^53 + 2` -- the slice starts two
    bytes before the global. `sliceStart` sums in integers and widens once.
    This driver pins the exact-sum lanes (a string VA past the safe bound,
    a negative VA, a zero delta) and the fractional lane that keeps the
    double sum `sliceAt` rejects. Plain `sectionBase + cell.start` in the
    undocumented arm needs no such helper -- `Number(BigInt(a) + BigInt(b))`
    is the same correctly-rounded double as `a + b` -- and stays. Planted
    fault: widening the delta before the add fails the double-rounding
    lane. Skipped without bun, except that `RECOVERAGE_REQUIRE_BUN=1` turns
    the skip into a failure (see `_skip_or_fail_without_bun`).
    """

    def test_va_sums_stay_exact_past_the_safe_bound(self) -> None:
        bun = shutil.which("bun")
        if bun is None:
            _skip_or_fail_without_bun()
            bun = ""  # unreachable: the skip above always raises
        driver = (
            "const { vaDeltaFromSection, sliceStart } = await import("
            + json.dumps((_WEB_APP / "hooks" / "useSelection.ts").resolve().as_uri())
            + ");\n"
            + "const { toVa } = await import("
            + json.dumps((_WEB_APP / "lib" / "format.ts").resolve().as_uri())
            + ");\n"
            + "let failures = 0;\n"
            + "let cases = 0;\n"
            + "function check(label, got, want) {\n"
            + "  cases += 1;\n"
            + "  const g = typeof got === 'bigint' ? got : BigInt(got);\n"
            + "  if (g !== want) { failures += 1;"
            + " console.error('FAIL', label, String(got), want.toString()); }\n"
            + "}\n"
            + "const hi = 0x2000000000000000;\n"
            + "check('delta-string-hi', vaDeltaFromSection("
            + "'0x2000000000000010', toVa('0x2000000000000010'), hi), 16n);\n"
            + "check('delta-string-hi-neg', vaDeltaFromSection('-0x10', toVa('-0x10'), hi),"
            + " -2305843009213693968n);\n"
            + "check('delta-number', vaDeltaFromSection(0x1020, 0x1020, 0x1000), 32n);\n"
            + "check('slice-double-round', sliceStart(1, 9007199254740993n), 9007199254740994n);\n"
            + "check('slice-zero-delta', sliceStart(4096, 0n), 4096n);\n"
            + "check('slice-small', sliceStart(16, vaDeltaFromSection("
            + "'0x2000000000000010', toVa('0x2000000000000010'), hi)), 32n);\n"
            + "cases += 1;\n"
            + "if (sliceStart(0x1000, 1.5) !== 4097.5) {"
            + " failures += 1; console.error('FAIL frac-sum'); }\n"
            + "if (failures > 0) process.exit(1);\n"
            + "console.log('cases=' + cases);\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "va_arithmetic.ts"
            script.write_text(driver, encoding="utf-8")
            proc = subprocess.run(
                [
                    bun,
                    "run",
                    "--tsconfig-override",
                    str(_MANIFEST.parent / "web" / "tsconfig.json"),
                    str(script),
                ],
                capture_output=True,
                text=True,
                timeout=120,
                check=False,
            )
        assert proc.returncode == 0, f"VA arithmetic harness failed: {proc.stdout} {proc.stderr}"
        assert proc.stdout.strip() == "cases=7"
