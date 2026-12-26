"""Tests for the artifact build: what ships, and that it ships reproducibly.

`make build` is the one command that produces the distribution, and nothing
else checks it: no CI job builds a wheel, so a file missing from
`[tool.setuptools.package-data]` (a vendored asset the server serves) would
only be found by a user installing the package. These tests pin the two
properties that cannot be seen from the source tree: the manifest covers every
asset that ships, and a rebuild of one commit normalizes to the same bytes.
"""

from __future__ import annotations

import collections
import copy
import fnmatch
import gzip
import importlib.util
import io
import json
import os
import re
import stat
import sys
import tarfile
import tempfile
import tomllib
import warnings
import zipfile
from collections.abc import Callable, Mapping
from functools import lru_cache
from pathlib import Path
from typing import Any, cast

import pytest

_ROOT = next(p for p in Path(__file__).resolve().parents if (p / "pyproject.toml").is_file())
_MAKEFILE = (_ROOT / "Makefile").read_text(encoding="utf-8")
_CI_YML = (_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
#: README.md is re-read and re-scanned by several classes below (link
#: targets, screenshot captions, headings); one read at import serves all
#: of them. A test that edits README mid-run does not exist -- the file is
#: a checked-in fixture, not server state -- so the memo cannot go stale
#: within a run the way a live document could.
_README_TEXT = (_ROOT / "README.md").read_text(encoding="utf-8")
_CHANGELOG_TEXT = (_ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
_ASSETS = _ROOT / "src" / "recoverage" / "assets"
_SCRATCH = _ROOT / ".scratch"
#: Arbitrary but fixed, so a normalized archive's bytes are a constant the test
#: can compare across runs: 2001-09-09T01:46:40Z.
EPOCH = 1_000_000_000
_ROOT_NAME = "recoverage-1.6.0"
_BUILD_CONSTRAINTS = _ROOT / "build-constraints.txt"


#: pyproject.toml is parsed by seven tests; one read+parse serves all of
#: them.  Nothing under test rewrites it mid-run (the manifest is a
#: checked-in fixture), so the memo cannot go stale within a run.  The
#: cached object is private: every caller gets a deepcopy, because a
#: ``lru_cache`` hands the SAME dict to every caller, and one test that
#: popped a key (or one running under a parallel executor) would rewrite
#: the parse every later reader sees -- the same shared-mutable-memo race
#: ``tools/bundled_js_inventory._cache_json`` already guards.
@lru_cache(maxsize=1)
def _pyproject_cached() -> dict[str, Any]:
    return tomllib.loads((_ROOT / "pyproject.toml").read_text(encoding="utf-8"))


def _pyproject() -> dict[str, Any]:
    return copy.deepcopy(_pyproject_cached())


_ENTRIES = (
    # (name, mode, body); the third entry arrives executable but is data by
    # path, so it normalizes to 0o644 -- see the mode-invariance test below.
    (_ROOT_NAME, 0o700, None),
    (f"{_ROOT_NAME}/pyproject.toml", 0o644, b"[project]\n"),
    (f"{_ROOT_NAME}/src/recovery", 0o755, b"print('x')\n"),
    (f"{_ROOT_NAME}/.github/actions/uv-sync/uv_sync.sh", 0o644, b"#!/bin/sh\n"),
    (f"{_ROOT_NAME}/tools/gen_full_fold.py", 0o644, b"#!/usr/bin/env python3\n"),
    (f"{_ROOT_NAME}/tools/ci_clone_rebrew.sh", 0o755, b"#!/bin/sh\n"),
)


def _constraint_requirements() -> list[str]:
    """build-constraints.txt's requirements, each joined across its `\\` continuations."""
    text = _BUILD_CONSTRAINTS.read_text(encoding="utf-8").replace("\\\n", " ")
    return [
        " ".join(line.split())
        for line in text.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]


def _normalizer():
    """tools/normalize_sdist.py, imported by path (tools/ is a script dir)."""
    spec = importlib.util.spec_from_file_location(
        "normalize_sdist", _ROOT / "tools" / "normalize_sdist.py"
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _scratch_dir() -> tempfile.TemporaryDirectory[str]:
    _SCRATCH.mkdir(parents=True, exist_ok=True)
    return tempfile.TemporaryDirectory(dir=_SCRATCH)


def _wheel_assets_checker():
    """tools/check_wheel_assets.py, imported by path (tools/ is a script dir)."""
    spec = importlib.util.spec_from_file_location(
        "check_wheel_assets", _ROOT / "tools" / "check_wheel_assets.py"
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _wheel_normalizer():
    spec = importlib.util.spec_from_file_location(
        "normalize_wheel", _ROOT / "tools" / "normalize_wheel.py"
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _declared_assets() -> set[str]:
    """The Makefile's BUNDLE_ASSETS, the one list of shipped bundle files."""
    return set(_MAKEFILE.split("BUNDLE_ASSETS =", 1)[1].split("\n", 1)[0].split())


def _writestr644(archive: zipfile.ZipFile, name: str, body: bytes = b"") -> None:
    info = zipfile.ZipInfo(name)
    info.external_attr = 0o100644 << 16
    archive.writestr(info, body)


def _build_wheel(path: Path, members: list[str], mode: int = 0o100644) -> None:
    """A wheel carrying the named bundle assets plus every required member.

    ``check`` also refuses a wheel missing the man page, the license files
    or the PEP 561 marker, so a fixture wheel that holds only assets would
    fail on those here rather than on the asset rule under test. The
    required members are written under the synthetic wheel's own
    `recoverage-0.0.0` dist-info spelling, the shape a real build ships.
    """
    with zipfile.ZipFile(path, "w") as archive:
        for member in members:
            info = zipfile.ZipInfo(f"recoverage/assets/{member}")
            info.external_attr = mode << 16
            archive.writestr(info, b"")
        _writestr644(archive, "recoverage/py.typed")
        _writestr644(archive, "recoverage-0.0.0.data/data/share/man/man1/recoverage.1")
        _writestr644(archive, "recoverage-0.0.0.dist-info/licenses/LICENSE")
        _writestr644(archive, "recoverage-0.0.0.dist-info/licenses/NOTICE")
        _writestr644(archive, "recoverage-0.0.0.dist-info/RECORD", b"")


def _build_sdist(
    path: Path, mtime: int, uid: int, flip: Callable[[int], int] = lambda mode: mode
) -> None:
    """An sdist-shaped archive whose only variance is build-host metadata."""
    with tarfile.open(path, "w:gz") as tar:
        for name, mode, body in _ENTRIES:
            info = tarfile.TarInfo(name)
            info.mode = flip(mode)
            info.uid = info.gid = uid
            info.uname = info.gname = "builder"
            info.mtime = mtime
            if body is None:
                info.type = tarfile.DIRTYPE
                tar.addfile(info)
            else:
                info.size = len(body)
                tar.addfile(info, io.BytesIO(body))


class TestManifestCoversShippedFiles:
    def test_every_asset_ships_in_the_wheel(self) -> None:
        """A vendored asset the server serves but the manifest omits is a 404
        for every user of the installed package, while the source tree still
        looks complete."""
        manifest = _pyproject()
        patterns = manifest["tool"]["setuptools"]["package-data"]["recoverage"]
        assets = {p.name for p in _ASSETS.iterdir() if p.is_file()}
        assert assets, "no assets to check; the pattern check would pass vacuously"
        missing = {
            name
            for name in assets
            if not any(
                fnmatch.fnmatchcase(name, pattern) or fnmatch.fnmatchcase(f"assets/{name}", pattern)
                for pattern in patterns
            )
        }
        assert not missing, f"assets no package-data pattern picks up: {sorted(missing)}"


class TestOnePackageShips:
    """The wheel installs importable top-level packages, and a stale directory
    under src/ becomes one without anybody editing the manifest.

    `src/recovery/` — this application before the rename — sat beside
    `src/recoverage/` in the tree, and bare `where = ["src"]` discovered it, so
    every wheel carried two copies of the dashboard: the patched one, and one
    three commits of auth, path-traversal and coverage-span work behind, with
    its own token gate, CORS allowlist and CSP, reachable as `import recovery`.
    Nothing else in the suite reached that copy, so a fix landed on
    `recoverage/` never touched it and a consumer importing the old name got
    the unpatched server. The `include` in pyproject.toml is the fix; these
    two tests hold it, from the directory listing and from the manifest that
    decides what a build is allowed to pick up.
    """

    def test_src_holds_one_package(self) -> None:
        found = sorted(
            p.name
            for p in (_ROOT / "src").iterdir()
            if p.is_dir() and (p / "__init__.py").is_file()
        )
        assert found == ["recoverage"], f"a second package under src/ ships: {found}"

    def test_package_discovery_names_the_one_package(self) -> None:
        find = _pyproject()["tool"]["setuptools"]["packages"]["find"]
        assert find.get("include") == ["recoverage*"], (
            "package discovery is unbounded, so the next directory under src/ is "
            f"packaged without review: {find.get('include')}"
        )


class TestShippedAssetsReachTheWheel:
    """The bundle DIRECTORY is what `make build` checks before packaging, and
    the wheel is what a consumer installs. Three lists sit between them: the
    `assets/*` package-data glob, the sdist file list, and MANIFEST.in. This
    class reads the shipped list off a built archive, which nothing else here
    does, and the last test pins the recipe to it."""

    def test_the_assets_read_off_a_wheel_are_the_ones_under_the_asset_directory(self) -> None:
        """The wheel is built from the bundle DIRECTORY and checked against
        BUNDLE_ASSETS, so the two lists are compared rather than one of them
        compared with itself: a wheel synthesized out of the declared list
        agrees with it whatever the directory holds."""
        module = _wheel_assets_checker()
        declared = _declared_assets()
        present = {p.name for p in _ASSETS.iterdir() if p.is_file()}
        assert present and declared, (
            "no assets on disk or none declared, so the wheel comparison checked nothing"
        )
        with _scratch_dir() as td:
            wheel = Path(td) / "recoverage-0.0.0-py3-none-any.whl"
            _build_wheel(wheel, sorted(present))
            assert module.check(wheel, declared) == [], (
                "the bundle directory and BUNDLE_ASSETS disagree: the wheel built "
                f"from the directory would carry {sorted(present)} against a declared "
                f"{sorted(declared)}"
            )

    def test_only_a_top_level_file_under_the_asset_prefix_is_a_bundle_asset(self) -> None:
        """`wheel_assets` reads names, not paths, so a nested member must not
        report as the file it is named after, and a member outside the asset
        prefix must not report at all.  Every other case here builds a wheel
        out of flat `assets/<name>` members, so both filters go untested."""
        module = _wheel_assets_checker()
        declared = _declared_assets()
        with _scratch_dir() as td:
            wheel = Path(td) / "recoverage-0.0.0-py3-none-any.whl"
            with zipfile.ZipFile(wheel, "w") as archive:
                for name in sorted(declared):
                    _writestr644(archive, f"{module.ASSET_PREFIX}{name}")
                _writestr644(archive, f"{module.ASSET_PREFIX}nested/app.js")
                # The directory entry, spelled with its trailing slash: its
                # asset suffix is empty, so counting it as a carried file
                # fails a wheel that ships every declared asset.
                archive.writestr(f"{module.ASSET_PREFIX}", b"")
                _writestr644(archive, "recoverage/other/stray.js")
                _writestr644(archive, "recoverage/py.typed")
                _writestr644(archive, "recoverage-0.0.0.data/data/share/man/man1/recoverage.1")
                _writestr644(archive, "recoverage-0.0.0.dist-info/licenses/LICENSE")
                _writestr644(archive, "recoverage-0.0.0.dist-info/licenses/NOTICE")
            assert module.check(wheel, declared) == [], (
                "a nested member or one outside the asset prefix was read as a "
                "top-level bundle asset"
            )

    def test_a_declared_asset_the_wheel_does_not_carry_is_named(self) -> None:
        """The failure this check exists for: the server reads the bundle by
        name, so an asset MANIFEST.in stopped carrying is a dashboard that
        serves nothing, and the source tree still looks complete."""
        module = _wheel_assets_checker()
        declared = _declared_assets()
        with _scratch_dir() as td:
            wheel = Path(td) / "recoverage-0.0.0-py3-none-any.whl"
            _build_wheel(wheel, sorted(declared - {"app.js"}))
            reasons = module.check(wheel, declared)
            assert len(reasons) == 1
            assert "app.js" in reasons[0]

    def test_an_undeclared_asset_in_the_wheel_is_named(self) -> None:
        """`emptyOutDir` is off, so a scratch file dropped in the asset
        directory rides into the wheel; the recipe refuses it in the tree, and
        this is the read of the same rule off the artifact."""
        module = _wheel_assets_checker()
        declared = _declared_assets()
        with _scratch_dir() as td:
            wheel = Path(td) / "recoverage-0.0.0-py3-none-any.whl"
            _build_wheel(wheel, sorted(declared | {"app.js.orig"}))
            reasons = module.check(wheel, declared)
            assert len(reasons) == 1
            assert "app.js.orig" in reasons[0]

    def test_a_duplicated_asset_member_is_named(self) -> None:
        """A wheel carrying one asset twice has no declared answer to why:
        the set the checker reads would collapse the duplicate and pass a
        corrupt archive, so the repetition itself is the refusal."""
        module = _wheel_assets_checker()
        declared = _declared_assets()
        with _scratch_dir() as td:
            wheel = Path(td) / "recoverage-0.0.0-py3-none-any.whl"
            with zipfile.ZipFile(wheel, "w") as archive, warnings.catch_warnings():
                # The duplicate is the fixture: zipfile warns on the second
                # write, and the checker, not the writer, is under test.
                warnings.simplefilter("ignore", UserWarning)
                for name in sorted(declared):
                    _writestr644(archive, f"{module.ASSET_PREFIX}{name}")
                _writestr644(archive, f"{module.ASSET_PREFIX}app.js")
                _writestr644(archive, "recoverage/py.typed")
                _writestr644(archive, "recoverage-0.0.0.data/data/share/man/man1/recoverage.1")
                _writestr644(archive, "recoverage-0.0.0.dist-info/licenses/LICENSE")
                _writestr644(archive, "recoverage-0.0.0.dist-info/licenses/NOTICE")
            reasons = module.check(wheel, declared)
            assert len(reasons) == 1
            assert "app.js" in reasons[0]
            assert "more than once" in reasons[0]

    def test_an_unreadable_wheel_is_a_reason_not_an_exception(self) -> None:
        """``check`` answers in reasons; a corrupt or vanished wheel is one
        of them.  Letting ``BadZipFile`` escape turned a verdict about the
        artifact into a traceback about the checker, and a caller reading
        the reason list got neither."""
        module = _wheel_assets_checker()
        declared = _declared_assets()
        with _scratch_dir() as td:
            wheel = Path(td) / "recoverage-0.0.0-py3-none-any.whl"
            wheel.write_bytes(b"not a zip")
            reasons = module.check(wheel, declared)
            assert len(reasons) == 1
            assert "cannot be read as a wheel" in reasons[0]
            missing = module.check(Path(td) / "gone.whl", declared)
            assert len(missing) == 1
            assert "cannot be read as a wheel" in missing[0]

    def test_a_wheel_missing_a_required_member_is_named(self) -> None:
        """The man page, the license files and the PEP 561 marker ship
        outside the bundle directory, each under its own pyproject table,
        so a wheel holding every asset but none of them passed the asset
        check while a system install landed with no man page and no
        license a packager could name. The required suffixes are the
        checker's copy of those tables; this pins them to pyproject so the
        two cannot drift apart silently."""
        module = _wheel_assets_checker()
        declared = _declared_assets()
        manifest = _pyproject()
        data_files = manifest["tool"]["setuptools"]["data-files"]
        assert data_files.get("share/man/man1") == ["man/recoverage.1"], (
            f"the man page installs nowhere: {data_files}"
        )
        assert set(manifest["project"]["license-files"]) == {"LICENSE", "NOTICE"}, (
            "license-files changed, so the checker's required members must follow it"
        )
        with _scratch_dir() as td:
            wheel = Path(td) / "recoverage-0.0.0-py3-none-any.whl"
            _build_wheel(wheel, sorted(declared))
            with zipfile.ZipFile(wheel) as archive:
                names = set(archive.namelist())
            for suffix in module.REQUIRED_SUFFIXES:
                present = suffix in names or any(name.endswith(suffix) for name in names)
                assert present, f"fixture wheel omits required member {suffix!r}"
            bare = Path(td) / "bare.whl"
            with zipfile.ZipFile(bare, "w") as archive:
                for name in sorted(declared):
                    _writestr644(archive, f"recoverage/assets/{name}")
                _writestr644(archive, "recoverage-0.0.0.data/data/share/man/man1/recoverage.1")
            reasons = module.check(bare, declared)
            assert len(reasons) == 3, reasons
            joined = " ".join(reasons)
            assert "py.typed" in joined and "LICENSE" in joined and "NOTICE" in joined

    def test_the_build_recipe_checks_the_wheel_it_just_built(self) -> None:
        """The check is a package directory listing until the recipe runs it
        against `dist/`, after `uv build` and before the sdist is normalized:
        nothing else in the pipeline reads the artifact's member list."""
        recipe = _MAKEFILE.split("\nbuild:", 1)[1].split("\n\n", 1)[0]
        assert "check_wheel_assets.py" in recipe, "the build recipe does not check the wheel"
        assert recipe.index("uv build") < recipe.index("check_wheel_assets.py")
        # The check asks for the declared assets by name, so the flags have to
        # be assembled from BUNDLE_ASSETS before the checker runs.  Comparing
        # each declared name against the BUNDLE_ASSETS line it was parsed out
        # of would be true by construction.
        assert recipe.index('assets=""') < recipe.index("check_wheel_assets.py"), (
            "the check runs before the --asset flags are built, so it asks for nothing"
        )
        assert "for f in $(BUNDLE_ASSETS); do assets=" in recipe, (
            "the --asset flags are not built from BUNDLE_ASSETS, so a new asset is never asked for"
        )
        assert (
            recipe.index("uv build")
            < recipe.index("normalize_wheel.py")
            < recipe.index("check_wheel_assets.py")
        ), "the wheel is checked before its modes are pinned, so drift ships"

    def test_a_wheel_with_loose_member_modes_is_named(self) -> None:
        """`bdist_wheel` records on-disk modes: under umask 002 the RECORD
        lands 0o664, under 077 every member lands 0o600 -- readable by
        nobody but the builder. The recipe's umask pin covers `make build`
        only; this gate is what a direct `uv build` answers to."""
        module = _wheel_assets_checker()
        declared = _declared_assets()
        with _scratch_dir() as td:
            wheel = Path(td) / "recoverage-0.0.0-py3-none-any.whl"
            _build_wheel(wheel, sorted(declared), mode=0o100664)
            reasons = module.check(wheel, declared)
            assert len(reasons) == 1, reasons
            assert "modes outside 0o644" in reasons[0]

    def test_normalize_wheel_pins_modes_and_timestamps(self) -> None:
        """The wheel twin of the sdist normalizer: modes from any umask
        land at 0o644, and RECORD hashes still verify after the rewrite."""
        wheel_normalizer = _wheel_normalizer()
        declared = _declared_assets()
        with _scratch_dir() as td:
            digests = []
            for mode, name in ((0o100664, "a.whl"), (0o100600, "b.whl")):
                path = Path(td) / name
                _build_wheel(path, sorted(declared), mode=mode)
                wheel_normalizer.normalize_wheel(path, EPOCH)
                digests.append(path.read_bytes())
            assert digests[0] == digests[1], "normalized wheels differ by build umask"
            with zipfile.ZipFile(Path(td) / "a.whl") as archive:
                modes = {(i.external_attr >> 16) & 0o7777 for i in archive.infolist()}
                assert archive.testzip() is None
            assert modes == {0o644}, modes

    def test_normalize_wheel_pins_order_origin_and_deflate_level(self) -> None:
        """Two wheels differing only in member order and the ``create_system``
        the writing host stamped normalize to the same bytes: ``bdist_wheel``
        walks the tree (filesystem order) and ``zipfile`` defaults the origin
        to the host's OS, so both varied under one ``SOURCE_DATE_EPOCH`` while
        the mode/timestamp test above, which built both fixtures in one order
        on one host, could not see it."""
        wheel_normalizer = _wheel_normalizer()
        declared = sorted(_declared_assets())

        def build(path: Path, members: list[str], create_system: int) -> None:
            with zipfile.ZipFile(path, "w") as archive:
                for member in members:
                    info = zipfile.ZipInfo(f"recoverage/assets/{member}")
                    info.create_system = create_system
                    info.external_attr = 0o100644 << 16
                    archive.writestr(info, b"payload")
                info = zipfile.ZipInfo("recoverage-0.0.0.dist-info/RECORD")
                info.create_system = create_system
                info.external_attr = 0o100644 << 16
                rows = "".join(f"recoverage/assets/{m},sha256=placeholder,7\n" for m in members)
                archive.writestr(info, rows.encode("utf-8"))

        with _scratch_dir() as td:
            forward, backward = Path(td) / "fwd.whl", Path(td) / "bwd.whl"
            build(forward, declared, 3)
            build(backward, list(reversed(declared)), 0)
            wheel_normalizer.normalize_wheel(forward, EPOCH)
            wheel_normalizer.normalize_wheel(backward, EPOCH)
            # Whole wheels byte-identical: RECORD rows sort with the members
            # they hash, so no enumeration order survives into the bytes.
            with (
                zipfile.ZipFile(forward) as a,
                zipfile.ZipFile(backward) as b,
            ):
                a_names, b_names = a.namelist(), b.namelist()
                assert a_names == sorted(a_names), a_names
                assert a_names == b_names, (a_names, b_names)
                a_rest = {
                    i.filename: a.read(i.filename)
                    for i in a.infolist()
                    if not i.filename.endswith(".dist-info/RECORD")
                }
                b_rest = {
                    i.filename: b.read(i.filename)
                    for i in b.infolist()
                    if not i.filename.endswith(".dist-info/RECORD")
                }
                assert a_rest == b_rest
                a_record = next(n for n in a.namelist() if n.endswith(".dist-info/RECORD"))
                b_record = next(n for n in b.namelist() if n.endswith(".dist-info/RECORD"))
                a_rows = set(a.read(a_record).decode("utf-8").splitlines())
                b_rows = set(b.read(b_record).decode("utf-8").splitlines())
                assert a_rows == b_rows, (a_rows, b_rows)
                assert forward.read_bytes() == backward.read_bytes(), (
                    "normalized wheels differ by incoming RECORD row order"
                )
                assert {i.create_system for i in a.infolist()} == {3}
                for info in a.infolist():
                    assert info.compress_type in (
                        zipfile.ZIP_DEFLATED,
                        zipfile.ZIP_STORED,
                    )

    def test_normalize_wheel_refuses_a_duplicated_member(self) -> None:
        """A name written twice normalized to its last copy under the payload
        dict, so the duplicate the wheel checker refuses shipped silently
        wherever the normalizer ran first (the recipe's order)."""
        wheel_normalizer = _wheel_normalizer()
        with _scratch_dir() as td:
            path = Path(td) / "dup.whl"
            with zipfile.ZipFile(path, "w") as archive, warnings.catch_warnings():
                warnings.simplefilter("ignore", UserWarning)
                _writestr644(archive, "recoverage/assets/app.js", b"a")
                _writestr644(archive, "recoverage/assets/app.js", b"b")
            with pytest.raises(zipfile.BadZipFile, match="more than once"):
                wheel_normalizer.normalize_wheel(path, EPOCH)


class TestTypingMarker:
    """The wheel ships a fully annotated package, so it ships the PEP 561
    marker that says so.

    The marker is invisible from the source tree once it is there and easy to
    drop: nothing at runtime reads it, and the module passes either way, so the
    only thing that notices is a consumer's type checker, which then treats
    every import from `recoverage` as unannotated and stops checking the
    signatures this tree gates under mypy --strict.
    """

    @staticmethod
    def _patterns() -> list[str]:
        manifest = _pyproject()
        return manifest["tool"]["setuptools"]["package-data"]["recoverage"]

    def test_the_marker_is_in_the_tree(self) -> None:
        assert (_ROOT / "src" / "recoverage" / "py.typed").is_file(), (
            "src/recoverage/py.typed is gone, so the installed package reads as untyped"
        )

    def test_a_package_data_pattern_ships_it(self) -> None:
        patterns = self._patterns()
        assert any(
            fnmatch.fnmatchcase("py.typed", pattern)
            or fnmatch.fnmatchcase("recoverage/py.typed", pattern)
            for pattern in patterns
        ), f"no package-data pattern picks up py.typed: {patterns}"


class TestSdistContents:
    """The sdist is what a rebuild machine unpacks, so it has to carry the
    inputs the build reads and nothing it cannot run.

    Both directions were wrong and neither is visible from the git checkout:
    distutils' default sdist picks up `tests/test_*.py` and nothing else from
    `tests/`, so the archive carried sixteen modules whose `conftest.py` and
    `coverage_fixture.py` were absent, and it did not carry
    `build-constraints.txt`, so a wheel rebuilt from the published archive
    resolved setuptools against the index instead of the pin the bytes were
    verified under. Read through the file, not by running a build: a test that
    shells out to `uv build` is a test that needs the sibling rebrew checkout
    to have run at all.
    """

    @staticmethod
    @lru_cache(maxsize=1)
    def _rules() -> tuple[str, ...]:
        return tuple((_ROOT / "MANIFEST.in").read_text(encoding="utf-8").splitlines())

    def test_the_backend_pin_ships_in_the_sdist(self) -> None:
        assert "include build-constraints.txt" in self._rules(), (
            "build-constraints.txt pins setuptools, which uv resolves outside uv.lock; "
            "an sdist without it cannot be rebuilt under the pin"
        )

    def test_the_unrunnable_test_suite_is_pruned(self) -> None:
        assert "prune tests" in self._rules(), (
            "distutils ships tests/test_*.py without their conftest.py and "
            "coverage_fixture.py, so the sdist carries a suite that cannot collect"
        )

    def test_the_changelog_ships_in_the_sdist(self) -> None:
        """A downstream packager takes the release notes from the archive it
        unpacks, and the wheel metadata already points a reader at one."""
        assert "include CHANGELOG.md" in self._rules(), (
            "the sdist carries the code and no changelog, so a packager writing "
            "an upstream changelog has nothing to summarize"
        )

    def test_the_security_policy_ships_in_the_sdist(self) -> None:
        """A downstream packager takes the supported-versions / reporting
        policy from the archive it unpacks; without it the sdist carries
        code with no statement of which release line gets fixes."""
        assert "include SECURITY.md" in self._rules(), (
            "the sdist carries the code and no security policy, so a packager "
            "has nothing to name for vulnerability reporting"
        )

    def test_the_generated_egg_info_is_pruned(self) -> None:
        """setuptools writes it into the tree it builds from and the default
        sdist ships it: a second PKG-INFO, the unpacked requirements, build
        metadata, all gitignored here. A rebuild regenerates it, so keeping it
        in the archive buys nothing."""
        assert "prune src/recoverage.egg-info" in self._rules(), (
            "the sdist ships a leftover src/recovery.egg-info/ from whichever "
            "build ran last, not what this commit contains"
        )

    def test_the_make_build_inputs_ship_in_the_sdist(self) -> None:
        """`make build` is the documented reproducible build, and it reads
        Makefile, the version pins, package.json/bun.lock, web/ and its two
        tools before it ever reaches `uv build`. An sdist without them
        unpacks to a tree with no Makefile: only a bare `uv build` remains,
        which skips the bundle regeneration and the wheel/sdist gates the
        recipe exists to run, so the published archive cannot reproduce
        its own bytes through the recipe that produced them."""
        rules = self._rules()
        for required in (
            "include Makefile",
            "include .python-version",
            "include .node-version",
            "include package.json",
            "include bun.lock",
            "include uv.lock",
            "include .github/actions/uv-sync/uv_sync.sh",
            "include tools/_publish_lock.py",
            "include tools/check_wheel_assets.py",
            "include tools/gen_full_fold.py",
            "include tools/normalize_sdist.py",
            "include tools/normalize_wheel.py",
            "recursive-include web *",
        ):
            assert required in rules, (
                f"MANIFEST.in drops {required!r}: an sdist unpack cannot run "
                "`make build`, the documented reproducible build"
            )

    def test_local_env_files_are_excluded_from_the_sdist(self) -> None:
        """A checkout carrying a local env file would publish builder-local
        values: uv, Bun and Vite load them by discovery, and
        `recursive-include web *` sweeps `web/.env*` in with the sources.
        The tracked `.env.example` is the template, not a secret, and the
        global exclude would take it too, so it is re-included explicitly."""
        rules = self._rules()
        assert "global-exclude .env" in rules, (
            "MANIFEST.in does not exclude a root .env from the sdist"
        )
        assert "global-exclude .env.*" in rules, (
            "MANIFEST.in does not exclude .env.* files (e.g. web/.env.local) from the sdist"
        )
        assert "include .env.example" in rules, (
            "the global env excludes dropped the tracked .env.example template"
        )

    def test_the_suite_is_more_than_its_own_fixtures(self) -> None:
        """`prune tests` is only worth having while the default sdist would
        pick up test modules the archive cannot run. A suite reduced to a
        single file is a signal to drop the rule rather than keep it on faith.
        """
        modules = sorted(p.name for p in (_ROOT / "tests").glob("test_*.py"))
        assert len(modules) > 1, (
            f"tests/ holds {modules} and nothing else; `prune tests` in MANIFEST.in "
            "has no reason to exist and neither does the test asserting it"
        )


class TestManPage:
    """The console script is the only thing a package index hands a user, so
    the man page ships with the wheel and names what `--help` names.

    Read through the file and the CLI's own registration rather than by
    rendering one: a man page is the only documentation an installed copy
    has, and it drifts from the flags the moment a flag is added.
    """

    #: The names in `config.KNOWN_VARS` this page does NOT document: the test
    #: suite's fuzz knobs, its seven ``RECOVERAGE_REQUIRE_*`` gate switches,
    #: and the frontend dev server's proxy target. They are
    #: in the set so a developer who exported one can still run a command, but
    #: none of them is a setting, and a man page is read by whoever installed
    #: the tool rather than by whoever runs the dev loop. They are named in
    #: README.md's environment table instead.
    #: `tests/test_config.py::TestEnvExample` omits `RECOVERAGE_DEV_API` for
    #: the same reason and carries the same name, so the two artifacts cannot
    #: drift apart. (`RECOVERAGE_BACKUP_DIR` is absent from NEITHER: it is a
    #: real deployment setting, read by `recoverage backup`, and this page
    #: documents it. That test class lists it as a temporary exception only
    #: until `.env.example` carries the line.)
    _NOT_A_SETTING = frozenset(
        {
            "RECOVERAGE_DEV_API",
            "RECOVERAGE_FUZZ_ITERATIONS",
            "RECOVERAGE_FUZZ_SEED",
            "RECOVERAGE_REQUIRE_BUN",
            "RECOVERAGE_REQUIRE_CAPSTONE",
            "RECOVERAGE_REQUIRE_CASE_SENSITIVE_FS",
            "RECOVERAGE_REQUIRE_CONTRACT",
            "RECOVERAGE_REQUIRE_DB",
            "RECOVERAGE_REQUIRE_NODE",
            "RECOVERAGE_REQUIRE_PLAYWRIGHT",
            "RECOVERAGE_REQUIRE_TIDY",
        }
    )

    @staticmethod
    @lru_cache(maxsize=1)
    def _page() -> str:
        """The page as its reader sees it: roff spells a literal hyphen
        `\\-`, so a flag is matched against the unescaped text."""
        return (_ROOT / "man" / "recoverage.1").read_text(encoding="utf-8").replace("\\-", "-")

    @staticmethod
    @lru_cache(maxsize=1)
    def _cli_cached() -> tuple[frozenset[str], frozenset[str]]:
        """The subcommand names and the long flags `recoverage --help`
        renders, read off the click command typer builds from the app.

        Frozen: the memo hands this pair to every caller, and a mutable
        ``set`` in it is shared state -- one mutating reader poisons
        every later one (see ``_pyproject``)."""
        from typer.main import get_command

        from recoverage.cli import app

        group = get_command(app)
        # typer's get_command returns a click Command; the app's root is a
        # Group, whose `commands` click's stubs do not declare on Command.
        commands = cast("Mapping[str, object]", getattr(group, "commands", {}))
        names = set(commands)
        flags = {opt for param in group.params for opt in param.opts if opt.startswith("--")}
        for command in commands.values():
            flags |= {
                opt
                for param in getattr(command, "params", [])
                for opt in param.opts
                if opt.startswith("--")
            }
        return frozenset(names), frozenset(flags)

    @staticmethod
    def _cli() -> tuple[frozenset[str], frozenset[str]]:
        return TestManPage._cli_cached()

    def test_the_man_page_is_a_man_page(self) -> None:
        raw = (_ROOT / "man" / "recoverage.1").read_text(encoding="utf-8")
        assert raw.startswith(".TH RECOVERAGE 1"), "no man header, so man(1) cannot render it"
        assert ".SH NAME" in raw and ".SH SYNOPSIS" in raw and ".SH DESCRIPTION" in raw

    def test_it_ships_in_the_wheel_and_the_sdist(self) -> None:
        manifest = _pyproject()
        installed = manifest["tool"]["setuptools"]["data-files"]
        assert installed.get("share/man/man1") == ["man/recoverage.1"], (
            f"the man page installs nowhere: {installed}"
        )
        assert "include man/recoverage.1" in TestSdistContents._rules(), (
            "a wheel rebuilt from the sdist ships the entry point and no man page"
        )

    def test_every_subcommand_and_flag_is_documented(self) -> None:
        names, flags = self._cli()
        assert names and flags, "no CLI read from typer; the checks below would pass vacuously"
        page = self._page()
        assert not sorted(name for name in names if f"\n.B {name}\n" not in page), (
            "a subcommand the CLI registers is missing from the man page"
        )
        missing = sorted(flag for flag in flags if flag not in page)
        assert not missing, f"flags the CLI registers that the man page omits: {missing}"

    def test_every_setting_the_server_reads_is_documented(self) -> None:
        from recoverage.config import KNOWN_VARS

        page = self._page()
        missing = sorted(name for name in KNOWN_VARS - self._NOT_A_SETTING if name not in page)
        assert not missing, f"settings the man page does not document: {missing}"


class TestLongDescriptionLinksResolveWhereItIsRendered:
    """README.md is the wheel's long description, and the wheel's long
    description is the index page.

    A relative target (`docs/mascot.png`, `NOTICE`, `../rebrew`) resolves
    against the repository when the README is read on GitHub and against
    `pypi.org/project/<name>/` when the same text is rendered as the project
    page, where every one of them is a 404. The screenshots are the whole
    point of the page, so a link that only works in one of its two homes is a
    broken artifact rather than a style question.
    """

    #: A target the index page can fetch. The blob host serves the file as
    #: stored; the raw host serves its bytes, which is what an image needs.
    _REPO_BLOB = "https://github.com/maci0/recoverage/blob/main/"
    _REPO_RAW = "https://raw.githubusercontent.com/maci0/recoverage/main/"
    _TARGET_RE = re.compile(r"\]\((?P<target>[^)\s]+)\)")

    @staticmethod
    def _relative_targets() -> list[str]:
        """Every link and image target that is not absolute and not an
        in-page anchor."""
        text = _README_TEXT
        return sorted(
            {
                match["target"]
                for match in TestLongDescriptionLinksResolveWhereItIsRendered._TARGET_RE.finditer(
                    text
                )
                if not match["target"].startswith(("#", "http://", "https://", "mailto:"))
            }
        )

    def test_no_target_is_relative(self) -> None:
        """The whole point: a target the index page cannot fetch is a link
        that works on GitHub and 404s on the page the README ships as.
        """
        assert not self._relative_targets(), (
            "README.md is the wheel's long description, so a relative target "
            f"resolves against the index page and 404s there: {self._relative_targets()}"
        )

    def test_every_repository_target_is_a_file_in_the_tree(self) -> None:
        """An absolute URL is only better than a relative one if the file is
        there: the page renders a broken image either way once the file moves
        and the URL does not.
        """
        text = _README_TEXT
        matched = 0
        for match in self._TARGET_RE.finditer(text):
            target = match["target"]
            for prefix in (self._REPO_BLOB, self._REPO_RAW):
                if target.startswith(prefix):
                    path = target.removeprefix(prefix).split("#", 1)[0]
                    matched += 1
                    assert (_ROOT / path).is_file(), (
                        f"{target} names a file this commit does not have"
                    )
        # A target spelling `_TARGET_RE` stops matching would pass the loop
        # above without checking anything: pin that the README still links
        # repository files, so the check cannot go vacuous silently.
        assert matched >= 1, "README.md links no repository file; this check is vacuous"


class TestShippedScreenshotsAreWhatTheyAreNamed:
    """A screenshot the README shows is part of the product.

    Three properties, each of which failed and each of which is invisible in
    review because the asset is a blob: a JPEG served under a `.png` name
    (`mascot.png` was one, and the raw host answers with the extension as the
    content type, so GitHub rendered the image above the fold broken); a
    heading naming a theme the shot is not in (`recoverage_main.png` is a
    light capture sitting under "Dark Mode (the default)", and the default
    follows the OS rather than the file); and two headings that both claimed
    to be the dark view of the same panel, one of which was not.

    Every verdict is read off the file itself, so a re-shoot updates the
    gate rather than a hand-maintained list that drifts from the bytes.
    """

    #: The channel a ground has to be under to count as dark. The brand's
    #: own two are `#10201a` (16) and `#f6f7f3` (246), so the
    #: midpoint is nowhere near either and the gate does not depend on where
    #: between them a re-shoot lands.
    _LIGHT_GROUND = 128

    #: The magic bytes each container starts with, and the extension that
    #: matches it. A `.png` holding a JPEG is served as `image/png` and does
    #: not decode in a browser.
    _SIGNATURES: tuple[tuple[bytes, str], ...] = (
        (b"\x89PNG\r\n\x1a\n", ".png"),
        (b"\xff\xd8\xff", ".jpg"),
        (b"GIF87a", ".gif"),
        (b"GIF89a", ".gif"),
    )

    #: `### heading` followed by the image it captions, in the README's own
    #: image syntax, on the raw host the long description is rendered from.
    _CAPTION_RE = re.compile(
        r"^### (?P<heading>[^\n]+)\n\n!\[(?P<alt>[^\]]*)\]"
        r"\(https://raw\.githubusercontent\.com/[^/]+/[^/]+/main/(?P<path>docs/[^)\s]+)\)",
        re.MULTILINE,
    )

    def test_every_image_file_matches_its_extension(self) -> None:
        """The container is what the name says, or the host serves it wrong."""
        wrong: list[str] = []
        images = [
            p for p in sorted((_ROOT / "docs").iterdir()) if p.is_file() and p.suffix != ".md"
        ]
        assert images, "docs/ holds no image files, so the extension check checked nothing"
        for image in images:
            with image.open("rb") as fh:
                head = fh.read(8)
            for magic, suffix in self._SIGNATURES:
                if head.startswith(magic):
                    if image.suffix != suffix:
                        wrong.append(f"{image.name} holds a {suffix} file")
                    break
            else:
                wrong.append(f"{image.name} is not an image this table knows")
        assert not wrong, wrong

    def test_no_two_screenshot_headings_say_the_same_thing(self) -> None:
        """Two headings with one name read as a copy-paste, not as two views."""
        headings = re.findall(r"^### (.+)$", _README_TEXT, re.MULTILINE)
        # Counter, not `headings.count(h)` per heading: that was O(n^2) in
        # the heading count and re-scanned the list for every distinct name.
        counts: dict[str, int] = {}
        for heading in headings:
            counts[heading] = counts.get(heading, 0) + 1
        duplicates = sorted(h for h, count in counts.items() if count > 1)
        assert not duplicates, f"README headings repeated: {duplicates}"

    def test_a_heading_calling_a_shot_dark_ships_a_dark_shot(self) -> None:
        """A caption claiming "Dark Mode" over a light capture is a claim
        about the product a reader cannot check from the file name, and the
        default follows the OS rather than the file.
        """
        dark_shots = [
            match["path"]
            for match in self._CAPTION_RE.finditer(_README_TEXT)
            if "dark" in match["heading"].lower() and match["path"].lower().endswith(".png")
        ]
        assert dark_shots, "no dark-captioned PNG shot was checked; the verdict would be vacuous"
        mislabelled = [
            f"{path} is captioned dark but its ground is {_png_ground(_ROOT / path)}/255"
            for path in dark_shots
            if _png_ground(_ROOT / path) > self._LIGHT_GROUND
        ]
        assert not mislabelled, mislabelled

    def test_the_ground_reader_decodes_the_encodings_a_capture_can_arrive_in(self) -> None:
        """Palette indices, packed samples and Adam7 passes are not colours.

        Every shot this gate judges is re-encoded by whatever tool took it,
        and three of those encodings made ``_png_ground`` read a light
        ground as 0 -- within tolerance of the dark ground, so a white
        palette shot captioned as dark passed both gates above. A palette
        index 0 is white when PLTE says so (and index 255 black), a 4-bit
        grey sample of 15 is 255 once scaled, and an interlaced stream is
        seven sub-images, not full rows. Each fixture here is built by hand
        so the encoding under test is the one named, not whatever the
        current shots happen to use.
        """
        import struct
        import zlib

        def chunk(kind: bytes, body: bytes) -> bytes:
            return (
                struct.pack(">I", len(body))
                + kind
                + body
                + struct.pack(">I", zlib.crc32(kind + body) & 0xFFFFFFFF)
            )

        def png(
            width: int,
            height: int,
            bit_depth: int,
            colour_type: int,
            raw: bytes,
            *,
            interlace: int = 0,
            extra: bytes = b"",
        ) -> Path:
            ihdr = struct.pack(">IIBBBBB", width, height, bit_depth, colour_type, 0, 0, interlace)
            blob = (
                b"\x89PNG\r\n\x1a\n"
                + chunk(b"IHDR", ihdr)
                + extra
                + chunk(b"IDAT", zlib.compress(raw))
                + chunk(b"IEND", b"")
            )
            with tempfile.NamedTemporaryFile(suffix=".png", delete=False) as fh:
                fh.write(blob)
                return Path(fh.name)

        cases: list[tuple[str, Path, int]] = []
        # 8-bit palette: index 0 spelled white, index 255 spelled black.
        cases.append(
            (
                "palette index 0 is white",
                png(
                    8,
                    8,
                    8,
                    3,
                    b"\x00" * 8 + bytes(8) * 8,
                    extra=chunk(b"PLTE", bytes([255, 255, 255])),
                ),
                255,
            )
        )
        cases.append(
            (
                "palette index 255 is black",
                png(
                    8,
                    8,
                    8,
                    3,
                    (b"\x00" + b"\xff" * 8) * 8,
                    extra=chunk(b"PLTE", bytes([0, 0, 0] * 256)),
                ),
                0,
            )
        )
        # 4-bit greyscale: 15 is white once the packed sample is scaled.
        cases.append(
            (
                "4-bit grey 15 is white",
                png(8, 8, 4, 0, (b"\x00\xff\xff\xff\xff") * 8),
                255,
            )
        )
        # A dark mark over a third of a light ground leaves the ground light.
        cases.append(
            (
                "a mark is not the ground",
                png(9, 9, 8, 0, (b"\x00" + b"\x07" * 3 + b"\xfa" * 6) * 9),
                0xFA,
            )
        )
        # Interlaced RGB, all white: seven passes of partial rows.
        raw = b""
        for x0, y0, xs, ys in (
            (0, 0, 8, 8),
            (4, 0, 8, 8),
            (0, 4, 4, 8),
            (2, 0, 4, 4),
            (0, 2, 2, 4),
            (1, 0, 2, 2),
            (0, 1, 1, 2),
        ):
            for _ in range(y0, 8, ys):
                raw += b"\x00" + bytes([255] * (len(range(x0, 8, xs)) * 3))
        cases.append(("interlaced white", png(8, 8, 8, 2, raw, interlace=1), 255))

        wrong = [
            f"{name}: ground {got}, expected {expected}"
            for name, path, expected in cases
            if (got := _png_ground(path)) != expected
        ]
        assert not wrong, wrong

    def test_an_invalid_depth_for_its_colour_type_refuses_the_verdict(self) -> None:
        """RGB at 1 bit is not a PNG: only greyscale and palette pack samples.

        The gate used to admit every depth for every colour type, so an
        RGB header at bit depth 1 decoded through the packed-grey stride
        and read a white verdict off bytes a real decoder refuses the file
        for. The pairing, not the depth alone, is what IHDR fixes.
        """
        import struct
        import zlib

        def chunk(kind: bytes, body: bytes) -> bytes:
            return (
                struct.pack(">I", len(body))
                + kind
                + body
                + struct.pack(">I", zlib.crc32(kind + body) & 0xFFFFFFFF)
            )

        ihdr = struct.pack(">IIBBBBB", 8, 8, 1, 2, 0, 0, 0)
        blob = (
            b"\x89PNG\r\n\x1a\n"
            + chunk(b"IHDR", ihdr)
            + chunk(b"IDAT", zlib.compress(b"\x00\xff\xff\xff" * 8))
            + chunk(b"IEND", b"")
        )
        with tempfile.NamedTemporaryFile(suffix=".png", delete=False) as fh:
            fh.write(blob)
            path = Path(fh.name)
        with pytest.raises(UnreadablePngError):
            _png_ground_uncached(path)

    def test_an_unreadable_capture_refuses_the_verdict(self) -> None:
        """Ground 0 is a dark ground, so an undecodable shot must not read
        as one: a truncated or non-PNG capture passed the dark caption and
        the palette nearest-ground gates alike, deciding a light shot was
        dark without measuring anything.
        """
        for blob in (b"", b"not a png", b"\x89PNG\r\n\x1a\n" + b"\x00" * 30):
            with tempfile.NamedTemporaryFile(suffix=".png", delete=False) as fh:
                fh.write(blob)
                path = Path(fh.name)
            with pytest.raises(UnreadablePngError):
                _png_ground(path)

    def test_a_corner_no_value_covers_half_of_has_no_ground(self) -> None:
        """The commonest value of a gradient is an accident, not a ground."""
        import struct
        import zlib

        def chunk(kind: bytes, body: bytes) -> bytes:
            return (
                struct.pack(">I", len(body))
                + kind
                + body
                + struct.pack(">I", zlib.crc32(kind + body) & 0xFFFFFFFF)
            )

        blob = (
            b"\x89PNG\r\n\x1a\n"
            + chunk(b"IHDR", struct.pack(">IIBBBBB", 8, 8, 8, 0, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress((b"\x00" + bytes(range(8))) * 8))
            + chunk(b"IEND", b"")
        )
        with tempfile.NamedTemporaryFile(suffix=".png", delete=False) as fh:
            fh.write(blob)
            path = Path(fh.name)
        with pytest.raises(UnreadablePngError, match="no ground"):
            _png_ground_uncached(path)

    def test_a_huge_width_header_refuses_before_allocating_its_stride(self) -> None:
        """Width 0xFFFFFFFF RGB8 spells a ~12 GB stride a one-row stream
        cannot fill: allocating the filter row before the bounds check
        spends gigabytes (11 GB RSS measured) to refuse a verdict the
        row count alone already decides, and can OOM-kill the runner
        instead of failing this gate.
        """
        import struct
        import zlib

        def chunk(kind: bytes, body: bytes) -> bytes:
            return (
                struct.pack(">I", len(body))
                + kind
                + body
                + struct.pack(">I", zlib.crc32(kind + body) & 0xFFFFFFFF)
            )

        ihdr = struct.pack(">IIBBBBB", 0xFFFFFFFF, 1, 8, 2, 0, 0, 0)
        blob = (
            b"\x89PNG\r\n\x1a\n"
            + chunk(b"IHDR", ihdr)
            + chunk(b"IDAT", zlib.compress(b"\x00" + b"\x80" * 12))
            + chunk(b"IEND", b"")
        )
        with tempfile.NamedTemporaryFile(suffix=".png", delete=False) as fh:
            fh.write(blob)
            path = Path(fh.name)
        with pytest.raises(UnreadablePngError):
            _png_ground_uncached(path)

    def test_a_light_shot_is_not_captioned_as_the_default(self) -> None:
        """The theme default is the OS preference, not whichever file is
        first, so a heading that calls a capture the default is asserting
        something about behaviour the dashboard does not have.
        """
        claimed = [
            f"{match['path']} is captioned {match['heading']!r}"
            for match in self._CAPTION_RE.finditer(_README_TEXT)
            if "default" in match["heading"].lower()
        ]
        assert not claimed, (
            "the dashboard follows the OS theme by default (`tokens.css`), so a screenshot "
            f"section cannot call any one of its shots the default: {claimed}"
        )

    def test_the_shots_are_the_palette_the_product_ships(self) -> None:
        """Every screenshot wears the brand's own grounds.

        The README's own note says the four shots "predate the move onto the
        relumea brand tokens and still carry the older palette" — a sentence
        asking the reader to discount the product's first impression, written
        because nobody re-shot them. A disclosure does not change what a reader
        sees, and nothing held the note true: re-shooting the files without
        deleting the note left it claiming a mismatch that no longer existed,
        and editing the note away without re-shooting left the README showing
        a slate/sky dashboard this package does not ship. So the gate reads
        the bytes against the token file, and the note it was written for has
        to go in the same change.

        Read off the token file rather than a restated table, for the same
        reason the colour maths elsewhere in this suite is: a re-shoot of the
        brand's next step must not need this test edited first.
        """
        tokens = (_ROOT / "web" / "app" / "system" / "tokens.css").read_text(encoding="utf-8")
        # `--color-<name>: light-dark(<light>, <dark>);` — three groups: the
        # name and the two grounds.
        grounds = {
            name: (light.lower(), dark.lower())
            for name, light, dark in re.findall(
                r"--color-(bg|surface):\s*light-dark\(\s*(#[0-9a-fA-F]{6}),\s*"
                r"(#[0-9a-fA-F]{6})\s*\)",
                tokens,
            )
        }
        assert len(grounds) == 2, "tokens.css no longer spells both grounds for bg/surface"
        # The header is one flat ground around the brand mark, so the value most
        # of the corner wears is a token's own byte and is matched exactly.
        candidates = sorted({value for pair in grounds.values() for value in pair})
        # The red of the pre-token palette's grounds, so a failure says what
        # moved: slate-50 `#f8fafc`, the old dark `#0f1319`, slate-700 `#3f4958`.
        stale = {0xF8, 0x0F, 0x3F}

        shots = [
            _ROOT / match["path"]
            for match in self._CAPTION_RE.finditer(_README_TEXT)
            if match["path"].lower().endswith(".png")
        ]
        assert len(shots) >= 3, "the README no longer shows the dashboard this gate reads"
        offenders = []
        for shot in shots:
            ground = _png_ground(shot)
            if ground not in {int(hex_[1:3], 16) for hex_ in candidates}:
                note = " (a ground from the pre-token palette)" if ground in stale else ""
                offenders.append(
                    f"{shot.name} sits on red {ground:02x}, not one of {candidates}{note}"
                )
        assert not offenders, (
            "a screenshot shows a palette this package does not ship: "
            f"{offenders}. Re-shoot it from a running `recoverage serve` and delete "
            "the README's stale-palette note."
        )


class UnreadablePngError(ValueError):
    """A capture the ground reader cannot decode, so it decides nothing."""


def _png_ground_uncached(path: Path) -> int:
    """The channel value most of a PNG's top-left 64x64 block wears.

    The block is the page chrome with the brand mark on it, so it is the
    commonest value and not the mean: the mark is dark in both themes and
    pulled a light ground of 250 down to 214. A block no value covers half
    of has no ground and raises UnreadablePngError.

    Enough to tell a light ground from a dark one, and stdlib only, so the
    gate needs no image library. The PNG filters are un-applied because a
    filtered row does not hold the pixels it appears to.

    The bytes per pixel (and whether a channel is two bytes) come from the
    IHDR, not from a hard-coded 3: at stride ``width * 3`` a greyscale shot
    read 42 for a ground of 128 and a transparent-white RGBA shot read 170
    for 255, so both verdicts this gate makes (dark-captioned,
    palette-true) were answering off misread pixels for every format but
    8-bit RGB. The filter step is the byte step (``bpp``), for the same
    reason -- a PNG filter predicts from the byte one pixel back, which is
    ``bpp`` bytes for RGBA, not 3. A palette sample is an index, not a
    channel: it is read through the PLTE chunk (white is often index 0 and
    black index 255, so the index itself reads inversely), and a sub-8-bit
    sample is unpacked and scaled to a byte, because every one of those
    encodings read as ground 0, a dark ground, for a light shot. An interlaced
    (Adam7) stream is seven sub-images with their own strides, decoded pass
    by pass; read as full rows it likewise read short and returned 0. A
    header naming no pixels, an unknown colour type or bit depth, a
    palette index with no PLTE entry, an unknown filter, or a stream too
    short for the rows claimed all raise UnreadablePngError, since
    ground 0 would read as a dark shot. Only the first channel is counted:
    for greyscale it is the pixel, for RGB/RGBA the red the palette grounds
    are quoted in.
    """
    import struct
    import zlib

    # Channels per pixel by PNG colour type (0 grey, 2 RGB, 3 palette,
    # 4 grey+alpha, 6 RGBA).
    channels_by_type = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}
    data = path.read_bytes()
    if not data.startswith(b"\x89PNG\r\n\x1a\n") or len(data) < 29:
        raise UnreadablePngError(f"unreadable PNG {path}: verdict refused, not ground 0")
    width, height = struct.unpack(">II", data[16:24])
    bit_depth, colour_type, interlace = data[24], data[25], data[28]
    channels = channels_by_type.get(colour_type, 0)
    # PNG fixes which bit depths each colour type may carry (IHDR): greyscale
    # and palette pack sub-byte samples, but RGB/grey+alpha/RGBA are 8 or 16
    # only. An invalid pairing (RGB at 1 bit reads back as a packed grey
    # stride) spelled a ground of 255 for bytes no decoder accepts the file
    # for, so the verdict was made off a misread rather than refused.
    depths_by_type = {
        0: (1, 2, 4, 8, 16),
        2: (8, 16),
        3: (1, 2, 4, 8),
        4: (8, 16),
        6: (8, 16),
    }
    if (
        width == 0
        or height == 0
        or channels == 0
        or bit_depth not in depths_by_type.get(colour_type, ())
        or interlace not in (0, 1)
    ):
        raise UnreadablePngError(f"unreadable PNG {path}: verdict refused, not ground 0")
    idat = b""
    palette = b""
    offset = 8
    while offset + 12 <= len(data):
        length = struct.unpack(">I", data[offset : offset + 4])[0]
        kind = data[offset + 4 : offset + 8]
        if kind == b"IDAT":
            idat += data[offset + 8 : offset + 8 + length]
        elif kind == b"PLTE":
            palette = data[offset + 8 : offset + 8 + length]
        offset += 12 + length
    try:
        raw = zlib.decompress(idat)
    except zlib.error as exc:
        raise UnreadablePngError(f"unreadable PNG {path}: verdict refused, not ground 0") from exc
    if colour_type == 3 and not palette:
        raise UnreadablePngError(f"unreadable PNG {path}: verdict refused, not ground 0")
    bits_per_pixel = channels * bit_depth
    # The filter byte step is bytes per pixel rounded up: a sub-byte pixel
    # still filters one byte at a time, and a 16-bit channel is two bytes.
    bpp = max(1, (bits_per_pixel + 7) // 8)

    def first_channel(line: bytearray, x: int) -> int | None:
        """First channel at column *x* of a decoded pass row, as a byte."""
        if bit_depth == 16:
            # Big-endian channels; the high byte is the 8-bit reading.
            return line[x * channels * 2]
        if bit_depth == 8:
            value = line[x * channels]
            if colour_type == 3:
                at = value * 3
                return palette[at] if at + 3 <= len(palette) else None
            return value
        # Packed sub-byte samples, most-significant first.
        byte = line[(x * bit_depth) // 8]
        shift = 8 - bit_depth * ((x % (8 // bit_depth)) + 1)
        value = (byte >> shift) & ((1 << bit_depth) - 1)
        if colour_type == 3:
            at = value * 3
            return palette[at] if at + 3 <= len(palette) else None
        return value * 255 // ((1 << bit_depth) - 1)

    passes = (
        [(0, 0, 1, 1)]
        if interlace == 0
        else [
            (0, 0, 8, 8),
            (4, 0, 8, 8),
            (0, 4, 4, 8),
            (2, 0, 4, 4),
            (0, 2, 2, 4),
            (1, 0, 2, 2),
            (0, 1, 1, 2),
        ]
    )
    counts: collections.Counter[int] = collections.Counter()
    pos = 0
    for x_start, y_start, x_step, y_step in passes:
        pass_width = len(range(x_start, width, x_step))
        pass_height = len(range(y_start, height, y_step))
        if pass_width == 0 or pass_height == 0:
            continue
        stride = (pass_width * bits_per_pixel + 7) // 8
        # Refuse before allocating `previous`: a header claiming a huge
        # width spells a stride of gigabytes that a one-row stream
        # cannot fill, and bytearray(stride) would allocate it (11 GB
        # RSS measured for width 0xFFFFFFFF RGB8) before the per-row
        # bounds check below could refuse the verdict. The whole pass
        # needs pass_height rows of stride+1 bytes in `raw` from `pos`;
        # a shorter stream is the unreadable case that check already
        # refuses, one row at a time.
        if stride + 1 > len(raw) - pos:
            raise UnreadablePngError(f"unreadable PNG {path}: verdict refused, not ground 0")
        previous = bytearray(stride)
        # Unfiltering byte x reads only bytes at or before x (left, up,
        # up-left), so only the prefix holding the sampled columns needs
        # the loop: bytes past it never feed a sample, and every row's
        # prefix depends on the previous row's prefix alone. The full
        # stride loop spent the Paeth arithmetic over 22x the bytes read
        # on a 1440px shot sampled at 64px.
        take = min(pass_width, max(0, (64 - x_start + x_step - 1) // x_step))
        prefix = min(stride, (take * bits_per_pixel + 7) // 8)
        for row in range(pass_height):
            # Rows past the 64px block are decoded only to advance `pos`
            # past their filter byte: no sample reads them, and the
            # truncation verdict below needs only that the bytes existed.
            # The block is a prefix of each pass, so once it is done the
            # remaining passes (whose first rows are likewise below y=64
            # only for their own first rows) still enter through this
            # loop; skipping the unfilter arithmetic here is the whole win.
            if not interlace and counts and y_start + row * y_step >= 64:
                # Non-interlaced: every later row is likewise past 64, so
                # the block is complete. Validate only that the stream
                # holds the remaining rows (one bounds check), then stop.
                remaining_bytes = (pass_height - row) * (stride + 1)
                if pos + remaining_bytes > len(raw):
                    raise UnreadablePngError(
                        f"unreadable PNG {path}: verdict refused, not ground 0"
                    )
                break
            if pos + stride + 1 > len(raw):
                raise UnreadablePngError(f"unreadable PNG {path}: verdict refused, not ground 0")
            filter_type = raw[pos]
            line = bytearray(raw[pos + 1 : pos + 1 + stride])
            pos += stride + 1
            if filter_type == 1:
                for x in range(bpp, prefix):
                    line[x] = (line[x] + line[x - bpp]) & 0xFF
            elif filter_type in (2, 3, 4):
                for x in range(prefix):
                    left = line[x - bpp] if x >= bpp else 0
                    up = previous[x]
                    if filter_type == 2:
                        line[x] = (line[x] + up) & 0xFF
                    elif filter_type == 3:
                        line[x] = (line[x] + ((left + up) >> 1)) & 0xFF
                    else:
                        upper_left = previous[x - bpp] if x >= bpp else 0
                        estimate = left + up - upper_left
                        da = abs(estimate - left)
                        db = abs(estimate - up)
                        dc = abs(estimate - upper_left)
                        nearest = (
                            left if da <= db and da <= dc else (up if db <= dc else upper_left)
                        )
                        line[x] = (line[x] + nearest) & 0xFF
            elif filter_type != 0:
                raise UnreadablePngError(f"unreadable PNG {path}: verdict refused, not ground 0")
            previous = line
            if y_start + row * y_step >= 64:
                continue
            # Pass columns whose image x is inside the 64-wide block: the
            # first ceil((64 - x_start) / x_step) columns, capped by the
            # pass width and by 64 itself (`take`, computed per pass above).
            for x in range(take):
                if x_start + x * x_step >= 64:
                    break
                value = first_channel(line, x)
                if value is None:
                    raise UnreadablePngError(
                        f"unreadable PNG {path}: verdict refused, not ground 0"
                    )
                counts[value] += 1
    if not counts:
        raise UnreadablePngError(f"unreadable PNG {path}: no samples in the 64x64 block")
    ground, share = counts.most_common(1)[0]
    if share * 2 <= counts.total():
        raise UnreadablePngError(f"no ground in {path}: no value covers half of its corner")
    return ground


#: Two tests decode the same committed screenshots (40-60 ms each: full
#: file read + zlib inflate of the whole IDAT).  Memoised on the path --
#: the shots are checked-in fixtures, not files a test rewrites, so the
#: cache cannot go stale within a run.
_png_ground = lru_cache(maxsize=None)(_png_ground_uncached)


class TestInstallExampleNamesEveryNewerRelease:
    """The README's install example pins one published wheel by URL.

    Releases newer than that example kept falling out of the sentence that
    accounted for them: the no-wheel list stopped at 11.2.0 while 11.2.1,
    11.2.2 and 11.3.0 shipped unlisted, so a reader could not tell whether
    the pinned 10.0.0 wheel was still the newest published one or three
    majors stale. The example now accounts for every released version the
    changelog heads above it, and this gate reads both files so the next
    release cannot drift the same way silently.
    """

    #: The version the install example's wheel URL pins, and the release the
    #: installation prose names as the example's version. The URL carries the
    #: wheel's `#sha256=` fragment: a bare URL installs whatever bytes the
    #: host serves, so an unpinned example is a supply-chain hole in the one
    #: install path a consumer runs verbatim.
    _EXAMPLE_RE = re.compile(
        r"releases/download/v(?P<url>\d+\.\d+\.\d+)/recoverage-"
        r"(?P<file>\d+\.\d+\.\d+)-py3-none-any\.whl#sha256=(?P<digest>[0-9a-f]{64})"
    )
    _PROSE_RE = re.compile(r"example installs (?:the )?(?P<version>\d+\.\d+\.\d+) wheel")

    @classmethod
    def _example_version(cls) -> str:
        match = cls._EXAMPLE_RE.search(_README_TEXT)
        assert match, "README.md's install example pins no GitHub wheel URL"
        assert match.group("url") == match.group("file"), (
            f"the install URL names v{match.group('url')} but its wheel file "
            f"names {match.group('file')}"
        )
        prose = cls._PROSE_RE.search(_README_TEXT)
        assert prose, "README.md's installation prose names no example wheel version"
        assert prose.group("version") == match.group("url"), (
            f"the prose says the example installs {prose.group('version')} but the "
            f"URL pins v{match.group('url')}"
        )
        return match.group("url")

    def test_the_install_example_verifies_the_wheel_bytes_by_hash(self) -> None:
        """The pinned wheel URL carries its sha256, as every other URL this
        tree fetches (Rebrew, setuptools, python-flirt) does.

        `uv pip install <url>#sha256=<digest>` refuses bytes that do not
        match; without the fragment the same command executes whatever
        the release asset holds at fetch time, including a replaced
        asset. The gate can fail: a bare wheel URL matches the pattern
        minus the fragment and so fails to match at all here.
        """
        example = self._example_version()
        match = self._EXAMPLE_RE.search(_README_TEXT)
        assert match and match.group("digest"), (
            f"README.md's v{example} install example pins no sha256 fragment"
        )

    def test_every_release_newer_than_the_example_is_named_in_the_installation_section(
        self,
    ) -> None:
        released = re.findall(r"^## \[(\d+\.\d+\.\d+)\]", _CHANGELOG_TEXT, re.MULTILINE)
        assert released, "CHANGELOG.md heads no released version"
        example = self._example_version()
        assert example in released, f"the example's {example} is not a changelog release"
        newer = released[: released.index(example)]
        installation = _README_TEXT.split("## Installation", 1)[1].split("\n## ", 1)[0]
        missing = [v for v in newer if v not in installation]
        assert not missing, (
            f"CHANGELOG.md releases {missing} are newer than the install example's "
            f"{example} but the Installation section never names them, so a reader "
            "cannot tell whether the pinned wheel is stale or the newest published"
        )
        stale = [
            v
            for v in re.findall(r"v(\d+\.\d+\.\d+) publish(?:es)? no wheel", installation)
            if v not in released
        ]
        assert not stale, (
            f"the Installation section lists {stale} as publishing no wheel, but "
            "CHANGELOG.md heads no such release"
        )


class TestShippedMetadataNamesItsAuthor:
    """Who wrote the package, as an installed copy can see it.

    The wheel's METADATA and the LICENSE beside it are the only authorship
    record a consumer gets, and a package with neither names nobody: the index
    page reads "unknown author" and the license grants its permission to
    no one at all.
    """

    #: `Copyright (c) 2026` with nothing after it is the form this tree
    #: shipped: a year and no holder, which is a notice rather than a grant.
    _COPYRIGHT_RE = re.compile(
        r"^Copyright \(c\) (?P<years>\d{4}([-,] *\d{4})*) (?P<holder>\S.*)$", re.MULTILINE
    )

    @classmethod
    def _holder(cls) -> str:
        text = (_ROOT / "LICENSE").read_text(encoding="utf-8")
        match = cls._COPYRIGHT_RE.search(text)
        assert match, (
            "the LICENSE ships in the wheel and carries no "
            f"'Copyright (c) <year> <holder>' line: {text.splitlines()[:3]}"
        )
        holder = match["holder"].strip()
        assert holder, "the LICENSE names a copyright year and nobody to hold it"
        return holder

    def test_the_license_names_its_copyright_holder(self) -> None:
        """Without a holder the MIT permission is granted to no one, so the
        file the artifact ships as its license permits nothing.
        """
        assert self._holder()

    def test_the_declared_author_is_the_license_holder(self) -> None:
        """`authors` is what becomes the wheel's Author field, and LICENSE is
        what a distributor reads to attribute the code. One name, or the
        artifact contradicts itself about who wrote it.
        """
        project = _pyproject()["project"]
        names = sorted(entry["name"] for entry in project.get("authors", []) if entry.get("name"))
        assert names, (
            "pyproject.toml declares no author, so the index lists the package "
            "as authored by nobody"
        )
        holder = self._holder()
        assert names == [holder], (
            f"the declared author(s) {names} and the LICENSE holder "
            f"{holder!r} are not the same name"
        )

    def test_the_declared_maintainer_is_the_license_holder(self) -> None:
        """`maintainers` is what becomes the wheel's Maintainer field, the
        name a distro packager contacts about the shipped artifact. It is
        distinct from `authors` in PEP 621, and a wheel carrying Author
        alone names nobody to file a packaging bug against in the artifact
        itself. It names the same person as `authors` and the LICENSE
        holder here, so the three cannot diverge silently.
        """
        project = _pyproject()["project"]
        names = sorted(
            entry["name"] for entry in project.get("maintainers", []) if entry.get("name")
        )
        assert names, (
            "pyproject.toml declares no maintainer, so the wheel ships with no "
            "Maintainer field for a packager to contact"
        )
        holder = self._holder()
        assert names == [holder], (
            f"the declared maintainer(s) {names} and the LICENSE holder "
            f"{holder!r} are not the same name"
        )

    def test_the_python_3_only_classifier_is_declared(self) -> None:
        """`requires-python = ">=3.14"` refuses every other line at install
        time; the classifier is the same statement for a reader browsing the
        index, and a package with only per-minor entries reads as if it also
        supports 2.x.
        """
        project = _pyproject()["project"]
        assert "Programming Language :: Python :: 3 :: Only" in project["classifiers"]


class TestReproducibleBuild:
    def test_the_build_recipe_pins_time_locale_and_timezone(self) -> None:
        """Without all three the artifact carries the build host's clock,
        locale and timezone, and two builds of one commit disagree."""
        recipe = _MAKEFILE.split("\nbuild:", 1)[1].split("\n\n", 1)[0]
        for var in ("SOURCE_DATE_EPOCH", "LC_ALL=C", "TZ=UTC"):
            assert var in recipe, f"the build recipe does not export {var}"
        assert "normalize_sdist.py" in recipe, "the sdist is not normalized after the build"

    def test_the_python_sbom_recipe_pins_locale_timezone_and_umask(self) -> None:
        """`python-sbom` writes the sbom job's uploaded Python half.

        Every sibling artifact recipe (`build`, `web-build`, `browser-sbom`,
        `browser-sbom-spdx`, `vendor-manifest`, `regen-oxlint`) pins
        `LC_ALL=C`, `TZ=UTC` and `umask 022`; `python-sbom` was the one
        artifact recipe that did not, so its bytes were a function of the
        caller's locale, timezone and umask rather than of uv.lock alone.
        """
        recipe = _MAKEFILE.split("\npython-sbom:", 1)[1].split("\n\n", 1)[0]
        for var in ("LC_ALL=C", "TZ=UTC", "umask 022"):
            assert var in recipe, f"the python-sbom recipe does not pin {var}"

    def test_the_build_recipe_pins_the_umask(self) -> None:
        """The wheel is normalized for time but not for permissions.

        `bdist_wheel` records each member with the mode it finds on disk, so the
        wheel's bytes follow the umask of whoever ran the build: a contributor
        whose shell exported `umask 077` produced a wheel whose package files
        were 0o600, and the CI job's two builds agreed only because both
        inherit the runner's default 022. `normalize_sdist.py` pins the
        sdist's modes and there is no equivalent for the wheel, so the umask is
        pinned in the recipe that writes the archive instead.
        """
        recipe = _MAKEFILE.split("\nbuild:", 1)[1].split("\n\n", 1)[0]
        assert "umask 022" in recipe, (
            "the build recipe does not pin the umask, so the wheel's member modes "
            "follow the calling shell's"
        )

    def test_the_stdlib_runner_pins_its_interpreter(self) -> None:
        """`UV_STDLIB` names the pinned interpreter, not whatever uv finds.

        `uv run --no-project` discovers `.python-version`, but an ambient
        `UV_PYTHON` in the caller's environment overrides that discovery, so
        the stdlib-only inventory tools (`vendor-manifest`, `browser-sbom`,
        `browser-sbom-spdx`) ran under the shell's interpreter rather than
        the pinned one the sbom job's `setup-python` step installs. The
        explicit `--python $(PYTHON_VERSION)` flag wins over the environment,
        and `ensure-uv` on each target names a missing uv instead of leaving
        `uv: not found` as the diagnosis.
        """
        definition = re.search(r"^UV_STDLIB[^\n]*$", _MAKEFILE, re.MULTILINE)
        assert definition, "UV_STDLIB is gone, so the stdlib-only tools have no runner"
        assert "--no-project" in definition.group(0), (
            "UV_STDLIB no longer runs without the project environment, so the "
            "stdlib-only tools resolve uv.lock (and the rebrew path dependency)"
        )
        assert "--python $(PYTHON_VERSION)" in definition.group(0), (
            "UV_STDLIB does not pin its interpreter, so an ambient UV_PYTHON "
            "selects a different Python than .python-version names"
        )
        for target in ("vendor-manifest", "browser-sbom", "browser-sbom-spdx"):
            rule = re.search(rf"^{target}:[^\n]*$", _MAKEFILE, re.MULTILINE)
            assert rule, f"the {target} target is gone"
            assert "ensure-uv" in rule.group(0), (
                f"{target} runs uv without the ensure-uv preflight, so a missing "
                "uv surfaces as `uv: not found` naming neither the tool nor the pin"
            )

    _HERMETIC_VARS = (
        "UV_PYTHON",
        "UV_NO_SYNC",
        "VIRTUAL_ENV",
        "UV_INDEX",
        "UV_DEFAULT_INDEX",
        "UV_INDEX_URL",
        "UV_EXTRA_INDEX_URL",
        "UV_FIND_LINKS",
        "UV_NO_INDEX",
        "UV_PROJECT_ENVIRONMENT",
        "UV_ENV_FILE",
        "UV_NO_ENV_FILE",
        "UV_FROZEN",
        "UV_LOCKED",
        "UV_NO_CACHE",
        "UV_OFFLINE",
        "UV_ISOLATED",
        "UV_NO_PROJECT",
        "UV_MANAGED_PYTHON",
        "UV_NO_MANAGED_PYTHON",
        "UV_PYTHON_DOWNLOADS",
        "UV_NO_DEFAULT_GROUPS",
        "UV_NO_DEV",
        "UV_INDEX_STRATEGY",
        "UV_INSECURE_HOST",
        "UV_PRERELEASE",
        "UV_RESOLUTION",
        "UV_CONSTRAINT",
        "UV_OVERRIDE",
        "UV_HERMETIC_ENV_EXCLUDES",
        "UV_KEYRING_PROVIDER",
        "UV_NO_SOURCES",
        "UV_NO_SOURCES_PACKAGE",
        "UV_NO_BUILD_ISOLATION",
        "UV_NO_BUILD_ISOLATION_PACKAGE",
        "UV_NO_BUILD",
        "UV_NO_BUILD_PACKAGE",
        "UV_NO_BINARY",
        "UV_NO_BINARY_PACKAGE",
        "UV_MALWARE_CHECK",
        "UV_SYSTEM_CERTS",
        "UV_EXCLUDE_NEWER",
        "UV_EXCLUDE_NEWER_PACKAGE",
        "UV_FORK_STRATEGY",
        "UV_LINK_MODE",
        "UV_COMPILE_BYTECODE",
        "UV_NO_EDITABLE",
        "UV_NO_EDITABLE_PACKAGE",
        "UV_NO_INSTALL_PROJECT",
        "UV_NO_INSTALL_WORKSPACE",
        "UV_NO_INSTALL_LOCAL",
        "UV_NO_INSTALL_PACKAGE",
        "UV_NO_PROGRESS",
        "UV_WORKING_DIR",
        "UV_PROJECT",
        "UV_NO_CONFIG",
        "UV_CACHE_DIR",
        "UV_REQUIRE_HASHES",
        "UV_NO_VERIFY_HASHES",
        "UV_BUILD_CONSTRAINT",
        "UV_NO_GROUP",
        "UV_PYTHON_PREFERENCE",
        "UV_SYSTEM_PYTHON",
        "UV_EXCLUDE",
        "UV_UPGRADE",
        "UV_NATIVE_TLS",
        "UV_GIT_LFS",
        "UV_PYTHON_DOWNLOADS_JSON_URL",
        "UV_PYTHON_INSTALL_MIRROR",
        "UV_CONCURRENT_DOWNLOADS",
        "UV_CONCURRENT_BUILDS",
        "UV_CONCURRENT_INSTALLS",
        "UV_HTTP_RETRIES",
        "UV_HTTP_TIMEOUT",
    )

    def test_every_uv_invocation_blanks_the_ambient_environment(self) -> None:
        """An ambient UV_PYTHON/UV_NO_SYNC/VIRTUAL_ENV must not steer the build.

        `UV_STDLIB` already spelled `--python` against an ambient `UV_PYTHON`;
        `UV_RUN` had no such defence, so a caller exporting `UV_PYTHON`,
        `UV_NO_SYNC`, `UV_PROJECT_ENVIRONMENT`, an activated venv or a project
        env file made `make test`, `regen-full-fold` and the `build` recipe's
        trailing runs use a different interpreter, environment or sync
        behaviour than CI. `$(UV_HERMETIC_ENV)` blanks the set on every
        invocation (variable definitions, the bare `uv build`/`uv export`
        lines), and `uv_sync.sh` blanks the same set for the CI action, which
        reaches `uv sync` without the Makefile. The literal list is restated
        here so a variable joining the blanking in one place only fails here.
        """
        definition = re.search(r"^UV_HERMETIC_ENV =[^\n]*$", _MAKEFILE, re.MULTILINE)
        assert definition, "UV_HERMETIC_ENV is gone, so uv reads the caller's environment"
        for var in self._HERMETIC_VARS:
            assert f"-u {var}" in definition.group(0), (
                f"{var} is not unset, so an ambient value steers every uv "
                "invocation the Makefile makes"
            )
        for var in ("UV_RUN", "UV_SYNC", "UV_STDLIB"):
            line = next(ln for ln in _MAKEFILE.splitlines() if ln.startswith(f"{var} ="))
            assert "$(UV_HERMETIC_ENV)" in line, (
                f"{var} does not carry the hermetic prefix, so its uv runs "
                "under the caller's environment"
            )
        sync_script = (_ROOT / ".github" / "actions" / "uv-sync" / "uv_sync.sh").read_text(
            encoding="utf-8"
        )
        assert "unset " + " ".join(self._HERMETIC_VARS) in sync_script, (
            "uv_sync.sh does not blank the ambient set, so the CI action's "
            "sync honours the runner environment the Makefile blanks"
        )
        build_recipe = _MAKEFILE.split("\nbuild:", 1)[1].split("\n\n", 1)[0]
        assert "uv build" in build_recipe and "$(UV_HERMETIC_ENV)" in build_recipe, (
            "the bare `uv build` line lost its hermetic prefix"
        )
        assert "--python $(PYTHON_VERSION)" in build_recipe, (
            "the bare `uv build` line no longer pins its interpreter, so an "
            "ambient UV_PYTHON selects the build backend's Python"
        )
        sbom_recipe = _MAKEFILE.split("\npython-sbom:", 1)[1].split("\n\n", 1)[0]
        assert "uv export" in sbom_recipe and "$(UV_HERMETIC_ENV)" in sbom_recipe, (
            "the bare `uv export` line lost its hermetic prefix"
        )
        assert "--python $(PYTHON_VERSION)" in sbom_recipe, (
            "the bare `uv export` line no longer pins its interpreter, so an "
            "ambient UV_PYTHON changes the SBOM's resolution"
        )
        stdlib_line = next(ln for ln in _MAKEFILE.splitlines() if ln.startswith("UV_STDLIB ="))
        assert "--no-env-file" in stdlib_line, "UV_STDLIB no longer refuses a project env file"
        uv_run_line = next(ln for ln in _MAKEFILE.splitlines() if ln.startswith("UV_RUN ="))
        assert "--no-env-file" in uv_run_line, (
            "UV_RUN no longer refuses a project env file, so a local env file "
            "steers every recipe that runs through it"
        )
        # `uv export` has no --no-env-file flag (both build and export reject
        # it); its hermeticity is UV_HERMETIC_ENV unsetting UV_ENV_FILE and
        # UV_NO_ENV_FILE, which the recipe already carries. Spelling the flag
        # there fails the recipe outright, so assert its absence too.
        assert "--no-env-file" not in sbom_recipe, (
            "python-sbom spells --no-env-file on `uv export`, which rejects "
            "the flag and fails the recipe"
        )

    def test_every_uv_and_bun_invocation_pins_the_checked_in_config(self) -> None:
        """A per-user uv/bun config must not steer installs or the build.

        `UV_HERMETIC_ENV` blanks ambient `UV_*` variables, but uv also
        discovers `~/.config/uv/uv.toml` from the filesystem: an
        `index-url` there redirected the PEP 517 backend fetch under
        `uv build` to a dead index (measured), and bun likewise reads
        `~/.bunfig.toml`. Every uv line spells `--config-file uv.toml`
        (the checked-in empty config, which outranks `UV_CONFIG_FILE`
        and replaces home discovery without touching `[tool.uv]`
        resolution), in the Makefile, `uv_sync.sh` and the workflow's
        direct uv calls alike. Bun has no usable `--config` on install
        (bun 1.4.5 reads its value as a package spec, measured), so its
        pin is the checked-in `bunfig.toml`, which merges over the home
        file and restates the default registry.
        """
        for var in ("UV_RUN", "UV_STDLIB"):
            line = next(ln for ln in _MAKEFILE.splitlines() if ln.startswith(f"{var} ="))
            assert "--config-file uv.toml" in line, (
                f"{var} no longer pins uv.toml, so a home uv config steers it"
            )
        build_recipe = _MAKEFILE.split("\nbuild:", 1)[1].split("\n\n", 1)[0]
        assert "uv build --config-file uv.toml" in build_recipe, (
            "the bare `uv build` line no longer pins uv.toml"
        )
        sbom_recipe = _MAKEFILE.split("\npython-sbom:", 1)[1].split("\n\n", 1)[0]
        assert "uv export" in sbom_recipe and "--config-file uv.toml" in sbom_recipe, (
            "the bare `uv export` line no longer pins uv.toml"
        )
        sync_script = (_ROOT / ".github" / "actions" / "uv-sync" / "uv_sync.sh").read_text(
            encoding="utf-8"
        )
        assert "uv sync --config-file uv.toml" in sync_script, (
            "uv_sync.sh no longer pins uv.toml, so the CI sync honours the runner's home config"
        )
        assert "--config-file uv.toml" in _CI_YML, "ci.yml's direct uv calls no longer pin uv.toml"
        scripts = json.loads((_ROOT / "package.json").read_text(encoding="utf-8"))["scripts"]
        for name, command in scripts.items():
            if "uv run" in command:
                assert "--config-file uv.toml" in command, (
                    f"package.json script {name!r} no longer pins uv.toml, so a home "
                    "uv config steers the one uv invocation outside the Makefile"
                )
                assert "--no-env-file" in command, (
                    f"package.json script {name!r} no longer refuses a project env "
                    "file, so a checked-out `.env` steers that uv run"
                )
        uv_toml = (_ROOT / "uv.toml").read_text(encoding="utf-8")
        settings = [
            ln.strip()
            for ln in uv_toml.splitlines()
            if ln.strip() and not ln.lstrip().startswith("#")
        ]
        assert settings == [], (
            f"uv.toml carries settings {settings!r}; "
            "a value here is a second source of truth beside [tool.uv]"
        )
        bunfig = (_ROOT / "bunfig.toml").read_text(encoding="utf-8")
        bun_settings = [
            ln.strip()
            for ln in bunfig.splitlines()
            if ln.strip() and not ln.lstrip().startswith("#")
        ]
        assert bun_settings == [
            "[install]",
            'registry = "https://registry.npmjs.org/"',
            "ignore-scripts = true",
        ], (
            f"bunfig.toml carries {bun_settings!r}; only the default registry and "
            "ignore-scripts may be restated beside bun.lock, so a home bunfig cannot "
            "redirect installs or re-enable postinstall scripts"
        )
        # The script half of the same pin: package.json must not opt back
        # in. `ignore-scripts = true` above keeps a bare `bun install`
        # from running lifecycle scripts; a `trustedDependencies` list or
        # a `postinstall` script would re-enable them for named packages.
        # (Locked packages carrying install scripts are refused in
        # tests/test_supply_chain.py::TestNpmLockfile.)
        manifest = json.loads((_ROOT / "package.json").read_text(encoding="utf-8"))
        assert not manifest.get("trustedDependencies"), (
            "package.json trusts lifecycle scripts; bun would run them on install"
        )
        assert not manifest.get("scripts", {}).get("postinstall"), (
            "package.json declares a postinstall script; installs must not execute it"
        )
        # No per-target flag: `bun install --config` is unusable on the
        # pinned bun (the value is read as a package spec), so the pin is
        # the checked-in bunfig.toml itself, which every install discovers
        # from the tree root and which restates the default registry so a
        # merged home override cannot win. Asserted above via its content.
        assert (_ROOT / "bunfig.toml").is_file(), (
            "bunfig.toml is gone, so a home bunfig's registry steers every bun install"
        )

    def test_the_build_runs_identically_under_a_poisoned_environment(self) -> None:
        """`make -n build` output is invariant under ambient uv settings.

        The dry run spells every recipe line, so a poisoned environment that
        changed an invocation would change the text: compare the poisoned
        dry run against the clean one and require the uv lines to match.
        """
        import shutil
        import subprocess

        if shutil.which("make") is None:
            from conftest import skip_or_fail_without_make

            skip_or_fail_without_make()

        def uv_lines(env: dict[str, str]) -> list[str]:
            out = subprocess.run(
                ["make", "-n", "build"],
                cwd=_ROOT,
                env=env,
                capture_output=True,
                text=True,
                timeout=120,
                check=False,
            ).stdout
            return [ln for ln in out.splitlines() if " uv " in ln or ln.lstrip().startswith("uv ")]

        clean = uv_lines(dict(os.environ))
        poisoned = uv_lines(
            {
                **os.environ,
                "UV_PYTHON": "3.12",
                "UV_NO_SYNC": "1",
                "VIRTUAL_ENV": "/ambient/venv",
                "UV_PROJECT_ENVIRONMENT": "/ambient/env",
                "UV_ENV_FILE": "/ambient/envfile",
                "UV_INDEX_URL": "https://evil.example.invalid/simple",
                "UV_DEFAULT_INDEX": "https://evil.example.invalid/simple",
                "UV_INDEX": "https://evil.example.invalid/simple",
                "UV_EXTRA_INDEX_URL": "https://evil.example.invalid/simple",
                "UV_FIND_LINKS": "/ambient/find-links",
                "UV_NO_INDEX": "1",
                "UV_NO_BINARY": "1",
                "UV_NO_BUILD": "1",
                "UV_NO_SOURCES": "1",
                "UV_MALWARE_CHECK": "ignore",
                "UV_SYSTEM_CERTS": "1",
            }
        )
        assert clean, "the build dry run spells no uv line; this check would pass vacuously"
        assert poisoned == clean, (
            f"an ambient uv setting changed a build invocation:\nclean={clean}\npoisoned={poisoned}"
        )

    def test_the_setup_recipe_refuses_an_unpinned_uv(self) -> None:
        """`warn-uv-version` exits 1 on any uv but the pinned one.

        The recipe used to warn and sync anyway, so a local `make setup`
        under a floating uv installed a lockfile resolution CI never
        verified: the same lock, different bytes. It now refuses like
        `ensure-bun` does for bun, and the override is named in the refusal
        so a deliberate checkout can still proceed.
        """
        recipe = _MAKEFILE.split("\nwarn-uv-version:", 1)[1].split("\n\n", 1)[0]
        assert '"$$uv_ver" != "$(UV_VERSION)"' in recipe, (
            "warn-uv-version accepts any uv version; the pin is advisory only"
        )
        assert "exit 1" in recipe, "an unpinned uv warns and syncs anyway"

    def test_the_build_recipe_refuses_an_unpinned_uv(self) -> None:
        """`build` runs the pinned-uv gate, not just `setup`.

        `warn-uv-version` refused a floating uv at `make setup`, but the
        shipped artifact is written by `make build`, which reached `uv build`
        and the trailing `uv run`s through `ensure-rebrew`/`ensure-uv` --
        presence checks that accept any uv. A second uv resolves the PEP 517
        backend in its own isolated environment and stamps the archives, so
        the refusal at bootstrap left the one target that publishes
        unguarded: the gate is a prerequisite of `build` itself, the same
        shape `ensure-bun` already has there through `web-build`.
        """
        rule = re.search(r"^build:[^\n]*$", _MAKEFILE, re.MULTILINE)
        assert rule, "the build target is gone"
        assert "warn-uv-version" in rule.group(0), (
            "make build does not refuse an unpinned uv; only `make setup` does, "
            "so the artifact is written by whichever uv is on PATH"
        )

    def test_the_build_recipe_pins_its_uv_cache_to_the_tree(self) -> None:
        """`uv build` reads the per-user cache unless the recipe pins it.

        `web-build` already exports the tree-local `.uv-cache` (and
        `make clean` removes it), but it is a prerequisite running in its
        own shell: its exports do not reach the `build` recipe's own
        `uv build` or the `uv run` steps after it, which read `$HOME`'s
        cache -- a local file outside the tree, shared with every other
        project, whose contents no lockfile describes. The recipe pins the
        same directory `web-build` creates, so both shells read one cache
        and `make clean` still removes the whole of it.
        """
        recipe = _MAKEFILE.split("\nbuild:", 1)[1].split("\n\n", 1)[0]
        assert 'UV_CACHE_DIR="$(CURDIR)/.uv-cache"' in recipe, (
            "the build recipe does not pin UV_CACHE_DIR, so `uv build` reads "
            "the per-user cache under $HOME instead of the tree-local one "
            "web-build pins"
        )
        assert 'mkdir -p "$(CURDIR)/.uv-cache"' in recipe, (
            "the build recipe pins UV_CACHE_DIR but never creates it, so a "
            "clean checkout fails where web-build's mkdir used to cover it"
        )

    def test_the_bundle_recipe_pins_locale_and_timezone(self) -> None:
        """`web-build` is a prerequisite of `build`, so it runs in its own
        shell and the recipe's exports do not reach it. The two files it writes
        are packaged inputs, so a bundle produced under a non-C locale or a
        non-UTC timezone is a wheel input no CI run byte-compared, and
        `check-bundle-clean` then reports the committed bundle as stale."""
        recipe = _MAKEFILE.split("\nweb-build:", 1)[1].split("\n\n", 1)[0]
        for var in ("LC_ALL=C", "TZ=UTC", "NODE_ENV=production"):
            assert var in recipe, f"the bundle recipe does not export {var}"
        assert 'SOURCE_DATE_EPOCH="$(SOURCE_DATE_EPOCH)"' in recipe, (
            "the bundle recipe does not export SOURCE_DATE_EPOCH, so a "
            "bundler that honors it embeds the wall clock instead of the commit"
        )
        assert "bun run --no-env-file build:web" in recipe, (
            "the bundle recipe no longer builds the bundle"
        )
        # The dev proxy target is read by web/vite.config.ts at config load
        # and an empty value is a startup refusal there, so the production
        # build must not inherit it: web-build unsets it for both bun calls,
        # while web-dev (the dev loop) keeps the ambient value.
        for call in ("bun install", "bun run --no-env-file build:web"):
            assert f"env -u RECOVERAGE_DEV_API {call}" in recipe, (
                f"web-build runs {call!r} without unsetting RECOVERAGE_DEV_API, "
                "so an ambient dev-proxy value changes or rejects the bundle"
            )
        # The mode lives in the Vite config too, so a `bun run build:web`
        # outside the recipe (which pins NODE_ENV) cannot inherit an
        # ambient NODE_ENV=development bundle.
        vite = (_ROOT / "web/vite.config.ts").read_text(encoding="utf-8")
        assert 'mode: "production"' in vite, (
            "web/vite.config.ts does not pin the build mode, so an ambient "
            "NODE_ENV changes the bundle outside `make web-build`"
        )

    def test_no_bun_invocation_loads_a_local_env_file(self) -> None:
        """Bun auto-loads a local env file into `process.env` by discovery.

        Measured: a file in the working directory setting a variable the
        Vite config reads changes (or, padded, rejects) the bundle, while
        `MANIFEST.in` already refuses the same files in the sdist -- the
        build read builder-local state the archive disclaimed. Every `bun
        install`/`bun run` the Makefile spells carries `--no-env-file`, the
        spelling `uv run` already carries; an explicit shell export still
        reaches `web-dev`, only file discovery is off. Vite's own
        discovery is refused in the config (`envDir: false`)."""
        for line in _MAKEFILE.splitlines():
            if line.lstrip().startswith("#"):
                continue
            if "bun install" not in line and "bun run" not in line:
                continue
            assert "--no-env-file" in line, f"bun invocation loads a local env file: {line!r}"
        vite = (_ROOT / "web" / "vite.config.ts").read_text(encoding="utf-8")
        assert "envDir: false" in vite, (
            "web/vite.config.ts loads web/ env files by Vite's envDir default, "
            "so a builder-local file there reaches the bundle"
        )

    def test_every_bun_install_reads_the_in_tree_cache(self) -> None:
        """Every `bun install` in the Makefile uses web-build's cache.

        web-build pins BUN_INSTALL_CACHE_DIR to the in-tree .bun-cache so
        the install reads the same bytes CI and a clean checkout read. A
        target that installs without it reads $HOME's cache instead: a
        local file outside the tree, whose contents no lockfile describes."""
        install_flags = (
            "bun install --frozen-lockfile --ignore-scripts --no-env-file "
            "--registry=https://registry.npmjs.org/"
        )
        for target in ("web-build", "web-dev", "web-lint", "typecheck-web", "regen-oxlint"):
            recipe = _MAKEFILE.split(f"\n{target}:", 1)[1].split("\n\n", 1)[0]
            assert install_flags in recipe, f"{target} no longer installs with the frozen lockfile"
            assert 'BUN_INSTALL_CACHE_DIR="$(CURDIR)/.bun-cache"' in recipe, (
                f"{target} installs without the in-tree .bun-cache web-build pins"
            )

    def test_ensure_bun_refuses_an_unpinned_bun(self) -> None:
        """The bundle is committed and rebuilt by `build` (via web-build), so
        a warned-about bun shipped different bytes for the same sources: the
        first build here already differs under any bun but the pinned one."""
        recipe = _MAKEFILE.split("\nensure-bun:", 1)[1].split("\n\n", 1)[0]
        mismatch = recipe.split('if [ "$$have" != "$(BUN_PIN)" ]', 1)[1]
        assert "exit 1" in mismatch, (
            "ensure-bun warns on a mismatched bun and bundles anyway, so the "
            "wheel carries bytes no pinned checkout reproduces"
        )
        unreadable = recipe.split('if [ -z "$(BUN_PIN)" ]', 1)[1].split("fi;", 1)[0]
        assert "exit 1" in unreadable, (
            "ensure-bun warns on an unreadable pin and bundles anyway, so a "
            "packageManager edit that breaks the sed reading ships a bundle "
            "no pinned checkout reproduces"
        )

    def test_the_browser_recipe_pins_its_download_to_the_tree(self) -> None:
        """Playwright's default browsers path is a per-user cache under
        $HOME, shared with every other project on the machine (and stale
        playwright versions): a browser-test pass could run a chromium no
        target here installed, and `make clean` never removed it."""
        recipe = _MAKEFILE.split("\ntest-browser:", 1)[1].split("\n\n", 1)[0]
        assert 'PLAYWRIGHT_BROWSERS_PATH="$(CURDIR)/.playwright-browsers"' in recipe, (
            "test-browser does not pin its chromium download to the tree"
        )
        assert recipe.count("playwright install chromium") == 1
        clean = _MAKEFILE.split("\nclean:", 1)[1].split("\n\n", 1)[0]
        assert ".playwright-browsers" in clean, "make clean leaves the pinned browsers behind"
        assert "node_modules" in clean, "make clean leaves the bun-installed tree behind"
        assert ".playwright-browsers/" in (_ROOT / ".gitignore").read_text(encoding="utf-8")
        # The three downloaded artifacts the sbom job uploads sit at the
        # worktree root (`make python-sbom > recoverage-python-sbom.txt` is
        # the documented reproduction). They are in .gitignore, so a stale
        # one reads as clean to git while sitting untracked in the tree;
        # `make clean` is the one command that returns the tree to the
        # state a fresh checkout builds from, so it names them too.
        for artifact in (
            "recoverage-python-sbom.txt",
            "recoverage-browser-sbom.txt",
            "recoverage-browser-spdx.json",
        ):
            assert artifact in clean, f"make clean leaves {artifact} at the worktree root"

    def test_the_two_build_step_clears_what_it_extracts_into(self) -> None:
        """A repeated build must extract into clean destinations."""
        step = _CI_YML.split("Build the distribution twice and compare", 1)[1]
        step = step.split("\n        env:", 1)[0]
        assert 'rm -rf -- "$work" "$first"' in step, (
            "the two-build step extracts into whatever RUNNER_TEMP "
            "holds, so a re-run compares two different trees"
        )
        assert 'mkdir -p -- "$first" "$work"' in step, "the cleared trees are not recreated"
        assert "ln -s" not in step, "the rebuild still substitutes a sibling source checkout"
        assert 'stamp="$(git log -1 --format=%ct' in step, (
            "CI and the local release must build with the same commit timestamp"
        )
        assert 'export SOURCE_DATE_EPOCH="$stamp"' in step, (
            "the validated commit stamp is not exported to the build"
        )

    def test_the_build_recipe_refuses_an_asset_it_did_not_declare(self) -> None:
        """`[tool.setuptools.package-data]` is the glob `assets/*`, so the
        contents of the bundle directory ARE the wheel's shipped file list, and
        nothing clears that directory: Vite runs with `emptyOutDir` off because
        it also holds the hand-written `index.html`, `print.css`, `favicon.svg`
        and `og-image.svg`. A scratch file, an editor backup or a leftover from a
        renamed output therefore sits where it was dropped and would ride into
        the artifact. The recipe checks the directory against the declared list
        before `uv build` runs, in both directions: a member that is not on the
        list is contamination, and one that is missing is a wheel serving
        nothing."""
        recipe = _MAKEFILE.split("\nbuild:", 1)[1].split("\n\n", 1)[0]
        assert "BUNDLE_ASSETS" in recipe, "the build recipe no longer checks the bundle directory"
        assert recipe.index("BUNDLE_ASSETS") < recipe.index("uv build"), (
            "the bundle directory is checked after the artifact is built, so a "
            "contaminated asset is already in it"
        )
        declared = set(_MAKEFILE.split("BUNDLE_ASSETS =", 1)[1].split("\n", 1)[0].split())
        assert declared, "BUNDLE_ASSETS is empty, so the check admits nothing and ships nothing"
        present = {p.name for p in _ASSETS.iterdir() if p.is_file()}
        assert present == declared, (
            f"the bundle directory and BUNDLE_ASSETS disagree: "
            f"only on disk {sorted(present - declared)}, only declared {sorted(declared - present)}"
        )

    def test_the_shipped_bundle_carries_no_native_vector_lane(self) -> None:
        """The shipped JS has no SIMD/Wasm lane to keep bit-identical to a
        scalar reference, and no `-march`/native level to measure on.

        Auto-vectorisation is the JS engine's job, not a shipped form here:
        `web/app/grid/pack.ts` stores offsets in `Float64Array` and saturates
        `span` into a `Uint16Array` (so a document offset past 2^32 cannot
        wrap), and the compiled bundle must still carry those typed arrays.
        A future SIMD lane (`WebAssembly.simd`, `SharedArrayBuffer` workers)
        would need a bit-for-bit lane test against the scalar packer and a
        shipped-level build first; this guard fails until that test exists,
        rather than letting a lane ship unmeasured. The build-input half is
        the same rule for the Python build: `.NOTPARALLEL` forbids a banded
        `make -j` build over the shared venv/dist, and no native ISA flag in
        the Makefile, `pyproject.toml`, the CI workflow, `package.json`, the
        Vite config, `web/build.ts` (the builder that runs both Vite configs)
        or `build-constraints.txt` may pick the build machine's CPU. Both
        shipped bundles are read: `highlight.js` is a second lib build (see
        `web/vite.config.ts`), so a lane there shipped unseen while only
        `app.js` was checked. Vite's build `target:` IS the shipped JS
        level, so it is pinned below to the `es2022` the configs carry
        today: `esnext` or a later ES year is a new shipped level, and a
        bump there must arrive with the level re-derived and measured
        rather than riding the generic default.

        The token list is the ways a lane reaches a bundle, not just the
        `Worker(` spelling: an `OffscreenCanvas` worker, a band count read
        off `hardwareConcurrency`, and an inlined wasm module (its base64
        `AGFzbQ` magic, or a `.wasm` fetch) all carry work off the scalar
        thread without ever spelling `WebAssembly`. A bare `Worker` (not
        `Worker(`) catches a construction through a minified alias or a
        named constructor reference; the present bundles contain none, and
        a future lane arrives spelled one of these ways or is added here
        with its bit test. `MessageChannel`/`postMessage` are the other
        half of that channel: a worker handed a blob URL can be reached
        through a port, and a plain `postMessage` on a channel without a
        `Worker` spelling is a band split across tasks the scalar thread
        no longer orders. The off-the-main-thread half of that channel names
        neither `Worker` nor `OffscreenCanvas` on its own: a canvas handed
        to a worker by `transferControlToOffscreen`, a worker script loaded
        by `importScripts`, and a `MessagePort` reached without a
        `MessageChannel` spelling are all refused here too, as is the
        relaxed-SIMD feature (`relaxed-simd`/`relaxedSimd`). The wasm vector
        type is `v128` (and the feature
        name the build spells `simd128`): a lane that arrives as a typed
        array of `v128` values names neither `WebAssembly` nor a worker
        constructor, so both spellings are refused here too. The two
        bundles are the shipped level's output; the sources are checked
        as well, because a lane spelled in `web/` that the compiled
        bundle happened to tree-shake today is one import away from
        shipping, and the guard that only reads the artifact would let
        it land unmeasured and only catch it once it shipped.
        """
        bundles = {
            name: (_ASSETS / name).read_text(encoding="utf-8")
            for name in ("app.js", "highlight.js")
        }
        for bundle_name, bundle in bundles.items():
            assert bundle, (
                f"shipped bundle {bundle_name} is empty, so this lane check checked nothing"
            )
            for forbidden in (
                "WebAssembly",
                # The streaming instantiate/compile spellings a wasm lane
                # reaches through without the bare `WebAssembly` name above.
                "instantiateStreaming",
                "compileStreaming",
                ".wasm",
                "SharedArrayBuffer",
                "Atomics",
                "OffscreenCanvas",
                "hardwareConcurrency",
                "MessageChannel",
                "MessagePort",
                "postMessage",
                "transferControlToOffscreen",
                "importScripts",
                "relaxed-simd",
                "relaxedSimd",
                # The wasm vector type and its build-feature name: a lane
                # spelled as `v128`/`simd128` values names neither the
                # `WebAssembly` namespace nor a worker constructor.
                "v128",
                "simd128",
                "AGFzbQ",
                # A worker script fetched/built at run time: ``importScripts``
                # is the worker-global entry a band split reaches through
                # without the main thread ever spelling `Worker`, and a
                # Blob URL is how that script is handed to the constructor.
                # Neither names WebAssembly, a worker constructor, or a
                # shared buffer, so a lane spelled only this way shipped
                # past every token above unmeasured.
                "importScripts",
                "createObjectURL",
            ):
                assert forbidden not in bundle, (
                    f"shipped bundle {bundle_name} carries a {forbidden} lane with no "
                    "scalar bit-for-bit reference test in this suite"
                )
            assert "Worker" not in bundle, (
                f"shipped bundle {bundle_name} carries a Worker lane with no "
                "scalar bit-for-bit reference test in this suite"
            )
        # The same tokens in the sources that compile into those bundles:
        # a lane present in `web/` is one import away from shipping, and it
        # must arrive with its bit-for-bit reference test in the same
        # change rather than after the bundle happens to carry it. The
        # vendored brand copy under `web/app/system/` is excluded: it is
        # upstream's, never edited here, and a token it carries is
        # upstream's to answer for, not a lane this tree introduced. The
        # check reads the source text, so a token named in a comment
        # naming the rule is a hit the comment's author answers by
        # rewording, exactly as the build-input flags below are read.
        web_app = _ROOT / "web" / "app"
        source_tokens = (
            "WebAssembly",
            "instantiateStreaming",
            "compileStreaming",
            ".wasm",
            "SharedArrayBuffer",
            "Atomics",
            "OffscreenCanvas",
            "hardwareConcurrency",
            "MessageChannel",
            "MessagePort",
            "postMessage",
            "transferControlToOffscreen",
            "importScripts",
            "relaxed-simd",
            "relaxedSimd",
            "v128",
            "simd128",
            "Worker",
            "importScripts",
            "createObjectURL",
        )
        sources_read = 0
        for source in sorted(web_app.rglob("*")):
            if not source.is_file() or source.suffix not in (".ts", ".tsx"):
                continue
            if "system" in source.relative_to(web_app).parts:
                continue
            text = source.read_text(encoding="utf-8")
            assert text.strip(), f"web source {source} is empty, so this lane check checked nothing"
            sources_read += 1
            for token in source_tokens:
                assert token not in text, (
                    f"web source {source.relative_to(_ROOT)} carries a {token} lane with no "
                    "scalar bit-for-bit reference test in this suite"
                )
        assert sources_read > 10, (
            f"only {sources_read} web sources read, so this lane check checked almost nothing"
        )
        assert "Float64Array" in bundles["app.js"], (
            "bundle lost the Float64Array offset columns: a Uint32Array there "
            "wraps a document offset past 2^32 to a different section"
        )
        build_inputs = {
            "Makefile": _MAKEFILE,
            "pyproject.toml": (_ROOT / "pyproject.toml").read_text(encoding="utf-8"),
            ".github/workflows/ci.yml": _CI_YML,
            "package.json": (_ROOT / "package.json").read_text(encoding="utf-8"),
            "web/vite.config.ts": (_ROOT / "web/vite.config.ts").read_text(encoding="utf-8"),
            "web/build.ts": (_ROOT / "web/build.ts").read_text(encoding="utf-8"),
            "build-constraints.txt": _BUILD_CONSTRAINTS.read_text(encoding="utf-8"),
        }
        for input_name, input_text in build_inputs.items():
            assert input_text.strip(), (
                f"build input {input_name} is empty, so this ISA check checked nothing"
            )
            for flag in (
                "-march=",
                "-march ",
                "-march\t",
                "-mcpu=",
                "-mcpu ",
                "-mcpu\t",
                "-mtune=",
                "-mtune ",
                "-mtune\t",
                "target-cpu=",
                "target_cpu=",
                # A space before the `=` still picks the level (`target-cpu =
                # "native"` in a TOML/Rust config): the bare name catches it.
                "target-cpu",
                "target_cpu",
                "target_cpu =",
                # The wasm/Rust spellings of the same pick: a `-msimd128` or
                # `target-feature` bit selects a lane level exactly as
                # `-march=` does, and `-mfpu=` is the ARM spelling. Bare
                # `simd128`/`-msimd` catch the wasm `+simd128` feature form
                # and a `-mno-avx512f`-style negation prefix alike.
                "-msimd128",
                "simd128",
                "relaxed-simd",
                "relaxedSimd",
                "-msimd",
                "-mno-",
                "target-feature",
                "target_feature",
                "-mfpu=",
                "-mavx",
                "+avx",
                "-mfma",
                "+fma",
                "-msse",
                "+sse",
                "+neon",
                # Per-toolchain level knobs that arrive without a `-m` flag:
                # Go's baseline (`GOAMD64=v3`/`GOARCH`), a `RUSTFLAGS`/
                # `CFLAGS` env pick, and Vite's `buildTarget` alias for the
                # same `target:` level the exact pin below governs.
                "GOAMD64",
                "GOARCH",
                "GOARM",
                "RUSTFLAGS",
                "CFLAGS",
                "CXXFLAGS",
                "CPPFLAGS",
                "LDFLAGS",
                # The cross-compilation spelling: `--target=<triple>` picks
                # the level as surely as `-march=` does, and a bare `native`
                # as a flag value (`-march=native`, `--target=native`) is
                # the build machine's CPU named outright. A bare `native`
                # needle would also match prose (`alternative`), so the
                # refusal carries the `=`/`:` separator a flag value takes.
                "--target=",
                "--target ",
                "target=native",
                "march=native",
                "mcpu=native",
                "buildTarget",
                "-Ofast",
                "-ffast-math",
                "-ffp-contract=fast",
                # `esnext` names no year at all: it is the builder's newest
                # level today, so it moves under one commit with no diff to
                # review. The exact `target:` pin below names the one level
                # allowed to ship instead.
                "esnext",
            ):
                # `target-cpu`/`target_cpu` as needles would also match the
                # two docs lines in THIS test naming the old spellings; the
                # build inputs themselves carry neither (checked above by
                # their absence), so the refusal reads them against the
                # inputs only, never against this file.
                assert flag not in input_text, (
                    f"build input {input_name} picks an instruction-set level ({flag}); "
                    "measure on the shipped level, not the build machine's"
                )
        # The shipped JS level, pinned exactly: every quoted build `target:`
        # in the Vite config is the ES level both lib builds emit, and the
        # dev-server proxy targets are variables (`target: devApi`), not
        # quoted levels, so they never match. A different level here is a
        # new shipped level and must arrive with a measurement on it; a
        # missing line fails too, since a dropped `target` silently falls
        # back to the builder's generic default. A build `target:` whose
        # value is not a quoted literal (`target: LEVEL`) is refused too:
        # the quoted scan would never see the variable's value, so an
        # `esnext` hiding behind an identifier shipped at a level this
        # suite never measured while the literal scan still read `es2022`.
        vite_text = build_inputs["web/vite.config.ts"]
        non_literal_targets = [
            match.group(0)
            for match in re.finditer(r"target:[ \t]*([A-Za-z_$][\w$]*)", vite_text)
            if match.group(1) != "devApi"
        ]
        assert not non_literal_targets, (
            "web/vite.config.ts picks a build level through a variable "
            f"({non_literal_targets}); the shipped level must be a quoted "
            "literal this suite can pin, not an identifier whose value may "
            "be a different level"
        )
        vite_targets = re.findall(r"""target:\s*["']([^"']+)["']""", vite_text)
        assert vite_targets, (
            "web/vite.config.ts names no build target level, so the shipped "
            "level is the builder's generic default rather than a stated one"
        )
        for level in vite_targets:
            assert level == "es2022", (
                f"web/vite.config.ts ships at the {level!r} level; the level "
                "this suite measured is es2022, so a bump needs a measurement "
                "on the new level before it ships"
            )

    def test_the_makefile_is_not_parallel(self) -> None:
        """Every target shares one `.venv`, one `node_modules` and one `dist/`,
        and `all` chains work that writes to all three in the order it declares
        them: `build` rewrites the bundle `check-bundle-clean` is the gate over.
        Make orders a prerequisite list under `-j` by nothing, so `make -j all`
        could run that gate against a file mid-write."""
        assert ".NOTPARALLEL:" in _MAKEFILE, (
            "the Makefile is parallel and its targets share the venv, node_modules and dist/"
        )
        assert ".DELETE_ON_ERROR:" in _MAKEFILE, (
            "a failed recipe leaves its partial target behind for the next run "
            "to read as up to date"
        )

    def test_every_target_is_declared_phony(self) -> None:
        """`.PHONY` is maintained by hand, so a target added without it stays
        invisible until a file of that name appears: a stale `shell-lint`
        script, a `build/` directory left by an interrupted run, or an editor
        backup named `ensure-bun` would each make make consider the target up
        to date and skip the recipe silently. `shell-lint`, `ensure-bun` and
        `vendor-manifest` had drifted out of the list before this check
        existed."""
        declared = re.search(r"^\.PHONY:(.*?)(?=^\S)", _MAKEFILE, re.DOTALL | re.MULTILINE)
        assert declared, "the Makefile declares no .PHONY list"
        # The list wraps across lines and a make continuation leaves a trailing
        # backslash on each, which is not a name.
        phony = set(declared.group(1).replace("\\", " ").split())

        # A target rule is a name at column 0 followed by a colon, then either
        # nothing (a target with no prerequisites) or its prerequisite list on
        # the SAME line. Anchored at the start and stopped at the newline, so a
        # recipe line (indented) and a continuation line cannot both match, and
        # `build: ensure-rebrew ensure-uv web-build` is one target, not three.
        targets = set(re.findall(r"^([A-Za-z][A-Za-z0-9_-]*):[^\n]*$", _MAKEFILE, re.MULTILINE))
        assert len(targets) > 30, f"only {len(targets)} targets parsed out of the Makefile"
        undeclared = sorted(targets - phony)
        assert not undeclared, (
            f"targets make may treat as up to date instead of running: {undeclared}"
        )

        # The other direction is a typo rather than a hazard, but it is the same
        # hand-maintained list: a `.PHONY` name no rule defines is a thing a
        # reader is told to run that does not exist.
        stale = sorted(phony - targets)
        assert not stale, f".PHONY names targets the Makefile does not define: {stale}"

    def test_the_build_recipe_pins_the_backend_and_clears_stale_artifacts(self) -> None:
        """`uv build` resolves PEP 517 build requirements outside uv.lock, so
        an unconstrained `setuptools>=` is a floor, not a pin: the artifact
        bytes follow whatever PyPI served that day. Without --clear a wheel
        from an earlier version stays in dist/ beside the new one."""
        recipe = _MAKEFILE.split("\nbuild:", 1)[1].split("\n\n", 1)[0]
        assert "--build-constraints build-constraints.txt" in recipe, (
            "the build recipe does not pin the PEP 517 backend"
        )
        assert "--clear" in recipe, "the build recipe keeps artifacts from an earlier version"

    def test_the_build_constraints_file_pins_every_backend_exactly(self) -> None:
        """An exact `==` per backend is what makes the constraint a pin; a
        floor here reproduces the float the file exists to stop."""
        pins = _constraint_requirements()
        assert pins, "build-constraints.txt names no backend, so it pins nothing"
        for pin in pins:
            assert "==" in pin.split()[0], f"not an exact pin: {pin}"
            assert "--hash=sha256:" in pin, f"not pinned by hash: {pin}"

    def test_the_build_constraints_pin_the_declared_backend(self) -> None:
        """The constraints file is a second source of truth for the backend
        version, so it can contradict the hashed wheel pyproject.toml names.
        setuptools 77 is the first release implementing PEP 639, which the
        SPDX license field needs; validating against an older backend fails."""
        manifest = _pyproject()
        (backend,) = manifest["build-system"]["requires"]
        wheel = re.fullmatch(
            r"setuptools @ https://files\.pythonhosted\.org/\S+/setuptools-([0-9.]+)-py3-none-any"
            r"\.whl#sha256=[0-9a-f]{64}",
            backend,
        )
        assert wheel, f"[build-system] requires names no hashed setuptools wheel: {backend}"
        pins = {
            pin.split()[0].removeprefix("setuptools==")
            for pin in _constraint_requirements()
            if pin.startswith("setuptools==")
        }
        assert pins == {wheel[1]}, f"build-constraints.txt pins {pins}, pyproject.toml {wheel[1]}"
        assert tuple(int(p) for p in wheel[1].split(".")) >= (77,), "below PEP 639 support"

    def test_source_date_epoch_defaults_to_the_commit_not_the_clock(self) -> None:
        assert "git log -1 --format=%ct" in _MAKEFILE
        assert "date +%s" not in _MAKEFILE

    def test_an_empty_source_date_epoch_is_treated_as_unset(self) -> None:
        """`SOURCE_DATE_EPOCH=` is "not configured", not a stamp.

        `?=` treats an empty environment value as set, so the empty string
        reached setuptools (`int('')` -> ValueError out of bdist_wheel, a
        traceback in place of an artifact) and the normalizer alike. The
        Makefile must treat empty exactly as unset and fall through to the
        git/fallback logic, in both spellings.
        """
        assert "ifeq ($(strip $(SOURCE_DATE_EPOCH)),)" in _MAKEFILE, (
            "an empty SOURCE_DATE_EPOCH is exported verbatim instead of "
            "falling through to the commit/fallback stamp"
        )

    def test_an_unreadable_head_commit_announces_the_fallback_stamp(self) -> None:
        """A tree with no readable HEAD commit stamps 1980-01-01, and said so nowhere.

        The fallback existed so an sdist unpack could be rebuilt, but `build`
        and `web-build` stayed silent: a release stamped with
        FALLBACK_SOURCE_DATE_EPOCH looked exactly like one stamped with its
        commit.  The variable's shell must print the warning to stderr when
        `git log` fails or prints nothing; a status check, not a text match on
        the output, so an empty-but-successful readout warns too.
        """
        assert "FALLBACK_SOURCE_DATE_EPOCH=$(FALLBACK_SOURCE_DATE_EPOCH)" in _MAKEFILE, (
            "the fallback stamp is taken without printing the value it stamps with"
        )
        assert '&& [ -n "$$out" ]' in _MAKEFILE, (
            "the stamp's shell does not check status and non-emptiness, so an "
            "empty successful git log readout would stamp silently"
        )
        # The git error itself must reach the log, not only the generic
        # fallback warning: discarding stderr (`2>/dev/null`) hid whether
        # git was missing, not a repository, or refusing HEAD, so the
        # fallback read as a plain "no readable HEAD" with nothing to act on.
        assert "git log -1 --format=%ct 2>/dev/null" not in _MAKEFILE, (
            "the stamp discards git's own error, so a fallback stamp names "
            "no readable HEAD but never says why git could not read it"
        )
        assert "see any git error above" in _MAKEFILE, (
            "the fallback warning does not point at the git error it now keeps"
        )

    @pytest.mark.skipif(os.name == "nt", reason="Windows has no POSIX mode bits to pin")
    def test_the_normalized_sdist_lands_at_the_wheel_mode(self) -> None:
        """mkstemp creates 0600, and the rename published it: the wheel
        beside the sdist landed 0644 under the recipe's pinned umask while
        the normalized sdist was readable only by its builder. The bytes
        agreed; the file's own mode did not follow the pin the recipe
        exists to enforce."""
        normalize = _normalizer()
        with _scratch_dir() as td:
            archive = Path(td) / "run.tar.gz"
            _build_sdist(archive, 1_600_000_000, 1000)
            normalize.normalize_archive(archive, EPOCH)
            assert stat.S_IMODE(archive.stat().st_mode) == 0o644

    def test_normalizing_twice_yields_the_same_bytes(self) -> None:
        """The point of the normalizer: the host metadata it strips is the
        only thing left that can differ between two builds."""
        normalize = _normalizer()
        with _scratch_dir() as td:
            digests = []
            for index, (mtime, uid) in enumerate(((1_600_000_000, 1000), (1_700_000_000, 0))):
                archive = Path(td) / f"run{index}.tar.gz"
                _build_sdist(archive, mtime, uid)
                normalize.normalize_archive(archive, EPOCH)
                digests.append(archive.read_bytes())
            assert digests[0] == digests[1]

    def test_normalizing_the_same_archive_twice_converges_and_leaves_no_temp(self) -> None:
        """Idempotency: rerunning over its own output is a fixed point, and the
        temp file is unique per run so a retry/concurrency cannot interleave.
        """
        normalize = _normalizer()
        with _scratch_dir() as td:
            archive = Path(td) / "run.tar.gz"
            _build_sdist(archive, 1_600_000_000, 1000)
            normalize.normalize_archive(archive, EPOCH)
            first = archive.read_bytes()
            normalize.normalize_archive(archive, EPOCH)
            assert archive.read_bytes() == first
            assert [p.name for p in Path(td).iterdir()] == ["run.tar.gz"]

    def test_the_normalized_sdist_strips_generated_metadata(self) -> None:
        """setuptools writes setup.cfg and egg-info/SOURCES.txt after
        MANIFEST.in is read, so no prune reaches them; the normalizer is
        the rewrite that can. A member deeper than the root named
        setup.cfg is package data, not metadata, and stays."""
        normalize = _normalizer()
        with _scratch_dir() as td:
            archive = Path(td) / "recoverage-1.6.0.tar.gz"
            _build_sdist(archive, EPOCH, 1000)
            # Append the two generated members plus a non-generated namesake.
            raw = gzip.decompress(archive.read_bytes())

            members = []
            with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as src_tar:
                for m in src_tar:
                    h = src_tar.extractfile(m) if m.isreg() else None
                    members.append((m.name, h.read() if h else None))
            members.append((f"{_ROOT_NAME}/setup.cfg", b"[egg_info]\ntag_date = 0\n"))
            members.append(
                (f"{_ROOT_NAME}/src/recoverage.egg-info/SOURCES.txt", b"pyproject.toml\n")
            )
            members.append((f"{_ROOT_NAME}/src/recoverage.egg-info", None))
            members.append((f"{_ROOT_NAME}/src/recovery/setup.cfg", b"shipped\n"))
            with tarfile.open(archive, "w:gz") as out_tar:
                for name, body in members:
                    info = tarfile.TarInfo(name)
                    if body is None:
                        info.type = tarfile.DIRTYPE
                    else:
                        info.size = len(body)
                        out_tar.addfile(info, io.BytesIO(body))
                        continue
                    out_tar.addfile(info)
            normalize.normalize_archive(archive, EPOCH)
            with tarfile.open(archive) as check_tar:
                names = {m.name for m in check_tar.getmembers()}
            assert f"{_ROOT_NAME}/setup.cfg" not in names, (
                "generated setup.cfg shipped in the sdist"
            )
            assert not any(n.endswith("SOURCES.txt") for n in names), (
                "generated SOURCES.txt shipped in the sdist"
            )
            assert not any(n.endswith(".egg-info") for n in names), (
                "generated egg-info directory shipped in the sdist"
            )
            assert f"{_ROOT_NAME}/src/recovery/setup.cfg" in names, (
                "a nested setup.cfg data file was stripped"
            )

    def test_normalized_members_carry_the_stamp_and_no_owner(self) -> None:
        normalize = _normalizer()
        with _scratch_dir() as td:
            archive = Path(td) / "run.tar.gz"
            _build_sdist(archive, 1_600_000_000, 1000)
            normalize.normalize_archive(archive, EPOCH)
            with tarfile.open(archive) as tar:
                members = tar.getmembers()
                bodies = {
                    m.name: member.read()
                    for m in members
                    if m.isreg() and (member := tar.extractfile(m)) is not None
                }

        assert [m.name for m in members] == sorted(m.name for m in members)
        for member in members:
            assert member.mtime == EPOCH
            assert (member.uid, member.gid, member.uname, member.gname) == (0, 0, "", "")
        modes = {member.name: stat.S_IMODE(member.mode) for member in members}
        assert modes[_ROOT_NAME] == 0o755
        # A data file that arrived executable is still data: its mode must not
        # come from the checkout that happened to build it.
        assert modes[f"{_ROOT_NAME}/src/recovery"] == 0o644
        assert modes[f"{_ROOT_NAME}/pyproject.toml"] == 0o644
        assert modes[f"{_ROOT_NAME}/.github/actions/uv-sync/uv_sync.sh"] == 0o755
        # Tracked executable in the index, like uv_sync.sh: recorded executable
        # by path even when it arrived 0644. The 100644 clone script (run via
        # `bash script`) stays data even when the checkout that built the
        # fixture had it executable.
        assert modes[f"{_ROOT_NAME}/tools/gen_full_fold.py"] == 0o755
        assert modes[f"{_ROOT_NAME}/tools/ci_clone_rebrew.sh"] == 0o644
        assert bodies == {name: body for name, _, body in _ENTRIES if body is not None}

    def test_normalized_modes_do_not_depend_on_the_input_modes(self) -> None:
        """The same contents with every input mode flipped normalize alike.

        Keying the output mode on the incoming member's executable bit made
        the sdist bytes a function of the checkout's file modes: two builds
        of one commit whose trees differed only in stray exec bits shipped
        different archives (verified by a double build varying nothing else).
        """
        normalize = _normalizer()
        with _scratch_dir() as td:
            archives = []
            for index, flip in enumerate((lambda mode: mode, lambda mode: mode ^ 0o111)):
                archive = Path(td) / f"run{index}.tar.gz"
                _build_sdist(archive, 1_600_000_000, 1000, flip=flip)
                normalize.normalize_archive(archive, EPOCH)
                archives.append(archive.read_bytes())
            assert archives[0] == archives[1]

    def test_the_normalizer_refuses_to_run_without_a_stamp(self) -> None:
        normalize = _normalizer()
        with _scratch_dir() as td:
            archive = Path(td) / "run.tar.gz"
            _build_sdist(archive, 1_600_000_000, 1000)
            before = archive.read_bytes()
            saved = os.environ.pop("SOURCE_DATE_EPOCH", None)
            try:
                assert normalize.main(["normalize_sdist.py", td]) == 2
            finally:
                if saved is not None:
                    os.environ["SOURCE_DATE_EPOCH"] = saved
            assert archive.read_bytes() == before, "a refused run still rewrote the archive"

    @pytest.mark.parametrize(
        "raw",
        [
            "abc",
            "17.5",
            "1_700_000_000",  # int() reads this as 1700000000
            " 1700000000",  # str.strip is not applied here
            # Arabic-Indic digits, which int() reads as 1700000000 too. Spelled
            # as escapes so the lint rule that flags confusable characters does
            # not fire on the very string this test is about.
            "\u0661\u0667\u0660\u0660\u0660\u0660\u0660\u0660\u0660\u0660",
            "\N{SUPERSCRIPT TWO}",  # a digit to str.isdigit, not to int()
            "1700000000 ",
        ],
    )
    def test_the_stamp_parser_takes_ascii_decimal_only(self, raw: str) -> None:
        """A stamp that is not a plain ASCII run is refused, not coerced.

        `str.isdigit` accepts every Unicode decimal digit and every superscript,
        so a value pasted through a non-ASCII locale became a DIFFERENT epoch
        and stamped every member with it, and a superscript raised out of
        `int()` as a traceback instead of the refusal this is.
        """
        normalize = _normalizer()
        with _scratch_dir() as td:
            archive = Path(td) / "run.tar.gz"
            _build_sdist(archive, 1_600_000_000, 1000)
            before = archive.read_bytes()
            with pytest.MonkeyPatch.context() as mp:
                mp.setenv("SOURCE_DATE_EPOCH", raw)
                assert normalize.main(["normalize_sdist.py", td]) == 2
            assert archive.read_bytes() == before, "a refused run still rewrote the archive"

    @pytest.mark.parametrize(
        ("raw", "accepted"),
        [
            ("-1", True),  # 1969-12-31T23:59:59Z: inside datetime's range
            ("-62135596800", True),  # 0001-01-01T00:00:00Z, the floor
            ("-62135596801", False),  # one second below the floor
            ("253402300800", False),  # one second past 9999-12-31T23:59:59Z
        ],
    )
    def test_a_signed_stamp_is_judged_by_range_not_spelling(self, raw: str, accepted: bool) -> None:
        """A pre-1970 stamp is a timestamp; only the range refuses it.

        The spelling test used to refuse every ``-`` outright, so ``-1``
        died as "not a Unix timestamp" while ``bundled_js_inventory``'s
        parser (sign admitted, full ``datetime`` range) rendered it, and
        the two tools disagreed on whether one ``SOURCE_DATE_EPOCH`` was a
        stamp.  The range both tools share is now the refusal here too:
        tarfile writes a negative member mtime fine (the zero-padded arm
        beside this one proves it renders), so a second inside the range
        normalizes and one outside refuses without rewriting.
        """
        normalize = _normalizer()
        with _scratch_dir() as td:
            archive = Path(td) / "run.tar.gz"
            _build_sdist(archive, 1_600_000_000, 1000)
            before = archive.read_bytes()
            with pytest.MonkeyPatch.context() as mp:
                mp.setenv("SOURCE_DATE_EPOCH", raw)
                assert (normalize.main(["normalize_sdist.py", td]) == 0) is accepted
            if not accepted:
                assert archive.read_bytes() == before, "a refused run still rewrote the archive"
            else:
                with tarfile.open(archive, "r:gz") as tar:
                    assert all(m.mtime == int(raw) for m in tar), "the archive was not stamped"

    @pytest.mark.parametrize(
        ("raw", "expected"),
        [
            ("0" * 5000 + str(EPOCH), "2001-09-09T01:46:40Z"),
            ("0" * 5000, "1970-01-01T00:00:00Z"),
            ("-" + "0" * 5000 + "1", "1969-12-31T23:59:59Z"),
        ],
    )
    def test_a_zero_padded_stamp_past_the_int_limit_parses(
        self, monkeypatch: pytest.MonkeyPatch, raw: str, expected: str
    ) -> None:
        """Leading zeros are padding, not digits the stamp carries.

        ``int()`` refuses a run past its digit limit (4300) however many
        zeros lead it, so ``created`` refused ``"0" * 5000 + "1700000000"``
        as "not a Unix timestamp" while the request-path parse of the
        same number accepted it.  ``created`` strips the padding first;
        a run of significant digits past the limit still refuses.
        """
        spec = importlib.util.spec_from_file_location(
            "bundled_js_inventory", _ROOT / "tools" / "bundled_js_inventory.py"
        )
        assert spec and spec.loader
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        monkeypatch.setenv("SOURCE_DATE_EPOCH", raw)
        assert module.created() == expected
        monkeypatch.setenv("SOURCE_DATE_EPOCH", "9" * 5000)
        with pytest.raises(module.InventoryError, match="SOURCE_DATE_EPOCH"):
            module.created()

    def test_one_unreadable_archive_does_not_stop_the_others(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """A corrupt sdist is named and the rest of the run still normalizes.

        The loop reported every archive it had already normalized and then died
        on the first one it could not read, with a traceback naming neither the
        archive nor the errno, and never reported the ones after it.  `make
        build` reads a non-zero exit as the whole step failing, so the exit code
        is unchanged; what changed is that the failure names its archive and a
        readable sibling beside it is still normalized instead of being lost to
        the first failure.
        """
        normalize = _normalizer()
        with _scratch_dir() as td:
            good = Path(td) / "good.tar.gz"
            bad = Path(td) / "bad.tar.gz"
            _build_sdist(good, 1_600_000_000, 1000)
            before = good.read_bytes()
            bad.write_bytes(gzip.compress(b"x" * 5000)[:80])  # truncated deflate
            with pytest.MonkeyPatch.context() as mp:
                mp.setenv("SOURCE_DATE_EPOCH", str(EPOCH))
                assert normalize.main(["normalize_sdist.py", td]) == 1
            assert "bad.tar.gz" in capsys.readouterr().err, (
                "the refusal does not name the archive it could not read"
            )
            assert good.read_bytes() != before, "the readable sibling was left as it was"
            with tarfile.open(good, "r:gz") as tar:
                assert all(m.mtime == EPOCH for m in tar), "the sibling was left unstamped"


class TestPublisherReplaceRetry:
    """The four generator publishers share one Windows rename retry."""

    def test_publishers_route_the_rename_through_the_retry(self) -> None:
        """No generator publisher renames onto its output with a bare replace.

        Windows refuses a rename onto a target another process still
        holds open where POSIX renames unconditionally; the SBOM tool
        already retried that refusal, so the other publishers (the fold
        table, the oxlint preset, the vendor manifest, the sdist
        normalizer) use the same shared ``replace_with_retry`` instead
        of failing the publish on a transient lock.
        """
        for name in (
            "gen_full_fold.py",
            "flatten_rikalabs_strict.py",
            "vendor_manifest.py",
            "normalize_sdist.py",
        ):
            text = (_ROOT / "tools" / name).read_text(encoding="utf-8")
            assert "replace_with_retry(" in text, name
            assert ".replace(" not in text.replace("replace_with_retry(", ""), name

    def test_the_retry_clears_a_transient_windows_refusal(self, tmp_path: Path) -> None:
        """Two sharing violations then success publish; off ``nt`` they propagate."""
        sys.path.insert(0, str(_ROOT / "tools"))
        try:
            from _publish_lock import replace_with_retry
        finally:
            sys.path.remove(str(_ROOT / "tools"))
        src = tmp_path / "tmp"
        dst = tmp_path / "out"
        src.write_text("payload", encoding="utf-8")
        real_replace = Path.replace
        calls: list[int] = []

        def locked_twice(path: Path, target: Path) -> Path:
            calls.append(1)
            if len(calls) <= 2:
                raise PermissionError(13, "Permission denied")
            return real_replace(path, target)

        original_name = os.name
        original_replace = Path.replace
        Path.replace = locked_twice  # ty: ignore[invalid-assignment] - simulated refusal
        try:
            os.name = "posix"
            with pytest.raises(PermissionError):
                replace_with_retry(src, dst)
            assert len(calls) == 1
            os.name = "nt"  # ty: ignore[invalid-assignment] - simulated platform
            replace_with_retry(src, dst)
        finally:
            os.name = original_name
            Path.replace = original_replace
        assert dst.read_text(encoding="utf-8") == "payload"
        assert len(calls) == 3  # 1 posix refusal + 1 nt refusal + 1 nt success
