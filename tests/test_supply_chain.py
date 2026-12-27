"""Tests for how the tree pins what it depends on.

Rebrew is a hash-pinned public wheel. Its source tag and full commit are
retained in the optional developer clone helper. Nothing in the package code
runs at test time to check that fetch,
so these pin the invariants a pin can break without any code changing: two
mechanisms that disagree about which rebrew is the dependency, a Makefile
whose pin has drifted from the script CI runs, a runner toolchain version
that has drifted from the manifest that declares it, and a checked-in copy
of a third-party preset whose license and origin are no longer recorded.
"""

from __future__ import annotations

import ast
import base64
import functools
import hashlib
import importlib.metadata
import importlib.util
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tomllib
from itertools import pairwise
from pathlib import Path
from types import ModuleType
from typing import Any, ClassVar

import pytest
from conftest import skip_or_fail_without_bun

_ROOT = next(p for p in Path(__file__).resolve().parents if (p / "pyproject.toml").is_file())
_CI_YML = _ROOT / ".github" / "workflows" / "ci.yml"
_CLONE_SCRIPT = _ROOT / "tools" / "ci_clone_rebrew.sh"
_MAKEFILE = _ROOT / "Makefile"
_README = _ROOT / "README.md"
_PACKAGE_JSON = _ROOT / "package.json"
_BUN_LOCK = _ROOT / "bun.lock"
_MANIFEST = _ROOT / "pyproject.toml"
_TSCONFIG = _ROOT / "web" / "tsconfig.json"
# The two update bots. Renovate reads the Python and JavaScript manifests,
# Dependabot the action pins; tests/test_supply_chain.py holds the split.
_RENOVATE = _ROOT / "renovate.json"
_DEPENDABOT = _ROOT / ".github" / "dependabot.yml"
_PYTHON_VERSION = _ROOT / ".python-version"
_NODE_VERSION = _ROOT / ".node-version"
_FLATTEN = _ROOT / "tools" / "flatten_rikalabs_strict.py"
_DERIVED_PRESET = _ROOT / "tools" / "oxlint" / "rikalabs-strict.json"
# Third-party code copied into the repo, and the record of what that copy is.
_VENDOR_TREE = _ROOT / "tools" / "oxlint" / "anti-slop"
_VENDOR_MANIFEST = _ROOT / "tools" / "oxlint" / "anti-slop.manifest.json"
# The relumea-brand copies (web/app/system/, status_colors.py, the favicon and
# the shipped fonts) and the record of their upstream and per-file digests.
_BRAND_SOURCE = _ROOT / "brand-source.json"
# The shipped font copies: brand files with an OFL grant in NOTICE, shipped
# as binary assets no other provenance record reached.
_BRAND_FONT_ASSETS = (
    "src/recoverage/assets/archivo-display-ext.woff2",
    "src/recoverage/assets/archivo-display.woff2",
    "src/recoverage/assets/archivo-ext.woff2",
    "src/recoverage/assets/archivo.woff2",
    "src/recoverage/assets/jetbrains-mono-ext.woff2",
    "src/recoverage/assets/jetbrains-mono.woff2",
    "src/recoverage/assets/national-park-ext.woff2",
    "src/recoverage/assets/national-park.woff2",
)
# The one place a CI job may fetch the sibling. A job may not clone rebrew
# itself, and the action may not carry a pin: tools/ci_clone_rebrew.sh owns it.
_SIBLING_ACTION = _ROOT / ".github" / "actions" / "sibling-rebrew" / "action.yml"

# Declared distributions that are correct without ever appearing in an import
# statement, and the mechanism that runs them instead. Every entry needs a
# reason: an unexplained one is how a genuinely stale declaration survives.
_CLI_ONLY = {
    "ty": "the type gate invokes it as `ty check`, never imports it",
    "ruff": "the lint gate invokes it as `python -m ruff`, never imports it",
    "pytest-playwright": (
        "a pytest plugin, loaded by entry point, that supplies the `page` "
        "fixture every test in tests/test_playwright.py takes (and the page "
        "assertion via playwright's own expect); without it that file "
        "collects and runs nothing"
    ),
}

# The same for devDependencies, which reach the build without an import: a bin
# on a script's command line, a `types` entry the type checker resolves, or a
# file under node_modules a build step names. Same rule, same reason each.
_JS_CLI_ONLY = {
    "oxlint": "the `oxlint` binary the lint:js script runs",
    "vite": "the `vite` binary the build:web and dev:web scripts run",
    "@types/node": "the `node` entry in web/tsconfig.json's `types` array",
    "@biomejs/biome": "tools/lint_html.py runs the local Biome launcher",
    "@rikalabs/oxlint-standards": (
        "tools/flatten_rikalabs_strict.py reads its preset, and oxlint.config.ts "
        "names the plugin under node_modules"
    ),
    "@shadcn/lint": (
        "oxlint.config.ts names node_modules/@shadcn/lint/dist/index.js as the "
        "`shadcn` JS plugin the lint:js script loads"
    ),
}

# A module specifier in a JS, TS or CSS source: `from "x"`, `import "x"`,
# `import("x")`, `require("x")`, or a stylesheet's `@import "x"`.
_JS_SPECIFIER_RE = re.compile(
    r"""(?:\bfrom|\bimport|\brequire)\s*\(?\s*["'](?P<module>[^"']+)["']|@import\s+["'](?P<css>[^"']+)["']"""
)

# A CI job header: two spaces, a name, a colon, and nothing else on the line.
_JOB_RE = re.compile(r"^  (?P<name>[a-z][a-z0-9-]*):$", re.MULTILINE)
# A job step that reaches the pinned script: the composite action, which
# calls it, or a direct `run:` of the script itself.
_ACTION_USE_RE = re.compile(r"\.github/actions/sibling-rebrew|tools/ci_clone_rebrew\.sh")
_PINS = {"REBREW_REF": "v6.191.0", "REBREW_SHA": "7d3d058ef64ad9ec7dbbdaa446f4bc4087cf3843"}
_REBREW_ARCHIVE = "https://github.com/maci0/rebrew/archive/refs/tags/v6.191.0.tar.gz"
_REBREW_HASH = "79f2244a51411ff69999f29f6c05800848ee8a0dcc045a477e267396b457415e"
# Qualified native wheel for normal GIL CPython 3.15 on glibc linux x86_64.
# The marker cannot name glibc or the free-threaded ABI.
_FLIRT_WHEEL = (
    "https://github.com/maci0/lancelot/releases/download/"
    "python-flirt-v0.10.2-relumea.1/"
    "python_flirt-0.10.2%2Brelumea.1-cp315-cp315-manylinux_2_28_x86_64.whl"
    "#sha256=d5ba895cf144a69be1e93d7ff6edecd403660a9b544d1050c3e024569e9a055a"
)
_FLIRT_SDIST = (
    "https://github.com/maci0/lancelot/releases/download/"
    "python-flirt-v0.10.2-relumea.1/"
    "python_flirt-0.10.2%2Brelumea.1.tar.gz"
    "#sha256=5ad7a93c992d33478d97b8ce874fa7d5b92a121a949cd2a7e8f589e1a48fff01"
)
_FLIRT_MARKER = (
    "sys_platform == 'linux' and platform_machine == 'x86_64' "
    "and implementation_name == 'cpython' and python_version == '3.15'"
)
_FLIRT_PORTABLE_MARKER = (
    "sys_platform != 'linux' or platform_machine != 'x86_64' "
    "or implementation_name != 'cpython' or python_version != '3.15'"
)
_FLIRT_MODULE_HASH = "4bca0775a106b1e7ff0ed162ddcbe69872f0261ca90d942b73cbe59093f1467c"
_FLIRT_OVERRIDE = f"python-flirt @ {_FLIRT_WHEEL} ; {_FLIRT_MARKER}"
_FLIRT_PORTABLE = f"python-flirt @ {_FLIRT_SDIST} ; {_FLIRT_PORTABLE_MARKER}"
# How a job names the composite action that fetches the sibling checkout.
_SIBLING_ACTION_STEP = "uses: ./.github/actions/sibling-rebrew"
# What _git_lines returns for a tree git cannot answer for. A check that read
# an empty result instead would pass on a tree that is not a work tree at all.
_NO_GIT = "<git unavailable>"

# The test modules [tool.ty.src] `include` does not name, and what each one is
# waiting on. This is the deferral list, not an approval: a module is here
# because it does not pass the gate yet, and the reason says which finding
# keeps it out. Every entry is one a `make test-one` pass can retire, and
# retiring one means deleting its line here. A new test module cannot join
# tests/ without a decision, because this dict and the gate have to agree
# (TestPythonAnalysisIsEnforced::test_a_new_test_module_cannot_join_untyped).
_UNTYPED_TEST_MODULES = {
    "test_api.py": "untyped WSGI request helpers and a read that cannot be narrowed",
    "test_cli.py": "stub buffers passed where the stdlib declares a concrete buffer type",
    "test_fuzz.py": "a campaign whose token lists and status arguments vary per surface",
    "test_lifecycle.py": "monkeypatched attributes on rebrew's modules, which carry no py.typed",
    "test_perf.py": "counting stand-ins installed over module-level functions",
    "test_playwright.py": "playwright ships no py.typed, so every page object is Any",
    "test_potato.py": "direct writes into the private grid cache and unannotated helpers",
    "test_server.py": "the largest module in the suite; its fixtures are not annotated yet",
}


def _bun_lock() -> dict[str, Any]:
    """bun.lock parsed, which is JSONC rather than the JSON bun.lock claims to be.

    Every entry block ends with a trailing comma, so `json.loads` rejects the
    file outright. Only the commas before a closing brace or bracket are
    removed; nothing else is rewritten, so a syntax bun ever adds beyond that
    fails these tests loudly instead of being skipped.
    """
    # Memoized (``functools.lru_cache`` on the helper below): the lockfile is
    # read once per gate that asserts over it, and re-parsing 56 KB of JSONC
    # per test was pure repeat work over a file nothing in the run rewrites.
    return _bun_lock_parsed()


@functools.lru_cache(maxsize=1)
def _bun_lock_parsed() -> dict[str, Any]:
    text = re.sub(r",(\s*[}\]])", r"\1", _BUN_LOCK.read_text(encoding="utf-8"))
    return json.loads(text)


def _project_toml() -> dict[str, Any]:
    """`pyproject.toml` parsed, read once per gate that asserts over it.

    ~1.3 ms of read+parse per call, paid by a dozen tests (the ty/ruff
    config gates re-parse it per rule via `_ty`/`_ruff`); no test in the
    run rewrites the file, and none mutates the returned dict."""
    return _project_toml_parsed()


@functools.lru_cache(maxsize=1)
def _project_toml_parsed() -> dict[str, Any]:
    return tomllib.loads(_MANIFEST.read_text(encoding="utf-8"))


def _uv_lock() -> dict[str, Any]:
    """`uv.lock` parsed, read once per gate that asserts over it.

    ~11 ms of read+parse per call over 150 KB, paid by every lock gate;
    no test in the run rewrites the file, and none mutates the result."""
    return _uv_lock_parsed()


@functools.lru_cache(maxsize=1)
def _uv_lock_parsed() -> dict[str, Any]:
    return tomllib.loads((_ROOT / "uv.lock").read_text(encoding="utf-8"))


def _jobs() -> dict[str, str]:
    """Workflow text per job name, so a check is scoped to the job that needs it.

    Each job runs to the next header, and the last one to the end of the file:
    `pairwise` alone would key the final job under the name of the job before
    it, and bound its text where the last one starts, so a check scoped to the
    final job would find nothing to read.
    """
    # Memoized the same way: a dozen gates slice the same workflow, and the
    # slice is a pure function of a file no test in the run rewrites.
    return dict(_jobs_sliced())


@functools.lru_cache(maxsize=1)
def _jobs_sliced() -> tuple[tuple[str, str], ...]:
    text = _CI_YML.read_text(encoding="utf-8")
    starts = [(m.group("name"), m.start()) for m in _JOB_RE.finditer(text)]
    ends = [end for _, (_, end) in pairwise(starts)] + [len(text)]
    return tuple((name, text[start:end]) for (name, start), end in zip(starts, ends, strict=True))


def _vendor_manifest_module() -> ModuleType:
    """`tools/vendor_manifest.py`, imported so the tree has one definition of
    what it records.  `tools/` is a script directory rather than a package, so
    the loader is how a test reaches in.
    """
    return _vendor_manifest_module_loaded()


@functools.lru_cache(maxsize=1)
def _vendor_manifest_module_loaded() -> ModuleType:
    path = _ROOT / "tools" / "vendor_manifest.py"
    spec = importlib.util.spec_from_file_location("vendor_manifest", path)
    assert spec and spec.loader, "tools/vendor_manifest.py is not importable"
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _default(text: str, var: str) -> str:
    """The default value of `${VAR:-default}` (shell) or `VAR ?= default` (make)."""
    shell = re.search(rf'^{var}="\$\{{{var}:-([^}}]+)\}}"', text, re.MULTILINE)
    if shell:
        return shell.group(1)
    make = re.search(rf"^{var} \?= (\S+)", text, re.MULTILINE)
    assert make, f"{var} has no default in the file"
    return make.group(1)


class TestRbrewPin:
    def test_the_sibling_is_never_tracked_inside_the_tree(self) -> None:
        """`rebrew` belongs at `../rebrew`, and a tracked copy in-tree is broken.

        Normal installs resolve the hash-pinned public release archive from
        pyproject.toml and never read a sibling checkout; explicit upstream
        development resolves `../rebrew` OUTSIDE the tree. An in-tree
        `rebrew` is therefore not a second way to supply the dependency: it
        is a path no install reads, and a link sitting in the tree reads as a
        solved bootstrap. Committed, it is worse: a symlink stores one
        machine's absolute path, so it dangles in CI and in every other
        contributor's clone. One slipped in under a commit about served
        verify-result counts, which is what this holds against.
        """
        link = _ROOT / "rebrew"
        assert not link.is_symlink() and not link.exists(), (
            "an in-tree ./rebrew is present: normal installs resolve the "
            "hash-pinned public release archive and explicit upstream "
            "development resolves ../rebrew outside the tree, so this link "
            "does nothing and only looks like a bootstrap that works. "
            "Committed it is worse — it stores one machine's absolute path "
            "and dangles in CI and in every other clone. Link ../rebrew instead"
        )
        ignore = (_ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
        assert any(line.strip() == "/rebrew" for line in ignore), (
            ".gitignore no longer ignores an in-tree /rebrew, so the link this test "
            "refuses comes back under the next `git add .`"
        )

    def test_ci_installs_the_public_wheel_without_a_sibling(self) -> None:
        """CI must exercise the same artifact as a normal uv/pip installation."""
        sync_step = "uses: ./.github/actions/uv-sync"
        installing = {n: b for n, b in _jobs().items() if "uv sync" in b or sync_step in b}
        assert installing, "no CI job runs uv sync"
        for name, body in installing.items():
            assert _SIBLING_ACTION_STEP not in body, f"job {name} still needs a sibling"
            assert "tools/ci_clone_rebrew.sh" not in body, f"job {name} clones upstream"
            assert not re.search(r"git clone.*rebrew", body), f"job {name} clones upstream"
            for var in _PINS:
                assert var not in body, f"job {name} carries a separate {var} pin"

    def test_the_sibling_action_carries_no_pin(self) -> None:
        """The action is a caller, not a second place to write the pin.

        A `ref`/`sha` input on the action would restore the moving commit the
        script's tag-and-SHA check exists to reject, so the action may only
        pass through a clone URL.
        """
        action = _SIBLING_ACTION.read_text(encoding="utf-8")
        assert "tools/ci_clone_rebrew.sh" in action, "the action no longer runs the pinned script"
        for var in _PINS:
            assert var not in action, f"the action carries {var}; the script owns the pin"
        inputs = action.split("inputs:", 1)[1].split("runs:", 1)[0] if "inputs:" in action else ""
        assert "ref" not in inputs and "sha" not in inputs.lower(), (
            "the action takes a ref/sha input; that is a second pin"
        )

    def test_the_sibling_checkout_is_cached_on_the_script_that_pins_it(self) -> None:
        """The destination is restored from a cache the pin invalidates.

        Every job that runs `uv sync` materializes the same commit, so a run
        cloned it once per job: one identical network round trip per job (the
        `test` matrix runs one per OS), each with the script's three attempts
        behind it, for a tree that is the same every time. The count is what
        the sibling-rebrew step saves, so it is read off the workflow rather
        than written here: a job added without the step is a gap, and a job
        added WITH it is a round trip this cache exists to remove. The key
        hashes `tools/ci_clone_rebrew.sh`, so the cache holds exactly the
        commit the script pins and a pin bump misses it.

        There is deliberately no `restore-keys` fallback: an older rebrew that
        still resolves is the dependency failure the tag-and-commit check
        exists to catch, and a cache that can serve it reopens exactly that
        hole. The key is a hash of the script, so it carries no pin of its own.
        """
        action = _SIBLING_ACTION.read_text(encoding="utf-8")
        assert "actions/cache@" in action, "the sibling checkout is not cached"
        cache = re.search(r"uses: actions/cache@[^\n]*\n(?P<block>(?:\s{4,}[^\n]*\n)+)", action)
        assert cache, "the action's cache step has no block to read"
        block = cache.group("block")
        assert "hashFiles('tools/ci_clone_rebrew.sh')" in block, (
            "the cache key does not hash the script; a pin bump would restore the old rebrew"
        )
        assert "restore-keys" not in block, (
            "the sibling cache has a fallback key; an older rebrew is the failure the pin catches"
        )
        for var in _PINS:
            assert var not in block, f"the sibling cache key carries {var}; the script owns the pin"
        assert "steps.cache-rebrew.outputs.cache-hit" in action, (
            "the sibling cache never reports its exact-hit verdict, so a "
            "miss reads as clone time with nothing naming it"
        )
        assert action.count("Report sibling rebrew cache verdict") == 1, (
            "the sibling cache verdict step is missing or duplicated"
        )

    def test_a_destination_already_at_the_pin_is_kept(self) -> None:
        """A restored or already-cloned checkout is not re-cloned, and is verified first.

        The cache restore puts the destination on disk before the script runs,
        so without this the script would delete it and fetch the same commit
        over the network on every job, cache hit or miss. The accept path is
        the same test the clone is held to: HEAD has to be the pinned commit
        and the tree has to be clean, so a stale cache entry falls through to
        the clone rather than being served as the pin.
        """
        script = _CLONE_SCRIPT.read_text(encoding="utf-8")
        accept = re.search(
            r'if \[ -e "\$\{dest\}/\.git" \]; then\n(?P<block>(?:(?!^fi$)[^\n]*\n)*)^fi$',
            script,
            re.MULTILINE,
        )
        assert accept, "the script has no already-at-the-pin path"
        block = accept.group("block")
        assert 'have_sha}" = "${REBREW_SHA}"' in block, (
            "the accept path does not compare HEAD against the pinned commit"
        )
        assert "status --porcelain" in block, (
            "the accept path keeps a checkout with uncommitted changes in it"
        )
        assert block.index("have_sha") < block.index("exit 0"), (
            "the accept path exits before it has checked the commit"
        )

    def test_the_sibling_action_only_runs_the_script(self) -> None:
        """The composite action is a wrapper, not a second pin.

        It exists because every job needs the same step and a job body cannot
        reference a sibling path reliably; the pin must not move into it, and
        the script it calls must be the one `make clone-rebrew` runs.
        """
        action = _SIBLING_ACTION.read_text(encoding="utf-8")
        assert "tools/ci_clone_rebrew.sh" in action, "the action no longer calls the pinned script"
        assert not re.search(r"git clone", action), "the action clones rebrew itself"
        for var in _PINS:
            assert var not in action, f".github/actions/sibling-rebrew: {var} is a second pin"
        for other in (_ROOT / ".github" / "actions").iterdir():
            if other.name == "sibling-rebrew" or not other.is_dir():
                continue
            text = "".join(f.read_text(encoding="utf-8") for f in sorted(other.iterdir()))
            assert "ci_clone_rebrew" not in text and not re.search(r"git clone", text), (
                f"another local action fetches the sibling: {other.name}"
            )
            for var in _PINS:
                assert var not in text, f".github/actions/{other.name}: {var} is a second pin"

    def test_makefile_carries_no_pin_of_its_own(self) -> None:
        """The script is the only place the rebrew tag and commit are written.

        `make clone-rebrew REBREW_REF=...` still works: a command-line make
        variable is exported to the recipe's environment, where the script
        reads it. An empty `REBREW_REF ?=` line would only be a second
        mechanism that can never carry a value.
        """
        makefile = _MAKEFILE.read_text(encoding="utf-8")
        for var in _PINS:
            assert not re.search(rf"^{var} \?=", makefile, re.MULTILINE), (
                f"Makefile: {var} is a second pin; the script owns it"
            )
        assert "tools/ci_clone_rebrew.sh" in makefile, (
            "`make clone-rebrew` no longer calls the script"
        )

    def test_script_pin_is_unchanged(self) -> None:
        """The tag and commit `make clone-rebrew` and CI both install."""
        script = _CLONE_SCRIPT.read_text(encoding="utf-8")
        for var, expected in _PINS.items():
            assert _default(script, var) == expected, f"tools/ci_clone_rebrew.sh: {var} moved"

    def test_public_artifact_manifest_lock_and_source_pin_agree(self) -> None:
        """Normal uv and pip installs use exactly the verified public artifact."""
        manifest = _project_toml()
        declared = manifest["project"]["dependencies"]
        requirements = [d for d in declared if d.startswith("rebrew")]
        assert requirements == [f"rebrew @ {_REBREW_ARCHIVE}#sha256={_REBREW_HASH}"]
        sources = manifest["tool"].get("uv", {}).get("sources", {})
        assert "rebrew" not in sources, "a local uv override replaces the public release archive"
        lock = _uv_lock()
        locked = [p for p in lock["package"] if p["name"] == "rebrew"]
        assert len(locked) == 1
        version = _PINS["REBREW_REF"].removeprefix("v")
        assert locked[0]["version"] == version
        assert locked[0]["source"] == {"url": _REBREW_ARCHIVE}
        assert locked[0]["sdist"] == {"hash": f"sha256:{_REBREW_HASH}"}
        assert "wheels" not in locked[0]
        assert _default(_MAKEFILE.read_text(encoding="utf-8"), "REBREW_FLOOR") == version
        script = _CLONE_SCRIPT.read_text(encoding="utf-8")
        assert _default(script, "REBREW_REF") == f"v{version}"

    def test_every_source_build_takes_a_hash_pinned_backend(self) -> None:
        """Rebrew ships no wheel: its archive and this package build on a backend pinned by hash."""
        manifest = _project_toml()
        uv = manifest["tool"]["uv"]
        assert uv.get("require-build-hashes") is True
        # The lock pins the backend by hash in every default sync; Rebrew's build matches it.
        assert "setuptools==84.2.1" in manifest["dependency-groups"]["build"]
        # No build-group member floats unbounded: `cffi>=2.0.0b0` alone let a
        # future major into the hashed source build with no manifest edit.
        # No build-group floor names a pre-release either: `>=2.0.0b0` reads as
        # bounded, but a re-lock may take a beta of the next minor, which the
        # hashed build exists to refuse. `Version(...).is_prerelease` judges
        # the floor, not the specifier text, so `>=2.0.0b0` and `>=2.0.0a1`
        # both fail and a stable floor passes.
        from packaging.requirements import Requirement as _Requirement
        from packaging.version import Version as _Version

        for spec in manifest["dependency-groups"]["build"]:
            assert "<" in spec or "==" in spec, f"build dependency {spec!r} has no upper bound"
            for bound in _Requirement(spec).specifier:
                if bound.operator in (">=", ">", "===") and _Version(bound.version).is_prerelease:
                    raise AssertionError(
                        f"build dependency {spec!r} has a pre-release floor {bound.version!r}; "
                        "a hashed source build takes stable releases only"
                    )
        assert "build" in uv["default-groups"]
        assert uv["extra-build-dependencies"] == {
            "rebrew": [{"requirement": "setuptools", "match-runtime": True}]
        }
        (maturin,) = uv["build-constraint-dependencies"]
        assert maturin["requirement"] == "maturin==1.15.0"
        assert maturin["hashes"]
        assert all(re.fullmatch(r"sha256:[0-9a-f]{64}", item) for item in maturin["hashes"])
        lock = _uv_lock()
        assert lock["manifest"]["build-constraints"] == [
            {"name": "maturin", "specifier": "==1.15.0", "hashes": maturin["hashes"]}
        ]
        constraints = (_ROOT / "build-constraints.txt").read_text(encoding="utf-8")
        assert re.search(
            r"(?m)^setuptools==84\.2\.1(?: \\\n\s+--hash=sha256:[0-9a-f]{64})+$", constraints
        ), "`make build` (uv build --build-constraints) needs the backend by hash"

    def test_declared_rebrew_metadata_is_the_installed_release(self) -> None:
        """uv resolves Rebrew from the metadata pyproject.toml declares: the release's own."""
        from packaging.requirements import Requirement

        manifest = _project_toml()
        metadata = manifest["tool"]["uv"]["dependency-metadata"]
        (declared,) = [m for m in metadata if m["name"] == "rebrew"]
        installed = importlib.metadata.distribution("rebrew")
        assert declared["version"] == _PINS["REBREW_REF"].removeprefix("v") == installed.version
        assert declared["requires-python"] == installed.metadata["Requires-Python"]
        runtime = [Requirement(r) for r in installed.requires or []]
        runtime = [r for r in runtime if r.marker is None or "extra" not in str(r.marker)]
        declared_dist = sorted(str(Requirement(r)) for r in declared["requires-dist"])
        assert declared_dist == sorted(map(str, runtime))

    def test_readme_normal_install_needs_no_local_source(self) -> None:
        section = _README.read_text(encoding="utf-8").split("\n## Installation\n", 1)[1]
        section = section.split("\n## ", 1)[0]
        assert "recoverage/releases/download/v" in section
        assert "hash-pinned Rebrew" in section
        assert "make clone-rebrew" not in section
        makefile = _MAKEFILE.read_text(encoding="utf-8")
        preflight = makefile.split("ensure-rebrew:", 1)[1].split("\n\n", 1)[0]
        assert preflight.strip() == "ensure-uv", "normal sync still inspects a local checkout"

    def test_pinned_commit_is_a_full_sha(self) -> None:
        """A ref that is not a full object id cannot be checked for a moved tag."""
        sha = _default(_CLONE_SCRIPT.read_text(encoding="utf-8"), "REBREW_SHA")
        assert re.fullmatch(r"[0-9a-f]{40}", sha), f"REBREW_SHA {sha!r} is not a full commit id"

    def test_the_clone_url_is_written_once(self) -> None:
        """The script owns the URL, the way it owns the tag and the commit.

        The action used to carry the same URL as a default, which is a copy a
        moved repository leaves disagreeing: `make clone-rebrew` and CI would
        then fetch two different rebrews, and only the lock check would notice.
        The input stays, because a fork or a mirror is a legitimate thing to
        point elsewhere at; its default stays empty so the script's is the one
        that applies.
        """
        url = _default(_CLONE_SCRIPT.read_text(encoding="utf-8"), "REBREW_URL")
        assert url == "https://github.com/maci0/rebrew.git", f"the clone URL moved to {url!r}"
        inputs = _SIBLING_ACTION.read_text(encoding="utf-8").split("inputs:", 1)[1]
        default = re.search(r"^\s+default:\s*(\S+)\s*$", inputs.split("runs:", 1)[0], re.MULTILINE)
        assert default and default.group(1) in ('""', "''"), (
            "the clone-url input grew a default; the URL belongs to the script"
        )

    def test_no_other_file_restates_the_pin(self) -> None:
        """One place writes the tag, the commit and the URL, and it is the script.

        Every other copy is a value the bump would have to reach: the composite
        action's input default, a Makefile line, or a sentence in a document
        telling a contributor which rebrew to clone. A copy that is missed
        sends CI and a workstation to two different rebrews, or sends a reader
        to a commit the script no longer accepts. A document says where the
        pin lives instead.
        """
        script = _CLONE_SCRIPT.read_text(encoding="utf-8")
        pins = {name: _default(script, name) for name in (*_PINS, "REBREW_URL")}
        for name, value in pins.items():
            assert value in script, f"tools/ci_clone_rebrew.sh no longer holds {name}"
        skipped = {
            ".git",
            "node_modules",
            ".venv",
            ".pytest_cache",
            ".ruff_cache",
            ".mypy_cache",
            ".pytest-tmp",
            ".scratch",
            ".gauntlet",
        }
        for path in sorted(_ROOT / name for name in _tracked_paths()):
            if not path.is_file() or set(path.relative_to(_ROOT).parts) & skipped:
                continue
            if path in (
                _CLONE_SCRIPT,
                Path(__file__).resolve(),
                _BUN_LOCK,
                _ROOT / "uv.lock",
                _MANIFEST,
            ):
                continue
            if path.suffix in {".png", ".ico", ".db", ".pyc"}:
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except UnicodeDecodeError, OSError:
                continue
            for name, value in pins.items():
                assert value not in text, f"{path.relative_to(_ROOT)} restates {name} ({value})"

    def test_ci_uv_version_matches_the_makefile(self) -> None:
        """uv runs every install, lint and test, so the runner pins it too.

        setup-uv takes no version file, so the workflow has to name a version
        and that literal is a second copy of the Makefile's UV_VERSION. An
        unpinned installer is worse than the duplication: two runs of one
        commit resolve and cache differently. This test is the tie, so a bump
        is two edits the next run refuses to let disagree.
        """
        steps = re.findall(
            r"- uses: astral-sh/setup-uv@[^\n]*\n(?P<block>(?:\s{8,}[^\n]*\n)+)",
            _CI_YML.read_text(encoding="utf-8"),
        )
        assert steps, "no job sets up uv"
        for block in steps:
            pinned = re.search(r'^\s+version:\s*"([^"]+)"', block, re.MULTILINE)
            assert pinned, "a setup-uv step installs an unpinned uv"
            assert pinned.group(1) == _default(
                _MAKEFILE.read_text(encoding="utf-8"), "UV_VERSION"
            ), "ci.yml installs a different uv than the Makefile's UV_VERSION"


class TestQualifiedFlirtWheel:
    """Normal GIL CPython 3.15 on glibc linux x86_64 keeps one native module.

    The marker is `python_version == '3.15'`, so 3.16 does not take the cp315
    wheel. It cannot name glibc or the free-threaded ABI, and this test does
    not treat a musl or 3.15t match as qualification. Every other resolution
    is the maintained sdist from the same release, not the PyPI 0.10.2 wheels.
    """

    def test_the_override_is_marked_and_hash_pinned(self) -> None:
        manifest = _project_toml()
        overrides = manifest["tool"]["uv"]["override-dependencies"]
        assert overrides == [_FLIRT_OVERRIDE, _FLIRT_PORTABLE]
        joined = "".join(overrides)
        assert "rebrew" not in joined
        assert "python_full_version" not in joined
        assert "files.pythonhosted.org" not in joined
        assert ">=0.10.2" not in joined
        lock = (_ROOT / "uv.lock").read_text(encoding="utf-8")
        assert "d5ba895cf144a69be1e93d7ff6edecd403660a9b544d1050c3e024569e9a055a" in lock
        assert "5ad7a93c992d33478d97b8ce874fa7d5b92a121a949cd2a7e8f589e1a48fff01" in lock
        assert "f180d7fcdc110cbc5197d27c58fe7cd57adc2eead0a0b562d47ab0b0a85a3b20" not in lock

    def test_the_marker_selects_the_wheel_only_on_cpython_315_linux_x86_64(self) -> None:
        """3.16, macOS and Windows take the maintained sdist, not the cp315 wheel."""
        from packaging.markers import Marker

        wheel = Marker(_FLIRT_MARKER)
        portable = Marker(_FLIRT_PORTABLE_MARKER)

        def env(**values: str) -> dict[str, str]:
            base = {
                "python_version": "3.15",
                "python_full_version": "3.15.1",
                "implementation_name": "cpython",
                "sys_platform": "linux",
                "platform_machine": "x86_64",
            }
            base.update(values)
            return base

        cases = {
            "linux-3.15": env(),
            "linux-3.16": env(python_version="3.16", python_full_version="3.16.0"),
            "darwin-3.15": env(sys_platform="darwin", platform_machine="arm64"),
            "windows-3.15": env(sys_platform="win32", platform_machine="AMD64"),
        }
        assert wheel.evaluate(cases["linux-3.15"])
        assert not portable.evaluate(cases["linux-3.15"])
        for name in ("linux-3.16", "darwin-3.15", "windows-3.15"):
            assert not wheel.evaluate(cases[name]), name
            assert portable.evaluate(cases[name]), name
        # No ABI or libc term: a 3.15t or musl host can match, and that match
        # is not a qualification of those builds.
        assert "glibc" not in _FLIRT_MARKER and "musllinux" not in _FLIRT_WHEEL
        # The README install section names both unqualified matches, so a
        # musl or free-threaded reader is told to build the sdist instead
        # of importing a glibc extension that cannot load there. uv refuses
        # --no-binary for a dependency that names its wheel by URL.
        readme = _README.read_text(encoding="utf-8")
        assert "musl (Alpine)" in readme and "free-threaded" in readme
        assert "`--overrides`" in readme and "--no-binary" not in readme

    def test_the_lock_sends_3_16_and_other_platforms_to_the_sdist(self) -> None:
        """The locked fork for 3.16, macOS and Windows is the maintained sdist."""
        from packaging.markers import Marker

        lock = _uv_lock()
        forks = [pkg for pkg in lock["package"] if pkg["name"] == "python-flirt"]
        wheel = next(pkg for pkg in forks if pkg["source"]["url"].endswith(".whl"))
        sdist = next(pkg for pkg in forks if pkg["source"]["url"].endswith(".tar.gz"))
        assert wheel["wheels"][0]["hash"] == (
            "sha256:d5ba895cf144a69be1e93d7ff6edecd403660a9b544d1050c3e024569e9a055a"
        )
        assert sdist["sdist"]["hash"] == (
            "sha256:5ad7a93c992d33478d97b8ce874fa7d5b92a121a949cd2a7e8f589e1a48fff01"
        )

        def matches(markers: list[str], **values: str) -> bool:
            env = {
                "python_version": "3.15",
                "python_full_version": "3.15.1",
                "implementation_name": "cpython",
                "sys_platform": "linux",
                "platform_machine": "x86_64",
            }
            env.update(values)
            return any(Marker(marker).evaluate(env) for marker in markers)

        wheel_markers = wheel["resolution-markers"]
        sdist_markers = sdist["resolution-markers"]
        assert matches(wheel_markers)
        assert not matches(sdist_markers)
        for values in (
            {"python_version": "3.16", "python_full_version": "3.16.0"},
            {"sys_platform": "darwin", "platform_machine": "arm64"},
            {"sys_platform": "win32", "platform_machine": "AMD64"},
        ):
            assert not matches(wheel_markers, **values)
            assert matches(sdist_markers, **values)

    def test_this_environment_loads_the_qualified_module(self) -> None:
        libc, _version = platform.libc_ver()
        abi = getattr(sys, "abiflags", "")
        if not (
            sys.platform == "linux"
            and platform.machine() == "x86_64"
            and sys.implementation.name == "cpython"
            and sys.version_info[:2] == (3, 15)
            and abi == ""
            and libc == "glibc"
        ):
            # The skip is sound only where some gate leg is qualified.  CI's
            # test matrix always carries (ubuntu-24.04, 3.15.2), so a skip
            # there means the qualified leg vanished and this digest would
            # be judged nowhere while reading as covered.
            test_job = _jobs()["test"]
            assert "ubuntu-24.04" in test_job and "3.15.2" in test_job, (
                "the CI test matrix no longer carries the qualified "
                "(ubuntu-24.04, CPython 3.15) leg, so the cp315 wheel digest "
                "is judged nowhere: the leg went missing, not this runner"
            )
            pytest.skip(
                "qualified cp315 manylinux wheel is for normal GIL glibc "
                "CPython 3.15 linux x86_64, not "
                f"{sys.version_info[:2]}/{sys.platform}/{platform.machine()}"
                f"/abi={abi!r}/libc={libc!r}; the CI (ubuntu-24.04, 3.15.2) "
                "leg judges it, see .github/workflows/ci.yml `test` matrix"
            )
        spec = importlib.util.find_spec("flirt")
        assert spec is not None and spec.origin is not None, "python-flirt is not installed"
        origin = Path(spec.origin)
        modules = list(origin.parent.glob("flirt.cpython-315-x86_64-linux-gnu.so"))
        if origin.name == "flirt.cpython-315-x86_64-linux-gnu.so":
            modules.append(origin)
        assert modules, f"qualified module missing beside {origin}"
        digest = hashlib.sha256(modules[0].read_bytes()).hexdigest()
        assert digest == _FLIRT_MODULE_HASH, modules[0]


class TestSiblingCheckoutIsNotATrackedLink:
    """The sibling rebrew checkout is resolved from OUTSIDE this tree.

    Explicit upstream development looks at `../rebrew` (see
    `tools/ci_clone_rebrew.sh`); normal installs use the public release
    archive and never look there at all. Either way nothing in this
    repository needs a `rebrew` entry of its own. A tracked one
    is worse than dead weight: an absolute symlink target resolves on the
    machine that committed it and nowhere else, so every other clone carries a
    dangling entry, and the build job's `git ls-files | tar` stages it into the
    reproducibility rebuild verbatim, where a dangling entry reads like a
    checkout the tree claims to have.

    The index is the thing to read rather than the filesystem: a contributor
    who links the sibling in place locally is working, not breaking, and
    .gitignore names the path so `git add .` will not sweep the link up. That
    is why this asks git what is tracked instead of asking whether the file is
    on disk.
    """

    def test_the_sibling_is_not_a_tracked_entry(self) -> None:
        """No tracked `rebrew` at the repository root, symlink or otherwise."""
        tracked = _tracked_paths()
        assert "rebrew" not in tracked, (
            "rebrew is tracked at the repository root; the sibling checkout is "
            "resolved from ../rebrew and this entry resolves on no other machine"
        )

    def test_no_tracked_path_leaves_the_tree(self) -> None:
        """No tracked symlink points outside the work tree.

        The general shape of the finding above, because a link that escapes the
        tree is the same hazard whatever it is named: git stores the target, so
        the tree a build stages from carries whatever that target happens to
        point at on the machine that made the link, and the clone a reader
        performs resolves it against their own filesystem instead.
        """
        escaping = {
            path: target
            for path, target in _tracked_symlink_targets().items()
            if Path(target).is_absolute() or not _inside_tree(target, _ROOT / path)
        }
        assert not escaping, f"tracked symlinks leaving the tree: {escaping}"

    def test_the_ignore_entry_survives_so_the_link_stays_untracked(self) -> None:
        """The path is named in .gitignore, or `git add .` re-tracks it.

        Without the entry, the next contributor to link the sibling in place
        commits an absolute path again and this class goes quiet for another
        release. Checking the pattern rather than whether the link exists keeps
        the assertion true on a tree that has never made one.
        """
        patterns = {
            line.strip()
            for line in (_ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        }
        assert "/rebrew" in patterns or "rebrew" in patterns, (
            ".gitignore no longer names the sibling link, so `git add .` re-tracks it"
        )


def _git_lines(*args: str) -> list[str]:
    """Lines of one read-only git query, or a single marker when git is absent.

    The supply-chain gates read what the INDEX holds, which is the only place
    the answer to "is this tracked" lives: the working tree and the commit can
    disagree, and the file on disk says nothing about either. A tree that is
    not a work tree yields the marker, and every caller says what it expects
    rather than passing on an empty answer that reads as clean.
    """
    try:
        proc = subprocess.run(
            ["git", *args],
            cwd=_ROOT,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
    except OSError, subprocess.SubprocessError:
        return [_NO_GIT]
    if proc.returncode != 0:
        return [_NO_GIT]
    lines = [line for line in proc.stdout.splitlines() if line]
    # A successful query over an empty index prints nothing, and an empty
    # list reads exactly like "no tracked paths, nothing to check" to every
    # caller below: the tracked-path and symlink gates would iterate
    # nothing and pass. Empty success is no data like a failed query, so it
    # takes the same marker rather than a clean-looking empty answer.
    return lines or [_NO_GIT]


def _tracked_paths() -> set[str]:
    """Every path in the index, as a path relative to the repository root."""
    paths = _git_lines("ls-files")
    if paths == [_NO_GIT]:
        raise AssertionError("git could not list the index")
    return set(paths)


def _tracked_symlink_targets() -> dict[str, str]:
    """Tracked symlinks, as the path relative to the root -> stored target.

    `ls-files --stage` carries the mode in the first field, and 120000 is the
    symlink mode; everything else in the index (100644 a file, 100755 an
    executable, 160000 a gitlink/submodule) is a path this does not answer for.

    The target is read with `git cat-file`, not by following the link on disk.
    The file and the index are two different answers and only the second is what
    this tree would stage: a link deleted from the work tree but not yet
    committed is still tracked, and there is no link left on disk to read, so
    anything derived from the path would report the path itself -- which reads
    as contained when the blob git stores names somewhere else entirely.
    """
    stage = _git_lines("ls-files", "--stage")
    if stage == [_NO_GIT]:
        raise AssertionError("git could not read the index modes")
    links: dict[str, str] = {}
    for line in stage:
        fields = line.split(maxsplit=3)
        if len(fields) != 4 or fields[0] != "120000":
            continue
        path, blob = fields[3], fields[1]
        target = _git_lines("cat-file", "blob", blob)
        if target == [_NO_GIT]:
            raise AssertionError(f"git could not read the stored target of {path}")
        links[path] = "\n".join(target)
    return links


def _inside_tree(target: str, link_path: Path) -> bool:
    """Whether `target`, read relative to `link_path`'s directory, stays inside.

    A relative link resolves against the directory holding it, not against the
    root, so a path that looks contained by inspection can still climb out with
    `..`. This is the same rule `server.is_plain_relative` applies to a request
    path, applied to the tree instead: resolve, then compare against the base.
    """
    resolved = (link_path.parent / target).resolve(strict=False)
    try:
        resolved.relative_to(_ROOT.resolve())
    except ValueError:
        return False
    return True


class TestActionsArePinned:
    """Every third-party action is a commit, not a tag, and says which tag.

    A mutable `@v7` resolves to whatever the publisher's release branch points
    at, so a run of one commit can execute different code than the run before
    it, and a compromised tag is indistinguishable from a normal bump. The
    workflows already pin by SHA; nothing read them to keep it that way, so
    the pinning held only as long as every author remembered it.

    The trailing `# vX.Y.Z` comment is part of the contract, not decoration:
    a bare SHA is unreviewable, and dependabot rewrites the ref while leaving
    the comment, so a bump that stops naming the tag it came from is caught
    here instead of in a diff nobody can check.
    """

    _USE_RE = re.compile(
        r"^\s*-?\s*uses:\s*(?P<action>[^@\s]+)@(?P<ref>[^\s#]+)"
        r"(?:\s*#\s*(?P<comment>.*))?$",
        re.MULTILINE,
    )
    _SHA_RE = re.compile(r"^[0-9a-f]{40}$")
    _TAG_COMMENT_RE = re.compile(r"^v\d+(\.\d+)*(-[\w.]+)?$")

    def _action_files(self) -> list[Path]:
        workflows = sorted((_ROOT / ".github" / "workflows").glob("*.y*ml"))
        actions = sorted((_ROOT / ".github" / "actions").glob("*/action.y*ml"))
        assert workflows, "no workflow to check"
        return [*workflows, *actions]

    def _uses_steps(self, path: Path) -> list[re.Match[str]]:
        """Every `uses:` line in *path* the pattern recognizes.

        A local composite action declares none, so the count is not asserted
        per file: both gates below iterate what this returns, and a reformat
        that leaves the pattern matching nothing would skip every assertion
        in the loop and report a pin gate that checked nothing. The callers
        therefore count what they inspected.
        """
        return list(self._USE_RE.finditer(path.read_text(encoding="utf-8")))

    def test_every_action_resolves_to_a_commit(self) -> None:
        third_party = 0
        for path in self._action_files():
            for match in self._uses_steps(path):
                action, ref = match["action"], match["ref"]
                if action.startswith("./"):
                    continue
                where = f"{path.relative_to(_ROOT)}: {action}"
                assert self._SHA_RE.match(ref), f"{where} uses {ref!r}, not a 40-hex commit"
                comment = (match["comment"] or "").strip()
                assert self._TAG_COMMENT_RE.match(comment), (
                    f"{where} pins {ref[:12]} without naming the tag it came from"
                )
                third_party += 1
        assert third_party >= 3, f"only {third_party} third-party actions were pinned"

    def test_the_checkout_token_does_not_outlive_the_checkout(self) -> None:
        """`persist-credentials: false` on every checkout, in every workflow.

        checkout otherwise leaves the job's GITHUB_TOKEN in `.git/config`, and
        every step in this pipeline runs project code (pytest, tools/smoke.py,
        bun) that could read it off disk. No job pushes, so nothing needs it
        after the tree lands.
        """
        checkouts = 0
        for path in self._action_files():
            lines = path.read_text(encoding="utf-8").splitlines()
            for index, line in enumerate(lines):
                if not re.match(r"^\s*-?\s*uses:\s*actions/checkout@\S", line):
                    continue
                # The `with:` mapping is the lines indented past the step, so a
                # checkout with no mapping at all is an empty window rather
                # than a skipped step: dropping the key must fail here too.
                indent = len(line) - len(line.lstrip())
                block = [line]
                for follower in lines[index + 1 :]:
                    if not follower.strip() or len(follower) - len(follower.lstrip()) <= indent:
                        break
                    block.append(follower)
                assert any("persist-credentials: false" in b for b in block), (
                    f"{path.relative_to(_ROOT)}: a checkout keeps the job token in .git/config"
                )
                assert any("lfs: false" in b for b in block), (
                    f"{path.relative_to(_ROOT)}: a checkout without lfs: false can "
                    "fetch LFS smudge filters a later .gitattributes could add"
                )
                checkouts += 1
        # Every workflow that checks the tree out is covered above; a count
        # proves the pattern still finds those steps rather than skipping them.
        assert checkouts, "no actions/checkout step was found to check"


class TestEnvironmentInstalls:
    """Every environment is installed from uv.lock, and the lock is checked once, retried.

    `--frozen` and `--locked` both refuse to write a new lockfile, which is
    the property the pipeline was built around. Only `--locked` also refuses
    to install a lockfile that no longer matches pyproject.toml: under
    `--frozen` alone a dependency edit that skipped `uv lock` installs the old
    tree and the run is green, so the suite tests a package the manifest does
    not describe. But a `--locked` call re-checks the lock, which revalidates
    every release-URL artifact (the rebrew wheel, python-flirt), and GitHub's
    release storage sometimes answers that with its 501 error page. So the lock
    check is the sync through `uv_sync.sh`, which retries a failed download,
    and every `uv run` and `uv export` after it reads uv.lock `--frozen`, with
    no network: each CI job syncs `--locked` through the uv-sync action before
    it runs anything, and `make all` runs `make setup` first. These read the
    files rather than running uv, so the check on whether uv.lock is current
    stays where the hermetic suite does not reach: the pipeline.
    """

    def test_ci_runs_frozen_after_a_locked_sync(self) -> None:
        def code(body: str) -> str:
            return "\n".join(ln for ln in body.splitlines() if not ln.lstrip().startswith("#"))

        jobs = {name: code(body) for name, body in _jobs().items()}
        running = {name: body for name, body in jobs.items() if re.search(r"\buv run\b", body)}
        assert running, "ci.yml runs no uv command; this check would pass vacuously"
        for name, body in running.items():
            sync = body.find("uses: ./.github/actions/uv-sync")
            assert sync != -1, f"job {name} runs uv without syncing through the uv-sync action"
            args = re.search(r"args:\s*(.+)", body[sync:])
            assert args and "--locked" in args.group(1), f"job {name} syncs without --locked"
            for line in body[sync:].splitlines():
                if line.lstrip().startswith("#") or not re.search(r"\buv run\b", line):
                    continue
                flags = " ".join(line.split())
                assert "--frozen" in flags, f"ci.yml job {name} re-checks the lock: {flags}"
                assert "--locked" not in flags, f"ci.yml job {name} re-checks the lock: {flags}"

    def test_the_sbom_export_reads_the_lock_frozen(self) -> None:
        """The one export reads uv.lock as committed: no sibling, no network, no re-check."""
        makefile = _MAKEFILE.read_text(encoding="utf-8")
        exports = [
            " ".join(line.split())
            for line in makefile.splitlines()
            if re.search(r"\buv export\b", line) and not line.lstrip().startswith("#")
        ]
        assert len(exports) == 1, f"expected one uv export, found {exports}"
        assert "--frozen" in exports[0] and "--locked" not in exports[0], exports[0]
        exports_in_ci = [
            " ".join(line.split())
            for line in _CI_YML.read_text(encoding="utf-8").splitlines()
            if "uv export" in line and not line.lstrip().startswith("#")
        ]
        assert not exports_in_ci, (
            f"ci.yml spells its own uv export beside the Makefile's: {exports_in_ci}"
        )

    def test_the_makefile_installs_the_same_way(self) -> None:
        """`make all` is the local mirror of CI: a locked, retried sync first, then frozen runs."""
        makefile = _MAKEFILE.read_text(encoding="utf-8")
        flags = re.search(r"^UV_SYNC_FLAGS \?=.*$", makefile, re.MULTILINE)
        assert flags, "Makefile no longer defines UV_SYNC_FLAGS ?="
        assert "--locked" in flags.group(0) and "--frozen" not in flags.group(0), flags.group(0)
        run = re.search(r"^UV_RUN =", makefile, re.MULTILINE)
        assert run, "Makefile no longer defines UV_RUN ="
        run_line = next(line for line in makefile.splitlines() if line.startswith("UV_RUN ="))
        assert "--frozen" in run_line and "--locked" not in run_line, run_line
        assert "UV_SYNC = $(UV_HERMETIC_ENV) bash .github/actions/uv-sync/uv_sync.sh\n" in makefile
        setup = r"^setup:.*\n\t\$\(UV_SYNC\) \$\(UV_SYNC_FLAGS\)$"
        assert re.search(setup, makefile, re.MULTILINE), "make setup no longer runs $(UV_SYNC)"
        assert re.search(r"^all: setup\b", makefile, re.MULTILINE), (
            "`make all` no longer checks the lock first, so a drifted pyproject.toml passes it"
        )

    def test_every_makefile_uv_install_is_locked(self) -> None:
        """A recipe that spells a sync out is covered, not just the two
        variables every other recipe reads.

        `test-browser` runs its own sync for the playwright extra, and the
        declaration checks above never saw it. A recipe that goes through
        `$(UV_SYNC_FLAGS)` or `$(UV_RUN)` is covered by those declarations;
        only a spelled-out invocation needs the flag here.
        """
        makefile = _MAKEFILE.read_text(encoding="utf-8")
        commands = [
            line
            # Anchored at the start of the line: an invocation is what a recipe
            # runs, while `help` and the preflight's `echo` only name one.
            for line in makefile.splitlines()
            if re.match(r"\s*(uv sync|bash \S*/uv_sync\.sh|\$\(UV_SYNC\))", line)
            and "$(UV_SYNC_FLAGS)" not in line
        ]
        assert commands, "Makefile runs no uv command; this check would pass vacuously"
        for line in commands:
            flags = " ".join(line.split())
            assert "--locked" in flags, f"Makefile installs without --locked: {flags}"
            assert "--frozen" not in flags, f"Makefile installs with --frozen: {flags}"

    def test_no_uv_call_resolves_outside_the_retrying_sync(self) -> None:
        """Only uv_sync.sh resolves; every other uv call reads uv.lock as it is.

        Seen in resembl's Code Coverage run 46577099815:
        a `uv run --locked` after a retried sync re-checked the lock, re-fetched a
        release-URL wheel and read GitHub's 501 page. A Makefile recipe,
        workflow line, package.json script or tools/ shell script that runs
        `uv run` or `uv export` without `--frozen` (or `--no-project`, which
        reads no lock), or `uv sync` or `uv lock` itself, is a download no retry
        covers. `uv build` fetches its build backend from PyPI, not a release
        URL, and is not matched here.
        """
        # An invocation starts a line (after env assignments), a `run:` value or a shell
        # list; prose that only names a command (help text, an echo) does not match.
        resolving = re.compile(
            r"(?:^\s*(?:[A-Z_]+=\S*\s+)*|run:\s*|[;&|]\s*|\$\(UV_HERMETIC_ENV\)\s+)"
            r"uv\s+(run|export|sync|lock)\b(?!\s+--(frozen|no-project|no-env-file)\b)"
        )
        scripts = json.loads(_PACKAGE_JSON.read_text(encoding="utf-8"))["scripts"]
        sources = [
            ("Makefile", _MAKEFILE.read_text(encoding="utf-8").splitlines()),
            ("ci.yml", _CI_YML.read_text(encoding="utf-8").splitlines()),
            ("package.json", list(scripts.values())),
            *(
                (path.name, path.read_text(encoding="utf-8").splitlines())
                for path in sorted((_ROOT / "tools").glob("*.sh"))
            ),
        ]
        offending = [
            f"{name}: {line.strip()}"
            for name, lines in sources
            for line in lines
            if not line.lstrip().startswith("#") and resolving.search(line)
        ]
        assert not offending, offending

    def test_every_target_that_shells_out_to_uv_says_uv_is_required(self) -> None:
        """A target that runs `uv` itself names uv, or a missing one is `uv: not found`.

        `python-sbom` was the one recipe that reached the uv binary directly
        (`uv export`) with no `ensure-uv`, so a contributor without uv on PATH
        got make's own `uv: not found` and a pointer at nothing — the answer
        `ensure-uv`'s comment says it exists to prevent, on the only uv-reaching
        target that never got it. The gate is a target whose RECIPE runs a
        spelled-out `uv` command: a target reaching uv through `$(UV_RUN)`,
        `$(UV_STDLIB)` or `$(UV_SYNC_FLAGS)` never spells one, and one reaching
        it through `ensure-rebrew` inherits that target's own `ensure-uv`.
        """
        makefile = _MAKEFILE.read_text(encoding="utf-8")
        rule = re.compile(r"^([A-Za-z][A-Za-z0-9_-]*):([^\n]*)\n((?:\t[^\n]*\n)+)", re.MULTILINE)

        def unquoted(line: str) -> str:
            """*line* with every quoted run blanked, so only a real command remains.

            An invocation, not a mention: `help` prints `make setup` and
            "uv.lock" in its own text, and a preflight's `echo` names the tool
            it reports missing. All three sit inside shell quotes.
            """
            return re.sub(r"'[^']*'|\"[^\"]*\"", " ", line)

        preflight = {"ensure-uv"}
        if re.search(r"^ensure-rebrew: ensure-uv$", makefile, re.MULTILINE):
            preflight.add("ensure-rebrew")
        reaches_uv = False
        missing = []
        for match in rule.finditer(makefile):
            name, prerequisites, recipe = match.groups()
            runs_uv = [
                line
                for line in recipe.splitlines()
                if re.search(r"(?:^|[;&|(\s])uv (?:sync|run|build|export)\b", unquoted(line))
            ]
            reaches_uv = reaches_uv or bool(runs_uv)
            # `ensure-rebrew` depends on `ensure-uv`, so a target declaring it
            # has the preflight transitively; the rule is a target-level one.
            declared = set(prerequisites.split()) | {name}
            if runs_uv and not declared & preflight:
                missing.append(name)
            if name == "ensure-rebrew":
                preflight.add("ensure-rebrew")
        assert reaches_uv, (
            "no target runs a spelled-out uv command; this check would pass vacuously"
        )
        assert not missing, f"these targets run uv without the ensure-uv preflight: {missing}"

    def test_the_python_inventory_is_reproducible_without_ci(self) -> None:
        """The sbom job's Python half has a local command, like its browser half.

        `make browser-sbom` is the local mirror of one of the two artifacts the
        job uploads; without a target for the other, the resolved Python tree
        behind a release could only be reproduced by the job that produced it.
        The job runs that target rather than a second copy of its export, so
        the artifact a release ships and the one a contributor prints are one
        command. `--frozen` is what lets it run where the job runs, without the
        sibling checkout a `--locked` re-resolve would need.
        """
        makefile = _MAKEFILE.read_text(encoding="utf-8")
        exports = [
            " ".join(line.split())
            for line in makefile.splitlines()
            if re.search(r"\buv export\b", line) and not line.lstrip().startswith("#")
        ]
        assert len(exports) == 1, f"expected one uv export in the Makefile, found {exports}"
        assert "--frozen" in exports[0] and "--locked" not in exports[0], exports[0]
        assert "--all-extras" in exports[0] and "--hashes" in exports[0], exports[0]
        # The artifact is written by `uv export` itself, so the pinned-uv gate
        # rides it exactly as it rides `build`: a floating uv prints a
        # requirements header the pinned one never verified.
        python_sbom_rule = re.search(r"^python-sbom:[^\n]*$", makefile, re.MULTILINE)
        assert python_sbom_rule and "warn-uv-version" in python_sbom_rule.group(0), (
            "python-sbom does not refuse an unpinned uv, so the SBOM a release "
            "ships is written by whichever uv is on PATH"
        )
        assert re.search(r"^python-sbom:", makefile, re.MULTILINE), (
            "the Makefile no longer defines the target that runs the export"
        )
        assert re.search(r"^all:.*\bpython-sbom\b", makefile, re.MULTILINE | re.DOTALL), (
            "`make all` does not depend on python-sbom, so it is not the local mirror of CI"
        )
        job = _jobs()["sbom"]
        assert "make python-sbom" in job, (
            "the sbom job no longer produces its artifact through `make python-sbom`, so "
            "the file a release ships and the file `make python-sbom` prints are two "
            "commands that can drift"
        )

    def test_every_package_json_uv_run_keeps_the_dev_extra(self) -> None:
        """A `uv run` outside the Makefile re-syncs the environment, so it
        has to name the same extras the environment was built with.

        `lint:html` runs a Python tool from a bun script, so it is outside
        every Makefile recipe and the checks above never saw it. `uv run`
        syncs `.venv` to what its own flags ask for and uninstalls the rest,
        so the invocation without `--extra dev` left `make web-lint` ending
        with pytest, ruff and mypy removed from the environment, and the next
        `make test` or `make lint` reinstalling them before it ran a line.
        """
        scripts = json.loads(_PACKAGE_JSON.read_text(encoding="utf-8"))["scripts"]
        commands = [
            f"{name}: {command}" for name, command in scripts.items() if "uv run" in command
        ]
        assert commands, "package.json runs no uv command; this check would pass vacuously"
        for line in commands:
            flags = " ".join(line.split())
            assert "--frozen" in flags, f"package.json runs uv without --frozen: {flags}"
            assert "--locked" not in flags, f"package.json re-checks the lock: {flags}"
            assert "--extra dev" in flags, (
                f"package.json runs uv without --extra dev, so it re-syncs the "
                f"environment and uninstalls the dev tools: {flags}"
            )

    def test_web_lint_keeps_the_rebrew_preflight(self) -> None:
        """A `uv run` reached through package.json still resolves uv.lock.

        The check above reads the script; this one reads the Makefile target
        that runs it. `web-lint` runs `bun run lint`, which is
        `lint:js && lint:html`, and `lint:html` is the `uv run` above — so
        `web-lint` resolves uv.lock, and the lock carries the rebrew path
        dependency, through a layer the Makefile's own recipes never touched.
        The target depended on `ensure-bun` alone, and a contributor with no
        sibling checkout got `Distribution not found at file://…/rebrew`
        printed from inside a bun script, naming neither the missing checkout
        nor the command that fetches it. Every target that reaches uv
        directly already depended on `ensure-rebrew` for exactly this reason;
        this one reached uv through package.json and was missed.
        """
        scripts = json.loads(_PACKAGE_JSON.read_text(encoding="utf-8"))["scripts"]
        reaching_uv = {name for name, command in scripts.items() if "uv run" in command}
        assert reaching_uv, (
            "no package.json script reaches uv; this check would pass vacuously, and a "
            "target that runs one would then have lost the preflight naming a missing "
            "sibling rebrew"
        )
        assert any(name in scripts.get("lint", "") for name in reaching_uv), (
            "`bun run lint` no longer reaches uv, so `make web-lint` no longer resolves "
            "uv.lock and this target needs no rebrew preflight; re-point this check at "
            "whatever target runs the uv script"
        )
        makefile = _MAKEFILE.read_text(encoding="utf-8")
        match = re.search(r"^web-lint:([^\n]*)", makefile, re.MULTILINE)
        assert match is not None, "the Makefile no longer defines web-lint"
        assert "ensure-rebrew" in match.group(1), (
            "web-lint runs a script that reaches uv, and without ensure-rebrew a "
            "checkout with no sibling rebrew dies inside bun with a uv error naming "
            "neither the missing checkout nor 'make clone-rebrew'"
        )
        assert "ensure-node" in match.group(1), (
            "web-lint runs lint:html, which launches Biome under node, and without "
            "ensure-node a checkout with bun but no node passes oxlint, then dies "
            "deep in tools/lint_html.py with \"[Errno 2] 'node'\" naming neither "
            "the missing tool nor the .node-version pin"
        )


class TestSuiteReportsItsOwnTimeAndSkips:
    """Every full-suite run prints per-test durations and each skip's reason.

    `-rs` and `--durations` live in `pyproject.toml`'s addopts, the one
    spelling `make test`, the CI test job and the Windows bootstrap all
    inherit, so no recipe can silently drop them apart. Without `--durations`
    a CI run keeps no per-test time: the gate's minutes cannot be attributed
    to the one slow check that owns them, and a step that grew is invisible.
    Without `-rs` pytest reports only a skip COUNT, so a test gated on an
    absent optional extra (capstone in this tree's dev env) reads as passed
    and runs nowhere in the gate while looking covered. Neither flag is a
    skip: both only add reporting to a run that already happened.
    """

    def test_addopts_print_durations_and_skip_reasons(self) -> None:
        manifest = _project_toml()
        addopts = manifest["tool"]["pytest"]["ini_options"]["addopts"]
        assert "-rs" in addopts.split(), (
            "addopts no longer prints skip reasons, so the full suite (make test, "
            "CI, Windows bootstrap) reports a skip as a bare count and a test "
            "gated on an absent extra runs nowhere while reading as covered"
        )
        durations = [tok for tok in addopts.split() if tok.startswith("--durations")]
        assert durations, (
            "addopts no longer prints per-test durations, so no run of the full "
            "suite keeps the times that would name the one slow check"
        )
        assert all(
            tok == "--durations" or re.fullmatch(r"--durations=\d+", tok) for tok in durations
        ), f"addopts carries a malformed --durations spelling: {durations}"

    def test_a_skip_reason_names_its_measurements_fix(self) -> None:
        """A skip that prints "not installed" does not print MEASUREMENTS needed.

        `-rs` prints whatever reason the test supplied. "capstone is not
        installed" and "bun not on PATH" name the missing measurement, not
        the fix, so a contributor reads a skippable row and moves on: the
        disassembly tests, the SPA fold harnesses and every bun-driven check
        run nowhere in that gate while the suite reads covered. Each such
        reason must carry the install named in the same message, so the
        printed line is the action.
        """
        server_tests = (_ROOT / "tests/conftest.py").read_text(encoding="utf-8")
        called_tests = (_ROOT / "tests/test_server.py").read_text(encoding="utf-8") + (
            _ROOT / "tests/test_potato.py"
        ).read_text(encoding="utf-8")
        for reason in (
            "capstone unavailable:",
            "install with 'make setup",
            'UV_SYNC_FLAGS="--locked --extra dev --extra capstone"',
        ):
            assert reason in server_tests, (
                f"the capstone skip reason no longer names its fix ({reason!r} missing), "
                "so -rs prints a bare 'not installed' and the gate cannot be repaired "
                "from its own output"
            )
        for reason in ("bun not on PATH; install the bun pinned in package.json",):
            assert reason in server_tests and "skip_or_fail_without_bun()" in called_tests, (
                f"the bun skip reason no longer names its fix ({reason!r} missing from "
                "conftest.py, or its helper no longer called from the bun harnesses), "
                "so -rs prints a bare 'not on PATH' and the SPA fold checks run "
                "nowhere while reading as covered"
            )
        for reason in ("node not on PATH; install Node.js and re-run",):
            assert reason in server_tests and "skip_or_fail_without_node()" in called_tests, (
                f"the node skip reason no longer names its fix ({reason!r} missing from "
                "conftest.py, or its helper no longer called from the node harness), "
                "so -rs prints a bare 'not on PATH' and the SPA harnesses gated on "
                "node run nowhere while reading as covered"
            )
        # The same bare-spelling regression in the other two gated modules,
        # and in the one bare bun skip in test_server.py: a reason matching
        # only the modules above would leave packSection's harness reading
        # "bun not on PATH" as covered while it runs nowhere.
        for module in ("test_ops_retained.py", "test_ops_serve.py", "test_coverage_input.py"):
            assert (
                "contract_module_level_gate()"
                in (_ROOT / "tests" / module).read_text(encoding="utf-8")
                and "install with 'make setup'" in server_tests
            ), (
                f"the input-contract gate in {module} no longer routes through "
                "conftest's contract_module_level_gate (whose reason names its fix), "
                "so the retained-input ops read as covered on a tree whose rebrew "
                "predates the contract while running nowhere"
            )
        # The retained-fixture skip names where the fixture comes from: a bare
        # "fixture is unavailable" prints under -rs with no action, so the
        # real-project decomp.dev check reads as covered on every clone that
        # lacks the sibling while running nowhere.
        assert "clone it beside this tree" in (_ROOT / "tests" / "test_ops.py").read_text(
            encoding="utf-8"
        ), (
            "the retained-fixture skip in test_ops.py no longer names its fix, so "
            "the real-project check runs nowhere while reading as covered"
        )
        # A present-but-incomplete fixture must refuse, not skip, in
        # test_ops.py too: test_ops_retained.py already fails that case, so
        # a bare skip here merged the decomp.dev verdict as passed on a
        # partial fixture while the sibling comparison refused it.
        ops_tests = (_ROOT / "tests" / "test_ops.py").read_text(encoding="utf-8")
        assert "fixture is incomplete" in ops_tests and "if retained != Path():" in ops_tests, (
            "the retained-fixture guard in test_ops.py no longer refuses a "
            "present-but-incomplete fixture, so a partial sibling fixture "
            "reads as covered on the decomp.dev check while running nowhere"
        )
        for path in sorted(_ROOT.glob("tests/test_*.py")):
            if path.name in ("test_playwright.py", "test_supply_chain.py", "conftest.py"):
                # playwright's skips name their fix; this file spells the bare form to hunt it.
                continue
            bare = [
                line.strip()
                for line in path.read_text(encoding="utf-8").splitlines()
                if 'pytest.skip("bun not on PATH")' in line
                or 'pytest.skip("node not on PATH")' in line
            ]
            assert not bare, (
                f"{path.name} carries a bare tool-missing skip {bare}: -rs prints it "
                "with no fix, so the harness runs nowhere while reading as covered"
            )

    def test_the_ci_test_job_keeps_its_per_test_times(self) -> None:
        """The test job uploads its JUnit report, pass or fail.

        ``--durations`` prints the slowest few to the log and then the runner
        discards them; without the upload a grown step has no history to be
        compared against and a test that skipped in every matrix leg leaves
        no record naming it. The upload runs ``always()`` because the report
        that matters most is the one a failing run wrote, and it is ``warn``
        because a run cancelled in setup never wrote one -- that run already
        failed for its own reason, and a second failure would bury it.
        """
        test_job = _jobs()["test"]
        assert "--junitxml=test-results/pytest.xml" in test_job, (
            "the test job no longer writes a JUnit report, so its per-test "
            "times are discarded when the runner is reclaimed"
        )
        assert "path: test-results/pytest.xml" in test_job, (
            "the test job writes no report it uploads"
        )
        upload_at = test_job.index("path: test-results/pytest.xml")
        block = test_job[max(0, upload_at - 1200) : upload_at]
        assert "if: always()" in block, (
            "the per-test report upload is not always(), so a failing run -- "
            "the one whose times name the slow or skipped check -- uploads nothing"
        )
        assert "if-no-files-found: warn" in test_job[upload_at : upload_at + 400], (
            "the upload errors on a missing report, so a run cancelled in "
            "setup fails twice and the second failure buries the first"
        )
        # The warn arm must say what it skipped: without the naming step
        # the only record of a missing report is the upload action's own
        # warning buried in its log, and a reader cannot tell a cancelled
        # leg from a suite that never wrote its times.
        assert "Name a missing test report before uploading" in test_job, (
            "the test job's warn-only upload can skip silently, so a leg "
            "with no JUnit report leaves no named skip on the run page"
        )
        assert "skipping the test-results artifact" in test_job and "if: always()" in test_job, (
            "the missing-report step does not print what it skipped"
        )
        makefile = (_ROOT / "Makefile").read_text(encoding="utf-8")
        assert "--junitxml=test-results/pytest.xml" in makefile, (
            "CI keeps its per-test times but `make test` discards them, so a "
            "local run and a CI run report different halves of the gate"
        )
        assert "tools/summarize_pytest_junit.py" in makefile, (
            "`make test` writes its JUnit report but never summarises it, so a "
            "local run keeps the times in a file nobody prints while CI's "
            "step summary names the slow check and every skip"
        )
        assert "tools/summarize_pytest_junit.py" in test_job, (
            "CI summarises its JUnit report with a second copy of the "
            "reduction instead of tools/summarize_pytest_junit.py, so the "
            "local and CI summaries can drift apart"
        )

    def test_the_test_job_summarises_its_own_time(self) -> None:
        """The run page states the suite's time and skips without a download.

        The uploaded JUnit report holds the per-test times, but reading it
        costs a download and an unbounded log tail scrolls the slowest-25
        away on failure. The step summary is the same report reduced on the
        run page: total wall time, the floor test, and each skip by reason,
        on pass and on failure alike. It never fails the job -- a missing
        report prints that clause instead -- so the summary can only add a
        line, never bury the failure that made it necessary.
        """
        test_job = _jobs()["test"]
        assert "Summarise suite time and skips" in test_job, (
            "the test job no longer summarises its own time, so the gate's "
            "minutes have no kept record on the run page"
        )
        assert "if: always()" in test_job.split("Summarise suite time and skips")[1][:400], (
            "the suite summary is not always(), so a failing run -- the one "
            "whose time names the slow check -- summarises nothing"
        )
        assert "GITHUB_STEP_SUMMARY" in test_job, (
            "the test job writes no step summary, so its times survive only "
            "inside a downloaded artifact"
        )
        tool = (_ROOT / "tools" / "summarize_pytest_junit.py").read_text(encoding="utf-8")
        assert "def summarize(" in tool and "skipped" in tool, (
            "tools/summarize_pytest_junit.py no longer summarises plans, "
            "times, or skips, so CI and `make test` print a verdict without "
            "the gate's own time or the reason a test ran nowhere"
        )
        assert "python tools/summarize_pytest_junit.py" in test_job, (
            "the summarizer runs under an interpreter other than setup-python's, "
            "so its version is the runner image's rather than .python-version's"
        )
        assert "python3 tools/summarize_pytest_junit.py" not in test_job, (
            "the summarizer runs under bare `python3`, whose interpreter is "
            "whatever the runner image carries, not the pinned one"
        )

    def test_the_gate_settings_require_bun(self) -> None:
        """`make test` and the CI test job refuse a missing bun, not skip.

        test_release.py's two bun drivers are the only rerunnable proof
        that the capped search sort and the sorted-cells memo keep their
        output; its skip-or-fail helper fails only where
        RECOVERAGE_REQUIRE_BUN=1, documented as set by `make test` /
        `make test-one`. Neither recipe set it, so a contributor without
        bun (a fresh clone, a PATH missing ~/.bun/bin) passed the gate
        with those proofs skipped green, and CI -- which installs bun from
        package.json's pin on every matrix leg -- left the same proofs
        unrequired: a broken bun install there skipped instead of failing.
        """
        makefile = (_ROOT / "Makefile").read_text(encoding="utf-8")
        for target in ("test", "test-one"):
            recipe = re.search(rf"^{target}:.*?(?=^\S)", makefile, re.MULTILINE | re.DOTALL)
            assert recipe and "RECOVERAGE_REQUIRE_BUN=1" in recipe[0], (
                f"`make {target}` does not set RECOVERAGE_REQUIRE_BUN=1, so its "
                "bun-driven proofs skip green without bun instead of refusing "
                "the verdict; test_release.py proves the flag is load-bearing"
            )
        test_job = _jobs()["test"]
        assert 'RECOVERAGE_REQUIRE_BUN: "1"' in test_job, (
            "the CI test job does not set RECOVERAGE_REQUIRE_BUN=1, so a leg "
            "whose bun install failed skips its bun proofs green instead of "
            "failing; this job installs the pinned bun above the suite"
        )

    def test_documents_case_arms_follow_gate_demand(self) -> None:
        """test_documents arms its case fail arms on any gate-demanding env.

        `make test`/`test-one` and the CI test job now set
        ``RECOVERAGE_REQUIRE_CASE_SENSITIVE_FS=1`` directly (and arm
        ``RECOVERAGE_REQUIRE_BUN=1`` as well). Keying test_documents'
        skip arms on the dedicated flag alone once let a
        case-insensitive gate leg skip its case proofs green, while
        ``test_clispec`` already widened to ``_GATE_DEMANDS_*``. This
        names both the widening and the gate's direct arm so dropping
        either fails in the gate that arms it; test_documents' own
        planted-fault test drives the helper and the import-time
        capture.
        """
        documents = (_ROOT / "tests" / "test_documents.py").read_text(encoding="utf-8")
        assert "_GATE_DEMANDS_CASE_SENSITIVE_FS = _gate_demands_case_sensitive_fs(" in documents, (
            "test_documents.py does not widen its case fail arms to a "
            "gate-demanding env; no gate run sets "
            "RECOVERAGE_REQUIRE_CASE_SENSITIVE_FS, so a case-insensitive "
            "gate leg skips its case proofs green"
        )
        makefile = (_ROOT / "Makefile").read_text(encoding="utf-8")
        for target in ("test", "test-one"):
            recipe = re.search(rf"^{target}:.*?(?=^\S)", makefile, re.MULTILINE | re.DOTALL)
            assert recipe and "RECOVERAGE_REQUIRE_CASE_SENSITIVE_FS=1" in recipe[0], (
                f"`make {target}` does not set "
                "RECOVERAGE_REQUIRE_CASE_SENSITIVE_FS=1, so its "
                "case-identity proofs depend on the RECOVERAGE_REQUIRE_BUN "
                "widening alone and a case-insensitive checkout skips them "
                "without naming the case-sensitive demand"
            )
        test_job = _jobs()["test"]
        assert 'RECOVERAGE_REQUIRE_CASE_SENSITIVE_FS: "1"' in test_job, (
            "the CI test job does not set RECOVERAGE_REQUIRE_CASE_SENSITIVE_FS=1, "
            "so a leg whose case-sensitive temp-directory step failed skips "
            "its target-identity cases without naming that demand"
        )

    def test_the_gate_settings_require_capstone_and_node(self) -> None:
        """`make test` and CI refuse missing capstone/node/contract, not skip.

        conftest's skip-or-fail helpers fail only where
        RECOVERAGE_REQUIRE_CAPSTONE=1 / RECOVERAGE_REQUIRE_NODE=1 /
        RECOVERAGE_REQUIRE_CONTRACT=1. Without them the disassembly
        proofs, the node SPA harness and the whole input-contract
        modules skip green in the gate while reading as covered (the
        same defect the bun flag was added for, on tools this gate
        does not install).
        """
        makefile = (_ROOT / "Makefile").read_text(encoding="utf-8")
        for target in ("test", "test-one"):
            recipe = re.search(rf"^{target}:.*?(?=^\S)", makefile, re.MULTILINE | re.DOTALL)
            assert recipe is not None, f"`make {target}` recipe not found in the Makefile"
            assert "RECOVERAGE_REQUIRE_CAPSTONE=1" in recipe[0], (
                f"`make {target}` does not set RECOVERAGE_REQUIRE_CAPSTONE=1, so its "
                "disassembly proofs skip green without capstone instead of refusing "
                "the verdict"
            )
            assert "RECOVERAGE_REQUIRE_NODE=1" in recipe[0], (
                f"`make {target}` does not set RECOVERAGE_REQUIRE_NODE=1, so its "
                "node SPA harness skips green without node instead of refusing "
                "the verdict"
            )
            assert "RECOVERAGE_REQUIRE_CONTRACT=1" in recipe[0], (
                f"`make {target}` does not set RECOVERAGE_REQUIRE_CONTRACT=1, so its "
                "input-contract modules skip green on an old rebrew instead of "
                "refusing the verdict"
            )
            if target == "test":
                assert "RECOVERAGE_REQUIRE_TIDY=1" in recipe[0], (
                    f"`make {target}` does not set RECOVERAGE_REQUIRE_TIDY=1, so its "
                    "tidy validity arm xfails INCONCLUSIVE green without HTML Tidy 5 "
                    "instead of refusing the verdict"
                )
                assert "ensure-tidy" in recipe[0], (
                    f"`make {target}` sets RECOVERAGE_REQUIRE_TIDY=1 but does not "
                    "depend on ensure-tidy, so a missing tidy is found only as "
                    "INCONCLUSIVE cases deep in the output instead of at the gate"
                )
            else:
                # `make test-one` sets the knob conditionally: tidy is
                # required only when the selection includes
                # tests/test_potato.py (or the whole suite). A single
                # non-potato file must run without HTML Tidy 5, which
                # fresh clones rarely have; the full gate (`make test`)
                # above still refuses it unconditionally.
                assert "TEST_ONE_REQUIRE_TIDY := 1" in makefile, (
                    "`make test-one` does not set RECOVERAGE_REQUIRE_TIDY=1 "
                    "in its conditional tidy arm, so a potato selection "
                    "xfails INCONCLUSIVE green without HTML Tidy 5 "
                    "instead of refusing the verdict"
                )
                assert "RECOVERAGE_REQUIRE_TIDY=$(TEST_ONE_REQUIRE_TIDY)" in recipe[0], (
                    "`make test-one` does not forward the conditional tidy "
                    "knob to pytest, so a potato selection would xfail "
                    "INCONCLUSIVE green without HTML Tidy 5"
                )
                assert "TEST_ONE_TIDY_DEP := ensure-tidy" in makefile, (
                    "`make test-one` does not invoke ensure-tidy in its "
                    "conditional tidy arm, so a missing tidy on a potato "
                    "selection is found only as INCONCLUSIVE cases deep "
                    "in the output instead of at the gate"
                )
                assert "filter" in makefile and "test_potato.py" in makefile, (
                    "`make test-one` does not gate tidy on the potato "
                    "selection, so a non-potato single file is refused "
                    "for a tool it never exercises"
                )
            assert "RECOVERAGE_REQUIRE_DB=1" in recipe[0], (
                f"`make {target}` does not set RECOVERAGE_REQUIRE_DB=1, so its "
                "HAS_DB-gated campaigns (api/potato/server/cli/fuzz/concurrency) "
                "skip green inside a real project instead of refusing the "
                "verdict; conftest's runtest hook is the refusal"
            )
            assert "ensure-bun" in recipe[0], (
                f"`make {target}` sets RECOVERAGE_REQUIRE_BUN=1 but does not "
                "depend on ensure-bun, so a missing or unpinned bun is found "
                "only after the suite runs, as bun proof failures deep in "
                "the output instead of one refusal naming the pin"
            )
            assert "ensure-node" in recipe[0], (
                f"`make {target}` sets RECOVERAGE_REQUIRE_NODE=1 but does not "
                "depend on ensure-node, so a missing or unpinned node is "
                "found only after the suite runs instead of at the gate"
            )
        test_job = _jobs()["test"]
        for var in (
            "RECOVERAGE_REQUIRE_CAPSTONE",
            "RECOVERAGE_REQUIRE_NODE",
            "RECOVERAGE_REQUIRE_CONTRACT",
            "RECOVERAGE_REQUIRE_DB",
            "RECOVERAGE_REQUIRE_TIDY",
        ):
            assert f'{var}: "1"' in test_job, (
                f"the CI test job does not set {var}=1, so a leg missing that tool "
                "skips its proofs green instead of failing"
            )

    def test_a_missing_make_fails_the_gate_instead_of_skipping(self) -> None:
        """The poisoned-environment build proof must not skip green in the gate.

        `test_the_build_runs_identically_under_a_poisoned_environment`
        dry-runs `make -n build`; its bare `pytest.skip("make not on PATH")`
        was the one tool-absence skip in the suite with no gate arm, so a
        leg (or `make test` PATH) missing make read that proof covered
        while it never ran. conftest's helper fails it on any gate knob
        (`_GATE_ENV`) and keeps the bare-probe skip; this pins both the
        helper and its one call site so neither can be dropped silently.
        """
        conftest = (_ROOT / "tests" / "conftest.py").read_text(encoding="utf-8")
        assert "def skip_or_fail_without_make()" in conftest, (
            "conftest no longer carries skip_or_fail_without_make, so the "
            "poisoned-environment build proof can skip green in the gate"
        )
        build = (_ROOT / "tests" / "test_build.py").read_text(encoding="utf-8")
        assert 'pytest.skip("make not on PATH")' not in build, (
            "test_build.py carries a bare make skip again, so a gate run "
            "without make passes the build proof without running it"
        )
        assert "skip_or_fail_without_make()" in build, (
            "test_build.py no longer routes its missing-make arm through conftest's gate helper"
        )

    def test_the_ci_test_job_installs_tidy_for_its_validity_arm(self) -> None:
        """The CI test job installs the tidy its gate knob requires.

        `RECOVERAGE_REQUIRE_TIDY=1` fails the tidy arm rather than
        xfailing it, so a leg that never installs HTML Tidy 5 reddens
        every run for a missing tool instead of judging the markup.
        The install steps are the per-OS arms of that knob: without
        one, the knob and the job disagree and the failure reads as
        broken Potato markup.
        """
        test_job = _jobs()["test"]
        for needle in (
            "Install HTML Tidy (Linux)",
            "Install HTML Tidy (macOS)",
            "Install HTML Tidy (Windows)",
            "RECOVERAGE_REQUIRE_TIDY",
        ):
            assert needle in test_job, (
                f"the CI test job does not carry {needle!r}, so its tidy "
                "validity arm and its RECOVERAGE_REQUIRE_TIDY=1 gate knob "
                "disagree"
            )

    def test_the_ci_tidy_installs_gate_on_html_tidy_5(self) -> None:
        """Each CI tidy install refuses a non-5.8.0 tidy at the step.

        `tidy -version` alone only prints the version: a runner image whose
        OS repository ships tidy 4 (or macOS's bundled Apple tidy, which
        reports no version 5 and rejects `<main>`, or a 5.x whose
        diagnostics differ from 5.8.0's) would pass an unpinned install
        and redden the Potato validity arm as INCONCLUSIVE xfails under
        `RECOVERAGE_REQUIRE_TIDY=1`, a failure reading as broken markup
        rather than a wrong tool. The Makefile's `ensure-tidy` refuses
        any tidy but the exact `TIDY_VERSION` at the door for local gate
        runs, and each per-OS install step installs that pin and repeats
        the same refusal read from the Makefile, so the two doors agree
        and a bump edits the Makefile only. Linux and Windows fetch the
        upstream release artifact and check it against the Makefile's
        sha256 (Ubuntu 24.04's apt serves 5.6.0 and Chocolatey has no
        5.8.0); macOS takes Homebrew's `tidy-html5` under the version gate.
        """
        makefile = (_ROOT / "Makefile").read_text(encoding="utf-8")
        assert makefile.count("TIDY_VERSION ?= 5.8.0") == 1, (
            "the Makefile's tidy pin is not the single 5.8.0 declaration, "
            "so the local and CI doors can disagree on the tidy version"
        )
        assert '"version $(TIDY_VERSION)"' in makefile, (
            "ensure-tidy does not gate on the exact TIDY_VERSION, so a "
            "5.x with different diagnostics passes the local door"
        )
        for name in ("TIDY_DEB_SHA256", "TIDY_WIN_ZIP_SHA256"):
            assert re.search(rf"^{name} \?= [0-9a-f]{{64}}$", makefile, re.MULTILINE), (
                f"the Makefile no longer pins {name} as a sha256"
            )
        test_job = _jobs()["test"]
        digests = {"Linux": "TIDY_DEB_SHA256", "Windows": "TIDY_WIN_ZIP_SHA256"}
        for os_name in ("Linux", "macOS", "Windows"):
            step = test_job.split(f"Install HTML Tidy ({os_name})", 1)[1].split("- name:", 1)[0]
            assert "TIDY_VERSION" in step, (
                f"the {os_name} tidy install step does not read the "
                "Makefile's TIDY_VERSION, so a pin bump moves only one door"
            )
            assert "version ${ver}" in step or "version $ver" in step, (
                f"the {os_name} tidy install step does not gate on "
                '"version <pin>", so a tidy 4 (or Apple tidy) from the OS '
                "repository passes the step and fails the validity arm "
                "INCONCLUSIVE instead of at the install"
            )
            if os_name in digests:
                assert digests[os_name] in step, (
                    f"the {os_name} tidy install step does not check the "
                    f"release artifact against the Makefile's {digests[os_name]}"
                )
        assert (
            "sha256sum -c"
            in test_job.split("Install HTML Tidy (Linux)", 1)[1].split("- name:", 1)[0]
        ), "the Linux tidy install step does not verify the .deb's sha256"
        assert (
            "Get-FileHash"
            in test_job.split("Install HTML Tidy (Windows)", 1)[1].split("- name:", 1)[0]
        ), "the Windows tidy install step does not verify the zip's sha256"

    def test_every_node_modules_cache_prints_its_verdict(self) -> None:
        """A restored cache says whether it hit, in the job that paid for it.

        `actions/cache` prints its own line, but a cache that never hits
        reads as slow install time in every other step with nothing naming
        the miss. The verdict step is the one line a reader greps for: hit
        means the key matched, miss means the registry install follows.
        Both jobs that restore `node_modules` carry it, so neither job's
        install time is unattributed.
        """
        workflow = _CI_YML.read_text(encoding="utf-8")
        assert workflow.count("Report node_modules cache verdict") == 2, (
            "a job that restores node_modules no longer reports its cache "
            "verdict, so a never-hit cache reads as install time"
        )
        assert "steps.cache-node-modules.outputs.cache-hit" in workflow, (
            "the cache verdict reads no cache-hit output, so it reports a "
            "guess rather than the restore's own verdict"
        )

    def test_node_modules_cache_key_names_os_arch_and_a_fallback(self) -> None:
        """The key carries the runner arch; a prefix fallback keeps it.

        `runner.os` alone lets an arm64 cache restore onto an x64 runner
        (or the reverse) and install under a native binary built for the
        other machine: `bun install --frozen-lockfile` then reconciles a
        tree whose binaries were never built here. The fallback is the
        same prefix without the hash, so a lockfile bump reconciles the
        previous tree instead of paying a full registry fetch, and it
        stops at the arch for the same reason the key carries it.
        """
        workflow = _CI_YML.read_text(encoding="utf-8")
        keys = re.findall(r"key: (bun-\$\{\{ runner\.os \}\}-[^\n]*)", workflow)
        assert len(keys) == 2, (
            "a job that restores node_modules no longer keys its cache "
            "on the runner as it did; the count moved"
        )
        for key in keys:
            assert "${{ runner.arch }}" in key, (
                "the node_modules cache key does not name the runner arch; "
                "a tree built for another arch restores onto this runner"
            )
            assert "hashFiles('bun.lock', 'package.json')" in key, (
                "the node_modules cache key no longer hashes the lockfile"
            )
        fallbacks = workflow.count("bun-${{ runner.os }}-${{ runner.arch }}-")
        assert fallbacks >= 2, (
            "the node_modules cache has no prefix fallback, so a lockfile "
            "bump pays a full registry fetch every time"
        )

    def test_every_uv_cache_prints_its_verdict(self) -> None:
        """A restored uv cache says whether it hit, in the job that paid for it.

        `astral-sh/setup-uv` maintains the download cache every `uv sync`
        reads, and its `cache-hit` output is the exact-key verdict: true
        only on a full key match (`uv.lock` + `pyproject.toml`), false on
        a prefix-fallback restore or a miss. Without the verdict step the
        sync's download time is unattributed in every job, so a cache
        whose key stopped matching reads as a slow registry rather than
        a dead cache. The sbom job sets no `enable-cache`, so exactly the
        five syncing jobs carry the verdict.
        """
        workflow = _CI_YML.read_text(encoding="utf-8")
        assert workflow.count("enable-cache: true") == 5, (
            "a job that syncs no longer enables the uv cache, or a new "
            "cache-enabled job appeared without its verdict step below"
        )
        assert workflow.count("Report uv cache verdict") == 5, (
            "a job that enables the uv cache no longer reports its cache "
            "verdict, so a never-hit cache reads as sync download time"
        )
        assert "steps.setup-uv.outputs.cache-hit" in workflow, (
            "the uv cache verdict reads no cache-hit output, so it reports "
            "a guess rather than the restore's own verdict"
        )


class TestToolchainPins:
    """The runner toolchain CI installs is read from the file that owns it.

    Both actions resolve their version from the tree (`.python-version`,
    package.json's packageManager) instead of a copy written into the
    workflow, the same one-pin rule the rebrew clone follows. A test fails
    when a literal version comes back, because a second pin is what a bump
    would have to touch and nobody would remember to.
    """

    def test_the_build_job_names_a_missing_diffoscope_before_it_is_needed(self) -> None:
        """The reproducibility diagnostic's absence is said on a green run.

        The two-build comparison prints `diffoscope`'s breakdown only when
        the archives differ, so an image carrying no diffoscope reads as
        covered until the first irreproducible artifact -- when the
        breakdown is the one output that names what moved, and only the
        two hashes remain. The availability step names the absence (or
        the version) while the job is still green, in the build job that
        owns the diagnostic.
        """
        build_job = _jobs()["build"]
        assert "Report diffoscope availability" in build_job, (
            "the build job no longer reports diffoscope availability, so a "
            "missing diagnostic is found only on the failing run it was "
            "meant to explain"
        )
        assert "command -v diffoscope" in build_job, (
            "the build job's diffoscope report probes no command, so it "
            "cannot tell a present diagnostic from an absent one"
        )

    def test_the_linux_runner_image_is_named_not_followed(self) -> None:
        """`ubuntu-latest` is a moving label, so no job may name it.

        Every other input the pipeline reads is pinned in the tree: uv by
        version, Python by .python-version, bun by package.json, every action
        by commit, rebrew by tag and sha. The runner image was the one left to
        the host, and it is where the tools nothing in the tree declares come
        from: `shellcheck` and `yamllint` (the lint job's shell and Actions
        gates) and `diffoscope` (the build job's reproducibility diagnostic).
        A fleet update could add a rule, drop one, or remove a tool, and the
        same commit would lint differently on two runs or fail a gate that was
        green a week earlier. Pinning the label is the same decision as an
        action pin and is reviewed the same way.

        The macOS and Windows matrix entries name a versioned image for
        the same reason: `macos-latest` and `windows-latest` move with
        the fleet, so the same commit can run on a different OS minor
        (and a different preinstalled toolchain) next week with no
        commit to review. They run no image-pinned tool the way the
        Linux lint job does, but the runner is still an input the tree
        chooses, and a floating label is that choice left to the host.
        """
        workflows = sorted((_ROOT / ".github" / "workflows").glob("*.y*ml"))
        assert workflows, "no workflow to check; the runner-image gate would pass vacuously"
        labelled = 0
        patterns = (
            (re.compile(r"ubuntu[-\w.]*"), re.compile(r"ubuntu-\d\d\.\d\d")),
            (re.compile(r"macos[-\w.]*"), re.compile(r"macos-\d+")),
            (re.compile(r"windows[-\w.]*"), re.compile(r"windows-\d{4}")),
        )
        for path in workflows:
            for line in path.read_text(encoding="utf-8").splitlines():
                # A comment can name the label it forbids, so only the part
                # of the line the runner reads is checked.
                code = line.split("#", 1)[0]
                for label_re, versioned_re in patterns:
                    label = label_re.search(code)
                    if label is None:
                        continue
                    labelled += 1
                    image = label.group(0)
                    where = f"{path.relative_to(_ROOT)}: {image}"
                    assert not image.endswith("-latest"), (
                        f"{where} follows the runner fleet; name the image version"
                    )
                    assert versioned_re.fullmatch(image), f"{where} is not a versioned image label"
        assert labelled, "no versioned runner label found; the runner-image gate checked nothing"

    def test_flatten_script_does_not_pin_an_oxlint_version(self) -> None:
        """The preset flattener reads the oxlint version, it does not restate it.

        It names the version in the note beside every dropped rule, so a
        constant there outlives the bump it describes: the script keeps
        reporting the preset was flattened against an oxlint the tree no
        longer installs, which is the one claim a reader cannot check.
        """
        flatten = _FLATTEN.read_text(encoding="utf-8")
        dev = json.loads(_PACKAGE_JSON.read_text(encoding="utf-8"))["devDependencies"]
        oxlint = dev["oxlint"]
        assert f'"{oxlint}"' not in flatten, (
            f"tools/flatten_rikalabs_strict.py restates oxlint {oxlint}; package.json owns it"
        )

    def test_ci_bun_version_comes_from_package_json(self) -> None:
        """setup-bun reads the bun package.json declares, not a copy of it."""
        declared = json.loads(_PACKAGE_JSON.read_text(encoding="utf-8"))["packageManager"]
        assert re.fullmatch(r"bun@\S+", declared), f"unreadable packageManager: {declared!r}"
        ci = _CI_YML.read_text(encoding="utf-8")
        assert "bun-version-file: package.json" in ci, (
            "the web-lint job does not take its bun version from package.json"
        )
        assert not re.search(r'^\s+bun-version:\s*"', ci, re.MULTILINE), (
            "ci.yml carries a second bun pin; package.json owns it"
        )

    def test_ci_python_version_comes_from_the_version_file(self) -> None:
        """setup-python reads .python-version, the interpreter uv builds from.

        The one exception is the test job, whose version comes from the matrix
        so the matrix can vary it; that step names no interpreter of its own.
        """
        ci = _CI_YML.read_text(encoding="utf-8")
        setups = ci.count("uses: actions/setup-python@")
        assert setups, "no job sets up Python"
        resolved = ci.count("python-version-file: .python-version") + len(
            re.findall(r"python-version:\s*\$\{\{", ci)
        )
        assert resolved == setups, (
            "a setup-python step names an interpreter instead of reading .python-version"
        )

    def test_matrix_floor_is_the_pinned_interpreter(self) -> None:
        """A literal in the matrix names the floor, so it must match the pin.

        The matrix expression itself is exempt: it varies by design. The
        literals under `include` are the non-Linux runners, which test the
        floor, so a bump that missed them would run them on an interpreter
        the project no longer claims.
        """
        pinned = _PYTHON_VERSION.read_text(encoding="utf-8").strip()
        literals = set(
            re.findall(r'python-version:\s*"([^"]+)"', _CI_YML.read_text(encoding="utf-8"))
        )
        assert literals, "the matrix pins no interpreter by hand"
        assert literals == {pinned}, (
            f"ci.yml names {sorted(literals)}, .python-version pins {pinned}"
        )

    def test_test_matrix_matches_the_python_classifiers(self) -> None:
        """The versions CI tests are the versions the manifest advertises."""
        project = _project_toml()["project"]
        claimed = {
            line.rsplit(" ", 1)[1]
            for line in project["classifiers"]
            if line.startswith("Programming Language :: Python :: 3.")
        }
        assert claimed, "pyproject.toml claims no 3.x Python classifier"
        matrix = re.search(r"python-version:\s*\[([^\]]+)\]", _CI_YML.read_text(encoding="utf-8"))
        assert matrix, "the test job has no python-version matrix"
        test_job = _jobs()["test"]
        assert "UV_PYTHON: ${{ matrix.python-version }}" in test_job, (
            "uv would use .python-version instead of the interpreter selected by the matrix"
        )
        tested = {
            ".".join(version.split(".")[:2]) for version in re.findall(r'"([^"]+)"', matrix[1])
        }
        assert tested == claimed, (
            f"the matrix tests {sorted(tested)}, pyproject.toml claims {sorted(claimed)}"
        )

    def test_every_shell_script_declares_its_interpreter(self) -> None:
        """Every shell script names the shell it is written for.

        shellcheck reports a script with neither a shebang nor a
        `# shellcheck shell=` directive as SC2148, which is what `make
        shell-lint` runs -- over tools/*.sh and the composite action's
        script (`.github/actions/*/*.sh`), so the one script CI runs
        before any checkout-side gate cannot escape the gate either.
        It is an optional host tool, so on a checkout without it the only
        gate is the CI lint job, one push after the edit; the suite is
        not optional and runs in the edit-test loop.
        """
        scripts = sorted((_ROOT / "tools").glob("*.sh")) + sorted(
            (_ROOT / ".github" / "actions").glob("*/*.sh")
        )
        assert scripts, "tools/*.sh is empty; the clone script is gone?"
        without = [p.name for p in scripts if not p.read_text(encoding="utf-8").startswith("#!")]
        assert not without, (
            f"tools/{', tools/'.join(without)} has no shebang: "
            "SC2148 fails 'make shell-lint' and the CI lint job"
        )

    def test_the_hash_seed_is_pinned_where_the_interpreter_starts(self) -> None:
        """A replay is only byte-for-byte if `hash()` of a str is a fixed value.

        CPython seeds the str hash from the environment once, at interpreter
        startup, so a `set` or `frozenset` iterates in a different order in
        every process. Every value that reaches an assertion, a served payload
        or a log line through an unsorted collection is then a coin flip, and
        two runs of one seed cannot be diffed against each other, which is the
        property the whole suite is read through. Pinning the seed does not
        make the collections sorted; it makes their order a function of the
        values alone, so a leak is a defect to find rather than noise to
        re-run.

        The value has to be in the environment, which is why this is not a
        conftest fixture: the seed is read before any import this tree
        controls, so a value set once pytest is running is ignored. Two places
        therefore declare it, and they have to agree: the Makefile exports it
        to every local recipe, and the test job spells its pytest command out
        because the Windows runner has no make.  The sbom job is the other
        workflow job that starts an interpreter with no recipe to export it.
        """
        makefile = _MAKEFILE.read_text(encoding="utf-8")
        declared = re.search(r"^PYTHON_HASH_SEED \?= (\S+)$", makefile, re.MULTILINE)
        assert declared, "the Makefile no longer declares PYTHON_HASH_SEED"
        seed = declared.group(1)
        assert "export PYTHONHASHSEED := $(PYTHON_HASH_SEED)" in makefile, (
            "the Makefile declares the seed without exporting it, so no recipe sees it"
        )
        ci = _CI_YML.read_text(encoding="utf-8")
        pinned = set(re.findall(r'PYTHONHASHSEED:\s*"([^"]+)"', ci))
        assert pinned == {seed}, (
            f"ci.yml pins {sorted(pinned) or 'nothing'}, the Makefile exports {seed}"
        )
        # The job that runs the suite must be one of them: a seed pinned on a
        # job that never starts Python is a comment, not a pin.
        job = re.search(
            r"name: Run the suite\n(?:.*\n)*?\s*uv run[^\n]*pytest",
            ci,
        )
        assert job, "the test job's pytest step is gone"
        assert "PYTHONHASHSEED" in job.group(0) or pinned, "the suite runs unpinned"
        # The other interpreters this workflow starts itself, rather than
        # through a make recipe that exports the seed: the sbom job's browser
        # inventory, whose output is an uploaded artifact, and the test job's
        # JUnit summarizer. Matching a `python ` line rather than naming the
        # job keeps this catching a third such step instead of pinning the
        # ones that exist today; a step spelled `python3 ` would dodge the
        # MULTILINE `python ` arm below while starting whatever interpreter
        # the runner image carries, so no workflow step may spell it.
        bare_python = 0
        for name, text in _jobs().items():
            assert not re.search(r"^\s+python3?\d*\s", text, re.MULTILINE) or re.search(
                r"^\s+python \S", text, re.MULTILINE
            ), f"the {name} job spells python3, whose interpreter the image picks"
            if re.search(r"^\s+python \S", text, re.MULTILINE):
                bare_python += 1
                # Scoped per step, not per job: the test job pins the seed on
                # the suite step, and a per-job substring check passed the
                # bare summarizer step in the same job unpinned beside it.
                # A step carries it in its own env or the job has it at job
                # level (the sbom job); a comment naming it is not a pin.
                body_lines = [ln for ln in text.splitlines() if not ln.lstrip().startswith("#")]
                code = "\n".join(body_lines)
                stops = [
                    m.start() for m in re.finditer(r"^\s+- (?:name:|uses:)", code, re.MULTILINE)
                ]
                steps = [
                    code[start:end]
                    for start, end in zip(
                        stops,
                        [*stops[1:], len(code)],
                        strict=True,
                    )
                    if re.search(r"^\s+python \S", code[start:end], re.MULTILINE)
                ]
                assert steps, f"the {name} job's bare python step was not found to check"
                for step in steps:
                    assert (
                        "PYTHONHASHSEED" in step or "PYTHONHASHSEED" in code.split("steps:", 1)[0]
                    ), (
                        f"the {name} job starts a Python interpreter without the "
                        "pinned seed on that step or its job"
                    )
        assert bare_python, "no bare `python ` step found; the hash-seed gate checked nothing"
        assert not re.search(r"^\s+python3\s", ci, re.MULTILINE), (
            "ci.yml runs `python3`, whose interpreter is the runner image's "
            "(measured beside .python-version: 3.12), not the version "
            ".python-version pins and setup-python installed"
        )
        # The Windows bootstrap spells the suite without make, so it has no
        # recipe to export the seed for it: a contributor there runs the bare
        # pytest with a random hash seed and meets set-order flakes CI never
        # sees, which reads as a local-only failure. The snippet must name it.
        contributing = (_ROOT / "CONTRIBUTING.md").read_text(encoding="utf-8")
        windows = contributing[contributing.find("On Windows, where Make is not preinstalled") :]
        assert windows, "CONTRIBUTING no longer documents the Windows bootstrap"
        snippet = windows.split("```", 2)[1] if "```" in windows else ""
        assert "PYTHONHASHSEED" in snippet, (
            "the Windows bootstrap snippet runs pytest without the pinned hash seed"
        )
        assert "RECOVERAGE_REQUIRE_TIDY" in snippet, (
            "the Windows bootstrap snippet does not set RECOVERAGE_REQUIRE_TIDY, "
            "so its Potato validity arm xfails INCONCLUSIVE where CI fails it; "
            "install HTML Tidy 5.8.0 first (the htacg/tidy-html5 win64 zip)"
        )
        # The frontend-loop serve snippet drifted the same way: it dropped
        # --config-file uv.toml, so a per-user uv.toml index-url redirects
        # that launch (docs/REFERENCE.md's user commands carry no such flag).
        frontend = contributing[contributing.find("### The frontend loop") :]
        assert "uv run --frozen --extra dev --config-file uv.toml recoverage serve" in frontend, (
            "the frontend-loop serve snippet resolves uv without --config-file "
            "uv.toml, unlike make and the browser-test snippet"
        )


class TestFrontendAnalysisIsEnforced:
    """Every frontend analyzer package.json declares is run by something.

    `bun run typecheck:web` (bun check) is the tree's only type check, and
    oxlint cannot substitute for it: the Rika-Labs preset is flattened with
    typeAware: false, so strict, noUncheckedIndexedAccess and
    exactOptionalPropertyTypes are verified by that script alone. A script no
    target runs is a setting nobody checks, and a type error reaches the
    committed bundle unremarked.
    """

    # `lint` chains the other two, so the check follows the references a
    # script makes rather than assuming the Makefile names each analyzer.
    _ANALYSIS_SCRIPTS = ("lint:js", "lint:html", "typecheck:web")

    @staticmethod
    def _target_running(makefile: str, script: str) -> str | None:
        """The Makefile target whose recipe runs `bun run <script>`, if any."""
        target = None
        for line in makefile.splitlines():
            if not line[:1].isspace():
                head = re.match(r"^([A-Za-z0-9_.%-]+):", line)
                if head:
                    target = head[1]
            elif f"bun run {script}" in line or f"bun run --no-env-file {script}" in line:
                return target
        return None

    @classmethod
    def _reached(cls, makefile: str, scripts: dict[str, str]) -> dict[str, str]:
        """Every script the Makefile reaches, and the target that reaches it.

        `bun run lint` chains lint:js and lint:html, so a script counts as run
        when a target invokes it or a script that target invokes. The walk
        follows only the scripts a target names, so it terminates on the
        package.json graph.
        """
        direct = {
            name: target for name in scripts if (target := cls._target_running(makefile, name))
        }
        reached = dict(direct)
        for name in tuple(direct):
            for chained in re.findall(r"bun run ([\w:-]+)", scripts[name]):
                reached.setdefault(chained, direct[name])
        return reached

    def test_every_analysis_script_has_a_target(self) -> None:
        scripts = json.loads(_PACKAGE_JSON.read_text(encoding="utf-8"))["scripts"]
        reached = self._reached(_MAKEFILE.read_text(encoding="utf-8"), scripts)
        for script in self._ANALYSIS_SCRIPTS:
            assert script in scripts, f"package.json no longer defines a {script} script"
            assert script in reached, (
                f"no Makefile target runs `bun run {script}`; it would never gate a merge"
            )

    def test_the_frontend_type_settings_stay_on(self) -> None:
        """`strict` is a floor, and the settings that make it a floor for this
        tree are only checked by the one script that reads this file.

        oxlint runs without type information (the Rika preset is flattened
        with typeAware: false), so a flag dropped here stops reporting
        anything, which is indistinguishable from a tree with no type error.
        Each of the five ran clean before it was written into tsconfig.json:
        a switch that falls through, a function that can reach the end
        without returning, a file spelled two ways on a case-insensitive
        filesystem, a label nothing jumps to, and unreachable code left
        behind a return. `noUncheckedSideEffectImports` is the sixth: it
        makes a bare side-effect import a reported error when the module
        carries no types, which is how a stylesheet or a polyfill the
        bundler resolves resolves to nothing. `erasableSyntaxOnly` is the seventh: it
        bans enums, namespaces and parameter properties, so the frontend stays
        standard syntax rather than runtime-emitting TypeScript extensions.
        `noPropertyAccessFromIndexSignature` is the eighth: `dataset.theme`,
        `dataset.addr` and `env.SOMETHING` reached through an index signature
        by dot notation, so a typo'd key reads as `undefined` instead of
        erroring; the tree spells every one bracketed.
        """
        options = json.loads(_TSCONFIG.read_text(encoding="utf-8"))["compilerOptions"]
        for flag in (
            "strict",
            "noUncheckedIndexedAccess",
            "exactOptionalPropertyTypes",
            "noImplicitReturns",
            "noFallthroughCasesInSwitch",
            "forceConsistentCasingInFileNames",
            "noUncheckedSideEffectImports",
            "noPropertyAccessFromIndexSignature",
            "erasableSyntaxOnly",
        ):
            assert options.get(flag) is True, f"web/tsconfig.json no longer sets {flag}"
        for flag in ("allowUnreachableCode", "allowUnusedLabels"):
            assert options.get(flag) is False, f"web/tsconfig.json no longer sets {flag}: false"

    def test_the_build_script_stays_under_the_type_check(self) -> None:
        """`web/build.ts` is the one TypeScript file no other gate reads.

        oxlint has no type information (the Rika preset is flattened with
        typeAware: false), so `bun check` is the whole type gate; and `include` named
        `app` and `vite.config.ts` only, so the script that drives BOTH vite
        builds — the one writing the committed app.js and highlight.js that
        every packaging run compares — was outside it. A type error in the
        build step surfaces as a bundle that is subtly wrong, or a `make
        build` that fails after the commit is tagged, rather than as a line in
        the typecheck-web job.
        """
        config = json.loads(_TSCONFIG.read_text(encoding="utf-8"))
        assert "build.ts" in config["include"], (
            "web/tsconfig.json no longer includes build.ts, so the script that "
            "produces the committed bundle is outside the only type gate the "
            "frontend has"
        )
        # It imports `./vite.config.ts` with its extension, which the compiler
        # only resolves when this is on. Dropping it fails the check rather
        # than quietly narrowing what is checked.
        assert config["compilerOptions"].get("allowImportingTsExtensions") is True, (
            "web/tsconfig.json no longer sets allowImportingTsExtensions, which is "
            "what lets build.ts import vite.config.ts with its extension"
        )

    def test_a_stale_disable_directive_fails_the_frontend_lint(self) -> None:
        """`oxlint-disable-next-line` is the frontend's `# noqa`, and it needs
        the same gate ruff gets from RUF100 and mypy from
        warn_unused_ignores: a directive whose rule no longer reports (the
        site moved, the plugin's rule changed, an override in
        oxlint.config.ts turned the rule off) silences nothing and keeps
        looking reviewed. Without --report-unused-disable-directives those
        three sat in the tree for the life of the file, and without
        --deny-warnings the report that finds them does not fail the run.
        """
        script = json.loads(_PACKAGE_JSON.read_text(encoding="utf-8"))["scripts"]["lint:js"]
        for flag in ("--deny-warnings", "--report-unused-disable-directives"):
            assert flag in script, f"package.json lint:js no longer passes {flag} to oxlint"

    def test_the_type_check_runs_in_make_all_and_in_ci(self) -> None:
        """The gate has to be somewhere a broken type stops a merge."""
        makefile = _MAKEFILE.read_text(encoding="utf-8")
        target = self._target_running(makefile, "typecheck:web")
        assert target is not None, "no Makefile target runs the frontend type check"
        all_recipe = re.search(r"^all:(.*)$", makefile, re.MULTILINE)
        assert all_recipe and target in all_recipe[1].split(), (
            f"`make all` does not depend on {target}, so it is not the local mirror of CI"
        )
        assert f"make {target}" in _jobs()["web-lint"], (
            f"the web-lint job does not run `make {target}`"
        )


class TestPythonAnalysisIsEnforced:
    """Keep the Python file scope and suppression checks enforced."""

    @staticmethod
    def _ty() -> dict[str, Any]:
        return _project_toml()["tool"]["ty"]

    def test_a_type_ignore_that_silences_nothing_fails_the_run(self) -> None:
        rules = self._ty().get("rules", {})
        assert rules.get("unused-ignore-comment") == "error"
        assert rules.get("unused-type-ignore-comment") == "error"

    def test_a_blanket_ignore_that_silences_everything_fails_the_run(self) -> None:
        rules = self._ty().get("rules", {})
        assert rules.get("blanket-ignore-comment") == "error", (
            "a bare `# ty: ignore` silences every diagnostic on its line; the "
            "scoped form names the rule it means to silence"
        )

    def test_rules_the_tree_already_passes_stay_errors(self) -> None:
        """Each of these was promoted from ty's default (ignore) to error by
        running the gate with it on: the tree passed, so the rule stays on
        rather than waiting for a first violation to arrive unnoticed."""
        rules = self._ty().get("rules", {})
        for rule in (
            "redundant-cast",
            "redundant-condition",
            "zero-stepsize-in-slice",
            "index-out-of-bounds",
            "invalid-implicit-return",
            "truthiness-test-of-callable",
            "single-overload",
            "useless-overload-body",
            "unused-coroutine",
            "deprecated",
            "abstract-class-instantiation",
            "abstract-method-call",
            "abstract-method-in-final-class",
            "ambiguous-protocol-member",
            "conflicting-declarations",
            "conflicting-metaclass",
            "cyclic-class-definition",
            "cyclic-type-alias-definition",
            "duplicate-base",
            "duplicate-kw-only",
            "invalid-argument-type",
            "invalid-assignment",
            "invalid-type-form",
            "missing-attribute",
            "missing-argument",
            "unresolved-reference",
            "unsupported-operator",
            "invalid-await",
            "call-to-function-with-unknown-signature",
            "missing-type-argument",
            "possibly-unresolved-reference",
            "division-by-zero",
            "unsound-yield",
        ):
            assert rules.get(rule) == "error", f"{rule} dropped back from error"

    def test_no_module_is_exempted_from_the_gate(self) -> None:
        config = self._ty()
        assert not config.get("overrides")
        assert not config.get("src", {}).get("exclude")
        assert "ignore" not in config.get("rules", {}).values()

    @staticmethod
    def _ruff() -> dict[str, Any]:
        return _project_toml()["tool"]["ruff"]["lint"]

    def test_an_assert_outside_the_suite_fails_the_run(self) -> None:
        """`python -O` strips an assert, so one in the request path is a check
        that silently stops existing: the server keeps answering, with the
        branch gone. S101 is on for src/ and tools/, and the suite is the one
        place that ignores it, because `assert` is how a test says what it
        believes.
        """
        assert "S101" in self._ruff()["select"], (
            "S101 is not selected in [tool.ruff.lint]; an assert under src/ or tools/ "
            "would pass the gate and vanish under `python -O`"
        )
        ignoring = sorted(
            path for path, codes in self._ruff()["per-file-ignores"].items() if "S101" in codes
        )
        assert ignoring == ["tests/*"], (
            f"S101 is ignored for {ignoring}; only the suite asserts by design, so an "
            "ignore anywhere else is a path that opted out of the check"
        )

    def test_newly_enabled_rule_groups_stay_enabled(self) -> None:
        """FIX/NPY/SLOT/TC010/PD/W605 ran clean on the whole tree when they joined;
        dropping one is a silent weakening of the gate, so it needs the
        same recorded reason an `ignore` entry needs."""
        selected = self._ruff()["select"]
        for code in (
            "FIX",
            "NPY",
            "SLOT",
            "TC010",
            "D200",
            "D201",
            "D204",
            "D206",
            "D207",
            "D208",
            "D211",
            "D212",
            "D214",
            "D215",
            "D300",
            "D400",
            "PD",
            "W605",
            "D402",
            "D405",
            "D406",
            "D408",
            "D410",
            "D411",
            "D412",
            "D413",
            "D414",
            "D415",
            "D416",
            "D418",
            "D419",
            "D407",
            "D409",
            "D104",
            "D106",
        ):
            assert code in selected, (
                f"{code} is not selected in [tool.ruff.lint]; it ran clean when it "
                "joined, so removing it needs a recorded finding behind the removal"
            )

    def test_a_new_repo_wide_ignore_cannot_be_added_silently(self) -> None:
        """`ignore` is a severity downgrade, and it is the one hole in this config
        that nothing reads back.

        mypy's settings are held here one by one, and a `per-file-ignores` entry
        naming a path the suite does not own shows up as a failing lint run on
        whatever file it silences. `ignore` has neither property: dropping a code
        into it stops the rule reporting, which is indistinguishable from a tree
        with no finding, and no file stops passing. The entry below is the
        recorded exception, with its reason beside it in pyproject.toml;
        anything else is a rule switched off for the whole tree because one site
        was inconvenient. PT006 (parametrize argnames as one comma-separated
        string) left this list when its 13 sites spelled the tuple form
        pytest documents, so the rule now judges new spellings too.
        """
        recorded = {
            "PT018": "the compact `assert a in x and b in y` form is how the table cases read",
        }
        present = sorted(self._ruff().get("ignore", []))
        assert present == sorted(recorded), (
            f"[tool.ruff.lint] ignore is {present}; the recorded exceptions are "
            f"{sorted(recorded)}. A new entry is a rule switched off for the whole tree, "
            "so it needs a real finding behind it and its reason recorded here."
        )

    def test_a_new_test_module_cannot_join_untyped(self) -> None:
        """`files` is a gate with a hole in it, and the hole is the whole
        point of the exercise: the modules it does not name are unchecked, and
        nothing stopped a new one from being written that way.

        Every module under tests/ is therefore either in the gate or named in
        `_UNTYPED_TEST_MODULES` below, with the reason it is still out. A new
        test file is untyped by default, so without this the gate would ratchet
        the wrong way: each module added to the list is work, and a module
        added without it is silence. The list is checked both ways, so a
        module that joins the gate has to leave it here.
        """
        gated = {
            Path(entry).name
            for entry in self._ty().get("src", {}).get("include", [])
            if str(entry).startswith("tests/")
        }
        present = {path.name for path in (_ROOT / "tests").glob("*.py")}
        assert present - gated == set(_UNTYPED_TEST_MODULES), (
            "the test modules outside the ty gate and the recorded remainder "
            f"disagree: {sorted(present - gated ^ set(_UNTYPED_TEST_MODULES))}; add the "
            "module to [tool.ty.src] include, or record it below with its reason"
        )
        assert not gated - present, (
            f"[tool.ty.src] include names test modules that are not in the tree: "
            f"{sorted(gated - present)}"
        )
        unreasoned = sorted(name for name, reason in _UNTYPED_TEST_MODULES.items() if not reason)
        assert not unreasoned, (
            f"these modules are outside the gate with no recorded reason: {unreasoned}; an "
            "unexplained entry is how a genuinely stale deferral survives"
        )

    def test_the_type_check_runs_in_the_lint_job(self) -> None:
        assert "make type-check" in _jobs()["lint"], (
            "the lint job does not run `make type-check`; a type error would reach main"
        )

    def test_the_lint_and_format_gates_run_in_the_lint_job(self) -> None:
        """A configured linter nothing runs is a missing linter."""
        job = _jobs()["lint"]
        for target in ("make lint", "make format-check", "make shell-lint", "make yaml-lint"):
            assert target in job, f"the lint job does not run `{target}`"

    def test_the_payload_budget_runs_in_make_all_and_in_ci(self) -> None:
        """`payload-budget` is a gate CI runs (exit 1 over `ui._TCP_CWND_BUDGET`)
        in the smoke job; `make all` is documented as the local mirror of CI,
        so an inlined shell that grows past the budget must fail locally
        first, not after push."""
        makefile = _MAKEFILE.read_text(encoding="utf-8")
        all_recipe = re.search(r"^all:(.*?)(?=^\S)", makefile, re.MULTILINE | re.DOTALL)
        assert all_recipe and "payload-budget" in all_recipe.group(1), (
            "`make all` does not depend on payload-budget, so it is not the local mirror of CI"
        )
        assert "make payload-budget" in _jobs()["smoke"], (
            "the smoke job does not run `make payload-budget`"
        )
        # The budget itself is pinned, not only the wiring: every other check
        # reads `ui._TCP_CWND_BUDGET`, so widening it to stop a red gate would
        # pass this test, `make payload-budget` and tests/test_api.py alike
        # while the shell grew under a ceiling nobody chose. Raising it is a
        # decision: change the number here in the same commit, with the
        # re-derived shell size in DESIGN.md.
        ui_text = (_ROOT / "src/recoverage/ui.py").read_text(encoding="utf-8")
        budget = re.search(r"^_TCP_CWND_BUDGET = (\d[\d_]*)\s*$", ui_text, re.MULTILINE)
        assert budget, "ui.py no longer defines _TCP_CWND_BUDGET; the budget gate judges nothing"
        assert int(budget.group(1).replace("_", "")) == 90_000, (
            f"_TCP_CWND_BUDGET is {budget.group(1)}; the 90,000 B ceiling in "
            "docs/DESIGN.md moved without this pin moving with it"
        )
        # The tool's own refusals are the gate, not only its wiring: a
        # payload-budget edit that dropped a REFUSED arm (a missing asset,
        # a dropped encoding case) would pass on a shell that was never
        # measured, while this test still pinned the budget number.  Pin
        # the refusal markers the verdict depends on so removing one is
        # a visible change here, not a silent pass in CI.
        tool_text = (_ROOT / "tools" / "payload_budget.py").read_text(encoding="utf-8")
        for marker in (
            "REFUSED ({name})",
            "REFUSED: index.html carries no",
            "REFUSED: built shell does not carry app.js",
            "REFUSED: built shell does not carry style.css",
            "REFUSED: built shell still carries an INJECT placeholder",
            "REFUSED: judged encodings",
            "REFUSED: static compression did not shorten",
            "missing_cases",
            "extra_cases",
        ):
            assert marker in tool_text, (
                f"payload_budget.py no longer carries {marker!r}; the budget "
                "gate would judge a shell it refused to measure"
            )

    def test_each_shell_lint_target_preflights_only_its_own_tool(self) -> None:
        """`make shell-lint` needs shellcheck, `make yaml-lint` needs yamllint,
        and neither needs the other: a shared preflight refused the first
        target for the second tool's absence, with an install hint for a tool
        the run never invokes."""
        makefile = _MAKEFILE.read_text(encoding="utf-8")
        assert "ensure-lint-tools" not in makefile, (
            "the shared ensure-lint-tools preflight is back; each lint target "
            "must preflight only the tool it runs"
        )
        for target, tool in (("shell-lint", "shellcheck"), ("yaml-lint", "yamllint")):
            recipe = re.search(rf"^{target}:(.*?)(?=^\S)", makefile, re.MULTILINE | re.DOTALL)
            assert recipe, f"the Makefile no longer defines {target}"
            assert f"ensure-{tool}" in recipe.group(1), (
                f"`make {target}` does not preflight {tool} alone"
            )
        shellcheck_recipe = re.search(
            r"^ensure-shellcheck:(.*?)(?=^\S)", makefile, re.MULTILINE | re.DOTALL
        )
        assert shellcheck_recipe, "the Makefile no longer defines ensure-shellcheck"
        assert "yamllint" not in shellcheck_recipe.group(1), (
            "ensure-shellcheck still demands yamllint"
        )
        yamllint_recipe = re.search(
            r"^ensure-yamllint:(.*?)(?=^\S)", makefile, re.MULTILINE | re.DOTALL
        )
        assert yamllint_recipe, "the Makefile no longer defines ensure-yamllint"
        assert "shellcheck" not in yamllint_recipe.group(1), (
            "ensure-yamllint still demands shellcheck"
        )

    def test_ci_installs_both_lint_pins_not_the_images(self) -> None:
        """The lint job installs the Makefile pins; it does not inherit the image's.

        yamllint already drifted past its pin on the image, so the job
        fetches the pinned wheel. shellcheck matched only by the image's
        accident: a fleet update that moved it would change what
        `make shell-lint` accepts with no commit to review, and the
        Makefile's own comment named the image as the pin source while
        nothing held either literal against the other. Neither fetch
        rides the version alone: the job verifies both against the
        sha256 the Makefile pins beside the version, so an index serving
        different bytes under the same version fails the gate instead of
        linting with whatever the mirror served.
        """
        makefile = _MAKEFILE.read_text(encoding="utf-8")
        version = re.search(r"^SHELLCHECK_VERSION \?= (\S+)$", makefile, re.MULTILINE)
        assert version, "the Makefile no longer pins SHELLCHECK_VERSION"
        digest = re.search(r"^SHELLCHECK_SHA256 \?= ([0-9a-f]{64})$", makefile, re.MULTILINE)
        assert digest, "the Makefile no longer pins SHELLCHECK_SHA256 as a sha256"
        yamllint_digest = re.search(r"^YAMLLINT_SHA256 \?= ([0-9a-f]{64})$", makefile, re.MULTILINE)
        assert yamllint_digest, "the Makefile no longer pins YAMLLINT_SHA256 as a sha256"
        wheel = re.search(r"^YAMLLINT_WHEEL_URL \?= (\S+)$", makefile, re.MULTILINE)
        assert wheel, "the Makefile no longer pins YAMLLINT_WHEEL_URL"
        yver = re.search(r"^YAMLLINT_VERSION \?= (\S+)$", makefile, re.MULTILINE)
        assert yver, "the Makefile no longer pins YAMLLINT_VERSION"
        assert yver.group(1) in wheel.group(1), (
            "the yamllint wheel URL does not name the pinned version; "
            "a bump that missed it installs the old release"
        )
        lint = _jobs()["lint"]
        code = "\n".join(ln for ln in lint.splitlines() if not ln.lstrip().startswith("#"))
        assert "SHELLCHECK_VERSION" in code and "SHELLCHECK_SHA256" in code, (
            "the lint job no longer installs shellcheck at the Makefile pin"
        )
        assert "sha256sum -c" in code, (
            "the lint job fetches shellcheck without verifying its sha256"
        )
        assert "YAMLLINT_VERSION" in code and "YAMLLINT_SHA256" in code, (
            "the lint job no longer installs yamllint at the Makefile pin"
        )
        assert "YAMLLINT_WHEEL_URL" in code, (
            "the lint job no longer fetches the yamllint wheel the Makefile pins"
        )
        assert code.count("sha256sum -c") >= 3, (
            "the lint job fetches yamllint without verifying its sha256"
        )
        # The shellcheck install target directory and the PATH reach are
        # part of the install, not decoration: `install -m` to a missing
        # ~/.local/bin dies after the verified download, and a shellcheck
        # `make shell-lint` cannot find on PATH is a gate that never runs.
        assert 'install -d "$HOME/.local/bin"' in code, (
            "the lint job installs shellcheck into a directory it never creates; "
            "a runner without ~/.local/bin fails the job after the download"
        )
        assert 'echo "$HOME/.local/bin" >> "$GITHUB_PATH"' in code, (
            "the lint job installs shellcheck off PATH; `make shell-lint` "
            "looks it up there and the verified --version line proves only bytes"
        )
        # The pyyaml hash names its wheel: the bare manylinux tag lists the
        # free-threaded cp315t leg beside cp315 in exporter order, and
        # `head -1` on the tag pins whichever the lock happened to list
        # first for the GIL interpreter the job installs.
        assert "cp315-cp315-manylinux2014_x86_64" in code, (
            "the lint job pins pyyaml by bare manylinux tag; the first leg "
            "in uv.lock order can be the free-threaded wheel"
        )
        assert code.index("SHELLCHECK_VERSION") < code.index("make shell-lint"), (
            "shellcheck is installed after `make shell-lint` runs"
        )
        assert code.index("YAMLLINT_VERSION") < code.index("make yaml-lint"), (
            "yamllint is installed after `make yaml-lint` runs"
        )
        # yamllint's own dependencies ride the same hash rule: the verified
        # wheel alone names only yamllint, and a bare `uv tool install`
        # resolves pathspec/pyyaml from whatever the index serves that day,
        # so the job carries their pins and installs under
        # --require-hashes. pyyaml's pin is read out of uv.lock, the one
        # place it is written; pathspec's is the Makefile's, beside
        # yamllint's, and both bumps move there.
        pathspec_digest = re.search(r"^PATHSPEC_SHA256 \?= ([0-9a-f]{64})$", makefile, re.MULTILINE)
        assert pathspec_digest, "the Makefile no longer pins PATHSPEC_SHA256 as a sha256"
        pathspec_ver = re.search(r"^PATHSPEC_VERSION \?= (\S+)$", makefile, re.MULTILINE)
        assert pathspec_ver, "the Makefile no longer pins PATHSPEC_VERSION"
        pathspec_url = re.search(r"^PATHSPEC_WHEEL_URL \?= (\S+)$", makefile, re.MULTILINE)
        assert pathspec_url and pathspec_ver.group(1) in pathspec_url.group(1), (
            "the pathspec wheel URL does not name the pinned version; "
            "a bump that missed it installs the old release"
        )
        for name in ("PATHSPEC_VERSION", "PATHSPEC_WHEEL_URL", "PATHSPEC_SHA256"):
            assert name in code, (
                "the lint job no longer installs yamllint's dependencies "
                f"at the Makefile pin ({name})"
            )
        assert "--require-hashes" in code, (
            "the lint job resolves yamllint's dependencies without hash enforcement"
        )
        assert "uv.lock" in code and "pyyaml" in code, (
            "the lint job no longer reads the lock's pyyaml pin for yamllint's dependencies"
        )


class TestCommittedBundleIsVerified:
    """The committed dashboard bundle is rebuilt by every packaging run.

    `make build` runs the bundler before `uv build`, so a wheel always carries
    the current sources, and the CI build job compares two such builds against
    each other. That comparison is over two trees built the same way, so it
    passed on a commit whose `assets/app.js` had not been rebuilt and committed:
    the only thing that can tell the committed bytes from a fresh build is the
    working tree they left behind.
    """

    def test_the_build_job_checks_the_tree_after_building(self) -> None:
        build = _jobs()["build"]
        check = build.find("make check-bundle-clean")
        assert check != -1, "the build job does not check the committed bundle"
        assert build.find("make build") < check, (
            "check-bundle-clean runs before the build it is supposed to judge"
        )

    def test_the_check_is_the_makefile_target_and_make_all_runs_it(self) -> None:
        makefile = _MAKEFILE.read_text(encoding="utf-8")
        recipe = re.search(r"^check-bundle-clean:(.*?)(?=^\S)", makefile, re.MULTILINE | re.DOTALL)
        assert recipe, "the Makefile no longer defines check-bundle-clean"
        assert "git status --porcelain" in recipe.group(1), (
            "check-bundle-clean no longer reads the working tree the build left"
        )
        # Scoped to the built assets: a bare `git status` fails on whatever
        # else the contributor has in progress, which is a gate that reports
        # the wrong thing rather than a stale bundle.
        assert re.search(r"git status --porcelain -- \$\(BUNDLE_DIR\)", recipe.group(1)), (
            "check-bundle-clean reads the whole tree instead of the built assets"
        )
        assert re.search(r"^BUNDLE_DIR = src/recoverage/assets$", makefile, re.MULTILINE), (
            "BUNDLE_DIR no longer names the directory the bundler writes"
        )
        all_recipe = re.search(r"^all:(.*?)(?=^\S)", makefile, re.MULTILINE | re.DOTALL)
        assert all_recipe and "check-bundle-clean" in all_recipe.group(1), (
            "`make all` does not depend on check-bundle-clean, so a stale bundle reaches the push"
        )

    def test_the_check_refuses_a_tree_it_cannot_compare(self) -> None:
        """`git status` outside a work tree writes its error to stderr and
        yields an empty line, so `if [ -n "$(git status ...)" ]` takes the
        false branch and the gate passes without having compared anything: a
        stale bundle read as a clean one, which is the one answer the check
        exists to refuse. Outside a work tree it fails and says so."""
        makefile = _MAKEFILE.read_text(encoding="utf-8")
        recipe = re.search(r"^check-bundle-clean:(.*?)(?=^\S)", makefile, re.MULTILINE | re.DOTALL)
        assert recipe, "the Makefile no longer defines check-bundle-clean"
        assert "git rev-parse --is-inside-work-tree" in recipe.group(1), (
            "check-bundle-clean cannot tell a clean bundle from a tree git cannot read"
        )


class TestNpmLockfile:
    """bun.lock is the JavaScript half of what the sbom job inventories.

    The Python tree is hashed end to end: uv.lock carries a digest per
    artifact and the sbom job re-exports one with `--hashes`. The npm side had
    nothing asserting its two properties, so a range, a stale lock entry, or a
    package resolved without an integrity hash would reach a lint run in
    silence.
    """

    def test_every_dev_dependency_is_pinned_exactly(self) -> None:
        """No range in devDependencies: the lint gate is the same on every run."""
        dev = json.loads(_PACKAGE_JSON.read_text(encoding="utf-8"))["devDependencies"]
        floating = {
            name: version
            for name, version in dev.items()
            if not re.fullmatch(r"\d+\.\d+\.\d+", version)
        }
        assert not floating, f"devDependency versions must be exact: {floating}"

    def test_the_lockfile_resolves_exactly_what_the_manifest_declares(self) -> None:
        """bun.lock and package.json name the same version of the same packages.

        A lockfile that still resolves an older version is a range the pin in
        package.json no longer describes, and `bun install --frozen-lockfile`
        (what `make web-lint` runs) installs the lock's answer, not the
        manifest's.
        """
        declared = json.loads(_PACKAGE_JSON.read_text(encoding="utf-8"))["devDependencies"]
        lock = _bun_lock()
        assert lock["workspaces"][""]["devDependencies"] == declared, (
            "bun.lock's devDependencies differ from package.json; re-lock with `bun install`"
        )
        for name, version in declared.items():
            resolved = lock["packages"][name][0]
            assert resolved == f"{name}@{version}", (
                f"bun.lock resolves {name} to {resolved}, package.json declares {version}"
            )

    def test_every_locked_package_carries_an_integrity_hash(self) -> None:
        """Each entry ends in a digest, so a swapped tarball fails the install.

        The digest is a sha512, not merely a `shaNNN-` prefix: a sha1 entry
        matches the looser shape while carrying none of the collision
        resistance the pin exists for, so a lockfile that downgraded an
        entry to sha1 would pass a prefix check and fail this one.
        """
        packages = _bun_lock()["packages"]
        assert packages, "bun.lock records no packages"
        unhashed = {
            name: entry[0]
            for name, entry in packages.items()
            if not (isinstance(entry[-1], str) and re.fullmatch(r"sha512-.+", entry[-1]))
        }
        assert not unhashed, f"bun.lock entries without a sha512 integrity hash: {sorted(unhashed)}"

    def test_no_locked_package_runs_an_install_script(self) -> None:
        """No entry in the lock declares an install script.

        `bun install --ignore-scripts` is what stops a package's
        postinstall from executing on this machine, and the Makefile gates
        below hold that flag on every install. A lock entry that grows a
        `hasInstallScript` marker is a package asking to run code at
        install time, which is a decision to make in the open (and to
        express through the flag, per package) rather than one a lockfile
        re-resolution makes silently.
        """
        text = _BUN_LOCK.read_text(encoding="utf-8")
        assert not re.search(r'"hasInstallScript"\s*:\s*true', text), (
            "bun.lock records a package with an install script; review it before anything runs it"
        )

    def test_every_bun_install_ignores_scripts(self) -> None:
        """Every `bun install` the tree spells carries --ignore-scripts.

        The named targets already carry it, but a new target spelling a
        bare `bun install --frozen-lockfile` would run install scripts
        while every existing gate still passed. This reads every install
        line in the Makefile and the workflow rather than a named list of
        targets, so a new one cannot route around it. Lines that merely
        name the command in prose -- an echo about the cache, a comment
        about a contributor's install -- are not installs, and are skipped
        by requiring the command to lead its statement.
        """
        install = re.compile(r"(?:^|[\t;|&]\s*)bun install\b")
        for source, path in (("Makefile", _MAKEFILE), ("ci.yml", _CI_YML)):
            for line in path.read_text(encoding="utf-8").splitlines():
                if line.lstrip().startswith("#"):
                    continue
                code = line.split("#", 1)[0] if "bun install" not in line else line
                if not install.search(code):
                    continue
                frozen = "--ignore-scripts" in code and "--frozen-lockfile" in code
                registry_ok = (
                    "--registry=https://registry.npmjs.org/" in code or source != "Makefile"
                )
                assert frozen and registry_ok, (
                    f"{source} installs without the frozen lockfile and ignored scripts: "
                    f"{line.strip()!r}"
                )

    def test_duplicate_versions_are_a_named_list(self) -> None:
        """A package resolved at two versions is recorded, with its reasons.

        Two versions of one package in the tree is attack surface and
        weight bought by a transitive constraint nobody chose: it usually
        means two parents pinned incompatible majors of a shared helper.
        Each known duplicate below names the parents that force it, and
        the list is read both ways -- a duplicate that disappears leaves
        its entry stale, and a new one fails until it is explained here.
        """
        # picomatch: vite/rolldown/tinyglobby take ^4, @prefresh/vite's
        # @rollup/pluginutils@4 takes ^2. magic-string: @preact/preset-vite
        # takes ^0.30, @tailwindcss/node takes ^1. @rollup/pluginutils:
        # the preset takes ^5, @prefresh/vite takes ^4 (which is also what
        # forces the picomatch@2 above). @tybys/wasm-util: the wasm32-wasi
        # binding and @napi-rs/wasm-runtime pin sibling patch releases.
        # @oxc-project/types: oxlint pins 0.148, rolldown pins 0.161.
        known = {
            "@oxc-project/types": {"0.148.0", "0.161.0"},
            "@rollup/pluginutils": {"4.2.1", "5.5.1"},
            "@tybys/wasm-util": {"0.10.4", "0.10.5"},
            "magic-string": {"0.30.21", "1.4.5"},
            "picomatch": {"2.3.2", "4.0.7"},
        }
        seen: dict[str, set[str]] = {}
        for entry in _bun_lock()["packages"].values():
            name, _, version = entry[0].rpartition("@")
            seen.setdefault(name, set()).add(version)
        duplicates = {name: versions for name, versions in seen.items() if len(versions) > 1}
        assert duplicates == known, (
            f"bun.lock resolves "
            f"{duplicates or 'one version of every package'}; the named duplicates are "
            f"{known}; a new duplicate, or one that has resolved away, is a decision "
            "to record here beside the parent that forces it"
        )


class TestCheckedInLintPreset:
    def test_derived_preset_is_the_scripts_output_not_a_hand_edit(self) -> None:
        """rikalabs-strict.json stays loadable JSON with the keys the script writes."""
        preset = json.loads(_DERIVED_PRESET.read_text(encoding="utf-8"))
        assert set(preset) == {"options", "plugins", "categories", "rules", "overrides"}
        assert preset["rules"], "the flattened preset has no rules"

    def test_readme_records_origin_and_license_of_the_derived_preset(self) -> None:
        """Copied third-party content ships with this repo, so its grant travels too.

        The row must name the pinned package version and its license, so a bump
        that changes either is a visible README edit rather than a silent one.
        """
        row = next(
            line
            for line in _README.read_text(encoding="utf-8").splitlines()
            if "tools/oxlint/rikalabs-strict.json" in line and line.lstrip().startswith("|")
        )
        pin = json.loads(_PACKAGE_JSON.read_text(encoding="utf-8"))["devDependencies"][
            "@rikalabs/oxlint-standards"
        ]
        assert pin in row, f"the README does not record the pinned version {pin}"
        assert "MIT" in row, "the README does not record the license of the copied preset"

    def test_flatten_script_refuses_to_copy_a_license_change(self) -> None:
        """A license change on the npm package must fail, not regenerate quietly."""
        flatten = _FLATTEN.read_text(encoding="utf-8")
        expected = re.search(r'^EXPECTED_LICENSE = "([^"]+)"$', flatten, re.MULTILINE)
        assert expected, "the flatten script no longer pins the upstream license"
        # The comparison itself, not merely the identifier's presence: naming
        # EXPECTED_LICENSE in a message would satisfy a substring check.
        assert re.search(r'manifest\.get\("license"\)\s*!=\s*EXPECTED_LICENSE', flatten), (
            "the flatten script no longer compares the package license against the pin"
        )


def _python_sources() -> list[Path]:
    """Every first-party Python file: the package, the tests, the tools."""
    # Memoized on the cached walk below: three gates ask for this list and
    # each re-walked three trees to answer one question about a tree nothing
    # in the run rewrites.
    return list(_python_sources_cached())


@functools.lru_cache(maxsize=1)
def _python_sources_cached() -> tuple[Path, ...]:
    sources = [
        path
        for directory in ("src", "tests", "tools")
        for path in sorted((_ROOT / directory).rglob("*.py"))
    ]
    # A gate iterating this list (a declared-but-unused check, an undeclared
    # import check) passes vacuously over an empty one: a renamed tree or a
    # moved sources root must fail here, not read as "nothing depends".
    assert sources, "no Python sources found; dependency-reachability gates would pass vacuously"
    return tuple(sources)


def _is_type_checking(test: ast.expr) -> bool:
    """Whether an `if` is the `TYPE_CHECKING` guard.

    Spelled `if TYPE_CHECKING:` (a Name) or `if typing.TYPE_CHECKING:` (an
    Attribute), and under `from __future__ import annotations` the negative
    form reads the same two ways.
    """
    if isinstance(test, ast.Name):
        return test.id == "TYPE_CHECKING"
    return isinstance(test, ast.Attribute) and test.attr == "TYPE_CHECKING"


def _imported_modules_from(tree: ast.AST) -> set[str]:
    """The runtime top-level import names in one parsed module.

    One walk carries a guarded flag instead of first collecting every node
    under a guard into a set and then walking again to test membership:
    the two-pass spelling paid a second full ``ast.walk`` plus a set of
    every guarded subtree node per file, for the same sets.  No wall-clock
    figure is claimed: no interleaved A/A samples are kept, so the
    justification is the work count (one walk, no guarded-subtree set),
    not a millisecond gain.  The flag rule is the old set's:
    a ``TYPE_CHECKING`` guard's body is typing-only, its ``else`` branch
    is runtime code inheriting the surrounding flag, and a guard nested
    inside a guard keeps everything under it guarded.
    """
    names: set[str] = set()
    stack: list[tuple[ast.AST, bool]] = [(tree, False)]
    push = stack.append
    pop = stack.pop
    while stack:
        node, guarded = pop()
        if type(node) is ast.If and _is_type_checking(node.test):
            push((node.test, guarded))
            for statement in node.orelse:
                push((statement, guarded))
            for statement in node.body:
                push((statement, True))
            continue
        if not guarded:
            if type(node) is ast.Import:
                for alias in node.names:
                    names.add(alias.name.partition(".")[0])
            elif type(node) is ast.ImportFrom and not node.level:
                assert node.module, "relative or empty from-import"
                names.add(node.module.partition(".")[0])
        # Children via ``_fields``: ``ast.iter_child_nodes`` is a generator
        # (``iter_fields`` + a type check) per node, and the tree is
        # ~407k nodes, so feeding the stack through three generator
        # expressions cost more than the walk itself.  ``_fields`` is the
        # same field list ``iter_child_nodes`` reads, spelled without the
        # generator frame per node.
        for field in node._fields:
            value = getattr(node, field, None)
            if type(value) is list:
                for child in value:
                    if isinstance(child, ast.AST):
                        push((child, guarded))
            elif isinstance(value, ast.AST):
                push((value, guarded))
    return names


def _imported_modules() -> set[str]:
    """Top-level names of the runtime imports across those files.

    `ast` rather than a pattern, so a name inside a string or a comment is not
    a dependency and a relative import is not read as a third-party one.
    Imports under `if TYPE_CHECKING:` are excluded: nothing imports them at
    runtime, so requiring a distribution to declare one would force a real
    dependency on a name that only the type checker ever resolves (`_typeshed`
    ships with mypy, not with CPython).

    Memoized for the same reason as ``_jobs``: two gates
    (declared-reachable, third-party-declared) each used to re-parse the
    whole tree in full for the same sets. The tree does not change
    between tests in one run, so the second parse decides nothing new.
    """
    return set(_imported_modules_cached())


@functools.lru_cache(maxsize=1)
def _python_source_texts() -> tuple[tuple[str, str], ...]:
    """Every first-party Python source read once: ``(path, text)`` pairs.

    Both reachability gates walk the same files — ``_imported_modules``
    parses each one and ``_probed_modules`` regex-scans the joined text —
    and each used to read all of them itself, so one suite run opened
    every source twice (65 files, ~4 MB) to answer two questions about
    one tree that does not change between tests. One read serves both:
    the parse gate gets the same texts ``ast.parse`` saw before, and the
    probe gate scans the same joined text in the same order.
    """
    return tuple((str(path), path.read_text(encoding="utf-8")) for path in _python_sources())


@functools.lru_cache(maxsize=1)
def _imported_modules_cached() -> frozenset[str]:
    return frozenset(
        name
        for path, text in _python_source_texts()
        for name in _imported_modules_from(ast.parse(text, filename=path))
    )


def _probed_modules() -> set[str]:
    """Names passed to `importlib.util.find_spec`, the optional-extra probe.

    An extra whose only use is a capability check is never imported at module
    scope, so the probe is what proves the dependency is still wired up.
    """
    # Memoized with ``_imported_modules`` over the one shared source read
    # (``_python_source_texts``): the reachability gate asks for this set
    # once, and re-reading every source file for it paid the tree twice.
    return set(_probed_modules_cached())


@functools.lru_cache(maxsize=1)
def _probed_modules_cached() -> frozenset[str]:
    # Per file rather than over a joined copy: the joined text is a fresh
    # ~4 MB string the regex then scans whole, and nothing in the pattern
    # can match across the ``\n`` join (a ``find_spec(`` call cannot span
    # it), so scanning each already-read text gives the same names without
    # the copy.
    return frozenset(
        name.split(".")[0]
        for _path, text in _python_source_texts()
        for name in re.findall(r'find_spec\(\s*"(?P<name>[A-Za-z0-9_.]+)"', text)
    )


def _declared_distributions() -> dict[str, str]:
    """Declared distribution name -> the top-level module it provides.

    Runtime dependencies and every extra: an extra that is declared but never
    reached is the same unused dependency with a narrower blast radius.
    """
    # Memoized on the cached parse below: the reachable and declared gates ask
    # four times per run and each used to re-read and re-parse
    # pyproject.toml for a file nothing in the run rewrites.
    return dict(_declared_distributions_cached())


@functools.lru_cache(maxsize=1)
def _declared_distributions_cached() -> tuple[tuple[str, str], ...]:
    project = tomllib.loads((_ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    requirements = list(project["dependencies"])
    for extra in project.get("optional-dependencies", {}).values():
        requirements.extend(extra)
    names: dict[str, str] = {}
    for requirement in requirements:
        matched = re.match(r"[A-Za-z0-9][A-Za-z0-9._-]*", requirement)
        assert matched, f"requirement names no distribution: {requirement!r}"
        dist = matched.group()
        names[re.sub(r"[-_.]+", "-", dist).lower()] = dist.lower().replace("-", "_")
    return tuple(names.items())


def _js_sources() -> list[Path]:
    """Every first-party JS, TS, TSX and CSS source a gate compiles or bundles.

    `web/` is what `vite build` reads, `oxlint.config.ts` is the lint config,
    and the vendored anti-slop plugin is TypeScript the lint gate compiles, so
    its imports are the tree's too.
    """
    # Memoized like ``_python_sources``: two gates walk ``web/`` four pattern
    # walks apiece to answer one question about a tree nothing rewrites.
    return list(_js_sources_cached())


@functools.lru_cache(maxsize=1)
def _js_sources_cached() -> tuple[Path, ...]:
    sources = [
        path
        for pattern in ("*.ts", "*.tsx", "*.js", "*.css")
        for path in sorted((_ROOT / "web").rglob(pattern))
    ]
    vendored = sorted(_VENDOR_TREE.rglob("*.ts"))
    # Same vacuity guard as _python_sources: an empty web/ or vendored tree
    # would let the frontend dependency-reachability gate pass unchecked.
    assert sources, "no web sources found; frontend dependency gates would pass vacuously"
    assert vendored, "no vendored TypeScript found; frontend dependency gates would pass vacuously"
    return (*sources, _ROOT / "oxlint.config.ts", *vendored)


def _imported_js_packages() -> set[str]:
    """The npm package names those sources name as a module specifier.

    A relative specifier is first-party, a `node:`-prefixed one is the
    platform, and the tsconfig `@/` alias is the first-party `web/app` tree;
    everything else names a package, and only the first segment (two under a
    scope) is the name the manifest declares.
    """
    packages: set[str] = set()
    for path in _js_sources():
        for match in _JS_SPECIFIER_RE.finditer(path.read_text(encoding="utf-8")):
            specifier = match.group("module") or match.group("css")
            if specifier.startswith((".", "/", "@/", "node:")):
                continue
            head = specifier.split("/")
            packages.add("/".join(head[:2]) if specifier.startswith("@") else head[0])
    return packages


class TestDeclaredDependencies:
    def test_type_checking_only_imports_are_not_runtime_dependencies(self) -> None:
        """A guarded import never executes, so it needs no distribution.

        The scanner is what decides the answer for every other import in the
        tree, so it has to be right about the one shape that is not an import
        at runtime.  `devserver` annotates against `_typeshed.wsgi`, which
        ships with mypy and has no PyPI distribution at all: counting it as a
        runtime import demands a dependency that cannot be declared, and
        dropping the exemption wholesale would let a real unguarded import of
        a typing-only name through.
        """
        source = """
from __future__ import annotations
import json
import typing
from typing import TYPE_CHECKING
if TYPE_CHECKING:
    from _typeshed.wsgi import InputStream
if typing.TYPE_CHECKING:
    import only_guarded
if not TYPE_CHECKING:
    import in_the_else_branch
"""
        tree = ast.parse(source)
        assert _imported_modules_from(tree) == {
            "__future__",
            "json",
            "typing",
            "in_the_else_branch",
        }, "a guarded import counted as runtime, or the else branch missed"

    def test_every_declared_distribution_is_reachable(self) -> None:
        """No declared dependency is dead weight.

        An unused runtime dependency is installed on every user's machine and
        widens the supply chain for code that never runs; an unused extra is
        the same cost for whoever asks for it. Reachability is an import, an
        `importlib.util.find_spec` probe, or a recorded CLI invocation.
        """
        used = _imported_modules() | _probed_modules()
        unreachable = {
            dist: "no import, find_spec probe, or recorded CLI invocation"
            for dist, module in _declared_distributions().items()
            if module not in used and dist not in _CLI_ONLY
        }
        assert not unreachable, f"declared but never used: {sorted(unreachable)}"
        for dist, reason in _CLI_ONLY.items():
            assert dist in _declared_distributions(), (
                f"_CLI_ONLY lists {dist!r}, which pyproject.toml no longer declares; "
                "its exemption has outlived the dependency"
            )
            assert reason.strip(), f"_CLI_ONLY[{dist!r}] needs the reason it is exempt"

    def test_a_fixture_the_suite_takes_is_supplied_by_a_declared_plugin(self) -> None:
        """A test fixture that no declared package supplies is a fixture the
        gate cannot run.

        `tests/test_playwright.py` takes a `page` parameter on nearly every
        test and defines no fixture of that name; the plugin that supplies it
        is loaded by entry point, so it is invisible to the import scan above
        and was exempted on the strength of the reason alone. An exemption
        that only restates "it supplies fixtures" survives the plugin being
        dropped, renamed, or left uninstalled while the browser lane quietly
        collects nothing. So the claim is checked the way the import claim
        is: the fixture name is recovered from the test signatures, the
        providing distribution is named in the exemption's reason, and that
        distribution is still declared.
        """
        pw_tests = (_ROOT / "tests" / "test_playwright.py").read_text(encoding="utf-8")
        defs = re.findall(r"^def (test_\w+)\(([^)]*)\)", pw_tests, re.MULTILINE)
        assert defs, "the browser lane has no tests to supply a `page` to"
        taken = {
            arg.split(":")[0].strip()
            for _name, params in defs
            for arg in params.split(",")
            if arg.strip()
        }
        assert "page" in taken, (
            "test_playwright.py no longer takes a `page` fixture, so the "
            "pytest-playwright exemption needs re-reading before it is kept"
        )
        conftest = (_ROOT / "tests" / "conftest.py").read_text(encoding="utf-8")
        assert not re.search(r"def page\(", conftest), (
            "conftest.py now defines `page` itself, so pytest-playwright is "
            "no longer the supplier the exemption names"
        )
        reason = _CLI_ONLY["pytest-playwright"]
        assert "`page`" in reason, (
            "the pytest-playwright exemption does not name the `page` fixture "
            "it claims to supply; say which fixture, or the claim is unverifiable"
        )
        assert "pytest-playwright" in _declared_distributions(), (
            "pytest-playwright is no longer declared, so the `page` fixture "
            "the browser lane takes has no declared supplier"
        )

    def test_every_third_party_import_is_declared(self) -> None:
        """No import reaches a package the manifest does not name.

        Importing a package that is only present transitively works until the
        dependency that drags it in changes its own tree, at which point the
        break lands in a release rather than in the pull request that caused
        it. A first-party sibling module is not a dependency.
        """
        # `tests/` is a namespace package (no __init__.py), so a
        # `from tests.xxx import` shows up here as the top-level name
        # `tests` rather than as the module stem the set above holds.
        first_party = {p.stem for p in _python_sources()} | {"recoverage", "tests"}
        declared = set(_declared_distributions().values())
        undeclared = {
            name
            for name in _imported_modules()
            if name not in sys.stdlib_module_names
            and name not in first_party
            and name not in declared
        }
        assert not undeclared, f"imported but not declared in pyproject.toml: {sorted(undeclared)}"

    def test_every_declared_range_is_bounded(self) -> None:
        """No declared Python range floats past its next major unchecked.

        A direct dependency spelled `bottle>=0.13` resolves to whatever the
        index serves at lock time: the lock then records it, but the
        manifest is what a wheel consumer's installer reads, and a floor
        with no ceiling is a major that lands without a review here. Every
        requirement in `dependencies` and every extra therefore carries
        either an upper bound or an exact pin; a URL requirement (rebrew,
        python-flirt) is already exact by construction.
        """
        from packaging.requirements import Requirement

        manifest = _project_toml()
        declared: list[str] = list(manifest["project"]["dependencies"])
        for extra in manifest["project"].get("optional-dependencies", {}).values():
            declared.extend(extra)
        unbounded = []
        for spec in declared:
            requirement = Requirement(spec)
            if requirement.url is not None:
                continue
            operators = {bound.operator for bound in requirement.specifier}
            if "==" not in operators and "<" not in operators and "~=" not in operators:
                unbounded.append(spec)
        assert not unbounded, (
            f"declared requirements with no upper bound: {unbounded}; "
            "a floor alone lets a major into a consumer's install unreviewed"
        )

    def test_no_declared_floor_names_a_prerelease(self) -> None:
        """A bounded range can still name a pre-release as its floor.

        `bottle>=0.13,<1` resolves stable releases only, but
        `bottle>=0.14.0b1,<1` is the door a re-lock walks through: a
        specifier carrying a pre-release lets the resolver take
        pre-releases of the next minor, so the manifest a wheel consumer
        installs can name a beta nobody reviewed here. The build group
        already holds this (`test_every_source_build_takes_a_hash_pinned_backend`);
        the runtime and extra requirements are what a consumer's installer
        reads, so they take the same stable-floor rule. `Version` judges
        the bound, not the specifier text, so `>=2.0.0b0` and a `==` pin on
        a beta both fail.
        """
        from packaging.requirements import Requirement
        from packaging.version import Version

        manifest = _project_toml()
        declared: list[str] = list(manifest["project"]["dependencies"])
        for extra in manifest["project"].get("optional-dependencies", {}).values():
            declared.extend(extra)
        prerelease = [
            spec
            for spec in declared
            if Requirement(spec).url is None
            and any(Version(bound.version).is_prerelease for bound in Requirement(spec).specifier)
        ]
        assert not prerelease, (
            f"declared requirements with a pre-release bound: {prerelease}; "
            "a manifest consumers install takes stable releases only"
        )

    def test_every_locked_artifact_carries_a_hash(self) -> None:
        """Every sdist and wheel in uv.lock is pinned by a sha256.

        The Python half of the `TestNpmLockfile` rule: uv verifies the
        digest of everything it installs from the lock, but only for the
        artifacts it carries one for. An entry without a hash is a package
        that installs from whatever bytes the index serves under its
        version, and nothing else in the suite asserts the lock records
        one per artifact.
        """
        lock = _uv_lock()
        assert lock["package"], "uv.lock records no packages"
        unhashed = []
        checked = 0
        for package in lock["package"]:
            artifacts: list[dict[str, Any]] = []
            sdist = package.get("sdist")
            if isinstance(sdist, dict):
                artifacts.append(sdist)
            wheels = package.get("wheels")
            if isinstance(wheels, list):
                artifacts.extend(wheels)
            for artifact in artifacts:
                checked += 1
                digest = artifact.get("hash")
                if not (isinstance(digest, str) and re.fullmatch(r"sha256:[0-9a-f]{64}", digest)):
                    unhashed.append(f"{package['name']}=={package.get('version')}")
                    break
        assert checked, "uv.lock records no artifacts, so the hash gate checked nothing"
        assert not unhashed, f"locked artifacts without a sha256 hash: {sorted(unhashed)}"

    def test_no_python_package_resolves_at_two_versions(self) -> None:
        """uv.lock holds one version per distribution name.

        The npm half of this rule is `TestNpmLockfile`'s named-duplicate
        list; the Python half had no gate, so a second version of a
        package could enter the resolved tree through a transitive
        constraint nobody chose and nothing would name it. The one name
        with two lock entries is `python-flirt`: the override wheel for
        the qualified host and the sdist for every other host are two
        entries at one version, which is the marker split, not a
        duplicate. Keying on the version set rather than the entry
        count keeps that split legal while naming a real second version.
        """
        seen: dict[str, set[str]] = {}
        for package in _uv_lock()["package"]:
            seen.setdefault(package["name"], set()).add(str(package.get("version")))
        assert seen, "uv.lock records no packages, so the duplicate gate checked nothing"
        duplicates = {name: versions for name, versions in seen.items() if len(versions) > 1}
        assert not duplicates, (
            f"uv.lock resolves {duplicates}; a second version of one package is "
            "attack surface and weight no manifest here chose, so name the "
            "parents that force it beside this gate"
        )
        # The gate can fail: a synthetic second version is named, while the
        # python-flirt marker split (two entries, one version) is not.
        synthetic: dict[str, set[str]] = {}
        for entry in (
            {"name": "python-flirt", "version": "0.10.2"},
            {"name": "python-flirt", "version": "0.10.2"},
            {"name": "bottle", "version": "0.13.4"},
            {"name": "bottle", "version": "0.14.0"},
        ):
            synthetic.setdefault(entry["name"], set()).add(entry["version"])
        found = {name: versions for name, versions in synthetic.items() if len(versions) > 1}
        assert found == {"bottle": {"0.13.4", "0.14.0"}}

    def test_every_url_requirement_carries_a_hash_and_the_build_group_is_bounded(self) -> None:
        """A direct URL installs by hash, and the build group cannot float.

        `test_every_declared_range_is_bounded` skips URL requirements as
        "exact by construction", but a URL without `#sha256=` is exact in
        name only: the bytes behind it can move under the same URL. The
        declared URL requirements here are the `rebrew` archive, the
        `python-flirt` override and metadata copies, and the hashed
        `setuptools` build backend; each carries a sha256 fragment, and
        each hash is 64 hex digits. The `build` dependency group is the
        other half: `test_every_source_build_takes_a_hash_pinned_backend`
        holds its floors bounded and stable, but a `setuptools>=84`
        floor there resolves to whatever the index serves next, so the
        group takes the same upper-bound-or-exact rule as every declared
        requirement.
        """
        from packaging.requirements import Requirement

        manifest = _project_toml()
        declared: list[str] = list(manifest["project"]["dependencies"])
        for extra in manifest["project"].get("optional-dependencies", {}).values():
            declared.extend(extra)
        declared.extend(manifest["build-system"]["requires"])
        uv = manifest["tool"]["uv"]
        declared.extend(uv.get("override-dependencies", []))
        for metadata in uv.get("dependency-metadata", []):
            declared.extend(metadata.get("requires-dist", []))
        checked_urls = [spec for spec in declared if Requirement(spec).url is not None]
        assert checked_urls, "no URL requirement was checked, so the hash gate checked nothing"
        unhashed = [
            spec
            for spec in checked_urls
            if not re.search(r"#sha256=[0-9a-f]{64}$", spec.split(";")[0].strip())
        ]
        assert not unhashed, (
            f"URL requirements without a sha256 fragment: {unhashed}; "
            "a named URL without a digest installs whatever bytes it serves that day"
        )
        # The failure the gate exists for: the same URL without its fragment.
        probe = "rebrew @ https://example.invalid/rebrew.tar.gz"
        assert Requirement(probe).url is not None
        assert not re.search(r"#sha256=[0-9a-f]{64}$", probe.split(";", maxsplit=1)[0].strip())
        groups = manifest.get("dependency-groups", {})
        assert "build" in groups, "the build dependency group is gone"
        unbounded = []
        for spec in groups["build"]:
            requirement = Requirement(spec)
            if requirement.url is not None:
                continue
            operators = {bound.operator for bound in requirement.specifier}
            if "==" not in operators and "<" not in operators and "~=" not in operators:
                unbounded.append(spec)
        assert not unbounded, (
            f"build-group requirements with no upper bound: {unbounded}; "
            "the hashed source build takes no unreviewed major"
        )


class TestDeclaredFrontendDependencies:
    """The npm half of the reachability rule `TestDeclaredDependencies` holds.

    A devDependency nothing imports and no gate runs is installed on every
    contributor's machine and on every CI runner, and its own dependencies
    with it, for a build that never calls it. `lucide-react` sat there for
    months: the tree uses preact and imports no icon, so the only
    thing it did was drag `react` into the lockfile.
    """

    def test_every_dev_dependency_is_reachable(self) -> None:
        """No devDependency is dead weight.

        Reachability is an import from a source a gate reads, or a recorded
        invocation: a bin on a script, a `types` entry, or a node_modules file
        a build step names. Every exemption carries the mechanism, because an
        unexplained one is how the next stale declaration survives.
        """
        declared = set(json.loads(_PACKAGE_JSON.read_text(encoding="utf-8"))["devDependencies"])
        used = _imported_js_packages()
        unreachable = {
            name: "no import, or no recorded invocation"
            for name in declared
            if name not in used and name not in _JS_CLI_ONLY
        }
        assert not unreachable, f"declared but never used: {sorted(unreachable)}"
        for name, reason in _JS_CLI_ONLY.items():
            assert name in declared, (
                f"_JS_CLI_ONLY lists {name!r}, which package.json no longer declares; "
                "its exemption has outlived the dependency"
            )
            assert reason.strip(), f"_JS_CLI_ONLY[{name!r}] needs the reason it is exempt"


class TestBundledThirdPartyAssets:
    """The wheel ships vendored browser blobs, so their grants have to ship too.

    `package-data` globs the whole assets directory, so a minified third-party
    blob written there lands in every install whether or not anyone records
    where it came from. README documents the provenance; NOTICE is what a
    consumer of the built wheel actually receives.
    """

    def test_notice_ships_with_the_distribution(self) -> None:
        """A NOTICE nothing packages is a NOTICE no downstream consumer sees."""
        project = tomllib.loads((_ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
        assert "NOTICE" in project["license-files"], (
            "license-files omits NOTICE, so the bundled third-party grants stay out of the wheel"
        )
        assert (_ROOT / "NOTICE").is_file()

    #: Every third-party library compiled into the shipped bundle.  The bundle is
    #: one generated file (`src/recoverage/assets/app.js`, plus the compiled
    #: `style.css`), so a per-file grant cannot express what is inside it: this
    #: list is the boundary, and the check below requires NOTICE to credit each
    #: entry with a license and a source.
    BUNDLED_LIBRARIES = (
        "Preact",
        "highlight.js",
        "Tailwind CSS",
        "clsx, class-variance-authority",
    )

    def test_every_bundled_library_is_credited(self) -> None:
        """NOTICE must name every third-party library the bundle carries.

        The dashboard ships built assets, so the frontend's dependencies are
        vendored into the wheel in effect: a library compiled into `app.js` with
        no grant beside it is code distributed without its license. The list is
        checked entry by entry rather than globbed, because there is no file
        name left to glob on.
        """
        notice = (_ROOT / "NOTICE").read_text(encoding="utf-8")
        for library in self.BUNDLED_LIBRARIES:
            entry = re.search(rf"^{re.escape(library)}.*\n(?:.*\n)*?\n", notice, re.MULTILINE)
            assert entry, f"NOTICE does not credit {library}, which the bundle carries"
            assert "License:" in entry.group(0), f"NOTICE names {library} without its license"
            assert "Upstream:" in entry.group(0), f"NOTICE names {library} without its source"

    def test_the_shipped_fonts_carry_the_ofl_text_and_copyright(self) -> None:
        """OFL condition 2: each copy of the Font Software contains the
        copyright notice and the license. NOTICE ships in the wheel via
        license-files, so the full OFL text and both font copyrights live
        there; a bare URL to openfontlicense.org is neither."""
        notice = (_ROOT / "NOTICE").read_text(encoding="utf-8")
        assert "SIL Open Font License 1.1" in notice and "PREAMBLE" in notice, (
            "NOTICE names the OFL without its text; condition 2 requires the license"
            " beside each copy"
        )
        assert "Permission is hereby granted, free of charge" in notice, (
            "NOTICE OFL text is truncated before the permission clause"
        )
        for holder in ("Omnibus-Type", "JetBrains"):
            assert holder in notice, (
                f"NOTICE carries no copyright holder for a shipped font: {holder}"
            )

    def test_the_bundled_libraries_are_the_frontend_dependencies(self) -> None:
        """The credit list must cover what package.json actually ships.

        A dependency added to the bundle without joining this list would ship
        uncredited again, which is the failure the list exists to catch.
        """
        manifest = json.loads((_ROOT / "package.json").read_text(encoding="utf-8"))
        bundled = {"preact", "highlight.js", "tailwindcss"}
        assert bundled <= set(manifest["devDependencies"]), (
            "a bundled library left package.json; update BUNDLED_LIBRARIES with it"
        )

    #: The files in the wheel's asset directory that carry GENERATED code: what
    #: `make web-build` compiles a third-party library into. Read against the
    #: DIRECTORY rather than held as a list that is only ever compared with
    #: itself, because that directory is what the package-data glob ships: a
    #: build that starts emitting another bundle puts it there, and the wheel
    #: ships it whether or not anyone recorded a grant. The hand-written members
    #: (the SPA shell `index.html`, the print stylesheet, the favicon) and the
    #: two brand fonts are recoverage's own, so they carry no third-party grant.
    _GENERATED_ASSETS = ("app.js", "highlight.js", "style.css")

    def test_every_generated_asset_is_named_by_a_grant(self) -> None:
        """A shipped bundle NOTICE does not name is code under no named grant.

        The package-data glob ships the whole assets directory, so any bundle a
        build emits rides into every install. NOTICE credited ONE generated file
        (`app.js`, with `style.css` beside it) because that is where the
        frontend's libraries were compiled when it was written: `vite build` now
        emits a SECOND build for the highlighter, because `app.js` is an IIFE and
        an IIFE cannot code-split, so a dynamic `import()` of the grammars would
        be flattened straight back into the entry. That output ships as
        `assets/highlight.js`, carrying highlight.js's BSD-3-Clause code, under a
        grant that named only `app.js` -- distributed third-party code with no
        attribution beside it in the wheel a consumer receives, which is the
        whole failure this class exists to prevent.
        """
        notice = (_ROOT / "NOTICE").read_text(encoding="utf-8")
        assets = _ROOT / "src" / "recoverage" / "assets"
        present = {p.name for p in assets.iterdir() if p.is_file()}
        generated = {name for name in self._GENERATED_ASSETS if name in present}
        assert generated, (
            f"{assets.name}/ holds none of {list(self._GENERATED_ASSETS)}, so this gate "
            "would pass without checking anything: the bundle is gone or was renamed"
        )
        # The GRANT, not the whole file: the asset inventory at the top of NOTICE
        # lists every shipped bundle, so a substring search over the document
        # clears a name the entry carrying the license never mentions. Only a
        # block that also declares an upstream and a license is a grant, and the
        # match is on the asset's PATH rather than its bare name: the grant whose
        # heading names the highlight.js library would otherwise clear the
        # highlight.js bundle by accident, which is how the second build shipped
        # uncredited while this gate passed. Every grant in NOTICE spells its
        # assets that way, including the two brand fonts.
        grants = [
            block.group(0)
            for block in re.finditer(r"^\S.*\n(?:  .*\n)+", notice, re.MULTILINE)
            if "License:" in block.group(0)
        ]
        assert grants, "no NOTICE entry declares a license, so nothing is granted at all"
        uncredited = sorted(
            name
            for name in generated
            if not any(f"{assets.name}/{name}" in grant for grant in grants)
        )
        assert not uncredited, (
            f"{[f'{assets.name}/{name}' for name in uncredited]} ship in every install and "
            "no NOTICE entry carrying a license names them, so the third-party code "
            "compiled into them is distributed under no grant the wheel carries"
        )


def _js_inventory_module() -> ModuleType:
    """`tools/bundled_js_inventory.py`, imported so the shipped list has one
    definition and the sbom job, `make browser-sbom` and these read it.
    """
    return _js_inventory_module_loaded()


@functools.lru_cache(maxsize=1)
def _js_inventory_module_loaded() -> ModuleType:
    path = _ROOT / "tools" / "bundled_js_inventory.py"
    spec = importlib.util.spec_from_file_location("bundled_js_inventory", path)
    assert spec and spec.loader, "tools/bundled_js_inventory.py is not importable"
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _notice_grant(notice: str, package: str) -> str:
    """NOTICE's grant entry for *package*, not its first mention anywhere.

    A package can be named twice: once in the asset table the file opens with,
    where the line is an indented file path carrying no grant at all, and once
    inside its own grant entry. Taking ``str.index`` returned the first, so
    `highlight.js` — which moved into that table when `make web-build` began
    emitting it as a second bundle — reported the file list as its grant and
    failed on a NOTICE that names BSD-3-Clause three lines later. An entry is
    a heading line in column zero plus the indented lines under it, and the
    grant is the `License:` inside *that* entry: a 400-character window from a
    mention is not, because it runs on into the next entry and picks up its
    license instead (which is how `preact` passed, from the following
    `highlight.js` grant). Return the entry, so a package with no grant of its
    own comes back as a heading whose body never names one.
    """
    lines = notice.splitlines()
    for index, line in enumerate(lines):
        if line != line.lstrip():
            continue  # an indented file path or an entry's own body line
        body: list[str] = []
        for following in lines[index + 1 :]:
            if following and not following.startswith((" ", "\t")):
                break
            body.append(following)
        entry = "\n".join([line, *body])
        # Compare on letters and digits alone: a heading spells the package as
        # a display name (`Tailwind CSS` for `tailwindcss`), and matching the
        # raw string finds nothing there.
        if _squash(package) in _squash(line):
            return entry
    return ""


def _squash(text: str) -> str:
    return "".join(c for c in text.casefold() if c.isalnum())


def _assert_stdlib_only_targets(targets: tuple[str, ...], *, reason: str) -> None:
    """A Make target runs its tool without the project environment.

    `ensure-rebrew` and `$(UV_RUN)` are the two things a checkout without a
    `../rebrew` sibling cannot do: the preflight refuses outright, and `uv run`
    resolves uv.lock, which carries the path dependency. A tool that imports
    nothing outside the stdlib can do neither and does not need to, so a target
    running one has to reach it through `$(UV_STDLIB)` (`uv run --no-project`)
    or it locks a stdlib-only command behind a bootstrap it does not read.

    `reason` says what makes this tool stdlib-only at the call site, because the
    gate cannot infer it: it can only check the tool does not import a
    distribution the manifest declares, and a tool that starts importing one
    needs this spelling changed deliberately.
    """
    makefile = _MAKEFILE.read_text(encoding="utf-8")
    for target in targets:
        assert re.search(rf"^{target}:(?! ensure-rebrew)", makefile, re.MULTILINE), (
            f"`make {target}` requires the sibling rebrew checkout, but {reason}"
        )
        recipe = makefile.split(f"{target}:", 1)[1].split("\n\n", 1)[0]
        assert "$(UV_RUN)" not in recipe, (
            f"`make {target}` runs through $(UV_RUN), which resolves uv.lock and so the rebrew "
            f"path dependency, but {reason}"
        )
        assert "$(UV_STDLIB)" in recipe, (
            f"`make {target}` no longer runs through $(UV_STDLIB), so it resolves the project "
            f"environment anyway, but {reason}"
        )
        # The tool itself, which is what the claim is about: a `rebrew` or
        # `recoverage` import here is what would make the sibling mandatory.
        ran = re.search(r"\$\(UV_STDLIB\) \$\(PYTHON\) (\S+)", recipe)
        assert ran, f"`make {target}` no longer names the tool it runs through $(UV_STDLIB)"
        source = (_ROOT / ran.group(1)).read_text(encoding="utf-8")
        project = _project_toml()
        known = set(project["project"]["dependencies"]) | set(
            project["project"]["optional-dependencies"]
        )
        imported = {
            match.split(".")[0]
            for match in re.findall(r"^(?:from|import)\s+([A-Za-z_][\w.]*)", source, re.MULTILINE)
            if match.split(".")[0] != "__future__"
        }
        # A stdlib module name (hashlib, json, argparse) is not a distribution,
        # so the claim is about the ones the manifest can answer for.
        assert not (imported & known), (
            f"{ran.group(1)} imports {sorted(imported & known)}, a declared distribution; the "
            "targets reaching it through $(UV_STDLIB) run no environment, so a stdlib-only "
            "tool has to leave that spelling"
        )


class TestBrowserBundleInventory:
    """The wheel ships compiled browser code, so that code has an inventory too.

    NOTICE records the grants and `TestBundledThirdPartyAssets` holds the
    credit list to them, but a grant says who owns the code, not which version
    of it a build carried. The Python side answers that with the sbom job's
    hashed export; without a browser equivalent, a consumer or a scanner
    pointed at a wheel sees the Python tree and learns nothing about the
    Preact and highlight.js that run in their browser. These pin that the
    inventory names the shipped packages, that it reads the resolved tree
    rather than the manifest, and that CI produces it.
    """

    def test_the_inventory_names_every_shipped_package_with_its_digest(self) -> None:
        """Each line is a package the bundle carries, at the version bun.lock pinned.

        The version and digest are read from the lock, so a manifest bump that
        skipped `bun install` cannot leave the inventory describing an older
        bundle than the one the wheel ships.
        """
        module = _js_inventory_module()
        body = module.render(module.resolve())
        lines = [
            line
            for line in body.splitlines()
            if line and not line.startswith(("#", "\t")) and " " in line
        ]
        assert len(lines) == len(module.SHIPPED), "a shipped package produced no inventory line"
        for entry, spec, digest in module.resolve():
            assert spec == f"{entry.package}@{_locked_version(entry.package)}", (
                f"{entry.package} resolves to {spec}, bun.lock pins "
                f"{_locked_version(entry.package)}"
            )
            assert f"{spec} {digest} -> {module._destinations(entry)}" in body, (
                f"the inventory does not record {spec} with its digest and target asset"
            )
            for asset in (entry.asset, *entry.also_in):
                assert (_ROOT / asset).is_file(), (
                    f"{spec} is inventoried as reaching {asset}, which does not exist; the "
                    "wheel does not ship it, so the sbom names a file no consumer receives"
                )
            assert entry.because.strip(), f"{entry.package} is listed without a reason it ships"

    def test_every_shipped_package_is_a_declared_dependency(self) -> None:
        """A package nothing declares is a line describing code that cannot be built."""
        module = _js_inventory_module()
        declared = set(json.loads(_PACKAGE_JSON.read_text(encoding="utf-8"))["devDependencies"])
        listed = {entry.package for entry in module.SHIPPED}
        stale = sorted(listed - declared)
        assert not stale, f"the inventory names packages package.json no longer declares: {stale}"

    def test_the_shipped_list_agrees_with_the_credit_list(self) -> None:
        """Every shipped library NOTICE credits, and every credit is inventoried.

        Two records of the same six packages is a drift waiting to happen: a
        dependency added to the bundle would be credited in one and missing
        from the other, and each list on its own would still pass.
        """
        module = _js_inventory_module()
        listed = {entry.package for entry in module.SHIPPED}
        assert {"preact", "highlight.js", "tailwindcss"} <= listed, (
            "the bundle's own credit list (TestBundledThirdPartyAssets) names a library "
            "the inventory does not"
        )
        for name in ("clsx", "class-variance-authority"):
            assert name in listed, f"{name} is compiled into app.js and is not inventoried"

    def test_the_inventory_describes_the_assets_the_wheel_ships(self) -> None:
        """The Tailwind version the inventory prints is the one in the built CSS.

        `src/recoverage/assets/style.css` carries the Tailwind banner, so the
        two can be compared: an inventory that names a version the shipped
        bytes were not built from is worse than none, because it reads as
        coverage.
        """
        version = _locked_version("tailwindcss")
        banner = (_ROOT / "src" / "recoverage" / "assets" / "style.css").read_text(
            encoding="utf-8"
        )[:200]
        assert f"tailwindcss v{version}" in banner, (
            f"the inventory names tailwindcss {version}, which is not the version the "
            "committed style.css was built from; run make web-build"
        )

    def test_the_inventory_is_produced_by_the_sbom_job(self) -> None:
        """CI exports the browser half, or the gap this closes reopens silently.

        The Python export cannot see the bundle, so this job is the only place
        the browser inventory is produced. The tool is named rather than a
        Makefile target because the job has no sibling checkout to sync one
        through, which is the same constraint that pins its `uv export` to
        `--frozen`.
        """
        job = _jobs()["sbom"]
        assert "tools/bundled_js_inventory.py" in job, (
            "the sbom job no longer exports the browser-bundle inventory"
        )
        assert "recoverage-browser-sbom" in job, (
            "the browser inventory is written but not uploaded as an artifact"
        )
        assert "uv export" in job, "the sbom job stopped exporting the Python inventory"

    def test_the_local_targets_match_the_job_they_mirror(self) -> None:
        """`make browser-sbom` runs where the sbom job runs, or it does not run.

        The sbom job has no sibling checkout and no synced environment: it calls
        the tool with a bare `python` because the tool imports nothing outside
        the stdlib. A target that reached it through `ensure-rebrew` and
        `$(UV_RUN)` needed both of the things the job deliberately lacks, so the
        local mirror of the artifact was refused on the checkout the artifact is
        produced on -- the Windows bootstrap, which has no `../rebrew` beside the
        tree. The stdlib-only claim is what this holds: a tool that starts
        importing the package has to leave this spelling, and the gate then says
        so rather than the contributor finding out from a preflight.
        """
        _assert_stdlib_only_targets(
            ("browser-sbom", "browser-sbom-spdx"),
            reason=(
                "the sbom job runs the tool with a bare `python` and no sibling checkout, so "
                "the local mirror of that artifact must not require either"
            ),
        )

    def test_the_revendor_needs_no_bootstrapped_environment(self) -> None:
        """`make vendor-manifest` runs on a tree that has only been cloned.

        Re-vendoring the plugin is a contributor task done on `web/` and
        `tools/oxlint/`, and the tool hashes the checked-in tree: it imports
        nothing outside the stdlib and reads no lockfile, so `ensure-rebrew` and
        `$(UV_RUN)` made it the one re-vendor step unreachable until the sibling
        checkout was in place, for a tree that has none. `make web-lint` beside
        it does need the sibling (its lint:html pass imports recoverage.server),
        and that asymmetry is the point: the two halves of the same re-vendor
        have different inputs and must not both be gated the same way.
        """
        _assert_stdlib_only_targets(
            ("vendor-manifest",),
            reason=(
                "the tool hashes the checked-in tree and imports nothing outside the stdlib, "
                "so a re-vendor must not wait on the sibling rebrew checkout"
            ),
        )

    def test_notice_points_at_the_browser_inventory(self) -> None:
        """A wheel consumer reads NOTICE, so the artifact is named there."""
        notice = (_ROOT / "NOTICE").read_text(encoding="utf-8")
        assert "recoverage-browser-sbom" in notice, (
            "NOTICE does not name the browser inventory, so a consumer reading the "
            "wheel is not told where to find the versions it ships"
        )

    def test_the_artifact_the_job_uploads_is_what_the_tool_writes(self, tmp_path: Path) -> None:
        """`--output` writes the rendered inventory, and `test -s` sees a file.

        The job's whole contract is the file the tool leaves behind, so a
        `--output` that printed to stdout instead would upload nothing and the
        job would go red on `test -s` rather than here.
        """
        module = _js_inventory_module()
        out = tmp_path / "recoverage-browser-sbom.txt"
        assert module.main(["--output", str(out)]) == 0
        assert out.read_text(encoding="utf-8") == module.render(module.resolve())

    def test_a_package_the_manifest_drops_stops_the_export(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A listed package nothing declares is an error, not an inventory line.

        The list outlives a dependency that stopped reaching the bundle until
        somebody removes it, and an inventory naming a package no longer in
        the tree describes code the wheel cannot carry.
        """
        module = _js_inventory_module()
        manifest = json.loads(_PACKAGE_JSON.read_text(encoding="utf-8"))
        del manifest["devDependencies"]["preact"]
        path = tmp_path / "package.json"
        path.write_text(json.dumps(manifest), encoding="utf-8")
        monkeypatch.setattr(module, "PACKAGE_JSON", path)
        with pytest.raises(module.InventoryError, match="preact"):
            module.resolve()

    def test_a_lock_entry_without_a_digest_stops_the_export(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """An unhashed lock entry cannot be audited, so the export refuses it."""
        module = _js_inventory_module()
        lock = _bun_lock()
        lock["packages"]["clsx"] = ["clsx@2.1.1", "", {}, ""]
        path = tmp_path / "bun.lock"
        path.write_text(json.dumps(lock), encoding="utf-8")
        monkeypatch.setattr(module, "BUN_LOCK", path)
        with pytest.raises(module.InventoryError, match="integrity"):
            module.resolve()

    def test_the_shipped_bundle_carries_no_native_vector_lane(self) -> None:
        """No SIMD intrinsic, WASM lane or worker band reaches the shipped bundle.

        The bundle is plain JavaScript run by whatever engine the reader's
        browser has; a `WebAssembly.simd`, `SharedArrayBuffer`/`Worker` band
        or a `-march=native` object naming the build machine's CPU would
        either fault on an older reader or silently change the exact
        `packSection`/`layoutSection` lanes (integer bits, `-0` included).
        Typed arrays alone are not a lane: they hold the scalar result the
        geometry tests compare lane-for-lane. Scanned as the shipped bytes,
        so a lane a bundler rewrites in cannot hide behind clean sources.
        """
        assets = _ROOT / "src" / "recoverage" / "assets"
        for name in ("app.js", "highlight.js"):
            body = (assets / name).read_text(encoding="utf-8", errors="ignore")
            for needle in (
                "WebAssembly.simd",
                "SharedArrayBuffer",
                "new Worker(",
                "__builtin_cpu_supports",
                "is_x86_feature_detected",
                "-march=",
                "target-cpu=",
            ):
                assert needle not in body, (
                    f"{name} carries {needle!r}: a native vector lane or worker band "
                    f"shipped without a scalar reference, exact-lane test and a "
                    f"named shipped instruction level"
                )

    def test_pack_lanes_equal_the_scalar_reference_on_every_lane(self, tmp_path: Path) -> None:
        """Run shipped `packSection`: every lane equals the scalar walk, bit for bit.

        `starts`/`ends`/`spans` were executed before; `states`, `ground` and
        `fns` were only pattern-matched. A swapped slot, an inverted ground
        mark or a shifted first-owner name keeps the source text of every
        existing pin and paints the wrong state/name on the map. The oracle
        below restates the scalar rule (finite passthrough, else 0; slot via
        `STATE_SLOTS` read from `states.ts` with unknown -> 7; ground only
        for the documented state; first function object or "") and compares
        every lane, `-0` included (`Object.is`), over edge cells: short
        batch, mixed masks (known/unknown states), non-finite and huge
        offsets, empty/missing `functions`. No native lane ships (above), so
        the bun engine IS the shipped level for this form.
        """
        bun = shutil.which("bun")
        if bun is None:
            skip_or_fail_without_bun()
        states_ts = (_ROOT / "web" / "app" / "states.ts").read_text(encoding="utf-8")
        assert "ground === 1" in states_ts.split("export function survivesFilter", 1)[1][:400]
        block = re.search(
            r"const STATE_SLOTS = new Map<string, number>\(\[(.*?)\]\);", states_ts, re.DOTALL
        )
        assert block is not None, "states.ts no longer defines STATE_SLOTS"
        slots = {n: int(s) for n, s in re.findall(r'\["(\w+)",\s*(\d+)\]', block.group(1))}
        pack_uri = (_ROOT / "web" / "app" / "grid" / "pack.ts").resolve().as_uri()
        driver = (
            f"import {{ packSection }} from {json.dumps(pack_uri)};\n"
            f"const SLOTS = new Map({json.dumps(sorted(slots.items()))});\n"
            "const cells = [\n"
            " {start:0,end:16,span:1,state:'none',functions:[{name:'Alpha'}]},\n"
            " {start:16,end:32,span:2,state:'verified',functions:[]},\n"
            " {start:32,end:4294967296,span:99999,state:'library',"
            "functions:[{name:'Beta'},{name:'Gamma'}]},\n"
            " {start:NaN,end:Infinity,span:NaN,state:'size_mismatch',"
            "functions:[{name:'Delta'}]},\n"
            " {start:-0,end:-0,span:0,state:'unknown_state_xyz',functions:[]},\n"
            " {start:9007199254740993,end:9007199254740992,span:65535,"
            "state:'none',functions:[{name:''}]},\n"
            " {start:-Infinity,end:-5,span:2.9,state:'deleted',functions:undefined},\n"
            " {start:7,end:7,span:1,state:'none',functions:[{}]},\n"
            "];\n"
            "const p = packSection({cells});\n"
            "const wantStarts = cells.map((c)=>Number.isFinite(c.start)?c.start:0);\n"
            "const wantEnds = cells.map((c)=>Number.isFinite(c.end)?c.end:0);\n"
            "const wantSpans = cells.map((c)=>{const s=Math.floor(c.span);"
            " return Number.isFinite(s)?Math.min(Math.max(s,1),65535):1;});\n"
            "const wantStates = cells.map((c)=>SLOTS.get(c.state) ?? 7);\n"
            "const wantGround = cells.map((c)=>c.state==='none'?1:0);\n"
            "const wantFns = cells.map((c)=>c.functions?.[0] ?? '');\n"
            "const lanes = [['starts',p.starts,wantStarts],['ends',p.ends,wantEnds],"
            "['spans',p.spans,wantSpans],['states',p.states,wantStates],"
            "['ground',p.ground,wantGround],['fns',p.fns,wantFns]];\n"
            "for (const [name,got,want] of lanes) {\n"
            " if (got.length!==want.length) {console.error('FAIL len',name);process.exit(1);}\n"
            " for (let i=0;i<want.length;i+=1) if (!Object.is(got[i],want[i])) "
            "{console.error('FAIL',name,i,got[i],want[i]);process.exit(1);}\n"
            "}\n"
            "if (p.n!==cells.length) {console.error('FAIL n',p.n);process.exit(1);}\n"
            "console.log('ok');\n"
        )
        script = tmp_path / "pack-lanes.ts"
        script.write_text(driver, encoding="utf-8")
        proc = subprocess.run(
            [bun, "run", str(script)], capture_output=True, text=True, timeout=60, check=False
        )
        assert proc.returncode == 0, f"packSection lane harness failed: {proc.stdout} {proc.stderr}"
        assert proc.stdout.strip() == "ok"

    def test_pack_lanes_hold_their_defaults_on_sparse_cells(self, tmp_path: Path) -> None:
        """Run shipped `packSection` over sparse/short batches, every lane exact.

        The lane harness above walks only fully populated cells, so the
        `cell === undefined` arm and the typed-array spare lanes it leaves
        behind were pattern-matched, not executed: drop that `continue` (or
        write a shifted lane into the hole) and the geometry walk still
        agrees, because it builds its own cells and derives its oracle from
        the same spans. A hole must leave its lanes at the constructed
        defaults -- starts/ends/spans/states/ground 0, fns "" -- and every
        other lane, including an object-valued `functions[0]` (the declared
        `string | number` lane: stored by reference, never stringified) and
        a missing `cells` (n 0, lanes empty), must equal the scalar rule
        lane-for-lane (`Object.is`, `-0` included). Short batches (one
        cell, an all-holes batch) are the spare-lane case: nothing past
        `n` may be written or read back as a cell.
        """
        bun = shutil.which("bun")
        if bun is None:
            skip_or_fail_without_bun()
        pack_uri = (_ROOT / "web" / "app" / "grid" / "pack.ts").resolve().as_uri()
        driver = (
            f"import {{ packSection }} from {json.dumps(pack_uri)};\n"
            # Sparse middle hole, a trailing hole, and a one-cell batch:
            # the hole lanes stay at their constructed defaults.
            "const hole = packSection({cells: ["
            "{start:5,end:9,span:3,state:'exact',functions:[{name:'A'}]},"
            " undefined,"
            "{start:7,end:8,span:1,state:'none',functions:[]},"
            " undefined]});\n"
            "const wantHole = {starts:[5,0,7,0], ends:[9,0,8,0],"
            " spans:[3,0,1,0], states:[1,0,0,0], ground:[0,0,1,0]};\n"
            "for (const [name,got] of Object.entries(wantHole)) {\n"
            " if ([...got].length!==got.length)"
            " {console.error('FAIL len',name);process.exit(1);}\n"
            " for (let i=0;i<got.length;i+=1)"
            " if (!Object.is(hole[name][i],got[i]))"
            " {console.error('FAIL hole',name,i,hole[name][i],got[i]);process.exit(1);}\n"
            "}\n"
            "if (hole.n!==4 || hole.fns[1]!=='' || hole.fns[3]!=='')"
            " {console.error('FAIL hole-fns',hole.n,hole.fns);process.exit(1);}\n"
            # functions[0] is the declared string|number lane, stored as-is:
            # an object element passes by reference, numbers keep their type.
            "const fnObj = {name:'Obj'};\n"
            "const fnPack = packSection({cells: ["
            "{start:0,end:1,span:1,state:'exact',functions:[fnObj]},"
            "{start:0,end:1,span:1,state:'exact',functions:[42]},"
            "{start:0,end:1,span:1,state:'exact',functions:[0]}]});\n"
            "if (fnPack.fns[0]!==fnObj || fnPack.fns[1]!==42"
            " || typeof fnPack.fns[1]!=='number' || fnPack.fns[2]!==0)"
            " {console.error('FAIL fn-lane',fnPack.fns);process.exit(1);}\n"
            # No cells at all: n is 0 and every lane is empty, never a
            # one-slot default a reader could mistake for a cell.
            "const empty = packSection({});\n"
            "if (empty.n!==0 || empty.starts.length!==0 || empty.fns.length!==0)"
            " {console.error('FAIL empty',empty.n);process.exit(1);}\n"
            # All holes: n counts the slots, every lane is its default.
            "const allHoles = packSection({cells: [undefined, undefined]});\n"
            "if (allHoles.n!==2 || [...allHoles.spans].some((v)=>v!==0)"
            " || allHoles.fns.some((v)=>v!==''))"
            " {console.error('FAIL all-holes',[...allHoles.spans],allHoles.fns);"
            "process.exit(1);}\n"
            "console.log('ok');\n"
        )
        script = tmp_path / "pack-sparse-lanes.ts"
        script.write_text(driver, encoding="utf-8")
        proc = subprocess.run(
            [bun, "run", str(script)], capture_output=True, text=True, timeout=60, check=False
        )
        assert proc.returncode == 0, (
            f"packSection sparse-lane harness failed: {proc.stdout} {proc.stderr}"
        )
        assert proc.stdout.strip() == "ok"

    def test_layout_lanes_over_sparse_cells_equal_the_scalar_walk(self, tmp_path: Path) -> None:
        """Run shipped `layoutSection` over a sparse pack, every lane exact.

        Both geometry harnesses build their own fully-populated cells, so
        the `layoutSection` walks over a pack whose hole lanes stay at
        their constructed defaults (`spans[i] === 0`, both passes flooring
        to one dot) were never executed: drop the `< 1` floor in either the
        `latticeCount` pass or the filling walk and the two passes disagree
        by one dot per hole -- an undercount sizes `pCell`/`pX`/`pY`/`pW`
        short (a store past the end is a silent no-op, a whole placement
        lost) while the counts the existing harnesses hold still read
        right. The oracle is a scalar dot-by-dot walk over the floored
        spans, compared lane-for-lane as stored bits (`Object.is` on the
        `Float32Array` lanes, `-0` included): `map`, `cellFirst`,
        `cellRow`, `cellX`, `cellW`, `pCell`, `pX`, `pY`, `pW`, plus
        `parts`/`rows` and `pCell.length === parts` so no zero-filled
        spare lane past the last placement can hide. `hitTest` must
        resolve each cell's first dot to that cell, holes included -- the
        lane the painter and the click both read. The bun engine is the
        shipped level for this form (no native lane ships, above).
        """
        bun = shutil.which("bun")
        if bun is None:
            skip_or_fail_without_bun()
        pack_uri = (_ROOT / "web" / "app" / "grid" / "pack.ts").resolve().as_uri()
        driver = (
            f"import {{ layoutSection, packSection, hitTest }} from {json.dumps(pack_uri)};\n"
            "function bits(a) {\n"
            "  const buf = new ArrayBuffer(4); const f = new Float32Array(buf);"
            " const u = new Uint32Array(buf);\n"
            "  f[0] = a; return u[0];\n"
            "}\n"
            # Scalar dot-by-dot oracle over the spans the shipped pack
            # produced (holes included at their 0 default, floored to 1).
            "function oracle(spans, cols, cell) {\n"
            "  let col = 0, row = 0; const map = new Map();\n"
            "  const pCell = [], pX = [], pY = [], pW = [];\n"
            "  const cellFirst = [], cellRow = [], cellX = [], cellW = [];\n"
            "  for (let i = 0; i < spans.length; i += 1) {\n"
            "    let left = Math.max(1, spans[i]);\n"
            "    let first = true;\n"
            "    while (left > 0) {\n"
            "      const span = Math.min(left, cols - col);\n"
            "      const x = 8 + col * (cell + 2);\n"
            "      const y = 8 + row * (cell + 2);\n"
            "      const w = span * cell + (span - 1) * 2;\n"
            "      if (first) { cellFirst[i] = pCell.length; cellRow[i] = row;\n"
            "        cellX[i] = x; cellW[i] = w; first = false; }\n"
            "      pCell.push(i); pX.push(x); pY.push(y); pW.push(w);\n"
            "      for (let k = 0; k < span; k += 1) map.set(row * cols + col + k, i);\n"
            "      left -= span; col += span;\n"
            "      if (col >= cols) { col = 0; row += 1; }\n"
            "    }\n"
            "  }\n"
            "  return { parts: pCell.length,"
            " rows: spans.length === 0 ? 0 : row + (col > 0 ? 1 : 0),"
            " map, pCell, pX, pY, pW, cellFirst, cellRow, cellX, cellW };\n"
            "}\n"
            "function check(cells, usable, declared) {\n"
            "  const pack = packSection({cells});\n"
            "  const g = layoutSection(pack, usable, declared, 1024);\n"
            "  const exp = oracle([...pack.spans], g.cols, g.cell);\n"
            "  const fail = (m) => { throw new Error(m + ' ' + JSON.stringify("
            "{spans: [...pack.spans], usable, declared, cols: g.cols,"
            " parts: g.parts, rows: g.rows, expParts: exp.parts,"
            " expRows: exp.rows})); };\n"
            "  if (g.parts !== exp.parts || g.rows !== exp.rows) fail('count');\n"
            "  if (g.pCell.length !== g.parts) fail('pCell-length');\n"
            "  for (let i = 0; i < pack.n; i += 1) {\n"
            "    if (g.cellFirst[i] !== exp.cellFirst[i]) fail('cellFirst@' + i);\n"
            "    if (g.cellRow[i] !== exp.cellRow[i]) fail('cellRow@' + i);\n"
            "    if (bits(g.cellX[i]) !== bits(exp.cellX[i])) fail('cellX@' + i);\n"
            "    if (bits(g.cellW[i]) !== bits(exp.cellW[i])) fail('cellW@' + i);\n"
            "  }\n"
            "  for (let k = 0; k < g.parts; k += 1) {\n"
            "    if (g.pCell[k] !== exp.pCell[k]) fail('pCell@' + k);\n"
            "    if (bits(g.pX[k]) !== bits(exp.pX[k])) fail('pX@' + k);\n"
            "    if (bits(g.pY[k]) !== bits(exp.pY[k])) fail('pY@' + k);\n"
            "    if (bits(g.pW[k]) !== bits(exp.pW[k])) fail('pW@' + k);\n"
            "  }\n"
            "  for (let k = 0; k < g.map.length; k += 1) {\n"
            "    const want = exp.map.has(k) ? exp.map.get(k) : -1;\n"
            "    if (g.map[k] !== want) fail('map@' + k);\n"
            "  }\n"
            "  // The click lane: hitTest resolves every laid-out dot to the\n"
            "  // cell the scalar walk placed there, holes included.\n"
            "  const stride = g.cell + 2;\n"
            "  for (const [dot, cellIdx] of exp.map) {\n"
            "    const r = Math.floor(dot / g.cols), c = dot % g.cols;\n"
            "    const px = 8 + c * stride + 1, py = 8 + r * stride + 1;\n"
            "    if (hitTest(g, px, py) !== cellIdx) fail('hit@' + dot);\n"
            "  }\n"
            "  if (hitTest(g, 1, 1) !== -1) fail('hit-pad');\n"
            "}\n"
            # Sparse middle hole, trailing hole, all-holes, a defined cell
            # whose span floors to 1 beside the holes, and the empty pack:
            # every `spans[i] === 0` lane must lay out over exactly one dot.
            "check([undefined,"
            " {start:5,end:9,span:3,state:'none',functions:[]},"
            " undefined], 500, 64);\n"
            "check([{start:5,end:9,span:3,state:'none',functions:[]},"
            " undefined], 500, 64);\n"
            "check([undefined, undefined], 500, 64);\n"
            "check([undefined,"
            " {start:0,end:1,span:0,state:'none',functions:[]},"
            " {start:1,end:2,span:200,state:'none',functions:[]},"
            " undefined], 333, 3);\n"
            "check([], 500, 64);\n"
            "console.log('ok');\n"
        )
        script = tmp_path / "layout-sparse-lanes.ts"
        script.write_text(driver, encoding="utf-8")
        proc = subprocess.run(
            [bun, "run", str(script)], capture_output=True, text=True, timeout=60, check=False
        )
        assert proc.returncode == 0, (
            f"layoutSection sparse-lane harness failed: {proc.stdout} {proc.stderr}"
        )
        assert proc.stdout.strip() == "ok"

    def test_hit_test_lanes_equal_the_scalar_walk_on_every_probe(self, tmp_path: Path) -> None:
        """Run shipped `hitTest` over gap, spare-dot and edge lanes, exact.

        The layout harnesses probe each cell's first-dot centre and the
        pad/outside arms, but the lanes only a click between dots reaches
        were pattern-matched: the inter-cell gap (`gx - col*stride > cell`),
        the spare dots of the partial last row (`map` there is `-1` from the
        tail prefill, not a cell), and the far edge (`=== cell` still hits,
        one pixel past it misses). Drop the gap arm and a click in the
        2px gutter resolves to the cell beside it; drop the `-1` tail (or
        file a spare dot under the last cell) and the partial row answers
        that cell past its end. The oracle below is an independent scalar
        dot walk over the packed spans plus the pad/gap arithmetic restated
        from `hitTest`'s contract, swept over every probe point in and
        around the canvas (0.7px steps cross centres, gaps and far edges),
        so a lane fault cannot hide behind a centre-only probe. The bun
        engine is the shipped level (no native lane ships, above).
        """
        bun = shutil.which("bun")
        if bun is None:
            skip_or_fail_without_bun()
        pack_uri = (_ROOT / "web" / "app" / "grid" / "pack.ts").resolve().as_uri()
        driver = (
            f"import {{ layoutSection, packSection, hitTest }} from {json.dumps(pack_uri)};\n"
            "function oracleHit(g, spans, px, py) {\n"
            "  const map = new Map(); let col = 0, row = 0;\n"
            "  for (let i = 0; i < spans.length; i += 1) {\n"
            "    let left = Math.max(1, spans[i]);\n"
            "    while (left > 0) {\n"
            "      const span = Math.min(left, g.cols - col);\n"
            "      for (let k = 0; k < span; k += 1)"
            " map.set(row * g.cols + col + k, i);\n"
            "      left -= span; col += span;\n"
            "      if (col >= g.cols) { col = 0; row += 1; }\n"
            "    }\n"
            "  }\n"
            "  const gx = px - 8, gy = py - 8;\n"
            "  if (gx < 0 || gy < 0) return -1;\n"
            "  const stride = g.cell + 2;\n"
            "  const c = Math.floor(gx / stride), r = Math.floor(gy / stride);\n"
            "  if (c < 0 || r < 0 || c >= g.cols || r >= g.rows) return -1;\n"
            "  if (gx - c * stride > g.cell || gy - r * stride > g.cell) return -1;\n"
            "  return map.has(r * g.cols + c) ? map.get(r * g.cols + c) : -1;\n"
            "}\n"
            "function sweep(cells, usable, declared, vw) {\n"
            "  const pack = packSection({cells});\n"
            "  const g = layoutSection(pack, usable, declared, vw);\n"
            "  const spans = [...pack.spans];\n"
            "  const fail = (m, px, py) => { throw new Error(m + ' @' + px + ',' + py"
            " + ' spans=' + JSON.stringify(spans) + ' cols=' + g.cols"
            " + ' cell=' + g.cell + ' rows=' + g.rows); };\n"
            "  for (let py = -2; py <= g.height + 4; py += 0.7) {\n"
            "    for (let px = -2; px <= g.width + 4; px += 0.7) {\n"
            "      const got = hitTest(g, px, py);\n"
            "      const want = oracleHit(g, spans, px, py);\n"
            "      if (got !== want) fail('hit', px, py);\n"
            "    }\n"
            "  }\n"
            "  if (hitTest(g, NaN, 10) !== -1) fail('hit-nan', NaN, 10);\n"
            "  if (hitTest(g, 10, NaN) !== -1) fail('hit-nan', 10, NaN);\n"
            "  return g;\n"
            "}\n"
            "const c = (s) => ({start: 0, end: s, span: s, state: 'none', functions: []});\n"
            "if (hitTest(null, 10, 10) !== -1) throw new Error('hit-null');\n"
            # Wrapped cell: spare dots on the partial last row are -1, not
            # the wrapped cell's index (the tail-prefill lane).
            "const wrapped = sweep([c(5)], 20, 4, 1024);\n"
            "if ([...wrapped.map].filter((v) => v === 0).length !== 5)"
            " throw new Error('wrapped-map');\n"
            "sweep([c(3), c(3)], 20, 4, 1024);\n"
            "sweep([c(64)], 20, 64, 1024);\n"
            "sweep([c(1), c(1), c(1)], 5000, 256, 699);\n"
            "sweep([{start: 5, end: 9, span: 3, state: 'none', functions: []},"
            " undefined,"
            " {start: 0, end: 1, span: 200, state: 'none', functions: []}], 333, 3, 1024);\n"
            "sweep([], 20, 64, 1024);\n"
            "sweep([c(2), c(2)], 100, 4, 699);\n"
            "console.log('ok');\n"
        )
        script = tmp_path / "hit-lanes.ts"
        script.write_text(driver, encoding="utf-8")
        proc = subprocess.run(
            [bun, "run", str(script)], capture_output=True, text=True, timeout=60, check=False
        )
        assert proc.returncode == 0, f"hitTest lane harness failed: {proc.stdout} {proc.stderr}"
        assert proc.stdout.strip() == "ok"

    def test_a_huge_finite_usable_width_cannot_size_the_lattice_out_of_memory(
        self, tmp_path: Path
    ) -> None:
        """Run shipped `layoutSection` at a finite but absurd usable width.

        The width-derived column count is capped at `MAX_GRID_COLUMNS` so
        `new Int32Array(rows * cols)` stays allocatable: at `usable=1e12`
        the uncapped term is ~83 billion columns and the allocation throws
        `RangeError` even for a one-cell section. The declared-column
        ceiling (`1e9` declared) is executed in `test_server.py`, but the
        width-derived term was only pattern-matched — every harness here
        stays at usable <= 5000, where the cap and the declared count (or
        the wrapper) land on the same `cols` and cannot be told apart.
        Here the declared count is 64, so `cols === 256` can only come
        from the width cap, and the map must be exactly `rows * cols`.
        """
        bun = shutil.which("bun")
        if bun is None:
            skip_or_fail_without_bun()
        pack_uri = (_ROOT / "web" / "app" / "grid" / "pack.ts").resolve().as_uri()
        driver = (
            f"import {{ layoutSection, packSection }} from {json.dumps(pack_uri)};\n"
            "const mk = () => packSection({cells: [{start: 0, end: 1,"
            " span: 1, state: 'none', functions: []}]});\n"
            "const wide = layoutSection(mk(), 1e12, 64, 1024);\n"
            "if (wide.cols !== 256 || wide.map.length !== wide.rows * wide.cols"
            " || !Number.isFinite(wide.width) || !Number.isFinite(wide.height)"
            " || !Number.isFinite(wide.cell)) {\n"
            "  console.error('FAIL huge-usable', wide.cols, wide.map.length,"
            " wide.width, wide.height, wide.cell);\n"
            "  process.exit(1);\n"
            "}\n"
            "console.log('ok');\n"
        )
        script = tmp_path / "huge-usable.ts"
        script.write_text(driver, encoding="utf-8")
        proc = subprocess.run(
            [bun, "run", str(script)], capture_output=True, text=True, timeout=60, check=False
        )
        assert proc.returncode == 0, (
            f"layoutSection huge-usable harness failed: {proc.stdout} {proc.stderr}"
        )
        assert proc.stdout.strip() == "ok"

    def test_an_infinite_span_saturates_rather_than_wrapping(self, tmp_path: Path) -> None:
        """Run shipped `packSection` over infinite spans, every lane exact.

        An infinite span is the twin of the NaN arm the pack-lane oracle
        executes: `Math.floor(Infinity)` is `Infinity`,
        `Math.min(Infinity, 65535)` saturates to the ceiling, and
        `-Infinity` floors under the lower bound to 1 — but a store that
        dropped the ceiling would wrap `Infinity` into a `Uint16Array` as
        0, laying the cell out over no dots (missing from the map and
        every hit test), and no harness spelled an infinite span. The
        oracle is the scalar clamp restated lane-for-lane (`Object.is`),
        with finite past-ceiling spans as controls that must saturate
        the same way.
        """
        bun = shutil.which("bun")
        if bun is None:
            skip_or_fail_without_bun()
        pack_uri = (_ROOT / "web" / "app" / "grid" / "pack.ts").resolve().as_uri()
        driver = (
            f"import {{ packSection }} from {json.dumps(pack_uri)};\n"
            "const cells = [\n"
            " {start:0,end:1,span:Infinity,state:'none',functions:[]},\n"
            " {start:0,end:1,span:-Infinity,state:'none',functions:[]},\n"
            " {start:0,end:1,span:65536,state:'none',functions:[]},\n"
            " {start:0,end:1,span:1e9,state:'none',functions:[]}];\n"
            "const p = packSection({cells});\n"
            "const want = [65535, 1, 65535, 65535];\n"
            "for (let i=0;i<want.length;i+=1) if (!Object.is(p.spans[i],want[i])) "
            "{console.error('FAIL span',i,p.spans[i],want[i]);process.exit(1);}\n"
            "console.log('ok');\n"
        )
        script = tmp_path / "infinite-span.ts"
        script.write_text(driver, encoding="utf-8")
        proc = subprocess.run(
            [bun, "run", str(script)], capture_output=True, text=True, timeout=60, check=False
        )
        assert proc.returncode == 0, (
            f"packSection infinite-span harness failed: {proc.stdout} {proc.stderr}"
        )
        assert proc.stdout.strip() == "ok"

    def test_huge_and_fractional_usable_lanes_equal_the_scalar_walk(self, tmp_path: Path) -> None:
        """Run shipped `layoutSection` at huge/fractional widths, every lane exact.

        The huge-usable test above holds only `cols`, the map length and
        the finite scalar arms at `1e12`; the geometry test in
        `test_api.py` sweeps usable widths only up to 5000 (plus
        NaN/Infinity). Neither executes the placement lanes at a finite
        width past the width-derived cap, where `cell` is fractional and
        enormous, nor at a fractional width whose `cell` is not an
        integer: a reassociated `y` (row recomputed as `PAD + row *
        stride` instead of the walk's maintained row start) or a `w`
        grouped differently (`(span - 1) * GAP` folded into another
        term) keeps every count and scalar arm right while moving
        placements by a Float32 ulp. The scalar oracle below restates
        the narrowing and placement arms from scratch (closed-form
        `x`/`y`, no incremental row start) and compares `cols`, `cell`,
        `width`, `height`, `rows`, `parts` and every `pCell`/`pX`/`pY`/
        `pW`/`cellFirst`/`cellRow`/`cellX`/`cellW` lane bit-for-bit
        (`Object.is` on the stored Float32 lane, `-0` included) over
        `1e308`, `1e20`, `1e12`, fractional widths over many rows, and
        a negative finite width. No native lane ships (above), so the
        bun engine IS the shipped level for this form.
        """
        bun = shutil.which("bun")
        if bun is None:
            skip_or_fail_without_bun()
        pack_uri = (_ROOT / "web" / "app" / "grid" / "pack.ts").resolve().as_uri()
        driver = (
            f"import {{ layoutSection, packSection }} from {json.dumps(pack_uri)};\n"
            "function oracle(spans, usable, declared, vw) {\n"
            "  const uw = Number.isFinite(usable) ? Math.max(0, usable - 16) : 0;\n"
            "  const mn = Number.isFinite(vw) && vw >= 700 ? 6 : 12;\n"
            "  const dec = Number.isFinite(declared)"
            " ? Math.min(Math.floor(declared), 256) : 64;\n"
            "  const wc = Math.min(Math.floor((uw + 2) / 12), 256);\n"
            "  const cols = Math.max(1, dec, wc);\n"
            "  const cell = Math.max(mn, (uw - 2 * (cols - 1)) / cols);\n"
            "  let col = 0, row = 0, dots = 0;\n"
            "  const pCell = [], pX = [], pY = [], pW = [];\n"
            "  const cellFirst = [], cellRow = [], cellX = [], cellW = [];\n"
            "  for (let i = 0; i < spans.length; i += 1) {\n"
            "    let left = spans[i]; if (left < 1) left = 1;\n"
            "    dots += left;\n"
            "    let first = true;\n"
            "    while (left > 0) {\n"
            "      const span = Math.min(left, cols - col);\n"
            "      const x = 8 + col * (cell + 2);\n"
            "      const y = 8 + row * (cell + 2);\n"
            "      const w = span * cell + (span - 1) * 2;\n"
            "      if (first) { cellFirst[i] = pCell.length; cellRow[i] = row;\n"
            "        cellX[i] = Math.fround(x); cellW[i] = Math.fround(w);\n"
            "        first = false; }\n"
            "      pCell.push(i); pX.push(Math.fround(x));\n"
            "      pY.push(Math.fround(y)); pW.push(Math.fround(w));\n"
            "      left -= span; col += span;\n"
            "      if (col >= cols) { col = 0; row += 1; }\n"
            "    }\n"
            "  }\n"
            "  const rows = spans.length === 0 ? 0 : Math.ceil(dots / cols);\n"
            "  return { cols, cell,\n"
            "    width: 16 + cols * cell + Math.max(0, cols - 1) * 2,\n"
            "    height: 16 + rows * cell + Math.max(0, rows - 1) * 2,\n"
            "    rows, pCell, pX, pY, pW, cellFirst, cellRow, cellX, cellW };\n"
            "}\n"
            "function check(spans, usable, declared, vw) {\n"
            "  const cells = spans.map((s) => ({start: 0, end: 1, span: s,"
            " state: 'none', functions: []}));\n"
            "  const pack = packSection({cells});\n"
            "  const g = layoutSection(pack, usable, declared, vw);\n"
            "  const e = oracle([...pack.spans], usable, declared, vw);\n"
            "  const fail = (m) => { throw new Error(m + ' usable=' + usable\n"
            "    + ' declared=' + declared + ' vw=' + vw + ' cols=' + g.cols\n"
            "    + '/' + e.cols + ' cell=' + g.cell + '/' + e.cell); };\n"
            "  if (g.cols !== e.cols || g.rows !== e.rows"
            " || !Object.is(g.cell, e.cell) || !Object.is(g.width, e.width)"
            " || !Object.is(g.height, e.height)) fail('scalars');\n"
            "  const lanes = [['pCell', g.pCell, e.pCell], ['pX', g.pX, e.pX],\n"
            "    ['pY', g.pY, e.pY], ['pW', g.pW, e.pW],\n"
            "    ['cellFirst', g.cellFirst, e.cellFirst],\n"
            "    ['cellRow', g.cellRow, e.cellRow], ['cellX', g.cellX, e.cellX],\n"
            "    ['cellW', g.cellW, e.cellW]];\n"
            "  for (const [name, got, want] of lanes) {\n"
            "    if (got.length !== want.length) fail(name + '-length');\n"
            "    for (let k = 0; k < want.length; k += 1)\n"
            "      if (!Object.is(got[k], want[k])) fail(name + '@' + k);\n"
            "  }\n"
            "}\n"
            "check([1], 1e308, 64, 1024);\n"
            "check([3, 5], 1e20, 64, 1024);\n"
            "check([3], 1e12, 64, 1024);\n"
            "check(Array.from({length: 300}, (_, i) => (i % 13) + 1),"
            " 5000.5, 3, 1024);\n"
            "check(Array.from({length: 300}, (_, i) => (i % 7) + 1),"
            " 1234.567, 7, 699);\n"
            "check([2, 2, 2], 17.3, 2, 1024);\n"
            "check([3, 3], -4096, 4, 1024);\n"
            "console.log('ok');\n"
        )
        script = tmp_path / "huge-fractional-lanes.ts"
        script.write_text(driver, encoding="utf-8")
        proc = subprocess.run(
            [bun, "run", str(script)], capture_output=True, text=True, timeout=60, check=False
        )
        assert proc.returncode == 0, (
            f"layoutSection huge/fractional lane harness failed: {proc.stdout} {proc.stderr}"
        )
        assert proc.stdout.strip() == "ok"


def _locked_version(package: str) -> str:
    """The version bun.lock resolves, which is the only one a build can ship."""
    return _bun_lock()["packages"][package][0].split("@", 1)[1]


class TestBrowserSpdxExport:
    """The browser inventory in the shape a vulnerability scanner ingests.

    `TestBrowserBundleInventory` covers the text one, which is a line per
    shipped package and readable by a person. A scanner takes a standard
    document, so the text file is no answer to "what shipped": the same rows
    are exported as SPDX 2.3 JSON, and these hold that document to the fields a
    validator reads, to the versions bun.lock resolved, to the grants NOTICE
    credits, and to the one thing that made it awkward to add at all, which is
    that a `created` stamp taken from the wall clock would make two runs of one
    commit differ in every byte a consumer diffs.
    """

    def test_the_document_carries_the_fields_a_spdx_reader_requires(self) -> None:
        """The 2.3 document header, and a namespace that is unique per stamp."""
        module = _js_inventory_module()
        document = module.spdx_document(module.resolve())
        assert document["spdxVersion"] == "SPDX-2.3"
        assert document["dataLicense"] == "CC0-1.0"
        assert document["SPDXID"] == "SPDXRef-DOCUMENT"
        created = document["creationInfo"]["created"]
        assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", created), (
            f"created is not the UTC form SPDX requires: {created!r}"
        )
        assert document["creationInfo"]["creators"], "a document with no creator names no producer"
        assert document["documentNamespace"].startswith("https://")
        assert document["name"].endswith("-browser-bundle")
        assert _ROOT.name in document["name"] or "recoverage" in document["name"], (
            "the document is not named after the build it describes"
        )

    def test_every_shipped_package_is_described_by_its_resolved_version(self) -> None:
        """One package per shipped entry, at the version bun.lock pinned.

        A package read from package.json would carry a range, and a range is
        not an inventory entry: a scanner resolving it later answers about a
        version this build never shipped.
        """
        module = _js_inventory_module()
        assert module.SHIPPED, "the shipped inventory is empty, so the version gate checks nothing"
        document = module.spdx_document(module.resolve())
        packages = {pkg["name"]: pkg for pkg in document["packages"]}
        assert set(packages) == {entry.package for entry in module.SHIPPED}
        for entry in module.SHIPPED:
            package = packages[entry.package]
            assert package["versionInfo"] == _locked_version(entry.package), (
                f"the SPDX document names {entry.package} {package['versionInfo']}, "
                f"bun.lock pins {_locked_version(entry.package)}"
            )
            assert package["filesAnalyzed"] is False
            assert entry.asset in package["comment"], (
                f"the SPDX entry for {entry.package} does not name the asset it lands in"
            )
        described = {
            rel["relatedSpdxElement"]
            for rel in document["relationships"]
            if rel["spdxElementId"] == "SPDXRef-DOCUMENT"
        }
        assert described == {pkg["SPDXID"] for pkg in document["packages"]}, (
            "a shipped package has no DESCRIBES relationship, so a reader never reaches it"
        )

    def test_every_package_names_where_it_was_downloaded_from(self) -> None:
        """`downloadLocation` is the recorded upstream, and a purl names the resolved build.

        A scanner that resolves a package by its download location fetches the
        bytes bun.lock verified; `NOASSERTION` left it to guess the origin
        from the name alone, so two packages spelled alike resolved to
        whichever the registry served first. The purl carries the exact
        version bun.lock pinned for the same reason `versionInfo` does: a
        range is not an inventory entry.
        """
        module = _js_inventory_module()
        assert module.SHIPPED, "the shipped inventory is empty, so the origin gate checks nothing"
        document = module.spdx_document(module.resolve())
        for entry in module.SHIPPED:
            package = next(pkg for pkg in document["packages"] if pkg["name"] == entry.package)
            assert package["downloadLocation"] == entry.homepage, (
                f"the SPDX entry for {entry.package} does not name where it was downloaded from"
            )
            assert package["downloadLocation"] != "NOASSERTION", (
                f"the SPDX entry for {entry.package} leaves its origin to a scanner's guess"
            )
            refs = [
                ref
                for ref in package.get("externalRefs", [])
                if ref.get("referenceCategory") == "PACKAGE-MANAGER"
                and ref.get("referenceType") == "purl"
            ]
            assert len(refs) == 1, (
                f"the SPDX entry for {entry.package} carries no purl a scanner can resolve"
            )
            assert refs[0]["referenceLocator"] == (
                f"pkg:npm/{entry.package}@{_locked_version(entry.package)}"
            ), f"the purl for {entry.package} does not name the version bun.lock pinned"

    def test_every_package_carries_the_digest_bun_lock_pinned(self) -> None:
        """The tarball digest, in the hex spelling a checksum field takes."""
        module = _js_inventory_module()
        assert module.SHIPPED, "the shipped inventory is empty, so the digest gate checks nothing"
        document = module.spdx_document(module.resolve())
        for entry, spec, digest in module.resolve():
            package = next(pkg for pkg in document["packages"] if pkg["name"] == entry.package)
            algorithm, _, encoded = digest.partition("-")
            assert package["checksums"] == [
                {
                    "algorithm": {"sha512": "SHA512", "sha256": "SHA256"}[algorithm],
                    "checksumValue": base64.b64decode(encoded).hex(),
                }
            ], f"the SPDX entry for {spec} does not carry the digest bun.lock pinned"
            assert digest in package["comment"], (
                f"the SPDX entry for {spec} does not record the bun.lock integrity string"
            )

    def test_every_package_carries_the_grant_notice_credits(self) -> None:
        """The license a consumer may act on, and the one NOTICE prints.

        The document says what may be done with the compiled code in the
        reader's browser, so a package with no `licenseDeclared` is an entry
        that names a grant nobody can trace. NOTICE is the record the wheel
        ships, so the two cannot name different licenses for one package.
        """
        module = _js_inventory_module()
        assert module.SHIPPED, "the shipped inventory is empty, so the grant gate checks nothing"
        document = module.spdx_document(module.resolve())
        notice = (_ROOT / "NOTICE").read_text(encoding="utf-8")
        # The grant has to be in the package's OWN NOTICE entry, which
        # `_notice_grant` returns: `highlight.js` is named first in the asset
        # list the file opens with, hundreds of characters above the entry that
        # credits its BSD-3-Clause grant, so a lookup that took the first
        # mention read the asset list as the grant.
        for entry in module.SHIPPED:
            package = next(pkg for pkg in document["packages"] if pkg["name"] == entry.package)
            assert package["licenseConcluded"] == entry.license_id
            assert package["licenseDeclared"] == entry.license_id
            assert entry.homepage.startswith("https://")
            credited = _notice_grant(notice, entry.package)
            assert entry.license_id in credited, (
                f"NOTICE credits {entry.package} without the {entry.license_id} grant the "
                "SPDX document declares"
            )

    def test_the_grant_lookup_skips_the_asset_table(self) -> None:
        """A mention that carries no grant is not a credit, and must not pass.

        The asset table the wheel's NOTICE opens with lists every bundled
        asset by path, so a package named there has an entry whose body names
        no license. Reading the first mention took that one for `highlight.js`
        and failed a NOTICE that credits BSD-3-Clause correctly; widening the
        window instead would have passed it, and with it any package that had
        lost its grant entirely.
        """
        notice = (_ROOT / "NOTICE").read_text(encoding="utf-8")
        assert "src/recoverage/assets/highlight.js" in notice
        assert _notice_grant(notice, "highlight.js").startswith("highlight.js (")
        assert "BSD-3-Clause" in _notice_grant(notice, "highlight.js")
        # A package NOTICE never grants comes back empty, so it cannot pass.
        assert _notice_grant(notice, "a-package-that-is-not-shipped") == ""

    def test_the_stamp_comes_from_the_environment_not_the_clock(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """One commit renders one document, byte for byte.

        The sbom job uploads this file and asks for the same bytes across runs,
        so `created` is read from SOURCE_DATE_EPOCH, the stamp `make build`
        already exports, and the wall clock is the fallback rather than the
        default. A SOURCE_DATE_EPOCH that is not a timestamp is refused rather
        than silently ignored: the alternative is a document that claims to be
        reproducible and is not.
        """
        module = _js_inventory_module()
        monkeypatch.setenv("SOURCE_DATE_EPOCH", "1700000000")
        first = tmp_path / "a.json"
        second = tmp_path / "b.json"
        assert module.main(["--format", "spdx", "--output", str(first)]) == 0
        assert module.main(["--format", "spdx", "--output", str(second)]) == 0
        assert first.read_bytes() == second.read_bytes(), (
            "two runs at one stamp rendered different documents"
        )
        document = json.loads(first.read_text(encoding="utf-8"))
        assert document["creationInfo"]["created"] == "2023-11-14T22:13:20Z", (
            "SOURCE_DATE_EPOCH is ignored, so the document is stamped from the wall clock"
        )
        monkeypatch.setenv("SOURCE_DATE_EPOCH", "not-a-timestamp")
        with pytest.raises(module.InventoryError, match="SOURCE_DATE_EPOCH"):
            module.spdx_document(module.resolve())

    @pytest.mark.parametrize(
        ("stamp", "renders"),
        [
            ("-62135596801", False),  # 0000-12-31, one second before year 1
            ("-62135596800", True),  # 0001-01-01T00:00:00Z, the first datetime holds
            ("253402300799", True),  # 9999-12-31T23:59:59Z, the last
            ("253402300800", False),  # 10000-01-01T00:00:00Z, the first it does not
            ("99999999999999", False),  # year 3170843
        ],
    )
    def test_a_stamp_outside_the_calendar_is_refused_not_raised(
        self, monkeypatch: pytest.MonkeyPatch, stamp: str, renders: bool
    ) -> None:
        """A stamp no calendar has is the same mistake as one that is not a number.

        `int()` accepts any run of digits, so a `SOURCE_DATE_EPOCH` naming year
        3170843 parses and then dies inside `datetime.fromtimestamp` with a raw
        ValueError. That escaped `spdx_document`, and `main` catches
        `InventoryError` only, so the sbom job failed on a traceback rather than
        on the one-line refusal every other bad stamp gets. The floor is
        datetime's own range, and the two seconds either side of each end are
        here so a floor that drifted by one would fail rather than pass.
        """
        module = _js_inventory_module()
        monkeypatch.setenv("SOURCE_DATE_EPOCH", stamp)
        if renders:
            rendered = module.spdx_document(module.resolve())["creationInfo"]["created"]
            assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", rendered), (
                f"{stamp} is inside datetime's range but rendered as {rendered!r}"
            )
        else:
            with pytest.raises(module.InventoryError, match="SOURCE_DATE_EPOCH"):
                module.spdx_document(module.resolve())

    @pytest.mark.parametrize(
        "stamp",
        [
            "1700_000_000",  # `_` as a digit separator
            "  1700000000  ",  # surrounding whitespace int() strips
            "0x6_5544_400",  # a hexadecimal stamp, not a decimal one
            # Arabic-Indic digits, which int() reads as 1700000000. Spelled as
            # escapes so the lint rule that flags confusable characters does not
            # fire on the very string this test is about, the spelling
            # test_build.py's stamp-parser cases already use.
            "\u0661\u0667\u0660\u0660\u0660\u0660\u0660\u0660\u0660\u0660",
            "\N{SUPERSCRIPT TWO}",  # a digit to str.isdigit, not to int()
            "",  # set but empty, which is how a unit file spells "unset"
        ],
    )
    def test_a_stamp_that_is_not_an_ascii_decimal_is_refused(
        self, monkeypatch: pytest.MonkeyPatch, stamp: str
    ) -> None:
        """A stamp `int()` reads as ANOTHER number is the worst one it can take.

        `int()` is not the parse this tree uses for a number: it takes digits
        from the whole Unicode Nd set, reads `_` as a separator, strips
        whitespace and reads a `0x` prefix as a sign. Every one of those is a
        `SOURCE_DATE_EPOCH` that parsed to an instant nobody set, and both
        `created` and the `documentNamespace` render it, so the uploaded SPDX
        document stopped being diffable across runs of one commit — which is
        the whole reason the stamp is read from the environment. The empty
        string is here because a set-but-empty variable is how a unit file, a
        container env and a CI job all spell "not configured", and it has to
        reach the wall-clock fallback rather than a refusal.
        """
        module = _js_inventory_module()
        monkeypatch.setenv("SOURCE_DATE_EPOCH", stamp)
        if stamp:
            with pytest.raises(module.InventoryError, match="SOURCE_DATE_EPOCH"):
                module.spdx_document(module.resolve())
        else:
            assert module.spdx_document(module.resolve())["creationInfo"]["created"]

    def test_the_sbom_job_uploads_the_document(self) -> None:
        """CI produces the machine-readable half, or the gap reopens silently.

        The text export this adds beside is what a person reads; a scanner
        pointed at the release needs the other one, and nothing in the tree
        would produce it if the job stopped naming it.
        """
        job = _jobs()["sbom"]
        assert "--format spdx" in job, "the sbom job no longer exports the SPDX document"
        assert "recoverage-browser-spdx" in job, (
            "the SPDX document is written but not uploaded as an artifact"
        )
        assert "SOURCE_DATE_EPOCH" in job, (
            "the document is stamped from the wall clock, so two runs of one commit differ"
        )
        # Naming the variable is not stamping from it. The tool reads an EMPTY
        # SOURCE_DATE_EPOCH as "no stamp given" and falls back to the wall
        # clock, so `export SOURCE_DATE_EPOCH="$(git log -1 --format=%ct)"`
        # under `set -e` exported the empty string whenever the substitution
        # failed and uploaded a nondeterministic artifact from a green job: the
        # assertion above is satisfied by exactly the line it has to refuse.
        assert re.search(r'case\s+"\$stamp" in', job), (
            "the sbom job exports the commit stamp without refusing an empty one"
        )
        assert "''|*[!0-9]*)" in job, (
            "the stamp guard accepts a value that is not an ASCII decimal run"
        )
        # LC_ALL and TZ pin the locale the inventory renders under, spelled
        # at job level because the browser inventory runs without make
        # (bare python, PYTHONHASHSEED above is the same reason). The
        # Makefile targets export them; this job reached the tool through
        # neither, so a runner image change flipped the locale or timezone
        # and moved the uploaded bytes with no commit to review.
        assert "LC_ALL: C.UTF-8" in job, (
            "the sbom job leaves LC_ALL to the runner, so the inventory bytes vary with the image"
        )
        assert "TZ: UTC" in job, (
            "the sbom job leaves TZ to the runner, so the inventory bytes vary with the image"
        )

    def test_a_digest_this_document_cannot_carry_stops_the_export(self) -> None:
        """An algorithm outside SPDX's checksum vocabulary is a refusal.

        bun may add a digest the document has no field for, and writing it
        into `checksums` anyway produces a file a validator rejects with no
        line naming the package that caused it.
        """
        module = _js_inventory_module()
        with pytest.raises(module.InventoryError, match="sha999"):
            module._checksum("sha999-not-a-digest")
        with pytest.raises(module.InventoryError, match="base64"):
            module._checksum("sha512-not base64!")


class TestToolWritesReportTheirFailures:
    """A tool that cannot write its output says so, and exits non-zero.

    Both writers run unattended (`make browser-sbom` and `make vendor-manifest`
    are wrapper targets, and the sbom one uploads its output as a CI artifact),
    and both used to let the write escape `main` as an OSError traceback: the
    job died on a stack naming no artifact directory, and the manifest refusal
    left the operator reading a traceback after a full tree walk instead of the
    file and the errno. The exit code is what the Makefile and the job read, so
    an unwritable target has to be one the tool reports itself, and never one
    it exits 0 on.
    """

    @staticmethod
    def _deny_writes(monkeypatch: pytest.MonkeyPatch) -> None:
        """Make every write raise, as a read-only mount would.

        Both tools write now: the manifest through ``Path.write_text`` and
        the inventory atomically through ``tempfile.mkstemp`` +
        ``os.fdopen`` + rename beside the target, so denying only
        ``write_text`` no longer denies the second. Deny both spellings.
        """
        import os
        import tempfile

        def refuse(*_args: object, **_kwargs: object) -> int:
            raise OSError(30, "Read-only file system")

        monkeypatch.setattr(Path, "write_text", refuse)
        monkeypatch.setattr(tempfile, "mkstemp", refuse)
        monkeypatch.setattr(os, "fdopen", refuse)

    def test_the_inventory_refuses_an_unwritable_output(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        module = _js_inventory_module()

        # The inventory publishes through a sibling mkstemp renamed over
        # the target, never `write_text`, so denying that method cannot
        # reach the write: deny the temp-file creation it actually uses, as
        # a read-only parent directory would present.
        def refuse_temp(*_args: object, **_kwargs: object) -> tuple[int, str]:
            raise OSError(30, "Read-only file system")

        monkeypatch.setattr(module.tempfile, "mkstemp", refuse_temp)
        target = tmp_path / "unwritable.json"
        assert module.main(["--output", str(target)]) == 1
        assert "unwritable.json" in capsys.readouterr().err, (
            "the refusal does not name the file it could not write"
        )

    def test_the_inventory_still_reports_a_build_failure(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        module = _js_inventory_module()
        # A SOURCE_DATE_EPOCH that is not a timestamp is refused through
        # InventoryError, and the write arm below it must not turn that refusal
        # into a success. ("-1" is a valid in-range stamp, so it is a string
        # that will not parse that exercises the refusal.)
        with pytest.MonkeyPatch.context() as mp:
            mp.setenv("SOURCE_DATE_EPOCH", "yesterday")
            assert module.main(["--format", "spdx"]) == 1
        assert "SOURCE_DATE_EPOCH" in capsys.readouterr().err

    def test_the_vendor_manifest_refuses_an_unwritable_target(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        script = _vendor_manifest_module()
        self._deny_writes(monkeypatch)
        assert script.main([]) == 1
        assert "anti-slop.manifest.json" in capsys.readouterr().err, (
            "the refusal does not name the manifest it could not write"
        )


class TestArtifactProvenanceIsAttested:
    """An uploaded artifact a scanner or packager consumes carries its origin.

    The build and sbom jobs both write provenance (``actions/attest``) over
    the files they upload, but nothing read the workflows to keep the two in
    step: dropping an attestation step, or pointing one at a file the upload
    does not carry, left the job green and the artifact unattested, which is
    the one outcome the permissions exist to prevent. These fail when an
    upload gains a subject the attestation does not name, or when the
    attestation block loses its pin or its permissions.
    """

    def test_every_uploaded_artifact_is_attested(self) -> None:
        ci = _CI_YML.read_text(encoding="utf-8")
        uploads = [m.group(1) for m in re.finditer(r"name: (recoverage-\S+)", ci)]
        assert uploads, "ci.yml uploads no artifact; this check would pass vacuously"
        attested = set(re.findall(r"subject-path: (.+)", ci))
        # The sbom block uses a block scalar: the paths are the indented lines
        # after it, not the value of the key line itself.
        attested = {entry.strip() for entry in attested if entry.strip() not in ("|", "")}
        for match in re.finditer(r"subject-path: \|\n((?:\s+\S+\n?)+)", ci):
            for line in match.group(1).splitlines():
                attested.add(line.strip())
        assert attested, "the attestation subject-path is empty"
        for name in uploads:
            if name == "recoverage-python-sbom":
                path = "recoverage-python-sbom.txt"
            elif name == "recoverage-browser-sbom":
                path = "recoverage-browser-sbom.txt"
            elif name == "recoverage-browser-spdx":
                path = "recoverage-browser-spdx.json"
            elif name == "recoverage-dist":
                path = "dist/*"
            else:
                continue
            assert path in attested, f"{name} is uploaded but actions/attest does not name {path!r}"

    def test_every_uploaded_artifact_replaces_its_prior_attempt(self) -> None:
        """``overwrite: true`` on every upload, so a re-run can finish.

        upload-artifact names are immutable within one workflow run: a
        re-run of failed jobs re-uploads under the same fixed name and
        409s without it, reddening a leg whose build or suite result is
        already decided. Dropping the key from any one upload brings the
        false red back for that artifact alone.
        """
        ci = _CI_YML.read_text(encoding="utf-8")
        uploads = ci.count("actions/upload-artifact@")
        allowed = ci.count("overwrite: true")
        assert uploads, "ci.yml uploads no artifact; this check would pass vacuously"
        assert allowed == uploads, (
            f"{uploads} upload-artifact steps but {allowed} `overwrite: true`; "
            "a re-run of failed jobs 409s on the upload that lacks it"
        )

    def test_the_artifact_jobs_wait_for_the_suite(self) -> None:
        """Build and sbom upload attested artifacts, so both wait for `test`.

        `build` already carried `needs: test`; `sbom` exported from the
        lockfiles alone and ran in parallel, so a commit whose suite was
        red still left a downloadable, attested SBOM. Dropping either
        `needs:` reopens that: the artifact publishes on a broken tree
        with provenance saying it came from that commit.
        """
        jobs = _jobs()
        for job in ("build", "sbom"):
            assert "needs: test" in jobs[job], (
                f"the {job} job no longer waits for the suite, so it uploads "
                "an attested artifact from a commit the tests may have rejected"
            )

    def test_the_attestation_permissions_are_declared(self) -> None:
        """``id-token: write`` is what mints the attestations; without it the step fails."""
        for job in ("build", "sbom"):
            text = _jobs()[job]
            assert "attestations: write" in text, f"the {job} job lost attestations: write"
            assert "id-token: write" in text, f"the {job} job lost id-token: write"

    def test_the_attestation_is_skipped_only_on_a_fork_pull_request(self) -> None:
        """A fork PR's read-only token cannot mint an attestation.

        ``actions/attest`` needs ``id-token: write``; GitHub downgrades the
        token to read-only on a pull request from a fork, so an unguarded
        step reddens that job on every fork contribution even though the
        build itself passed. The guard names exactly that case: same-repo
        PRs, pushes and manual runs still attest, and dropping it returns
        the false-red job with nothing naming why.
        """
        ci = _CI_YML.read_text(encoding="utf-8")
        steps = ci.count("actions/attest@")
        guards = ci.count(
            "if: github.event_name != 'pull_request' || !github.event.pull_request.head.repo.fork"
        )
        assert steps == 2, "the attestation steps moved; re-scope this guard count"
        assert guards == steps, (
            "an attestation step lost its fork pull-request guard, so a fork PR "
            "cannot mint provenance and its job reads red on a passing build"
        )

    def test_the_skipped_attestation_says_so_on_the_run(self) -> None:
        """A skipped attestation prints that no provenance was minted.

        The fork guard above keeps a fork PR from reddening on a token
        that cannot mint; without a report step beside it, the run reads
        green with no line saying the uploaded artifact is unattested, so
        a reader of the fork run cannot tell "attested" from "never
        attempted". Each attest step needs its complement: the exact
        negation, gated to the fork case, printing the skip and why.
        """
        ci = _CI_YML.read_text(encoding="utf-8")
        steps = ci.count("actions/attest@")
        reports = ci.count("Report skipped attestation (fork pull request)")
        conditions = ci.count(
            "if: github.event_name == 'pull_request' && github.event.pull_request.head.repo.fork"
        )
        warnings = ci.count("SLSA attestation skipped:")
        assert steps == 2, "the attestation steps moved; re-scope this report count"
        assert reports == steps and conditions == steps and warnings == steps, (
            "an attestation skip no longer reports itself on the run, so a "
            "fork pull request uploads an unattested artifact behind a "
            "green job that never says provenance was not minted"
        )


class TestVendoredLintPlugin:
    """`tools/oxlint/anti-slop/` is third-party code that lives in the repo.

    No manifest covers it: package.json pins the npm packages, uv.lock the
    Python ones, and neither reaches a directory copied into the tree.  So the
    manifest is the only record of what the copy contains and where it came
    from, and these fail the suite when the tree and that record disagree.
    """

    @staticmethod
    def _manifest() -> dict[str, Any]:
        manifest = _VENDOR_MANIFEST
        assert manifest.is_file(), (
            f"{manifest.name} is missing; run tools/vendor_manifest.py to record the vendored tree"
        )
        return json.loads(manifest.read_text(encoding="utf-8"))

    def test_the_manifest_names_the_upstream_and_its_grant(self) -> None:
        """A vendored copy whose origin is unrecorded cannot be audited."""
        manifest = self._manifest()
        assert manifest["upstream"].startswith("https://"), "the manifest names no upstream"
        assert manifest["license"] == "MIT", "the upstream grant is not the MIT the LICENSE is"
        assert (_VENDOR_TREE / "LICENSE").is_file(), "the vendored tree ships without its LICENSE"
        for pattern, reason in manifest["excluded"].items():
            assert reason.strip(), f"excluded {pattern} has no reason, so it is not a decision"

    def test_the_manifest_is_the_tree_as_it_stands(self) -> None:
        """An edit, a deletion, or an unrecorded addition fails here.

        The digests are the whole point: an upstream re-vendor and a local
        change look identical in a diff of rule files, and only one of them
        was reviewed against upstream.  A file the manifest does not list is
        an addition nobody checked; a listed file whose bytes moved is a
        change nobody re-vendored.

        The expectation is what `tools/vendor_manifest.py` builds, imported
        rather than restated here, so the two cannot disagree about which
        paths an exclusion covers.
        """
        script = _vendor_manifest_module()
        recorded = self._manifest()
        expected = script.build_manifest()
        # Both sides empty reads as agreement: a tree stripped to its
        # LICENSE would "match" an equally empty manifest while recording
        # no rules at all, the vacuous manifest `vendor_manifest.main`
        # already refuses. The comparison below decides nothing over it.
        assert expected["files"], (
            "the vendored tree records no files; the manifest gate checked nothing"
        )
        assert any(name.startswith("rules/") for name in expected["files"]), (
            "the vendored tree records no rule files under rules/; "
            "the manifest gate checked nothing"
        )
        assert recorded["files"] == expected["files"], (
            "the vendored tree and its manifest disagree; run tools/vendor_manifest.py "
            "after a re-vendor, and review what changed against upstream"
        )
        assert set(recorded["files"]) == {rel for rel, _ in expected["files"].items()}
        excluded = [
            path.relative_to(_VENDOR_TREE).as_posix()
            for path in _VENDOR_TREE.rglob("*")
            if path.is_file() and script.is_excluded(path.relative_to(_VENDOR_TREE).as_posix())
        ]
        assert not excluded, f"paths the manifest excludes are in the tree: {excluded}"

    def test_readme_and_notice_point_at_the_manifest(self) -> None:
        """The record has to be findable from where a reader starts."""
        notice = (_ROOT / "NOTICE").read_text(encoding="utf-8")
        for doc in (_README.read_text(encoding="utf-8"), notice):
            assert _VENDOR_MANIFEST.name in doc, (
                f"no reference to {_VENDOR_MANIFEST.name}, so the record of the vendored copy "
                f"is unreachable from the documentation"
            )


class TestBrandSourceProvenance:
    """`brand-source.json` records the verbatim relumea-brand copies.

    `web/app/system/`, `src/recoverage/status_colors.py`, the favicon and the
    shipped fonts are copies, not first-party code: AGENTS.md says never edit them,
    re-copy after an upstream change. The anti-slop tree has the same shape
    and is held by `TestVendoredLintPlugin`; this record had no gate, so four
    of its eight files drifted (three edited in-tree, four provider icons
    deleted as dead) while the file still claimed a pristine upstream commit.
    A stale provenance record is worse than none: it asserts a review that
    never happened, and a reader cannot tell a re-vendor from a local edit.
    """

    @staticmethod
    def _record() -> dict[str, Any]:
        assert _BRAND_SOURCE.is_file(), "brand-source.json is missing"
        record = json.loads(_BRAND_SOURCE.read_text(encoding="utf-8"))
        assert re.fullmatch(r"[0-9a-f]{40}", record["commit"]), (
            "brand-source.json commit is not a full commit SHA"
        )
        assert record["files"], "brand-source.json records no files; the gate checked nothing"
        return record

    def test_every_recorded_file_exists_at_its_digest(self) -> None:
        """A recorded file that moved or vanished fails here.

        Existence and digest are both asserted: a hash check over a missing
        file raises `FileNotFoundError` with no name in it, and a name-only
        check would pass a locally edited copy the record exists to catch.
        """
        record = self._record()
        for rel, digest in record["files"].items():
            path = _ROOT / rel
            assert path.is_file(), f"brand-source.json records {rel}, which is not in the tree"
            got = hashlib.sha256(path.read_bytes()).hexdigest()
            assert got == digest, (
                f"{rel} no longer matches brand-source.json; either re-copy it from the "
                "recorded upstream commit and re-record, or update the record if the "
                "edit/deletion was deliberate"
            )

    def test_no_brand_copy_is_unrecorded(self) -> None:
        """Every file under the copy roots is named in the record.

        The reverse direction of the digest check: a new file added under
        `web/app/system/` is upstream code the record never reviewed. The
        Python root is the single named file, not all of `src/recoverage/`,
        because that module is the only brand copy there; the two fonts are
        the named binary copies beside it (NOTICE credits them as copied
        from the relumea brand files, so they belong in the record too).
        """
        record = self._record()
        recorded = set(record["files"])
        on_disk = {
            path.relative_to(_ROOT).as_posix()
            for path in (_ROOT / "web" / "app" / "system").rglob("*")
            if path.is_file()
        } | {
            "src/recoverage/status_colors.py",
            "src/recoverage/assets/favicon.svg",
            *_BRAND_FONT_ASSETS,
        }
        assert recorded, "brand-source.json records no files; the gate checked nothing"
        assert on_disk, "no brand copies found; the gate checked nothing"
        assert recorded == on_disk, (
            "brand-source.json disagrees with the copy roots: "
            f"unrecorded={sorted(on_disk - recorded)} "
            f"recorded-but-absent={sorted(recorded - on_disk)}"
        )

    def test_the_shipped_attribution_names_the_recorded_origin(self) -> None:
        """NOTICE and the sdist carry the record the copies ship under.

        `status_colors.py` ships as a module, the tokens and icons are
        compiled into the shipped browser assets, and the fonts ship as
        binary asset members, so the copies are in the distribution whether
        or not anyone records where they came from.
        `brand-source.json` held the upstream and digests only in the repo:
        a wheel consumer got the copied code with no trace back to its
        origin, and an sdist packager got an attribution naming a record
        the archive did not contain. NOTICE therefore names the repository
        and the recorded commit, and MANIFEST.in ships the record beside
        the code it describes; either dropped, the shipped copies are
        unattributed third-party code again.
        """
        record = self._record()
        notice = (_ROOT / "NOTICE").read_text(encoding="utf-8")
        assert record["repository"] in notice, (
            "NOTICE does not name the brand-copy upstream repository the "
            "record holds; the shipped copies have no traceable origin"
        )
        assert record["commit"] in notice, (
            "NOTICE does not name the recorded brand-copy commit; a re-copy "
            "that updated brand-source.json left the shipped attribution stale"
        )
        for rel in record["files"]:
            assert rel in notice, (
                f"NOTICE does not name the shipped brand copy {rel}; "
                "its grant cannot be traced from the distribution"
            )
        manifest_in = (_ROOT / "MANIFEST.in").read_text(encoding="utf-8")
        assert re.search(r"(?m)^include brand-source\.json$", manifest_in), (
            "MANIFEST.in does not ship brand-source.json, so the sdist carries "
            "the attribution without the record it points at"
        )

    def test_the_shipped_fonts_are_recorded_brand_copies(self) -> None:
        """The two OFL fonts are brand copies held to the same digest gate.

        NOTICE credits `archivo.woff2` and `jetbrains-mono.woff2` as copied
        from the relumea brand files, but the record named only the text
        copies, so a swapped or edited font binary shipped with no digest
        to contradict it while both NOTICE entries still read as copied.
        Each font must be recorded, and its shipped name must still be the
        credited one, so the attribution cannot be repointed at a file the
        record does not hold.
        """
        record = self._record()
        notice = (_ROOT / "NOTICE").read_text(encoding="utf-8")
        for rel in _BRAND_FONT_ASSETS:
            assert rel in record["files"], (
                f"brand-source.json does not record the shipped font {rel}; "
                "a binary brand copy has no digest gate"
            )
            assert rel in notice, (
                f"NOTICE does not name the shipped font {rel}; its OFL grant "
                "cannot be traced from the distribution"
            )


class TestUpdateBots:
    """Two bots update this tree, and each ecosystem has exactly one of them.

    `renovate.json` reads `pyproject.toml` and `bun.lock`; Dependabot reads the
    action pins and cannot read either of the other two (a `bun.lock` with no
    `package-lock.json` beside it is an error it aborts on, and a `uv`
    ecosystem entry would open a second PR against the same lockfile).
    The overlap is what
    costs: two PRs against the same pinned action SHA, whichever merges first
    making the other stale, and a reviewer reading two claims about one
    version.  Nothing else in the tree reads either file, so the split is what
    these hold.
    """

    @staticmethod
    def _renovate() -> dict[str, Any]:
        config = _RENOVATE
        assert config.is_file(), f"{config.name} is missing, so nothing updates uv.lock or bun.lock"
        return json.loads(config.read_text(encoding="utf-8"))

    @staticmethod
    def _dependabot_ecosystems() -> list[str]:
        """The `package-ecosystem` values, which is the whole of Dependabot's scope."""
        text = _DEPENDABOT.read_text(encoding="utf-8")
        return re.findall(r'^\s*-\s*package-ecosystem:\s*"([^"]+)"', text, re.MULTILINE)

    def test_renovate_does_not_own_the_actions(self) -> None:
        """The action pins have one owner, and it is Dependabot.

        `config:recommended` does not restrict managers, so dropping the
        `enabledManagers` list is what keeps the second bot out; a rule added
        there later would reopen the same pin to both.
        """
        assert "enabledManagers" in self._renovate(), (
            "renovate.json names no managers, so its default list covers "
            "github-actions and it opens a PR against every pin Dependabot owns"
        )
        assert "github-actions" not in self._renovate()["enabledManagers"], (
            "renovate.json claims github-actions, which .github/dependabot.yml already owns"
        )

    def test_dependabot_owns_the_actions_and_nothing_else(self) -> None:
        """One ecosystem per bot, both directions.

        The other half of the split: an `npm` or `uv` entry here aborts that
        Dependabot job (see the header of the file), which leaves the pin it
        was to raise with no updater at all.
        """
        assert self._dependabot_ecosystems() == ["github-actions"], (
            "dependabot.yml claims an ecosystem renovate.json owns; the two would "
            "open a PR each against the same lockfile"
        )

    def test_bun_lock_is_the_only_javascript_lockfile(self) -> None:
        """No second lockfile beside bun.lock.

        Dependabot keys its npm manager off `package-lock.json` and resolves
        against it, so a file that appears beside bun.lock is a second,
        unreviewed statement of which version builds.
        """
        found = [
            name
            for name in ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "npm-shrinkwrap.json")
            if (_ROOT / name).exists()
        ]
        assert not found, f"a second JavaScript lockfile is committed beside bun.lock: {found}"

    def test_no_unpinned_tool_runs_outside_the_lock(self) -> None:
        """No documented tool invocation fetches an unpinned version.

        `uvx <tool>` and a bare `uv tool run <tool>` resolve the latest
        release from the index at run time: the pinned `ty` in the
        locked `dev` extra is a different `ty` from the one `uvx ty`
        fetches, at a version nothing here reviewed. Every tool this
        tree runs is either in `uv.lock` (run through `uv run`) or
        fetched by hash in CI (the `yamllint`/`shellcheck` pins), so a
        new `uvx` spelling in a doc, a script, or CI is an unpinned
        dependency with no lock entry.
        """
        suspects = (re.compile(r"\buvx\b"), re.compile(r"\buv\s+tool\s+run\b"))
        spelled = []
        for path in (
            _ROOT / "AGENTS.md",
            _ROOT / "README.md",
            _ROOT / "CONTRIBUTING.md",
            _ROOT / "Makefile",
            _CI_YML,
            *_ROOT.glob("tools/*.sh"),
        ):
            text = path.read_text(encoding="utf-8")
            for pattern in suspects:
                spelled.extend(pattern.findall(text))
        assert not spelled, (
            f"unpinned tool invocations remain: {spelled}; run the locked tool "
            "through `uv run` or pin the fetch by hash as CI does for yamllint"
        )
        # The gate can fail: both spellings match a synthetic line.
        assert suspects[0].search("run `uvx ty check` on the tree")
        assert suspects[1].search("uv tool run ruff check")


def _license_inventory_module() -> ModuleType:
    """`tools/license_inventory.py`, imported so the tree has one definition
    of what a license is read from and what counts as allowed.

    `tools/` is a script directory rather than a package, so the loader is how
    a test reaches in, the same one `TestVendoredLintPlugin` uses for
    `tools/vendor_manifest.py`.
    """
    path = _ROOT / "tools" / "license_inventory.py"
    spec = importlib.util.spec_from_file_location("license_inventory", path)
    assert spec and spec.loader, "tools/license_inventory.py is not importable"
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestPythonDependencyLicenses:
    """The Python half of the third-party license record.

    NOTICE and `tools/bundled_js_inventory.py` cover the code the wheel
    BUNDLES, and `make python-sbom` covers the resolved Python tree's
    versions and hashes. Nothing covered what a consumer may do with the
    packages recoverage INSTALLS, and that tree is much wider than the eight
    names pyproject.toml spells out: rebrew is a runtime import, and it brings
    certifi, lief, numpy, tree-sitter, python-flirt and five more with it. A
    gate that read only the declared names would have called all of those
    clean without reading one of them.
    """

    def test_the_resolved_tree_is_under_a_permissive_license(self) -> None:
        """Every distribution recoverage resolves is redistributable here.

        The refusal is a hard copyleft license, an id the allowlist does not
        hold, and a package that declares none at all: each is a question about
        what this project may ship, which is a decision rather than something
        the tree can infer from a hash.
        """
        module = _license_inventory_module()
        refused = module._refused(module.inventory())
        assert not refused, "licenses outside the permissive set, or undeclared:\n  " + "\n  ".join(
            refused
        )

    def test_the_closure_is_wider_than_the_declared_dependencies(self) -> None:
        """The gate has to be reading a tree, not eight names.

        A walk that stopped at `[project].dependencies` would answer the same
        way for a runtime dependency that pulled in a copyleft package, which
        is the failure this exists to catch. Transitives are named here so the
        next one to arrive is a test that fails rather than a widened allowlist
        that passes.
        """
        module = _license_inventory_module()
        resolved = {entry.name.lower() for entry in module.inventory()}
        declared = {name.lower() for name in module.declared_roots()}
        assert declared < resolved, (
            "nothing outside pyproject.toml resolved, so the walk is not reaching the "
            "transitive tree and the license check is narrower than it reads"
        )
        for name in ("certifi", "markdown-it-py", "mdurl"):
            assert name in resolved, (
                f"{name} is no longer in the resolved tree; if rebrew dropped it, this is "
                f"the list to update rather than a gap in the gate"
            )

    def test_a_copyleft_or_unknown_license_is_refused(self) -> None:
        """The gate can fail.

        A check that only ever sees permissive licenses passes on the strength
        of the tree rather than the strength of the rule, and a copyleft
        dependency would then ship through it. The synthetic entries are what
        prove the refusal is reachable at all.
        """
        module = _license_inventory_module()
        entry = module.Entry
        assert module._refused([entry("x", "1", "GPL-3.0")]), "a copyleft license was allowed"
        assert module._refused([entry("x", "1", "AGPL-3.0")]), "a copyleft license was allowed"
        assert module._refused([entry("x", "1", "Nonexistent-1.0")]), "an unknown id was allowed"
        assert module._refused([entry("x", "1", "")]), "an undeclared license was allowed"
        assert module._refused([entry("x", "1", "BSD-3-Clause AND GPL-3.0")]), (
            "a compound expression hiding a copyleft license was allowed"
        )
        assert not module._refused([entry("x", "1", "MIT")])
        assert not module._refused([entry("x", "1", "(MIT OR Apache-2.0)")]), (
            "parentheses are in the vocabulary; numpy's expression form is not"
        )

    def test_one_distribution_is_inventoried_once_under_every_spelling(self) -> None:
        """Requirement spellings differ; a distribution does not duplicate.

        Jinja2 requires `MarkupSafe` while rebrew requires `markupsafe`, and
        pydantic requires `typing-extensions` while another parent spells
        `typing_extensions`. Keyed on the raw spelling, `_walk` resolved and
        inventoried both twice (42 rows, 40 distributions), so the SBOM the
        tool prints overstated the tree by exactly the packages two parents
        reached. The fold is PEP 503 canonicalization at the walk's keys.
        """
        module = _license_inventory_module()
        entries = module.inventory()
        names = [entry.name for entry in entries]
        canonical = [module.canonical_name(name) for name in names]
        assert len(canonical) == len(set(canonical)), (
            "a distribution is inventoried twice under two spellings: "
            + ", ".join(sorted(name for name in canonical if canonical.count(name) > 1))
        )
        assert module.canonical_name("MarkupSafe") == module.canonical_name("markupsafe")
        assert module.canonical_name("typing_extensions") == module.canonical_name(
            "typing-extensions"
        )

    def test_every_recorded_license_names_a_file_that_is_still_there(self) -> None:
        """`_UNDECLARED_METADATA` is a claim about a file, so the file is checked.

        Six distributions name no license in their METADATA, and the record
        is what the gate reads for them. A bump that moves or renames a LICENSE
        file would otherwise leave a claim standing that nobody re-reads, so
        the recorded path is resolved against what the distribution actually
        ships and a stale entry refuses the run.
        """
        module = _license_inventory_module()
        recorded = module._UNDECLARED_METADATA
        assert recorded, (
            "the table is empty, so the packages without a METADATA license are unchecked"
        )
        checked = 0
        skipped: list[str] = []
        for name, (license_id, path) in recorded.items():
            assert license_id in module._ALLOWED, (
                f"{name} records {license_id}, which is not on the allowlist"
            )
            try:
                dist = importlib.metadata.distribution(name)
            except importlib.metadata.PackageNotFoundError:
                skipped.append(name)
                continue
            checked += 1
            tails = {module._after_dist_info(str(f)) for f in dist.files or ()}
            assert module._after_dist_info(path) in tails, (
                f"{name} no longer ships {path}; the license it is under has to be re-read "
                f"from the file it now does ship"
            )
        assert checked, (
            "no recorded distribution is installed, so the LICENSE-file gate checked "
            "nothing; install the resolved tree (`make setup`) and re-run"
        )
        # A partial tree (one recorded distribution installed, the rest
        # missing) passed the `checked` guard above while leaving every
        # missing entry's LICENSE path stale-unread -- fewer results than
        # cases, judged pass.  `colorama` is the one entry the inventory
        # itself documents as platform-absent (Windows only); any other
        # absence means the resolved tree the gate judges is not
        # installed, so refuse it whole.
        assert set(skipped) <= {"colorama"}, (
            f"recorded distributions {sorted(skipped)} are not installed, so their "
            "LICENSE files were never re-read; install the resolved tree "
            "(`make setup`) and re-run"
        )

    def test_the_gate_is_reachable_without_ci(self) -> None:
        """The inventory is a local command, not something only a job can run.

        `make python-sbom` exists for the same reason: the artifact a release
        ships has to be reproducible by the person who changed the tree, or
        nobody reads it before the tag.
        """
        makefile = _MAKEFILE.read_text(encoding="utf-8")
        assert "license-inventory" in makefile, "no Makefile target runs the license gate"
        assert "tools/license_inventory.py" in makefile, "the target does not name the tool it runs"
        for doc in (
            _README.read_text(encoding="utf-8"),
            (_ROOT / "NOTICE").read_text(encoding="utf-8"),
        ):
            assert "license-inventory" in doc, (
                "the license record of the Python half is unreachable from the documentation"
            )


class TestLockedTreesCarryNoPrerelease:
    """Neither resolved lockfile carries a pre-release version.

    `bun.lock` resolves transitives a parent's range can move on a
    re-lock (a beta of a shared helper is the shape), and `uv.lock`
    resolves the Python tree the same way below its manifest floors
    (`>=2.0.0b0` is refused there, but a transitive beta needs no
    floor at all). Both locks then carry a digest happily, so no
    integrity gate notices the version stopped being stable. A
    pre-release entering either resolved tree is a decision to make
    in the open, named here, rather than one a re-resolution makes
    silently. Peer-range spellings in `bun.lock` (`^11.0.0-0`,
    `2.0.0-beta.2` as an alternative) are ranges a parent declares,
    not versions the lock resolved, so only the resolved
    `name@version` head of each JS entry is judged.
    """

    # `gensync@1.0.0-beta.2` is the one resolved pre-release: `@babel/core`
    # (via `@preact/preset-vite`) declares `gensync: ^1.0.0-beta.2`, so the
    # beta is the parent's own floor, hash-pinned in the lock, incompatible
    # with upgrade-in-this-pass scope. Recorded here so a second beta
    # cannot join silently; leave when `@babel/core` moves to a stable
    # gensync, and the both-ways set read below forces that removal.
    _JS_PRERELEASE_EXCEPTIONS: ClassVar[frozenset[str]] = frozenset({"gensync@1.0.0-beta.2"})

    def test_no_locked_javascript_package_is_a_prerelease(self) -> None:
        packages = _bun_lock()["packages"]
        assert packages, "bun.lock records no packages"
        prereleases = {
            entry[0]
            for entry in packages.values()
            if re.search(r"-(alpha|beta|rc|preview|canary|next|dev)\b", entry[0].rsplit("@", 1)[-1])
        }
        exceptions = set(self._JS_PRERELEASE_EXCEPTIONS)
        assert prereleases == exceptions, (
            f"bun.lock resolves pre-release versions: {sorted(prereleases)}; "
            f"recorded exceptions: {sorted(exceptions)}; "
            "record a new exception here with its reason, or remove the stale one"
        )

    def test_no_locked_python_package_is_a_prerelease(self) -> None:
        from packaging.version import Version

        lock = _uv_lock()
        resolved = [package for package in lock["package"] if "version" in package]
        assert resolved, "uv.lock records no versioned packages"
        prereleases = {
            f"{package['name']}=={package['version']}"
            for package in resolved
            if Version(package["version"]).is_prerelease
        }
        assert not prereleases, (
            f"uv.lock resolves pre-release versions: {sorted(prereleases)}; "
            "record the exception here with its reason, or bound the parent that forces it"
        )


class TestNarrowingATestRunReachesPytest:
    """The edit-test loop's narrowing must arrive at pytest, not at make.

    `make test-one T=... FLAGS="-k name"` is the only spelling that runs one
    test, and CONTRIBUTING documented the bare form as well: a pytest option
    handed on the make command line is parsed by MAKE. `-k` is make's
    --keep-going, so `-k <campaign>` builds `test-one` and then whatever make
    finds for the campaign name -- `No rule to make target` when it matches
    nothing, and the ENTIRE suite when the campaign is named `test`, because
    that is a target. A contributor replaying one failing fuzz campaign got a
    slow run of everything and a green result either way.

    Driven through the real make with `-n`, so nothing runs: the assertion is
    about the command line the recipe builds, which is the whole of the
    defect.
    """

    @staticmethod
    def _dry_run(*args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["make", "-n", *args],
            cwd=_ROOT,
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )

    def test_the_bare_spelling_never_becomes_a_pytest_option(self) -> None:
        """The defect in its worst shape: the narrowing vanishes, the run goes green.

        `-k test` is the case that does not even error. make reads the flag as
        --keep-going and `test` as a goal, so it builds `test-one` and then the
        whole suite, and the contributor replaying one campaign is told every
        campaign passed. The assertion is therefore about what reached pytest,
        not about the exit status: whether make errors (an unknown campaign
        name) or silently widens (a name that is a target), `-k` is gone in
        both, and only the second is the trap.
        """
        bare = self._dry_run("test-one", "T=tests/test_fuzz.py", "-k", "test")
        pytest_lines = [ln for ln in bare.stdout.splitlines() if "python -m pytest" in ln]
        assert not any("-k " in ln for ln in pytest_lines), (
            f"a bare `-k test` now reaches pytest, so the Makefile changed shape: {pytest_lines}"
        )
        assert any("tests/ -v" in ln for ln in pytest_lines), (
            "the bare `-k test` no longer runs the whole suite; if make stopped "
            f"treating `test` as a goal, re-read this test before relaxing it: {pytest_lines}"
        )

    def test_the_documented_spelling_forwards_the_option(self) -> None:
        good = self._dry_run("test-one", "T=tests/test_fuzz.py", "FLAGS=-k seeded_campaign")
        assert good.returncode == 0, good.stderr
        pytest_lines = [ln for ln in good.stdout.splitlines() if "python -m pytest" in ln]
        assert pytest_lines, f"the recipe ran no pytest: {good.stdout[-400:]}"
        assert any("-k seeded_campaign" in ln for ln in pytest_lines), (
            f"FLAGS did not reach the pytest command line: {pytest_lines}"
        )

    def test_contributing_documents_the_spelling_that_works(self) -> None:
        """The prose and the Makefile must agree, or the prose is the defect.

        A contributor reads CONTRIBUTING, not `make help`, so a bare `-k` left
        in the prose is a working command written down beside a broken one.
        """
        contributing = (_ROOT / "CONTRIBUTING.md").read_text(encoding="utf-8")
        assert re.search(r"test-one[^\n`]*\s-k\s", contributing) is None, (
            "CONTRIBUTING documents a bare `-k` on the make command line, which "
            "make parses as its own --keep-going and never hands to pytest"
        )
        assert 'FLAGS="-k' in contributing, (
            "CONTRIBUTING no longer shows the FLAGS= spelling that does reach pytest"
        )


class TestUvSyncRetries:
    """Every sync, in CI and in `make`, retries a failed download through uv_sync.sh.

    uv reads a release-URL wheel's metadata (python-flirt, the rebrew wheel) with a
    suffix range request, which GitHub's release storage answers 501 with an XHTML
    page; now and then the bytes uv then reads start with that page and the sync
    fails without a retry of its own. The lock's hashes refuse wrong bytes, so a
    retry is safe.
    """

    SCRIPT = _ROOT / ".github" / "actions" / "uv-sync" / "uv_sync.sh"
    # The stub-driven tests start the script with POSIX-shell stubs for `uv` and `sleep` found
    # through PATH. On a Windows runner those stubs never ran (resembl run 46573257000, the same
    # tests: the call log was never written), so they skip there; the `test` job's uv-sync step
    # runs this script through Git Bash on windows-latest and covers it.
    STUBS_UNSUPPORTED = sys.platform == "win32"

    def _run(
        self, tmp_path: Path, failures: int
    ) -> tuple[subprocess.CompletedProcess[str], list[str]]:
        """The script under a fake ``uv`` failing *failures* times and a ``sleep`` that logs."""
        calls, count = tmp_path / "calls", tmp_path / "count"
        count.write_text("0", encoding="utf-8")
        for name, body in (
            (
                "uv",
                (
                    f'echo "uv $*" >> "{calls}"\n'
                    f'n=$(( $(cat "{count}") + 1 )); echo "$n" > "{count}"\n'
                    f'[ "$n" -gt {failures} ]\n'
                ),
            ),
            ("sleep", f'echo "sleep $*" >> "{calls}"\n'),
        ):
            fake = tmp_path / name
            fake.write_text("#!/bin/sh\n" + body, encoding="utf-8")
            fake.chmod(0o755)
        result = subprocess.run(
            ["bash", str(self.SCRIPT), "--locked", "--extra", "dev"],
            env={**os.environ, "PATH": f"{tmp_path}{os.pathsep}{os.environ.get('PATH', '')}"},
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        return result, calls.read_text(encoding="utf-8").splitlines()

    @pytest.mark.skipif(STUBS_UNSUPPORTED, reason="POSIX-shell stubs; Windows sync step covers it")
    def test_a_failed_sync_is_retried_after_a_growing_pause(self, tmp_path: Path) -> None:
        result, calls = self._run(tmp_path, failures=2)
        assert result.returncode == 0, result.stderr
        sync = "uv sync --config-file uv.toml --locked --extra dev"
        assert calls == [sync, "sleep 5", sync, "sleep 10", sync]

    @pytest.mark.skipif(STUBS_UNSUPPORTED, reason="POSIX-shell stubs; Windows sync step covers it")
    def test_the_sync_runs_without_the_callers_uv_environment(self, tmp_path: Path) -> None:
        """Ambient UV_PYTHON/UV_NO_SYNC/VIRTUAL_ENV do not reach the sync.

        The stub logs the three values it was invoked with: blanked by the
        script, the sync installs the lockfile's environment under the
        pinned interpreter instead of the caller's.
        """
        calls = tmp_path / "calls"
        fake = tmp_path / "uv"
        fake.write_text(
            "#!/bin/sh\n"
            f'echo "uv env python=[$UV_PYTHON] nosync=[$UV_NO_SYNC] '
            f'venv=[$VIRTUAL_ENV]" >> "{calls}"\n',
            encoding="utf-8",
        )
        fake.chmod(0o755)
        result = subprocess.run(
            ["bash", str(self.SCRIPT), "--locked", "--extra", "dev"],
            env={
                **os.environ,
                "PATH": f"{tmp_path}{os.pathsep}{os.environ.get('PATH', '')}",
                "UV_PYTHON": "3.12",
                "UV_NO_SYNC": "1",
                "VIRTUAL_ENV": "/ambient/venv",
            },
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        assert result.returncode == 0, result.stderr
        assert calls.read_text(encoding="utf-8") == "uv env python=[] nosync=[] venv=[]\n"

    @pytest.mark.skipif(STUBS_UNSUPPORTED, reason="POSIX-shell stubs; Windows sync step covers it")
    def test_a_sync_failing_every_attempt_fails(self, tmp_path: Path) -> None:
        result, calls = self._run(tmp_path, failures=3)
        assert result.returncode == 1
        assert "uv sync failed after 3 attempts" in result.stderr
        assert sum(line.startswith("uv sync") for line in calls) == 3

    def test_the_action_runs_the_script(self) -> None:
        action = (self.SCRIPT.parent / "action.yml").read_text(encoding="utf-8")
        assert "UV_SYNC_ARGS: ${{ inputs.args }}" in action
        # A caller-selected interpreter (the test job's matrix UV_PYTHON)
        # is carried aside before the script unsets it and restored for
        # the sync: the script's unset protects against an ambient value,
        # and without the carry the matrix leg synced .python-version's
        # interpreter while the suite ran the matrix one.
        assert "UV_SYNC_CALLER_PYTHON: ${{ env.UV_PYTHON }}" in action, (
            "the uv-sync action does not carry the caller's UV_PYTHON past "
            "uv_sync.sh's unset; the matrix syncs the wrong interpreter"
        )
        assert 'export UV_PYTHON="$UV_SYNC_CALLER_PYTHON"' in action
        # Word-split, not an array: the portable spelling (see action.yml).
        assert 'bash "${GITHUB_ACTION_PATH}/uv_sync.sh" $UV_SYNC_ARGS' in action
        assert "sync_args" not in action
        script = self.SCRIPT.read_text(encoding="utf-8")
        assert "MAX_ATTEMPTS=3" in script and "RETRY_BASE_DELAY_SECONDS=5" in script

    def test_every_sync_goes_through_the_action(self) -> None:
        text = _CI_YML.read_text(encoding="utf-8")
        assert not re.search(r"(?m)^\s*(- )?run: uv sync\b", text), "a sync without retries"
        assert "uses: ./.github/actions/uv-sync" in text

    @pytest.mark.skipif(shutil.which("make") is None, reason="make not on PATH")
    def test_the_browser_preflight_reads_the_suites_port(self) -> None:
        """test-browser port comes from urlsplit, not an authority sed.

        tests/test_playwright.py resolves BASE_URL through urllib's
        urlsplit port; an authority sed yields no port for an IPv6
        literal, so `BASE_URL=http://[::1]:8001 make test-browser`
        refused a server the suite would probe.
        """
        commands = "\n".join(
            subprocess.run(
                ["make", "-n", "test-browser"],
                cwd=_ROOT,
                capture_output=True,
                text=True,
                timeout=60,
                check=True,
            ).stdout.splitlines()
        )
        assert "urlsplit(" in commands, (
            "the test-browser preflight no longer reads BASE_URL's port "
            "through urlsplit; an authority sed misreads IPv6 literals"
        )
        assert "://[^/:]*:" not in commands

    @pytest.mark.skipif(shutil.which("make") is None, reason="make not on PATH")
    @pytest.mark.parametrize(
        ("target", "sync"),
        [
            ("setup", "--locked --extra dev"),
            ("test-browser", "--locked --extra dev --extra playwright"),
        ],
    )
    def test_make_syncs_through_the_script(self, target: str, sync: str) -> None:
        """`make setup`, run by people and landing scripts, meets the same failed download as CI."""
        commands = subprocess.run(
            ["make", "-n", target],
            cwd=_ROOT,
            capture_output=True,
            text=True,
            timeout=60,
            check=True,
        ).stdout.splitlines()
        hermetic = (
            "env -u UV_PYTHON -u UV_NO_SYNC -u VIRTUAL_ENV -u UV_INDEX "
            "-u UV_DEFAULT_INDEX -u UV_INDEX_URL -u UV_EXTRA_INDEX_URL "
            "-u UV_FIND_LINKS -u UV_NO_INDEX -u UV_PROJECT_ENVIRONMENT "
            "-u UV_ENV_FILE -u UV_NO_ENV_FILE -u UV_FROZEN -u UV_LOCKED "
            "-u UV_NO_CACHE -u UV_OFFLINE -u UV_ISOLATED -u UV_NO_PROJECT "
            "-u UV_MANAGED_PYTHON -u UV_NO_MANAGED_PYTHON -u UV_PYTHON_DOWNLOADS "
            "-u UV_NO_DEFAULT_GROUPS -u UV_NO_DEV -u UV_INDEX_STRATEGY "
            "-u UV_INSECURE_HOST -u UV_PRERELEASE -u UV_RESOLUTION "
            "-u UV_CONSTRAINT -u UV_OVERRIDE -u UV_HERMETIC_ENV_EXCLUDES "
            "-u UV_KEYRING_PROVIDER -u UV_NO_SOURCES -u UV_NO_SOURCES_PACKAGE "
            "-u UV_NO_BUILD_ISOLATION -u UV_NO_BUILD_ISOLATION_PACKAGE "
            "-u UV_NO_BUILD -u UV_NO_BUILD_PACKAGE -u UV_NO_BINARY "
            "-u UV_NO_BINARY_PACKAGE -u UV_MALWARE_CHECK -u UV_SYSTEM_CERTS "
            "-u UV_EXCLUDE_NEWER -u UV_EXCLUDE_NEWER_PACKAGE -u UV_FORK_STRATEGY "
            "-u UV_LINK_MODE -u UV_COMPILE_BYTECODE -u UV_NO_EDITABLE "
            "-u UV_NO_EDITABLE_PACKAGE -u UV_NO_INSTALL_PROJECT "
            "-u UV_NO_INSTALL_WORKSPACE -u UV_NO_INSTALL_LOCAL "
            "-u UV_NO_INSTALL_PACKAGE -u UV_NO_PROGRESS -u UV_WORKING_DIR "
            "-u UV_PROJECT -u UV_NO_CONFIG -u UV_CACHE_DIR -u UV_REQUIRE_HASHES "
            "-u UV_NO_VERIFY_HASHES -u UV_BUILD_CONSTRAINT -u UV_NO_GROUP "
            "-u UV_PYTHON_PREFERENCE -u UV_SYSTEM_PYTHON -u UV_EXCLUDE "
            "-u UV_UPGRADE -u UV_NATIVE_TLS -u UV_GIT_LFS "
            "-u UV_PYTHON_DOWNLOADS_JSON_URL -u UV_PYTHON_INSTALL_MIRROR "
            "-u UV_CONCURRENT_DOWNLOADS -u UV_CONCURRENT_BUILDS "
            "-u UV_CONCURRENT_INSTALLS -u UV_HTTP_RETRIES -u UV_HTTP_TIMEOUT"
        )
        assert f"{hermetic} bash .github/actions/uv-sync/uv_sync.sh {sync}" in commands
        assert not [line for line in commands if line.startswith("uv sync")], commands


class TestTyperPrivateClickBinding:
    """cli._install_click_error_hook patches typer vendored _click classes.

    Those are distinct from public click ones, so the hook only fires on
    the vendored pair. That pair lives under a private namespace, so the
    coupling must fail loudly: a typer bump that moves _click must break
    an import here, and the declared floor must stay at or above the
    first release that provides the vendored namespace.
    """

    def test_the_floor_names_the_vendored_click_release(self) -> None:
        manifest = tomllib.loads(_MANIFEST.read_text(encoding="utf-8"))
        floors = [req for req in manifest["project"]["dependencies"] if req.startswith("typer")]
        assert len(floors) == 1, f"typer is declared {len(floors)} times: {floors}"
        match = re.search(r">=([0-9][^,;\s]*)", floors[0].replace(" ", ""))
        assert match, f"typer carries no floor to hold: {floors[0]!r}"
        from packaging.version import Version

        assert Version(match.group(1)) >= Version("0.29.3"), (
            f"typer floor {match.group(1)!r} resolves below the vendored-_click "
            "release the error hook patches; raise it with the bump that keeps it"
        )

    def test_the_vendored_classes_are_not_the_public_click_ones(self) -> None:
        # `click` itself is never imported here: it is a transitive-only
        # package, and declaring the distinction needs no direct dependency.
        # The vendored pair names its own modules, which is the claim.
        from typer._click.exceptions import ClickException as VendoredClick
        from typer._click.exceptions import UsageError as VendoredUsage

        assert VendoredClick.__module__ == "typer._click.exceptions"
        assert VendoredUsage.__module__ == "typer._click.exceptions"
        assert issubclass(VendoredUsage, VendoredClick)
        assert VendoredClick.__mro__[1].__module__ == "typer.exceptions"


class TestMakefileTargetsRunUnconditionally:
    """Every Makefile target is phony and named in `make help`.

    No target here produces a file named after itself, so make judges
    each one by the tree beside it: a stray file or directory called
    `backup-drill` (a scratch copy, a tool output, a checkout artifact)
    made `make backup-drill` read as up to date and skipped the drill
    CI's smoke job gates merges on, with the recipe never running and
    nothing saying so. The Makefile header states the same hazard for
    `web-build`; this holds it for every target, and holds `make help`
    to the same list so a target a contributor cannot discover is named
    on the next edit that adds one.
    """

    @staticmethod
    def _phony_and_targets() -> tuple[set[str], set[str], str]:
        lines = _MAKEFILE.read_text(encoding="utf-8").splitlines()
        phony: set[str] = set()
        for index, line in enumerate(lines):
            if not line.startswith(".PHONY:"):
                continue
            phony.update(line.removesuffix("\\").removeprefix(".PHONY:").split())
            following = index + 1
            while following < len(lines) and lines[following].startswith("\t"):
                phony.update(lines[following].removesuffix("\\").split())
                following += 1
            break
        text = "\n".join(lines)
        targets = set(re.findall(r"^([a-z][a-z0-9-]*):", text, re.MULTILINE))
        help_start = text.index("\nhelp:\n")
        help_end = text.index("\n# Every recipe that shells out", help_start)
        return phony, targets, text[help_start:help_end]

    def test_every_target_is_declared_phony(self) -> None:
        phony, targets, _help = self._phony_and_targets()
        missing = sorted(targets - phony)
        assert not missing, (
            f"Makefile targets {missing} are not .PHONY, so a same-named file "
            "in the tree makes make consider them up to date and skip their "
            "recipes; add them to the .PHONY list at the top of the Makefile"
        )

    def test_every_phony_name_is_a_target(self) -> None:
        phony, targets, _help = self._phony_and_targets()
        stale = sorted(phony - targets)
        assert not stale, (
            f".PHONY names {stale}, which no Makefile target defines; "
            "remove the stale entries with the target that went"
        )

    def test_help_names_every_contributor_target(self) -> None:
        _phony, targets, help_section = self._phony_and_targets()
        unlisted = sorted(
            target
            for target in targets
            if not target.startswith("ensure-")
            and target not in ("help", "warn-uv-version")
            and f"make {target}" not in help_section
        )
        assert not unlisted, (
            f"Makefile targets {unlisted} are not named in `make help`, "
            "so a contributor cannot discover them; add a help line beside "
            "the target that adds them"
        )
