"""Builders for synthetic coverage TOML documents.

The suite used to create a SQLite ``coverage.db`` per fixture: the shared
synthetic database at the repo root, and one throwaway per test that needed a
different shape.  The dashboard reads rebrew's clear-text coverage documents
now, so the fixtures write those instead.  The helpers below are the one place
that knows the document layout — a test states the facts it wants and never the
TOML syntax, so a format change lands here rather than in a hundred tests.

Nothing here imports rebrew's writer: that renders from a catalog snapshot
(``db/data_<target>.json``), which is a different input from the hand-written
shape a test wants to pin.  The documents written here are the same schema,
written directly.
"""

from __future__ import annotations

import contextlib
import itertools
import json
import os
import threading
from collections.abc import Sequence
from pathlib import Path
from typing import Any


class _StagingCounters(threading.local):
    """One counter per writer thread; see ``write_coverage_bytes``."""

    counter: itertools.count[int] | None = None


_STAGING_COUNTERS = _StagingCounters()

#: Schema version the reader accepts.  Spelled out rather than imported so a
#: test that pins the served ``known_schema`` list states the number it expects.
TOML_VERSION = 1

#: ``functions`` columns the reader's ``Function`` dataclass carries.  A test
#: names only the ones it cares about; everything else takes the default below,
#: which is what the writer's own column defaults are.
_FUNCTION_DEFAULTS: dict[str, Any] = {
    "va": 0,
    "name": "",
    "vaStart": "",
    "size": None,
    "fileOffset": None,
    "status": "UNKNOWN",
    "module": "",
    "cflags": "",
    "symbol": "",
    "markerType": "FUNCTION",
    "ghidra_name": "",
    "list_name": "",
    "is_thunk": 0,
    "is_export": 0,
    "sha256": "",
    "files": (),
    "detected_by": (),
    "size_by_tool": {},
    "textOffset": None,
    "blocker": "",
    "blockerDelta": None,
    "size_reason": "",
    "similarity": None,
    "updated_by": "",
    "updated_at": "",
}

_GLOBAL_DEFAULTS: dict[str, Any] = {
    "va": 0,
    "name": "",
    "decl": "",
    "files": (),
    "module": "",
    "size": 4,
    "status": "",
}

#: The key sets `_function_row`/`_global_row` validate against, frozen once at
#: import: `set(row)` per rendered row rebuilt the same 24/7-entry set for
#: every function and global in every document a fixture writes.
_FUNCTION_KEYS = frozenset(_FUNCTION_DEFAULTS)
_GLOBAL_KEYS = frozenset(_GLOBAL_DEFAULTS)

_CELL_DEFAULTS: dict[str, Any] = {
    "start": 0,
    "end": 0,
    "span": 1,
    "state": "none",
    "functions": (),
    "label": "",
    "parent_function": "",
}
_CELL_KEYS = frozenset(_CELL_DEFAULTS)


_TOML_STRING_CACHE: dict[str, str] = {}
#: Guards the two rendered-spelling caches below and ``_KNOWN_CELL_STATES``:
#: fixture writers run on request/test threads concurrently, and the
#: check-then-insert cap test (`len(cache) < max` then store) is only a
#: bound if the pair is atomic — two writers passing the len check
#: together file past the cap (and on a free-threaded build the unsynchronized
#: dict mutation itself is unsafe). Leaf lock: the renderers under it are
#: pure (`json.dumps`), so no other lock is ever taken while held and the
#: acquisition order cannot invert.
_CACHE_LOCK = threading.Lock()


def _toml_string(value: str) -> str:
    # Rendered spellings are memoized like `_toml_key` below: a rendered
    # document repeats the same spellings (`exact`, ``) once per cell, and
    # `json.dumps` per occurrence re-derives an answer the previous cell
    # already computed. Capped beside it, for the same reason: a caller
    # spelling thousands of distinct strings just renders uncached past it.
    with _CACHE_LOCK:
        rendered = _TOML_STRING_CACHE.get(value)
        if rendered is not None:
            return rendered
        rendered = json.dumps(value)
        if len(_TOML_STRING_CACHE) < 512:
            _TOML_STRING_CACHE[value] = rendered
        return rendered


def _toml_value(value: Any) -> str:
    """Render one TOML value.

    ``json.dumps`` is a TOML basic string for the escapes TOML shares, and the
    three containers below are rendered structurally.  ``None`` becomes ``""``,
    which is the one spelling this format has for an absent optional field.

    The exact-`type` arms come first: every value a fixture row carries is one
    of those exact types, and dispatching on it is one identity read where
    the `isinstance` ladder below re-asked the question it had already
    answered for each of the seven fields of every cell. The `isinstance`
    fallback keeps a subclass (an `IntEnum` size, a `str` spelling) rendering
    in the inherited spelling rather than refusing a value the ladder
    accepted. The inherited spelling is read with `int()`/`float()`, not
    `repr`: an `IntEnum`/`IntFlag` member's `repr` is `<Size.SMALL: 4>`,
    which no TOML reader parses, so `repr` on the fallback arm wrote a
    document the reader rejects while claiming the inherited spelling.
    """
    if value is None:
        return '""'
    kind = type(value)
    if kind is str:
        return _toml_string(value)
    if kind is int or kind is float:
        return repr(value)
    if kind is bool:
        return "true" if value else "false"
    if kind is dict:
        # A list comprehension, not a generator expression, into the join: the
        # join consumes every spelling either way, and a list comp skips the
        # per-item generator frame on the row dicts a 40k-cell document repeats
        # once per cell.  No percentage is claimed: no interleaved A/A samples
        # are kept for this fixture writer, so the saving is structural (one
        # frame per row fewer), not a measured render gain.
        inner = ", ".join([f"{_toml_key(k)} = {_toml_value(v)}" for k, v in value.items()])
        return "{" + inner + "}"
    if kind is list or kind is tuple:
        return "[" + ", ".join([_toml_value(item) for item in value]) + "]"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return repr(int(value))
    if isinstance(value, float):
        return repr(float(value))
    if isinstance(value, str):
        return _toml_string(value)
    if isinstance(value, dict):
        inner = ", ".join([f"{_toml_key(k)} = {_toml_value(v)}" for k, v in value.items()])
        return "{" + inner + "}"
    if isinstance(value, list | tuple):
        return "[" + ", ".join([_toml_value(item) for item in value]) + "]"
    raise TypeError(f"cannot render {type(value).__name__} as TOML")


#: Characters a TOML bare key may hold; anything else is quoted.
_BARE_KEY_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-")

#: Rendered key spellings, capped so a caller spelling thousands of distinct
#: keys cannot grow this without bound: the keys a document repeats are the
#: column names (a few dozen), and a name past the cap just renders uncached.
_BARE_KEY_CACHE: dict[str, str] = {}
_BARE_KEY_CACHE_MAX = 512


def _toml_key(name: str) -> str:
    # One dict read replaces the per-character scan `_toml_value` reaches once
    # per key per row — 40k cells times 7 keys per rendered fixture document.
    with _CACHE_LOCK:
        rendered = _BARE_KEY_CACHE.get(name)
        if rendered is not None:
            return rendered
        rendered = name if name and all(ch in _BARE_KEY_CHARS for ch in name) else json.dumps(name)
        if len(_BARE_KEY_CACHE) < _BARE_KEY_CACHE_MAX:
            _BARE_KEY_CACHE[name] = rendered
        return rendered


def _function_row(entry: dict[str, Any]) -> dict[str, Any]:
    # `any(...)` scans the entry's keys against the frozen set without
    # allocating the difference set a valid row's check discarded; the set is
    # built only on the error path, where its message is spelled from it.
    if any(key not in _FUNCTION_KEYS for key in entry):
        raise KeyError(f"unknown function field(s): {sorted(set(entry) - _FUNCTION_KEYS)}")
    row = dict(_FUNCTION_DEFAULTS)
    # ``size_by_tool``'s default is the one mutable container in the row:
    # a shallow copy shares the SAME dict with every other row and with
    # ``_FUNCTION_DEFAULTS`` itself, so a caller enriching one row's
    # ``size_by_tool`` after the fact pollutes every later row (and, under
    # concurrent fixture writers, a render racing another writer's
    # mutation). Copy it unless the entry supplied its own.
    if "size_by_tool" not in entry:
        row["size_by_tool"] = {}
    row.update(entry)
    return row


def _global_row(entry: dict[str, Any]) -> dict[str, Any]:
    if any(key not in _GLOBAL_KEYS for key in entry):
        raise KeyError(f"unknown global field(s): {sorted(set(entry) - _GLOBAL_KEYS)}")
    row = dict(_GLOBAL_DEFAULTS)
    row.update(entry)
    return row


def _cell_row(entry: dict[str, Any]) -> dict[str, Any]:
    """One cell, from a dict or the compact ``(start, end, state)`` tuple.

    An unknown field refuses here, as `_function_row`/`_global_row` do:
    the document reader ignores a field it does not spell, so a typo'd
    ``statee=`` rendered silently into the TOML and the case never
    reached the work it claimed to time or judge -- a verdict over a
    section the builder thought it had varied and had not.
    """
    if any(key not in _CELL_KEYS for key in entry):
        raise KeyError(f"unknown cell field(s): {sorted(set(entry) - _CELL_KEYS)}")
    row = dict(_CELL_DEFAULTS)
    row.update(entry)
    return row


def cell(start: int, end: int, state: str, **extra: Any) -> dict[str, Any]:
    """A cell with the three fields every fixture names, plus any overrides."""
    return _cell_row({"start": start, "end": end, "state": state, **extra})


_KNOWN_CELL_STATES: frozenset[str] | None = None
_KNOWN_STORAGE_KINDS: frozenset[str] | None = None


def known_storage_kinds() -> frozenset[str]:
    """Every ``storage_kind`` vocabulary rebrew validates, lowercase.

    The vocabulary is rebrew's, not this package's: ``rebrew.metadata.data``
    publishes ``DATA_STORAGE_KINDS`` and validates a hand-written data row
    against it (normalising case before the check), so a kind this package's
    panels do not label is a rebrew addition this package has not caught up
    with, not a spelling this package invented.  Read rather than restated,
    like :func:`known_cell_states`: a rename fails the import instead of
    skipping the gate, and a new kind fails the pin that names it.

    Memoized for the same reason :func:`known_cell_states` is.
    """
    global _KNOWN_STORAGE_KINDS
    with _CACHE_LOCK:
        if _KNOWN_STORAGE_KINDS is None:
            from rebrew.metadata.data import DATA_STORAGE_KINDS

            _KNOWN_STORAGE_KINDS = frozenset(DATA_STORAGE_KINDS)
        return _KNOWN_STORAGE_KINDS


def known_cell_states() -> frozenset[str]:
    """Every cell state rebrew can write, lowercase.

    The vocabulary is rebrew's, not this package's (AGENTS.md: "the cell-state
    vocabulary is owned by rebrew"), so it is READ rather than restated: a
    hard-coded copy here is a second answer that drifts the moment rebrew adds
    a state, which is exactly what the tests using this are for.  Rebrew
    publishes it as ``rebrew.coverage.db.KNOWN_CELL_STATES``; a rename fails
    this import instead of skipping the gate.

    Memoized: the import and the ``frozenset`` copy are per-process constants,
    so re-reading them per call bought every caller the same lookup plus a
    fresh 22-entry set.  The import stays inside so a module load that never
    asks for the vocabulary never pays for rebrew.
    """
    global _KNOWN_CELL_STATES
    with _CACHE_LOCK:
        if _KNOWN_CELL_STATES is None:
            from rebrew.coverage.db import KNOWN_CELL_STATES

            _KNOWN_CELL_STATES = frozenset(KNOWN_CELL_STATES)
        return _KNOWN_CELL_STATES


def render_coverage(
    target: str,
    sections: dict[str, dict[str, Any]],
    *,
    functions: Sequence[dict[str, Any]] = (),
    globals_: Sequence[dict[str, Any]] = (),
    verify_results: Sequence[dict[str, Any]] = (),
    history: Sequence[dict[str, Any]] = (),
    paths: dict[str, Any] | None = None,
    version: int = TOML_VERSION,
) -> str:
    """Render one ``coverage-<target>.toml`` document as text.

    *sections* maps a section name to its scalars (``va``, ``size``,
    ``fileOffset``, ``unitBytes``, ``columns``) and a ``cells`` list.  The
    arrays come before the first table header on purpose: a bare key written
    after a ``[table]`` header belongs to that table, so the document would
    parse into the wrong shape.
    """
    lines = [
        f"# Synthetic coverage document for {target}.",
        f"version = {version}",
        f"target = {_toml_value(target)}",
    ]
    if functions:
        lines.append(
            "functions = [\n  "
            + ",\n  ".join(_toml_value(_function_row(entry)) for entry in functions)
            + "\n]"
        )
    if globals_:
        lines.append(
            "globals = [\n  "
            + ",\n  ".join(_toml_value(_global_row(entry)) for entry in globals_)
            + "\n]"
        )
    if verify_results:
        lines.append(
            "verify_results = [\n  "
            + ",\n  ".join(_toml_value(dict(entry)) for entry in verify_results)
            + "\n]"
        )
    if history:
        lines.append(
            "history = [\n  " + ",\n  ".join(_toml_value(dict(e)) for e in history) + "\n]"
        )
    lines.append("")
    lines.append("[metadata]")
    lines.append(f"paths = {_toml_value(paths or {})}")
    for name, definition in sections.items():
        lines.append("")
        lines.append(f"[sections.{_toml_key(name)}]")
        lines.extend(
            f"{key} = {_toml_value(definition.get(key))}"
            for key in ("va", "size", "fileOffset", "unitBytes", "columns")
        )
        cell_rows = (_toml_value(_cell_row(entry)) for entry in definition.get("cells", []))
        lines.append("cells = [\n  " + ",\n  ".join(cell_rows) + "\n]")
    return "\n".join(lines) + "\n"


def coverage_bytes(text: str) -> bytes:
    """The bytes a synthetic coverage document is written as.

    The encoding *text* carries and nothing else: no newline translation, no
    encoding the host's locale names.  LF is the canonical spelling because
    rebrew writes these documents with ``rebrew.utils.atomic_write_text``,
    which encodes up front and performs none, so a real document is
    byte-identical on every machine that builds it — and because the fuzz
    campaigns in ``test_fuzz.py`` mutate these bytes, a fixture that wrote
    ``os.linesep`` would have the campaign mutating a corpus the document-gated
    tests never read (on Windows, LF seeds against CRLF files).
    """
    return text.encode("utf-8")


def write_coverage_bytes(path: Path, text: str) -> Path:
    """Write *text* to *path* as :func:`coverage_bytes` spells it; return the path.

    The one place a synthetic coverage document reaches the disk, so the bytes
    a round of the fuzz campaigns mutates and the bytes a document-gated test
    reads are the same on every host.  ``Path.write_text`` opens in text mode
    with ``newline=None``, which translates ``\\n`` to ``os.linesep`` on the way
    out; this writes the encoded bytes instead.

    The write is atomic within *path*'s directory: the bytes land in a unique
    sibling temp file and are renamed over *path*, so a concurrent reader
    (``documents.load_all`` on a request thread, a fuzz round rebuilding while
    a handler serves) sees the previous document whole or this one whole,
    never a truncated half — an in-place ``write_bytes`` truncates on open and
    a reader interleaved there reads an empty or mixed document.  The temp
    name carries the pid, the thread id and a monotonic counter so two
    writers to one path neither share a staging file nor leave ``.tmp``
    litter a glob can mistake for a document (it never matches
    ``coverage-*.toml``): pid+thread alone repeats per call from one thread
    and across a pid reuse after a crash left its staging file behind, and a
    shared staging file is two concurrent writes interleaved into one file
    that the first rename then publishes half-written — the exact outcome
    the rename exists to prevent.
    """
    counter = _STAGING_COUNTERS.counter
    # Per-thread itertools.count: no lock, no process-global mutable counter
    # contended by every writer thread, and each value is unique within the
    # (pid, thread) the rest of the suffix already names.
    if counter is None:
        counter = itertools.count()
        _STAGING_COUNTERS.counter = counter
    suffix = f".tmp-{os.getpid()}-{threading.get_ident()}-{next(counter)}"
    # A hostile target can already sit at the 255-byte name ceiling (the fuzz
    # corpus spells one 190 chars long), so the suffix rides the budget: trim
    # the stem, never the extension the reader globs on. The leading dot of
    # the hidden staging name spends a byte of the same 255, so it is charged
    # here too; uncharged, a stem that exactly fills the budget stages a
    # 256-byte name and every filesystem with a 255-byte ceiling refuses it.
    keep = 255 - 1 - len(path.suffix.encode("utf-8")) - len(suffix.encode("utf-8"))
    stem = path.stem.encode("utf-8")[: max(keep, 0)].decode("utf-8", "ignore")
    staging = path.with_name(f".{stem}{path.suffix}{suffix}")
    try:
        staging.write_bytes(coverage_bytes(text))
        staging.replace(path)
    except BaseException:
        with contextlib.suppress(OSError):
            staging.unlink(missing_ok=True)
        raise
    return path


def write_coverage(
    directory: Path,
    target: str,
    sections: dict[str, dict[str, Any]],
    **kwargs: Any,
) -> Path:
    """Write ``<directory>/coverage-<target>.toml`` and return its path."""
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"coverage-{target}.toml"
    write_coverage_bytes(path, render_coverage(target, sections, **kwargs))
    return path


# ── The shared synthetic document set ───────────────────────────────────────────────────
# Kept here rather than in ``conftest`` so a tool that needs the same documents
# (``tools/_serve_harness.build_sample_db``, behind smoke and the HTML lint)
# imports a module with no pytest wiring and no import-time side effect.

TARGET = "FAKEDLL"

SECTIONS: dict[str, dict[str, Any]] = {
    ".text": {
        "va": 0x10001000,
        "size": 0x1000,
        "fileOffset": 0x200,
        "unitBytes": 16,
        "columns": 8,
        "cells": [
            cell(0, 16, "exact", functions=("_func_a",)),
            cell(16, 32, "reloc", functions=("_func_b",)),
            cell(32, 48, "stub", functions=("_func_c",)),
            cell(48, 64, "padding"),
            cell(64, 80, "data", label="jt_10001060"),
            cell(80, 96, "thunk", parent_function="_func_a"),
            cell(96, 112, "none"),
            cell(112, 128, "exact"),
        ],
    },
    ".data": {
        "va": 0x10002000,
        "size": 0x400,
        "fileOffset": 0x1200,
        "unitBytes": 16,
        "columns": 8,
        "cells": [cell(0, 16, "data", functions=("g_counter",), label="g_counter")],
    },
}

#: The three functions and one global every fixture-driven assertion is written
#: against.  Kept as module data so a test that needs a different shape can
#: write its own document rather than editing the shared one.
FUNCTIONS: list[dict[str, Any]] = [
    {
        "va": 0x10001000,
        "name": "_func_a",
        "vaStart": "0x10001000",
        "size": 48,
        "fileOffset": 0x200,
        "status": "EXACT",
        "module": "T",
        "cflags": "/O2",
        "symbol": "_func_a",
    },
    {
        "va": 0x10001010,
        "name": "_func_b",
        "vaStart": "0x10001010",
        "size": 16,
        "fileOffset": 0x210,
        "status": "RELOC",
        "module": "T",
        "cflags": "/O2",
        "symbol": "_func_b",
    },
    {
        "va": 0x10001030,
        "name": "_func_c",
        "vaStart": "0x10001030",
        "size": 32,
        "fileOffset": 0x230,
        "status": "STUB",
        "module": "T",
        "cflags": "",
        "symbol": "_func_c",
    },
]

GLOBALS: list[dict[str, Any]] = [
    {
        "va": 0x10002000,
        "name": "g_counter",
        "decl": "int g_counter",
        "module": "T",
        "size": 4,
    },
]

VERIFY_RESULTS: list[dict[str, Any]] = [
    {
        "va": 0x10001000,
        "verified_at": "2026-01-01T00:00:00+00:00",
        "byte_delta": 0,
        "diff_lines": 0,
        # 0.873, the unit-interval fraction rebrew's verify import stores
        # (its schema CHECKs 0..1); 87.3 would be 8730%.
        "similarity": 0.873,
    }
]


def build_synthetic_coverage(directory: Path) -> Path:
    """Write the shared synthetic documents into *directory*.

    Rebuilds unconditionally: the one document is atomically replaced (see
    :func:`write_coverage_bytes`), so a second run over the same directory
    produces the same document as the first.  *directory* is a parameter
    rather than a fixed ``<cwd>/db`` so a caller that imports this module once
    can still build coverage somewhere else.

    No stale document is unlinked first: deleting ``coverage-*.toml`` and
    then writing the one shared document opened a window in which the
    directory held no document at all, so a concurrent reader (a request
    thread serving the shared set, a second builder racing this one) saw an
    empty coverage set where the previous build stood whole.  The atomic
    replace already converges a rerun over a populated directory — the
    document's bytes are a pure function of the constants above, so
    overwriting the path is the rebuild — and a document under another
    target's name is not this builder's to remove: ``conftest`` builds this
    set at import into a directory a test may have populated for its own
    target, and ``tests/test_backup.py``'s rerun-over-existing cases assert
    the rebuild, not a wipe.
    """
    directory.mkdir(parents=True, exist_ok=True)
    return write_coverage(
        directory,
        TARGET,
        SECTIONS,
        functions=FUNCTIONS,
        globals_=GLOBALS,
        verify_results=VERIFY_RESULTS,
    )


def coverage_dir(root: Path, *parts: str) -> Path:
    """The coverage directory a fixture's documents belong in, beneath *root*.

    Spelled ``db`` on purpose: ``RECOVERAGE_SNAPSHOTS`` names the directory itself,
    while rebrew's reader takes the project ROOT and resolves the configured
    ``db_dir`` (``<root>/db`` by default) beneath it, so the two only agree when
    the directory carries that name.  Extra *parts* give one test several
    independent roots, so a second fixture cannot be read through the first
    one's override.
    """
    return root.joinpath(*parts, "db")


#: The recorded ELF comparison fixture a real rebrew project is built from.
COMPARISON_FIXTURES = Path(__file__).parent / "fixtures" / "coverage"


def rebrew_export(root: Path, *, kind: str = "FUNCTION") -> Path:
    """A real ``rebrew coverage export`` of a one-target ELF project, returning its directory.

    The project is the recorded EXACT comparison (``comparison-reference.elf``,
    ``add`` at ``0x401120``) with its function row of *kind*; the export is what
    the pinned rebrew writes, ``metadata.paths`` included.
    """
    import shutil
    import subprocess
    import sys

    # Re-runnable over one *root*: a second call rewrites the same project
    # files in place (``mkdirs`` with ``exist_ok``, ``copyfile`` and the
    # ``write_text`` calls below all overwrite), so a rerun converges on the
    # one-run state instead of failing on the directory the first call made.
    # The export re-run below gets the same overwrite from rebrew itself.
    project = root / "project"
    (project / "original").mkdir(parents=True, exist_ok=True)
    (project / "src").mkdir(parents=True, exist_ok=True)
    shutil.copyfile(COMPARISON_FIXTURES / "comparison-reference.elf", project / "original/sample")
    recorded = json.loads((COMPARISON_FIXTURES / "worker-comparisons.json").read_text())
    exact = next(v for v in recorded["outcomes"] if v["result"]["status"] == "EXACT")
    (project / "src/add.c").write_text(exact["candidate"], encoding="utf-8")
    (project / "rebrew-project.toml").write_text(
        '[project]\nname = "candidate"\ndefault_target = "sample"\nshared_dir = ""\n'
        '[targets.sample]\nbinary = "original/sample"\nformat = "elf"\narch = "x86_64"\n'
        'reversed_dir = "src"\nmodule = "SAMPLE"\n'
        '[compiler]\nprofile = "gcc-14.2.0"\ncflags = "-O2"\nbase_cflags = "-c"\n',
        encoding="utf-8",
    )
    (project / "rebrew-functions.toml").write_text(
        'format = 3\n["SAMPLE.0x00401120"]\nsize = 4\nstatus = "STUB"\nfile = "src/add.c"\n'
        f'symbol = "add"\nkind = "{kind}"\nname = "add"\n',
        encoding="utf-8",
    )
    rebrew = shutil.which("rebrew", path=str(Path(sys.executable).parent))
    assert rebrew is not None, "the synced environment has no rebrew console script"
    exports = root / "exports"
    subprocess.run(
        [rebrew, "coverage", "export", "--output", str(exports)],
        cwd=project,
        check=True,
        capture_output=True,
        timeout=120,
    )
    return exports
