"""Coverage documents: per-file incremental reload and the parse persisted across restarts.

Driven through ``server.coverage_snapshots``, the read every route goes
through.  A restart is ``documents._STATE`` back at ``None``, which is the one
piece of state a new process does not have; the cache directory is the
per-test ``$XDG_CACHE_HOME`` the conftest installs.
"""

from __future__ import annotations

import contextlib
import gc
import json
import logging
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import tomllib
import unicodedata
from pathlib import Path
from typing import Any

import pytest
from conftest import _GATE_ENV, skip_or_fail_without_bun
from coverage_fixture import cell, coverage_dir, write_coverage
from rebrew.coverage.toml import CoverageTomlError, load_all_coverage_from, load_coverage_from

from recoverage import clock, documents, metrics, server

# Captured at import, before conftest's autouse fixture drops every
# RECOVERAGE_* variable: reading it in the test body always saw None, so
# the fail arm below never fired and the case-spelling proofs skipped
# green on the very host they exist for. Same capture shape as
# `conftest._REQUIRE_BUN` and `test_clispec._REQUIRE_CASE_SENSITIVE_FS`.
_REQUIRE_CASE_SENSITIVE_FS = os.environ.get("RECOVERAGE_REQUIRE_CASE_SENSITIVE_FS") == "1"


def _gate_demands_case_sensitive_fs(require_case: bool, require_bun: bool) -> bool:
    """Whether a gate-demanding run must refuse the case-insensitive skip.

    Mirrors ``test_clispec._gate_demands_case_sensitive_fs``: the gate
    runs set ``RECOVERAGE_REQUIRE_CASE_SENSITIVE_FS=1`` directly
    (`make test`/`test-one` and the CI test job, pinned at
    tests/test_supply_chain.py) and arm the other ``RECOVERAGE_REQUIRE_*``
    knobs besides, so keying this module on the dedicated flag alone
    would still work there -- but a gate leg armed only by another knob
    (a bare ``RECOVERAGE_REQUIRE_BUN=1`` probe) skipped these proofs
    green. Any gate-demanding run demands them too; a bare probe sets
    neither and still skips.
    """
    return require_case or require_bun


_GATE_DEMANDS_CASE_SENSITIVE_FS = _gate_demands_case_sensitive_fs(
    _REQUIRE_CASE_SENSITIVE_FS,
    _GATE_ENV,
)


def _sections(size: int) -> dict[str, dict[str, Any]]:
    return {
        ".text": {
            "va": 0x1000,
            "size": size,
            "fileOffset": 0x200,
            "unitBytes": 16,
            "columns": 8,
            "cells": [cell(0, 16, "exact"), cell(16, size, "none")],
        }
    }


@pytest.fixture
def db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    directory = coverage_dir(tmp_path)
    monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(directory))
    monkeypatch.setattr(documents, "_STATE", None)
    metrics.CACHES.reset()
    write_coverage(directory, "GAME", _sections(64))
    write_coverage(directory, "TOOL", _sections(32))
    return directory


def _document_cache() -> dict[str, int]:
    return metrics.CACHES.snapshot().get(metrics.DOCUMENT_CACHE, {"hits": 0, "misses": 0})


def _restart(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(documents, "_STATE", None)
    metrics.CACHES.reset()


def _forbid_parse(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(_text: str) -> dict[str, Any]:
        raise AssertionError("tomllib.loads ran on a cached document")

    monkeypatch.setattr(tomllib, "loads", refuse)


def test_snapshots_equal_rebrews_own_reader(db: Path) -> None:
    snaps = server.coverage_snapshots()
    for target in ("GAME", "TOOL"):
        assert snaps[target] == load_coverage_from(db, target)


def test_a_decomposed_filename_keeps_the_documents_canonical_target(
    db: Path,
) -> None:
    target = "café"
    decomposed = unicodedata.normalize("NFD", target)
    path = write_coverage(db, target, _sections(64))
    path.rename(db / f"coverage-{decomposed}.toml")
    snapshots = documents.load_all(db)
    assert snapshots[target] == load_all_coverage_from(db)[target]
    assert documents.unreadable(db) == ()
    assert server.coverage_for(decomposed) is snapshots[target]


def test_an_exact_failed_target_does_not_serve_a_healthy_case_sibling(db: Path) -> None:
    good = write_coverage(db, "Broken", _sections(64))
    bad = db / "coverage-broken.toml"
    if bad.exists():
        if _GATE_DEMANDS_CASE_SENSITIVE_FS:
            pytest.fail(
                "filesystem does not distinguish target case; run on a case-sensitive "
                "filesystem or unset "
                "RECOVERAGE_REQUIRE_CASE_SENSITIVE_FS"
            )
        pytest.skip("filesystem does not distinguish target case")
    bad.write_text("broken = [", encoding="utf-8")
    with pytest.raises(CoverageTomlError):
        server.coverage_for("broken")
    assert server.coverage_for("Broken").target == "Broken"
    assert good.exists()


def test_a_decomposed_request_prefers_the_exact_target_case(db: Path) -> None:
    write_coverage(db, "CAFÉ", _sections(64))
    lower = db / "coverage-café.toml"
    if lower.exists():
        if _GATE_DEMANDS_CASE_SENSITIVE_FS:
            pytest.fail(
                "filesystem does not distinguish target case; run on a case-sensitive "
                "filesystem or unset "
                "RECOVERAGE_REQUIRE_CASE_SENSITIVE_FS"
            )
        pytest.skip("filesystem does not distinguish target case")
    write_coverage(db, "café", _sections(128))
    target = unicodedata.normalize("NFD", "café")
    assert server.coverage_for(target).target == "café"
    assert server.coverage_for(target).sections[".text"].size == 128


def test_two_spellings_of_one_target_are_both_unreadable(db: Path) -> None:
    """NFC and NFD names compose to one target, so neither may win by glob order."""
    target = "café"
    nfc = unicodedata.normalize("NFC", target)
    nfd = unicodedata.normalize("NFD", target)
    first = write_coverage(db, target, _sections(64))
    first.rename(db / f"coverage-{nfd}.toml")
    second = write_coverage(db, target, _sections(128))
    assert second.name == f"coverage-{nfc}.toml"
    if not {f"coverage-{nfd}.toml", f"coverage-{nfc}.toml"} <= {p.name for p in db.iterdir()}:
        if sys.platform == "darwin":
            # APFS and HFS+ fold Unicode normalization even on a
            # case-sensitive volume, so the two names are one file there.
            pytest.skip("macOS filesystems fold NFC and NFD names into one file")
        if _GATE_DEMANDS_CASE_SENSITIVE_FS:
            pytest.fail(
                "filesystem does not hold both spellings; run on a case-sensitive "
                "filesystem or unset "
                "RECOVERAGE_REQUIRE_CASE_SENSITIVE_FS"
            )
        pytest.skip("filesystem does not hold both spellings")
    documents._STATE = None
    snapshots = documents.load_all(db)
    assert target not in snapshots
    assert {row[0] for row in documents.unreadable(db)} == {
        f"coverage-{nfc}.toml",
        f"coverage-{nfd}.toml",
    }
    with pytest.raises(CoverageTomlError, match="names each target once"):
        server.coverage_for(target)


def test_gate_demanding_env_arms_the_documents_case_fail_arm() -> None:
    """A gate run must demand the case proofs, not skip them green.

    The gate runs set the dedicated ``RECOVERAGE_REQUIRE_CASE_SENSITIVE_FS``
    flag directly; `make test`/`test-one` and the CI test job also arm
    ``RECOVERAGE_REQUIRE_BUN=1`` (pinned at tests/test_supply_chain.py).
    Keying the skip arms below on the
    dedicated flag alone -- the earlier shape -- left a
    case-insensitive gate leg passing with these proofs skipped, while
    ``test_clispec`` already widened to any gate-demanding env. A bare
    probe sets neither flag and still skips. Drives the helper and, via
    a subprocess, the import-time capture a gate run performs: the
    planted fault is the widened arm, so a helper that dropped the
    gate-demanding disjunct fails here.
    """
    assert _gate_demands_case_sensitive_fs(False, False) is False
    assert _gate_demands_case_sensitive_fs(False, True) is True
    assert _gate_demands_case_sensitive_fs(True, False) is True
    assert _gate_demands_case_sensitive_fs(True, True) is True
    probe = (
        "import os, sys; sys.path.insert(0, 'tests'); "
        "import test_documents as m; "
        "print(m._GATE_DEMANDS_CASE_SENSITIVE_FS)"
    )
    clean = {k: v for k, v in os.environ.items() if not k.startswith("RECOVERAGE_")}
    bare = subprocess.run(
        [sys.executable, "-c", probe], capture_output=True, text=True, env=clean, check=True
    )
    assert bare.stdout.strip() == "False"
    gated = subprocess.run(
        [sys.executable, "-c", probe],
        capture_output=True,
        text=True,
        env={**clean, "RECOVERAGE_REQUIRE_BUN": "1"},
        check=True,
    )
    assert gated.stdout.strip() == "True"


def test_a_restart_reads_the_persisted_parse(db: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    first = server.coverage_snapshots()
    assert _document_cache() == {"hits": 0, "misses": 2}

    _restart(monkeypatch)
    _forbid_parse(monkeypatch)
    second = server.coverage_snapshots()

    assert _document_cache() == {"hits": 2, "misses": 0}
    assert second == first


def test_a_rebuild_reparses_only_the_document_it_rewrote(db: Path) -> None:
    before = server.coverage_snapshots()
    write_coverage(db, "GAME", _sections(128))
    after = server.coverage_snapshots()

    assert after is not before
    assert after["TOOL"] is before["TOOL"]
    assert after["GAME"].sections[".text"].size == 128
    assert _document_cache() == {"hits": 0, "misses": 3}


def test_an_unchanged_directory_returns_the_same_mapping(db: Path) -> None:
    assert server.coverage_snapshots() is server.coverage_snapshots()


def test_a_touch_over_the_same_bytes_keeps_the_snapshot(db: Path) -> None:
    before = server.coverage_snapshots()["GAME"]
    path = db / "coverage-GAME.toml"
    st = path.stat()
    os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000_000))

    assert server.coverage_snapshots()["GAME"] is before
    assert _document_cache() == {"hits": 0, "misses": 2}


def test_a_rewritten_document_misses_its_stale_cache_entry(
    db: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    server.coverage_snapshots()
    write_coverage(db, "GAME", _sections(256))

    _restart(monkeypatch)
    snaps = server.coverage_snapshots()

    assert snaps["GAME"].sections[".text"].size == 256
    assert _document_cache() == {"hits": 1, "misses": 1}


def test_a_corrupt_cache_file_falls_back_to_the_parse(
    db: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    first = server.coverage_snapshots()
    root = documents.cache_dir()
    assert root is not None
    slots = sorted(root.glob("*.json"))
    assert len(slots) == 2
    for slot in slots:
        slot.write_bytes(b'{"format": 1, "sha256": ')

    _restart(monkeypatch)
    assert server.coverage_snapshots() == first
    assert _document_cache() == {"hits": 0, "misses": 2}


def test_an_oversized_cache_slot_is_a_miss_not_a_whole_file_read(
    db: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A slot read is bounded at the ceiling, like the backup reader: past
    ``_MAX_CACHE_SLOT_BYTES`` the slot is a miss and the document is parsed
    (rewriting the slot), never read whole into memory first."""
    first = server.coverage_snapshots()
    root = documents.cache_dir()
    assert root is not None
    real_ceiling = documents._MAX_CACHE_SLOT_BYTES
    monkeypatch.setattr(documents, "_MAX_CACHE_SLOT_BYTES", 64)
    slots = sorted(root.glob("*.json"))
    assert slots, "no cache slot written; the oversize loop below checks nothing"
    for slot in slots:
        assert len(slot.read_bytes()) > 64

    _restart(monkeypatch)
    assert server.coverage_snapshots() == first
    assert _document_cache() == {"hits": 0, "misses": 2}

    # The fallback parse rewrote the slots; restoring the ceiling hits again.
    monkeypatch.setattr(documents, "_MAX_CACHE_SLOT_BYTES", real_ceiling)
    _restart(monkeypatch)
    _forbid_parse(monkeypatch)
    assert server.coverage_snapshots() == first
    assert _document_cache() == {"hits": 2, "misses": 0}


def test_a_cache_entry_rebrew_refuses_falls_back_to_the_document(
    db: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """A cache file stands in for the TOML and gets no more trust than it: one
    whose hash matches but whose content fails the schema is discarded, and the
    good document behind it is served rather than reported unreadable."""
    first = server.coverage_snapshots()
    root = documents.cache_dir()
    assert root is not None
    slots = sorted(root.glob("*.json"))
    assert slots, "no cache slot written; corrupting none silently passes"
    for slot in slots:
        text = slot.read_text(encoding="utf-8")
        assert '"version":1' in text, slot
        slot.write_text(text.replace('"version":1', '"version":99'), encoding="utf-8")

    _restart(monkeypatch)
    with caplog.at_level(logging.WARNING, logger="recoverage"):
        assert server.coverage_snapshots() == first
    assert caplog.text.count("discarding the cached parse") == 2
    assert _document_cache() == {"hits": 0, "misses": 2}

    # The fallback parse rewrote the slots, so the next start hits again.
    _restart(monkeypatch)
    _forbid_parse(monkeypatch)
    assert server.coverage_snapshots() == first
    assert _document_cache() == {"hits": 2, "misses": 0}


def test_an_unwritable_cache_still_serves_and_warns_once(
    db: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    blocker = tmp_path / "not-a-dir"
    blocker.write_text("", encoding="utf-8")
    monkeypatch.setenv("XDG_CACHE_HOME", str(blocker))
    monkeypatch.setattr(documents, "_WRITE_WARNED", False)

    with caplog.at_level(logging.WARNING, logger="recoverage"):
        snaps = server.coverage_snapshots()

    assert sorted(snaps) == ["GAME", "TOOL"]
    assert caplog.text.count("coverage cache: cannot write") == 1


def test_a_failed_cache_fsync_warns_once(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A cache slot rename the directory fsync cannot reach still warns.

    The slot write reported success before; an fsync that failed left the
    persisted parse one crash from vanishing with no line saying why.
    """
    if os.name == "nt":
        pytest.skip("no directory fsync on Windows")
    monkeypatch.setattr(documents, "_FSYNC_WARNED", {})

    def _boom(fd: int) -> None:
        raise OSError(5, "Input/output error")

    monkeypatch.setattr(documents.os, "fsync", _boom)
    with caplog.at_level(logging.WARNING, logger="recoverage"):
        documents._fsync_dir(tmp_path)
        documents._fsync_dir(tmp_path)
    assert caplog.text.count("cannot fsync directory") == 1
    assert any(
        getattr(rec, metrics.LOG_FIELDS_ATTR, {}).get("event") == "document_cache_fsync_failed"
        for rec in caplog.records
    )


def test_cache_unlink_failure_escapes_a_hostile_path(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A cache path carrying a line break cannot forge a second log line.

    The slot path is built from the coverage directory's name, and a
    directory name is filesystem input: ``"bad\\nforged"`` is a legal name
    an archive or a checkout can carry.  The unlink-failure debug line
    renders the path as a ``%r`` argument, and ``repr`` of a str with a
    real newline spells ``\\n`` — but the escape is the argument's own
    doing only when applied to the raw value; sanitising first keeps the
    one-line guarantee ``metrics.log_safe`` exists for, at every call
    site that takes a path.
    """
    hostile = tmp_path / "bad\nforged-line"

    def _boom(self: Path, *, missing_ok: bool = False) -> None:
        raise OSError(13, "Permission denied")

    monkeypatch.setattr(Path, "unlink", _boom)
    with caplog.at_level(logging.DEBUG, logger="recoverage"):
        documents._unlink_quiet(hostile, "slot")
    messages = [rec.getMessage() for rec in caplog.records if "cannot remove" in rec.getMessage()]
    assert messages, caplog.text
    assert all("\n" not in message for message in messages), messages
    assert "forged-line" in messages[0]


def test_a_relative_xdg_cache_home_is_ignored(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("XDG_CACHE_HOME", "relative/cache")
    monkeypatch.delenv("LOCALAPPDATA", raising=False)
    monkeypatch.setattr(documents.os, "name", "posix" if os.name != "nt" else "nt")
    expected = (
        Path(os.environ["LOCALAPPDATA"])
        if os.name == "nt" and os.environ.get("LOCALAPPDATA")
        else Path.home() / ".cache"
    )
    assert documents.cache_dir() == expected / "recoverage" / "documents"


@pytest.mark.skipif(os.name == "nt", reason="POSIX Path reads a drive value as relative")
def test_a_windows_shaped_absolute_xdg_cache_home_is_ignored_on_posix(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("XDG_CACHE_HOME", r"C:\Users\test\AppData\Local")
    monkeypatch.delenv("LOCALAPPDATA", raising=False)
    assert documents.cache_dir() == Path.home() / ".cache" / "recoverage" / "documents"


@pytest.mark.skipif(os.name != "nt", reason="the LOCALAPPDATA arm runs only on Windows")
def test_a_relative_localappdata_is_ignored_on_windows(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The Windows arm takes only an absolute LOCALAPPDATA.

    The XDG arm has ignored a relative value since the cache landed (the XDG
    spec says so); the LOCALAPPDATA arm took whatever was there, so a relative
    spelling put the parse cache under whatever cwd the process started in,
    one cache per directory and none of them where an operator looks. It falls
    back to ~/.cache exactly as an unset value does.
    """
    monkeypatch.delenv("XDG_CACHE_HOME", raising=False)
    monkeypatch.setenv("LOCALAPPDATA", "relative/Local")
    assert documents.cache_dir() == Path.home() / ".cache" / "recoverage" / "documents"


def test_a_corrupt_cache_slot_is_logged_and_treated_as_a_miss(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """A slot that is not JSON is a miss, but not a silent one.

    A corrupt write, a permissions change or a planted file made every
    start re-parse with no line saying the cache was the reason, so the
    slow start read as a document problem.  The cold miss (no slot at
    all) stays quiet: that is the first start, not a failure.
    """
    doc = tmp_path / "coverage-GAME.toml"
    doc.write_text("[coverage]\n", encoding="utf-8")
    root = documents.cache_dir()
    assert root is not None
    slot = documents._slot(root, doc)
    slot.parent.mkdir(parents=True, exist_ok=True)
    slot.write_bytes(b'{"format": 1, "sha256": ')
    with caplog.at_level(logging.WARNING, logger="recoverage"):
        assert documents._read_cached(doc, "0" * 64) is None
    assert "discarding unreadable slot" in caplog.text
    assert any(
        getattr(r, "log_fields", {}).get("event") == "document_cache_unreadable"
        for r in caplog.records
    )
    assert doc.name in caplog.text


def test_an_oversized_cache_slot_is_logged_and_treated_as_a_miss(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """One byte past the ceiling refuses the slot at the ceiling, with a line."""
    monkeypatch.setattr(documents, "_MAX_CACHE_SLOT_BYTES", 4)
    doc = tmp_path / "coverage-GAME.toml"
    root = documents.cache_dir()
    assert root is not None
    slot = documents._slot(root, doc)
    slot.parent.mkdir(parents=True, exist_ok=True)
    slot.write_bytes(b"12345")
    with caplog.at_level(logging.WARNING, logger="recoverage"):
        assert documents._read_cached(doc, "0" * 64) is None
    assert "discarding oversized slot" in caplog.text
    assert any(
        getattr(r, "log_fields", {}).get("event") == "document_cache_oversized"
        for r in caplog.records
    )


def test_a_missing_cache_slot_is_a_quiet_miss(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """No slot written yet is the first start, not a failure to report."""
    doc = tmp_path / "coverage-GAME.toml"
    doc.write_text("[coverage]\n", encoding="utf-8")
    with caplog.at_level(logging.WARNING, logger="recoverage"):
        assert documents._read_cached(doc, "0" * 64) is None
    assert "coverage cache" not in caplog.text


def test_a_cache_read_touches_the_slot_on_the_clock_seam(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The recency touch stamps ``clock.wall_time()``, not the real clock.

    ``_prune`` judges recency against the seam, so an unstamped
    ``os.utime(slot)`` wrote a real-clock instant the sweep's patched
    reading could not predict: two replays of one seed left different
    mtimes and evicted different slots.  Pinning the seam an hour ahead
    (the shape the prune test below uses) makes the touch observable:
    the slot's mtime lands on the pinned reading exactly.
    """
    doc = tmp_path / "coverage-GAME.toml"
    doc.write_text("[coverage]\n", encoding="utf-8")
    root = documents.cache_dir()
    assert root is not None
    slot = documents._slot(root, doc)
    slot.parent.mkdir(parents=True, exist_ok=True)
    slot.write_text(
        json.dumps({"format": documents._CACHE_FORMAT, "sha256": "0" * 64, "doc": {"a": 1}}),
        encoding="utf-8",
    )
    pinned = clock.wall_time() + 3600
    monkeypatch.setattr(documents.clock, "wall_time", lambda: pinned)
    assert documents._read_cached(doc, "0" * 64) == {"a": 1}
    stamped = documents._wall_ns(pinned)
    if os.name == "nt":
        stamped -= stamped % 100  # NTFS keeps mtimes in 100 ns ticks
    assert slot.stat().st_mtime_ns == stamped


def test_a_cache_write_temp_name_is_the_slot_stem_and_skips_a_leftover(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The cache temp names its slot, never an OS-entropy stem.

    ``NamedTemporaryFile`` drew a random stem per write, so a killed
    cache write stranded a differently named temp on every replay of
    one seed while ``_prune`` reaped by suffix alone -- the footprint
    of a crash differed from the run it replayed, with no fault to
    diff.  The temp is now ``<slot stem>.tmp``, exclusive-created (the
    sole caller holds ``_LOAD_LOCK``; a second process on one cache
    root races only past the ``O_EXCL``): a leftover at that name is
    neither truncated nor adopted, this write takes the next attempt
    name, and the slot still publishes.
    """
    monkeypatch.setattr(documents, "_STATE", None)
    root = documents.cache_dir()
    assert root is not None
    root.mkdir(parents=True, exist_ok=True)
    doc = tmp_path / "coverage-GAME.toml"
    slot = documents._slot(root, doc)
    documents._write_cached(doc, "ab" * 32, {"a": 1})
    assert slot.exists()
    assert json.loads(slot.read_text(encoding="utf-8"))["doc"] == {"a": 1}
    leftover = root / f"{slot.name[: -len(documents._SLOT_SUFFIX)]}{documents._TMP_SUFFIX}"
    leftover.write_bytes(b"killed write")
    documents._write_cached(doc, "cd" * 32, {"a": 2})
    assert json.loads(slot.read_text(encoding="utf-8"))["doc"] == {"a": 2}
    assert leftover.read_bytes() == b"killed write"


def test_a_failed_fdopen_closes_the_raw_descriptor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A cache write whose ``os.fdopen`` fails must not strand the descriptor.

    ``os.open`` succeeds and ``os.fdopen`` raises: the raw fd would stay
    open for the life of the server, one per failed write on the
    long-lived snapshot path, while the temp name is unlinked by the
    ``finally`` arm as if the write had merely failed.  Both the
    ``OSError`` arm (swallowed by the outer warn-once) and a non-``OSError``
    arm (escaping, as any ``BaseException`` from ``fdopen`` would) close
    it — the same guard ``backup._atomic_write`` holds beside its own
    ``fdopen``.  Descriptor survival is read off ``/proc/self/fd`` where
    the platform offers it; elsewhere the close is observed through a
    spy on ``os.close``.
    """
    monkeypatch.setattr(documents, "_STATE", None)
    root = documents.cache_dir()
    assert root is not None
    root.mkdir(parents=True, exist_ok=True)
    doc = tmp_path / "coverage-GAME.toml"
    real_open = os.open
    real_fdopen = os.fdopen
    real_close = os.close
    opened: list[int] = []
    closed: list[int] = []

    def recording_open(path: Any, flags: int, mode: int = 0o777, **kwargs: Any) -> int:
        fd = real_open(path, flags, mode, **kwargs)
        opened.append(fd)
        return fd

    def recording_close(fd: int) -> None:
        closed.append(fd)
        real_close(fd)

    def failing_fdopen(fd: int, mode: str = "rb", *args: Any, **kwargs: Any) -> Any:
        raise OSError("injected fdopen failure")

    def failing_fdopen_value(fd: int, mode: str = "rb", *args: Any, **kwargs: Any) -> Any:
        raise ValueError("injected fdopen failure")

    def fd_count() -> int | None:
        try:
            return len(list(Path("/proc/self/fd").iterdir()))
        except FileNotFoundError, NotADirectoryError, PermissionError:
            return None

    monkeypatch.setattr(documents.os, "open", recording_open)
    monkeypatch.setattr(documents.os, "close", recording_close)
    before = fd_count()
    for failing in (failing_fdopen, failing_fdopen_value):
        monkeypatch.setattr(documents.os, "fdopen", failing)
        with contextlib.suppress(ValueError):
            # The non-OSError arm escapes; the descriptor must still close.
            documents._write_cached(doc, "ab" * 32, {"a": 1})
    monkeypatch.setattr(documents.os, "fdopen", real_fdopen)
    monkeypatch.setattr(documents.os, "open", real_open)
    monkeypatch.setattr(documents.os, "close", real_close)
    assert opened, "the cache write never opened its temp file"
    assert all(fd in closed for fd in opened), (
        f"fds {opened} opened but only {closed} closed: a failed fdopen strands one "
        "descriptor per failed cache write for the life of the process"
    )
    if before is not None:
        assert fd_count() == before
    assert list(root.glob("*.tmp")) == [], "the failed writes left their temp files behind"


def test_the_cache_keeps_the_most_recently_used_slots(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """One slot per document path, so served directories cannot grow it forever,
    and a temp file a killed write left behind is swept with them."""
    monkeypatch.setattr(documents, "_CACHE_MAX_SLOTS", 2)
    monkeypatch.setattr(documents, "_STATE", None)
    metrics.CACHES.reset()
    root = documents.cache_dir()
    assert root is not None
    root.mkdir(parents=True)
    leftover = root / "killed-write.tmp"
    leftover.write_bytes(b"{")
    # Pin the sweep's clock to one fixed instant and date both temp files
    # from it: the verdict then turns on the ages written here, not on
    # whatever the machine's wall clock did between this `utime` and the
    # prune — a backward step of more than the 60 s margin left the
    # "stale" file unswept and a forward one swept the fresh file, each
    # failing this test on an unchanged build. `documents` reads
    # `clock.wall_time()`, the same seam it is patched through here.
    # Pin the sweep clock an hour AHEAD of the real clock, not at it: the
    # slots the loop below writes carry real-clock mtimes, and `_prune`
    # keys a stamp past its reading at the epoch (a future stamp is
    # untrusted, never the newest evidence), so pinning at `now` ranked
    # every freshly written slot oldest, broke the recency tie by slot
    # NAME -- so which slot the cap evicted turned on the hash of the tmp
    # path, and this test failed or passed by checkout directory -- and
    # evicted the newest directory's slot instead of the aged oldest.
    # An hour ahead keeps the stale/fresh verdicts below (both are dated
    # from the same pin, so the temp ages stay on the pinned reading)
    # while every real slot stamp sorts by its actual mtime.
    now = clock.wall_time() + 3600
    monkeypatch.setattr(documents.clock, "wall_time", lambda: now)
    old = now - documents._STALE_TMP_SECONDS - 60
    os.utime(leftover, (old, old))
    fresh = root / "in-progress.tmp"
    fresh.write_bytes(b"{")
    os.utime(fresh, (now, now))

    directories = [coverage_dir(tmp_path, name) for name in ("a", "b", "c")]
    for directory in directories:
        write_coverage(directory, "GAME", _sections(64))
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(directory))
        server.coverage_snapshots()
        # Age every slot already written, so recency is ordered even on a
        # filesystem whose mtime is coarser than this loop.
        for slot in root.glob("*.json"):
            st = slot.stat()
            os.utime(slot, ns=(st.st_atime_ns, st.st_mtime_ns - 10**9))

    assert len(list(root.glob("*.json"))) == 2
    assert not leftover.exists()
    assert fresh.exists()

    # The oldest directory's slot is the one that went: its next start parses.
    _restart(monkeypatch)
    monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(directories[0]))
    server.coverage_snapshots()
    assert _document_cache() == {"hits": 0, "misses": 1}


def test_a_cold_herd_parses_each_document_once(db: Path) -> None:
    """The post-rebuild refetch herd must not parse one document per thread.

    Every worker must also land on the SAME snapshot objects the
    one-thread load built: the cache counters alone pass when eight
    threads each parse into a private state and publish an equal-but-
    distinct snapshot, and a herd that fell back to one thread at a
    time would pass the counters while proving nothing about the
    barrier-released fan-out. So the herd is compared object-for-object
    against a fresh one-thread load of the same directory, and the
    barrier timeout makes a serialised herd fail rather than pass
    slowly.
    """
    threads = 8
    barrier = threading.Barrier(threads)
    results: list[dict[str, Any]] = []
    failures: list[BaseException] = []

    def read() -> None:
        try:
            barrier.wait(timeout=10)
            results.append(dict(server.coverage_snapshots()))
        except BaseException as exc:  # pragma: no cover - reported below
            failures.append(exc)

    workers = [threading.Thread(target=read) for _ in range(threads)]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join(timeout=30)
        assert not worker.is_alive()

    assert failures == []
    assert len(results) == threads
    assert _document_cache() == {"hits": 0, "misses": 2}
    # One thread, same directory: every target must be the very object
    # the herd was handed, not an equal re-parse.
    expected = server.coverage_snapshots()
    assert set(expected) == {"GAME", "TOOL"}
    for result in results:
        assert set(result) == set(expected)
        for target in expected:
            assert result[target] is expected[target], (
                f"herd worker got a distinct snapshot object for {target}"
            )


def test_cell_index_for_va_matches_the_linear_reference_on_every_lane() -> None:
    """Run the shipped `cellIndexForVa` against its linear reference, lane by lane.

    The binary-search fast path in `web/app/hooks/useSelection.ts` is a second
    implementation of the linear `findIndex` scan (`relative >= start &&
    relative < end`). The server accepts unsorted and zero-width cells
    (`documents._check_cells` judges overlap on sorted intervals and says order
    is not a correctness condition), so the search premise -- non-decreasing
    starts and no cell starting before its predecessor's end -- is verified on
    the array at hand, and any other array takes the scan. A source-text grep
    (tests/test_server.py) holds the exclusive-end spelling but cannot fail
    when the search premise check is dropped, the candidate is off by one, or
    a zero-width cell sharing a start steals the answer. This driver executes
    the shipped function over sorted, unsorted, overlapping, zero-width,
    negative-start, gap, empty and null-base spellings, plus a seeded random
    sweep, and requires bit-exact agreement with the linear reference on every
    case (the served index is exact output: an off-by-one opens the previous
    block). A planted fault -- dropping the `curr.start >= prev.end` premise or
    returning `candidate + 1` -- fails here while the grep still passes.
    """
    bun = shutil.which("bun")
    if bun is None:
        skip_or_fail_without_bun()

    web_app = Path(__file__).resolve().parent.parent / "web" / "app"
    driver = (
        "const { cellIndexForVa } = await import("
        + json.dumps((web_app / "hooks" / "useSelection.ts").resolve().as_uri())
        + ");\n"
        "function ref(section, va) {\n"
        "  const cells = section?.cells; const base = section?.va;\n"
        "  if (cells === undefined || base === null || base === undefined) return -1;\n"
        "  if (Number.isNaN(base)) return -1;\n"
        "  const rel = va - base;\n"
        "  return cells.findIndex((c) => rel >= c.start && rel < c.end);\n"
        "}\n"
        "const BASE = 0x1000;\n"
        "const cases = [\n"
        "  [{ va: BASE, cells: [{start:0,end:16},{start:16,end:32}] }, BASE + 0],\n"
        "  [{ va: BASE, cells: [{start:0,end:16},{start:16,end:32}] }, BASE + 16],\n"
        "  [{ va: BASE, cells: [{start:0,end:16},{start:16,end:32}] }, BASE + 31],\n"
        "  [{ va: BASE, cells: [{start:0,end:16},{start:16,end:32}] }, BASE + 32],\n"
        "  [{ va: BASE, cells: [{start:100,end:116},{start:0,end:16}] }, BASE + 8],\n"
        "  [{ va: BASE, cells: [{start:16,end:24},{start:0,end:16}] }, BASE + 8],\n"
        "  [{ va: BASE, cells: [{start:16,end:24},{start:0,end:16}] }, BASE + 20],\n"
        "  [{ va: BASE, cells: [{start:0,end:0},{start:0,end:2}] }, BASE],\n"
        "  [{ va: BASE, cells: [{start:0,end:2},{start:0,end:0}] }, BASE],\n"
        "  [{ va: BASE, cells: [{start:0,end:2},{start:2,end:2},{start:2,end:4}] }, BASE + 3],\n"
        "  [{ va: BASE, cells: [{start:0,end:2},{start:2,end:4},{start:2,end:2}] }, BASE + 3],\n"
        "  [{ va: BASE, cells: [{start:0,end:16},{start:32,end:48}] }, BASE + 24],\n"
        "  [{ va: BASE, cells: [{start:-16,end:0},{start:0,end:16}] }, BASE - 8],\n"
        "  [{ va: BASE, cells: [{start:0,end:32},{start:0,end:16}] }, BASE + 8],\n"
        "  [{ va: BASE, cells: [{start:0,end:16},{start:0,end:32}] }, BASE + 8],\n"
        "  [{ va: BASE, cells: [] }, BASE],\n"
        "  [{ va: BASE, cells: [{start:0,end:0}] }, BASE],\n"
        "  [{ va: null, cells: [{start:0,end:16}] }, BASE],\n"
        "  [{ va: BASE, cells: [{start:0,end:16},{start:NaN,end:32},"
        " {start:32,end:48}] }, BASE + 40],\n"
        "  [{ va: BASE, cells: [{start:0,end:16},{start:16,end:NaN},"
        " {start:16,end:32}] }, BASE + 20],\n"
        "  [{ va: BASE, cells: [{start:8,end:16}] }, BASE + 4],\n"
        "  [undefined, BASE],\n"
        "  [{ va: BASE, cells: [{start:-Infinity,end:0},{start:0,end:Infinity}] }, BASE],\n"
        "  [{ va: BASE, cells: [{start:-Infinity,end:0},{start:0,end:Infinity}] }, Infinity],\n"
        "  [{ va: BASE, cells: [{start:0,end:16}] }, NaN],\n"
        "  [{ va: BASE, cells: [{start:0,end:16}] }, BASE + 2**53],\n"
        "  [{ va: BASE, cells: [{start:0,end:2**53},{start:2**53,end:2**53+16}] }, BASE + 2**53],\n"
        "  [{ va: BASE, cells: [{start:0,end:16},{start:Infinity,end:Infinity}] }, BASE + 8],\n"
        "  [{ va: Infinity, cells: [{start:0,end:16}] }, BASE],\n"
        "  [{ va: BASE, cells: [{start:0,end:16}] }, -Infinity],\n"
        "  [{ va: BASE, cells: [{start:-0,end:16}] }, BASE],\n"
        "  [{ va: BASE, cells: [{start:0,end:16},{start:16,end:32}] }, BASE + 2**32],\n"
        "];\n"
        "let seed = 987654321;\n"
        "const rnd = () => {\n"
        "  seed = (Math.imul(seed, 1103515245) + 12345) & 0x7fffffff;\n"
        "  return seed / 0x7fffffff;\n"
        "};\n"
        "for (let trial = 0; trial < 500; trial++) {\n"
        "  const n = Math.floor(rnd() * 9);\n"
        "  const cells = [];\n"
        "  for (let i = 0; i < n; i++) {\n"
        "    const s = Math.floor(rnd() * 24) - 4;\n"
        "    cells.push({ start: s, end: s + Math.floor(rnd() * 7) });\n"
        "  }\n"
        "  if (rnd() < 0.5) cells.sort((a, b) => a.start - b.start);\n"
        "  cases.push([{ va: BASE, cells }, BASE + Math.floor(rnd() * 28) - 4]);\n"
        "}\n"
        "let failures = 0;\n"
        "for (const [section, va] of cases) {\n"
        "  const got = cellIndexForVa(section, va);\n"
        "  const want = ref(section, va);\n"
        "  if (got !== want) {\n"
        "    console.error('FAIL', JSON.stringify(section), va, got, want);\n"
        "    failures += 1;\n"
        "  }\n"
        "  // Second call on the same array: the first call may have filed it\n"
        "  // in the sortedCells memo (sorted) or left it unfiled (unsorted),\n"
        "  // so the repeat must agree with the reference on both arms -- a\n"
        "  // memo that filed an unsorted array, or a search that read the\n"
        "  // memoised premise instead of the array, passes call one and\n"
        "  // fails here.\n"
        "  const again = cellIndexForVa(section, va);\n"
        "  if (again !== want) {\n"
        "    console.error('FAIL-REPEAT', JSON.stringify(section), va, again, want);\n"
        "    failures += 1;\n"
        "  }\n"
        "}\n"
        "if (failures > 0) process.exit(1);\n"
        "console.log('cases=' + cases.length);\n"
    )
    with tempfile.TemporaryDirectory() as tmp:
        script = Path(tmp) / "cell_index_driver.mts"
        script.write_text(driver, encoding="utf-8")
        proc = subprocess.run(
            [bun, "run", str(script)],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
    assert proc.returncode == 0, f"cellIndexForVa driver failed: {proc.stdout} {proc.stderr}"
    # The sweep ran the seeded cases as well as the named ones; a driver that
    # silently compared nothing would pass on exit code alone. The count is
    # checked exactly, not for non-emptiness: `cases=0` (or any shortened
    # sweep) is a non-empty line and would have passed, letting the binary
    # search keep its speed claim with no equivalence proof behind it. The
    # named cases above are 22 and the seeded sweep pushes 500 more, so a
    # driver that compared fewer -- a dropped loop, a truncated list --
    # fails here rather than passing as a run that did no work. The named
    # cases are now 32 (the 22 above plus ten extreme-magnitude lanes:
    # +-Infinity ends, a NaN query, 2**53 and 2**32 offsets -- the document
    # columns are plain ints with no ceiling, and `(lo + hi) / 2` in the
    # search is where a widened midpoint would differ from the scan).
    assert proc.stdout.strip() == "cases=532", (
        f"cellIndexForVa driver compared the wrong number of cases: {proc.stdout.strip()!r}"
    )


def test_cn_fast_path_matches_its_slow_path_on_every_lane() -> None:
    """Run the shipped `cn` fast path against its own slow path, lane by lane.

    The single-token fast path in `web/app/lib/cn.ts` skips `clsx` and
    `twMerge` for a lone non-empty string with no whitespace. It claims to
    return exactly what the slow path returns on that shape, and the claim
    is load-bearing: a token carrying `\\r`, `\\f`, `\\v`, U+00A0 or any
    other whitespace spelling must take the slow path, because `twMerge`
    splits and merges there (`"p-3 p-4"` reads `"p-4"`, `"\\r"` reads
    `""`). Nothing executed the fast path before this driver: the server
    test holds the extended scale NAMES, and the source comments argue the
    equivalence. A fast path whose whitespace gate drifted (space/tab/LF
    only) would return `"p-3\\rp-4"` verbatim while every comment still
    read as if it could not. This driver forces the slow path by appending
    an empty trailing input (`cn(...case, "")` has two inputs, so the
    `inputs.length === 1` gate cannot fire, and `clsx`/`twMerge` ignore
    the empty string), and requires the shipped `cn` to agree with it on
    single tokens, multi-token strings, objects, arrays and null spellings
    -- the equivalence proof the speed-up owes, rerun by the suite rather
    than made once by hand.
    """
    bun = shutil.which("bun")
    if bun is None:
        skip_or_fail_without_bun()

    web_app = Path(__file__).resolve().parent.parent / "web" / "app"
    driver = (
        "const { cn } = await import("
        + json.dumps((web_app / "lib" / "cn.ts").resolve().as_uri())
        + ");\n"
        "const cases = [\n"
        '  ["p-3"], ["p-3 p-4"], [""], ["\\r"], ["a\\rb"], ["a b"], ["  a  "],\n'
        '  [{ "a": true, "b": false }], [["x", ["y"]]], [null], [undefined], [0], [false],\n'
        '  ["p-3", "p-4"], ["text-chip", "text-red-500"], ["swatch"],\n'
        '  ["a\\u00a0b"], ["a\\u2028b"],\n'
        '  ["a\\fb"], ["a\\vb"], ["a\\tb"], ["a\\nb"], [["p-3 p-4"]],\n'
        '  ["rounded-control", "rounded-chip"], ["leading-body", "leading-snug"],\n'
        '  ["p-3 "], ["a/b"],\n'
        '  ["\\u1680"], ["a\\u1680b"], ["\\u2000"], ["a\\u2007b"], ["\\u2029"],\n'
        '  ["a\\u202fb"], ["\\u3000"], ["a\\ufeffb"], ["\\ufeff"], ["a\\u205fb"],\n'
        "];\n"
        "let failures = 0;\n"
        "for (const c of cases) {\n"
        "  const fast = cn(...c);\n"
        '  const slow = cn(...c, "");\n'
        "  if (fast !== slow) {\n"
        "    console.error('FAIL', JSON.stringify(c),\n"
        "      JSON.stringify(fast), JSON.stringify(slow));\n"
        "    failures += 1;\n"
        "  }\n"
        "}\n"
        "if (failures > 0) process.exit(1);\n"
        "console.log('cases=' + cases.length);\n"
    )
    with tempfile.TemporaryDirectory() as tmp:
        script = Path(tmp) / "cn_lane_driver.mts"
        script.write_text(driver, encoding="utf-8")
        proc = subprocess.run(
            [bun, "run", str(script)],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
    assert proc.returncode == 0, f"cn driver failed: {proc.stdout} {proc.stderr}"
    # Exact count, for the same reason as the cellIndex driver above: a
    # non-empty `cases=0` line would pass a check that only asks the driver
    # to have printed something, letting the fast path keep its speed claim
    # with no comparison behind it. The list above holds 37 cases.
    assert proc.stdout.strip() == "cases=37", (
        f"cn driver compared the wrong number of cases: {proc.stdout.strip()!r}"
    )


def test_slice_at_clips_overshoot_and_refuses_every_unbacked_lane() -> None:
    """Run the shipped `sliceAt` in `web/app/hooks/useSelection.ts` lane by lane.

    `sliceAt` is the fast, pure form behind both bytes effects: it clips a
    size overshooting the file tail (the documented `.data` last-cell read
    and the server-side `/bytes` clipping it mirrors) and refuses every
    unbacked lane -- null buffer/start/size, a non-integer or non-positive
    size, a negative or out-of-file start -- rather than slicing from byte
    0. The module comments argue each lane, but nothing executed this
    function before this driver: `bytesPane` and the bytes effect reach it
    only through a live download and a selection. A drift in any guard
    (dropping the `start >= byteLength` refusal, refusing instead of
    clipping the tail, or admitting a fractional start) would paint the
    wrong binary's bytes under a block's address while every comment still
    read as if it could not. This driver extracts the shipped function
    text and requires it to agree with an independent scalar reference on
    every lane, byte for byte: a clipped slice carries exactly the tail
    bytes, never a zero-padded or wrapped-to-the-front spare lane. The
    comment above `sliceAt` is part of the extraction anchor: a rename or
    a moved helper fails here rather than passing on an empty driver.
    """
    bun = shutil.which("bun")
    if bun is None:
        skip_or_fail_without_bun()

    source = (
        Path(__file__).resolve().parent.parent / "web" / "app" / "hooks" / "useSelection.ts"
    ).read_text(encoding="utf-8")
    anchor = source.index("backed or starts outside it")
    fn_start = source.index("function sliceAt(", anchor)
    fn_end = source.index("\n}\n", fn_start) + len("\n}\n")
    shipped = source[fn_start:fn_end]
    assert "buffer.slice(start" in shipped

    driver = (
        shipped
        + "\n"
        + "function ref(buffer, start, size) {\n"
        + "  if (buffer === null || start === null || start === undefined\n"
        + "      || size === null || size === undefined) return null;\n"
        + "  if (!Number.isInteger(start) || !Number.isInteger(size) || size <= 0) return null;\n"
        + "  if (start < 0 || start >= buffer.byteLength) return null;\n"
        + "  return buffer.slice(start, start + Math.min(size, buffer.byteLength - start));\n"
        + "}\n"
        + "const buf = new Uint8Array([10, 20, 30, 40, 50, 60, 70, 80]).buffer;\n"
        + "const cases = [\n"
        + "  [buf, 0, 3], [buf, 7, 1], [buf, 6, 16], [buf, 0, 8], [buf, 0, 100],\n"
        + "  [buf, 8, 1], [buf, 9, 1], [buf, -1, 1], [null, 0, 1],\n"
        + "  [buf, null, 1], [buf, undefined, 1], [buf, 0, null], [buf, 0, undefined],\n"
        + "  [buf, 1.5, 1], [buf, 0, 1.5], [buf, 0, 0], [buf, 0, -2],\n"
        + "  [buf, NaN, 1], [buf, 0, NaN], [buf, Infinity, 1], [buf, 0, Infinity],\n"
        + "  [buf, -0, 2], [new ArrayBuffer(0), 0, 1], [buf, 2**53, 1],\n"
        + "];\n"
        + "let seed = 20261211;\n"
        + "const rnd = () => {\n"
        + "  seed = (Math.imul(seed, 1103515245) + 12345) & 0x7fffffff;\n"
        + "  return seed / 0x7fffffff;\n"
        + "};\n"
        + "for (let trial = 0; trial < 200; trial++) {\n"
        + "  const len = Math.floor(rnd() * 17);\n"
        + "  const b = new Uint8Array(len).buffer;\n"
        + "  const start = Math.floor(rnd() * 20) - 2;\n"
        + "  const size = Math.floor(rnd() * 20) - 2;\n"
        + "  cases.push([b, start, size]);\n"
        + "}\n"
        + "const bytesOf = (ab) => ab === null ? null : [...new Uint8Array(ab)];\n"
        + "let failures = 0;\n"
        + "for (const [buffer, start, size] of cases) {\n"
        + "  const got = bytesOf(sliceAt(buffer, start, size));\n"
        + "  const want = bytesOf(ref(buffer, start, size));\n"
        + "  if (JSON.stringify(got) !== JSON.stringify(want)) {\n"
        + "    console.error('FAIL', buffer?.byteLength, start, size,\n"
        + "      JSON.stringify(got), JSON.stringify(want));\n"
        + "    failures += 1;\n"
        + "  }\n"
        + "}\n"
        + "if (failures > 0) process.exit(1);\n"
        + "console.log('cases=' + cases.length);\n"
    )
    with tempfile.TemporaryDirectory() as tmp:
        script = Path(tmp) / "slice_at_driver.mts"
        script.write_text(driver, encoding="utf-8")
        proc = subprocess.run(
            [bun, "run", str(script)],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
    assert proc.returncode == 0, f"sliceAt driver failed: {proc.stdout} {proc.stderr}"
    # Exact count, for the same reason as the cellIndex driver above: a
    # shortened sweep would pass on exit code alone. The named lanes are
    # 24 and the seeded sweep pushes 200 more.
    assert proc.stdout.strip() == "cases=224", (
        f"sliceAt driver compared the wrong number of cases: {proc.stdout.strip()!r}"
    )


def test_toml_value_renders_every_lane_the_fixture_dispatch_accepts() -> None:
    """`_toml_value`'s exact-type fast path and its `isinstance` fallback are
    two implementations of one rendering, and the fallback's contract is the
    docstring's: a subclass keeps the inherited spelling. Every lane it
    accepts must render TOML the reader parses back to the same value --
    a subclass whose `repr` is not its inherited spelling (an `IntEnum`
    size renders `<Color.RED: 1>` under `repr`) must not reach the document
    in that spelling, or the fixture writes a document no reader accepts
    while every comment still claims the fallback renders exactly as the
    ladder did. Exact output here: the rendered text parses back lane by
    lane, including the bool-before-int arm and the `None` spelling."""
    import enum

    from coverage_fixture import _toml_value

    class _IntSize(enum.IntEnum):
        SMALL = 4

    class _Flags(enum.IntFlag):
        ON = 1

    class _Int(int):
        pass

    class _Float(float):
        pass

    class _Str(str):
        __slots__ = ()

    lanes: list[tuple[Any, str]] = [
        ("exact", '"exact"'),
        (_Str("sub"), '"sub"'),
        (16, "16"),
        (_Int(16), "16"),
        (_IntSize.SMALL, "4"),
        (_Flags.ON, "1"),
        (1.5, "1.5"),
        (_Float(1.5), "1.5"),
        (True, "true"),
        (False, "false"),
        (None, '""'),
        ([_Int(1), True], "[1, true]"),
        ({"k": _IntSize.SMALL}, "{k = 4}"),
    ]
    for value, expected in lanes:
        rendered = _toml_value(value)
        assert rendered == expected, f"{value!r}: {rendered!r} != {expected!r}"
        parsed = tomllib.loads(f"x = {rendered}")["x"]
        assert parsed == ("" if value is None else value), f"{value!r} round-tripped to {parsed!r}"


@pytest.mark.parametrize("enabled", [True, False])
def test_a_load_leaves_the_collector_as_it_found_it(db: Path, enabled: bool) -> None:
    was = gc.isenabled()
    try:
        if not enabled:
            gc.disable()
        server.coverage_snapshots()
        assert gc.isenabled() is enabled
    finally:
        if was:
            gc.enable()


def test_an_unreadable_document_is_logged_on_one_line(
    db: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """The filename and the parse error are document input: a line break in
    either must not split the warning into a forged second record."""
    try:
        broken = db / "coverage-a\nb\u2028c.toml"
        broken.write_text("version = [\n", encoding="utf-8")
    except OSError, ValueError:
        pytest.skip("the filesystem cannot name a file with a line break")

    with caplog.at_level(logging.WARNING, logger="recoverage"):
        snaps = server.coverage_snapshots()

    assert sorted(snaps) == ["GAME", "TOOL"]
    [record] = [r for r in caplog.records if "skipping" in r.getMessage()]
    message = record.getMessage()
    assert "\n" not in message
    assert "\u2028" not in message


def test_an_unreadable_document_is_reported_by_name_and_reason(db: Path) -> None:
    """The skipped document is named with its error, in the same state the
    readable ones come from, and the reason drops the absolute path."""
    (db / "coverage-BROKEN.toml").write_text("version = [\n", encoding="utf-8")

    assert sorted(documents.load_all(db)) == ["GAME", "TOOL"]
    [(name, target, reason)] = documents.unreadable(db)
    assert (name, target) == ("coverage-BROKEN.toml", "BROKEN")
    assert reason.startswith("malformed TOML (")
    assert str(db) not in reason

    (db / "coverage-BROKEN.toml").unlink()
    assert documents.unreadable(db) == ()


@pytest.mark.parametrize(
    ("cells", "reason"),
    [
        # Written as an address (va 0x1000 plus offset 0), the cell starts past the section.
        ([cell(0x1000, 0x1010, "exact")], "runs past the end of section '.text' (16 bytes)"),
        ([cell(8, 17, "exact")], "runs past the end of section '.text' (16 bytes)"),
        ([cell(8, 4, "exact")], "end 4 precedes start 8"),
        # The writer normalizes span to >= 1; a raw 0/negative span is served
        # verbatim by _cell_json while Potato/SPA clamp it, so it is refused.
        ([cell(0, 16, "exact", span=0)], "has span 0 < 1"),
        ([cell(0, 16, "exact", span=-3)], "span is -3, expected non-negative"),
    ],
)
def test_a_cell_outside_its_section_makes_the_document_unreadable(
    db: Path, cells: list[dict[str, Any]], reason: str
) -> None:
    write_coverage(db, "BROKEN", {".text": {"va": 0x1000, "size": 16, "cells": cells}})

    assert sorted(documents.load_all(db)) == ["GAME", "TOOL"]
    [(name, target, why)] = documents.unreadable(db)
    assert (name, target) == ("coverage-BROKEN.toml", "BROKEN")
    assert reason in why


@pytest.mark.parametrize(
    "cells",
    [
        # Adjacent in stored order, overlapping by 8 bytes: the bucket fold
        # would count the shared bytes in both states (32 counted, 24 real).
        [cell(0, 16, "none"), cell(8, 24, "exact")],
        # Reversed stored order: overlap is judged on the intervals, not order.
        [cell(8, 24, "exact"), cell(0, 16, "none")],
        # A cell wholly inside another.
        [cell(0, 32, "none"), cell(8, 16, "exact")],
        # Same span twice with different states.
        [cell(0, 16, "none"), cell(0, 16, "exact")],
    ],
)
def test_overlapping_cells_make_the_document_unreadable(
    db: Path, cells: list[dict[str, Any]]
) -> None:
    write_coverage(db, "BROKEN", {".text": {"va": 0x1000, "size": 64, "cells": cells}})

    assert sorted(documents.load_all(db)) == ["GAME", "TOOL"]
    [(name, target, why)] = documents.unreadable(db)
    assert (name, target) == ("coverage-BROKEN.toml", "BROKEN")
    assert "overlaps a cell ending at" in why


@pytest.mark.parametrize(
    ("size", "cells"),
    [
        # A negative declared size: the portable reader takes the int verbatim
        # (`_int`), and the writer's `clamp_nonneg_int` never writes one, so
        # only a corrupt or hand-edited document carries it. Read as -16 it
        # fell through the `size > 0` bounds arm as "unrecorded" and every
        # cell passed unchecked -- 64 covered bytes over a -16 denominator.
        (-16, [cell(0, 16, "exact")]),
        # The cell-past-the-end case under the same size: the bounds arm must
        # not be the thing that refuses it, the size itself is the corruption.
        (-16, [cell(0, 64, "exact")]),
        (-1, []),
    ],
)
def test_a_negative_section_size_makes_the_document_unreadable(
    db: Path, size: int, cells: list[dict[str, Any]]
) -> None:
    write_coverage(
        db,
        "BROKEN",
        {".text": {"va": 0x1000, "size": size, "cells": cells}},
    )

    assert sorted(documents.load_all(db)) == ["GAME", "TOOL"]
    [(name, target, why)] = documents.unreadable(db)
    assert (name, target) == ("coverage-BROKEN.toml", "BROKEN")
    assert f"declares a negative size ({size} bytes)" in why


@pytest.mark.parametrize("field", ["unitBytes", "columns"])
def test_a_negative_section_geometry_makes_the_document_unreadable(db: Path, field: str) -> None:
    write_coverage(
        db,
        "BROKEN",
        {".text": {"va": 0x1000, "size": 16, field: -1, "cells": [cell(0, 16, "exact")]}},
    )

    assert sorted(documents.load_all(db)) == ["GAME", "TOOL"]
    [(name, target, why)] = documents.unreadable(db)
    assert (name, target) == ("coverage-BROKEN.toml", "BROKEN")
    assert f"declares a negative {field} (-1" in why


@pytest.mark.parametrize("kind", ["function", "global"])
def test_a_negative_row_size_makes_the_document_unreadable(db: Path, kind: str) -> None:
    if kind == "function":
        kwargs: dict[str, Any] = {"functions": [{"va": 0x1000, "name": "a", "size": -1}]}
    else:
        kwargs = {"globals_": [{"va": 0x2000, "name": "g", "size": -1}]}
    write_coverage(db, "BROKEN", _sections(16), **kwargs)

    assert sorted(documents.load_all(db)) == ["GAME", "TOOL"]
    [(name, target, why)] = documents.unreadable(db)
    assert (name, target) == ("coverage-BROKEN.toml", "BROKEN")
    assert "size is -1, expected non-negative" in why


@pytest.mark.parametrize(
    "state",
    [
        # Rebrew's writer coerces an unknown state to ``unknown`` and never
        # writes one outside KNOWN_CELL_STATES, so a raw bogus spelling is a
        # corrupt/hand-edited document.  Served, it counted as covered bytes
        # (total-minus-``none``) while no legend or bucket named it.
        "bogus_state",
        "",
    ],
)
def test_a_cell_with_an_unknown_state_makes_the_document_unreadable(db: Path, state: str) -> None:
    write_coverage(
        db,
        "BROKEN",
        {".text": {"va": 0x1000, "size": 16, "cells": [cell(0, 16, state)]}},
    )

    assert sorted(documents.load_all(db)) == ["GAME", "TOOL"]
    [(name, target, why)] = documents.unreadable(db)
    assert (name, target) == ("coverage-BROKEN.toml", "BROKEN")
    assert f"has unknown state {state!r}" in why


@pytest.mark.parametrize("state", ["Exact", " EXACT ", "exact\u00a0", "\u2003exact"])
def test_a_case_or_space_spelling_of_a_known_state_is_served_canonically(
    db: Path, state: str
) -> None:
    # The validator has always accepted a case/whitespace spelling of a
    # known state, but serving it as written split the surfaces: Potato
    # folds case (not whitespace) for colour, the SPA keys its palette on
    # the exact string, and the stats buckets rebrew derives at load key
    # on ``BUCKET_OF_STATE`` exactly -- so "Exact" painted exact in one
    # place, PROBLEM in another, and counted as ``other`` in a third.
    # The snapshot is canonicalised at ingestion instead, so every
    # surface reads the vocabulary spelling and the re-derived buckets
    # agree with the grid.
    write_coverage(
        db, "PADDED", {".text": {"va": 0x1000, "size": 16, "cells": [cell(0, 16, state)]}}
    )

    snapshot = documents.load_all(db)["PADDED"]
    section = snapshot.sections[".text"]
    assert [row.state for row in section.cells] == ["exact"]
    assert section.bucket_counts["exact"] == 1
    assert section.bucket_counts["other"] == 0
    assert documents.unreadable(db) == ()


def test_abutting_and_unsorted_cells_are_read(db: Path) -> None:
    write_coverage(
        db,
        "EDGE",
        {
            ".text": {
                "va": 0x1000,
                "size": 64,
                "cells": [cell(16, 24, "exact"), cell(0, 16, "none")],
            }
        },
    )

    assert sorted(documents.load_all(db)) == ["EDGE", "GAME", "TOOL"]
    assert documents.unreadable(db) == ()


@pytest.mark.parametrize(("kind", "kwarg"), [("function", "functions"), ("global", "globals_")])
def test_two_rows_sharing_a_va_make_the_document_unreadable(
    db: Path, kind: str, kwarg: str
) -> None:
    rows = [{"va": 0x1000, "name": "first"}, {"va": 0x1000, "name": "second"}]
    write_coverage(
        db,
        "BROKEN",
        {".text": {"va": 0x1000, "size": 16, "cells": [cell(0, 16, "none")]}},
        **{kwarg: rows},
    )

    assert sorted(documents.load_all(db)) == ["GAME", "TOOL"]
    [(name, target, why)] = documents.unreadable(db)
    assert (name, target) == ("coverage-BROKEN.toml", "BROKEN")
    assert "duplicate va 0x1000" in why


def test_two_zero_va_rows_make_the_document_unreadable(db: Path) -> None:
    """Rebrew's reader requires every row's VA, so a repeated VA 0 is a duplicate."""
    write_coverage(
        db,
        "BROKEN",
        {".text": {"va": 0x1000, "size": 16, "cells": [cell(0, 16, "none")]}},
        functions=[{"va": 0, "name": "a"}, {"va": 0, "name": "b"}],
    )

    assert sorted(documents.load_all(db)) == ["GAME", "TOOL"]
    [(name, target, why)] = documents.unreadable(db)
    assert (name, target) == ("coverage-BROKEN.toml", "BROKEN")
    assert "duplicate va 0x0" in why


def test_duplicate_verify_vas_make_the_document_unreadable(db: Path) -> None:
    # verify_by_va builds a dict keyed by VA (last row wins), so two verify
    # rows at one VA would silently serve the later verdict. Rebrew's reader
    # refuses a non-int VA before that check.
    write_coverage(
        db,
        "DUPEVERIFY",
        {".text": {"va": 0x1000, "size": 16, "cells": [cell(0, 16, "exact")]}},
        verify_results=[{"va": 0x1000, "byte_delta": 1}, {"va": 0x1000, "byte_delta": 2}],
    )
    write_coverage(
        db,
        "STRVERIFY",
        {".text": {"va": 0x1000, "size": 16, "cells": [cell(0, 16, "exact")]}},
        verify_results=[{"va": "0x1000", "byte_delta": 1}, {"va": "0x1000", "byte_delta": 2}],
    )
    assert sorted(documents.load_all(db)) == ["GAME", "TOOL"]
    reasons = {name: reason for name, _t, reason in documents.unreadable(db)}
    assert "shares VA 4096" in reasons["coverage-DUPEVERIFY.toml"]
    assert "va is '0x1000', expected an integer" in reasons["coverage-STRVERIFY.toml"]


def test_a_cell_ending_at_the_section_end_is_read(db: Path) -> None:
    write_coverage(
        db, "EDGE", {".text": {"va": 0x1000, "size": 16, "cells": [cell(0, 16, "exact")]}}
    )

    assert sorted(documents.load_all(db)) == ["EDGE", "GAME", "TOOL"]
    assert documents.unreadable(db) == ()


def test_a_deeply_nested_document_is_reported_unreadable_not_a_crash(db: Path) -> None:
    """Deeply-nested TOML is a malformed document, not a 500."""
    depth = 600
    (db / "coverage-BROKEN.toml").write_bytes(b"a = " + b"[" * depth + b"]" * depth + b"\n")

    assert sorted(documents.load_all(db)) == ["GAME", "TOOL"]
    [(name, target, reason)] = documents.unreadable(db)
    assert (name, target) == ("coverage-BROKEN.toml", "BROKEN")
    assert reason.startswith("malformed TOML (")
    assert str(db) not in reason


def test_a_document_that_cannot_be_stat_is_unreadable_never_absent(
    db: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A stat failure is the unreadable case, not an empty target.

    ``_stat_key`` used to drop a file whose stat raised, so the directory
    read as if that document were absent: no snapshot, no ``unreadable``
    row, and a gate over the missing target passed vacuously -- the same
    silent-empty verdict ``AGENTS.md`` forbids for an unparseable document.
    The sentinel keeps the file in the key (so recovering the stat moves
    it and rebuilds) while readable siblings keep serving.
    """
    real_stat = Path.stat

    def refuse(self: Path, *args: Any, **kwargs: Any) -> Any:
        if self.name == "coverage-GAME.toml":
            raise PermissionError(13, "Permission denied")
        return real_stat(self, *args, **kwargs)

    monkeypatch.setattr(Path, "stat", refuse)
    assert sorted(documents.load_all(db)) == ["TOOL"]
    assert documents.unreadable(db) == (
        ("coverage-GAME.toml", "GAME", "cannot stat (Permission denied)"),
    )
    assert any(
        name == "coverage-GAME.toml" and version == "stat:-1:-1:-1:-1"
        for name, version, _size in documents.versions(db)
    )
    # Recovering the stat moves the key and the document serves again.
    monkeypatch.undo()
    monkeypatch.setattr(documents, "_STATE", None)
    assert sorted(documents.load_all(db)) == ["GAME", "TOOL"]
    assert documents.unreadable(db) == ()


def test_an_unlistable_coverage_directory_is_logged_not_read_as_empty(
    db: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """A directory that exists but cannot be listed must not read as "no documents".

    ``_stat_key`` swallowed every ``OSError`` from ``scandir`` into ``()``:
    an absent directory and a permission-denied one answered the same, so
    every target vanished with no snapshot, no ``unreadable`` row and no
    log line naming why -- a vacuous gate passing over a directory nobody
    could read.  The absent case stays silent (it is ordinary startup);
    the unlistable case logs once, on the transition, because the key is
    read per request.
    """
    monkeypatch.setattr(documents, "_STAT_KEY_LIST_FAILURE", [None])
    real_scandir = os.scandir

    def refuse(path: Any) -> Any:
        if Path(path) == db:
            raise PermissionError(13, "Permission denied")
        return real_scandir(path)

    monkeypatch.setattr(os, "scandir", refuse)
    with caplog.at_level(logging.WARNING, logger="recoverage"):
        assert documents._stat_key(db) == ()
        assert documents._stat_key(db) == ()
    assert caplog.text.count("cannot list coverage directory") == 1
    assert repr(str(db)) in caplog.text
    # A missing directory is still the ordinary silent case.
    caplog.clear()
    assert documents._stat_key(db / "absent") == ()
    assert "cannot list coverage directory" not in caplog.text


def test_a_failed_directory_fsync_is_logged_not_called_durable(
    db: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """``_fsync_dir`` swallowed its own failure: the rename's durability silently not holding.

    The documents cache fsyncs the slot directory after publishing a
    write so the rename survives a power loss (backup.py's twin already
    logs this at WARNING).  Here both the open and the fsync failures
    returned/raised nothing, so a write the log called durable could be
    lost to a crash with no line saying the guarantee never held.
    """
    if os.name == "nt":
        pytest.skip("no directory fsync on Windows")

    def refuse_fsync(fd: int) -> None:
        raise OSError(5, "Input/output error")

    monkeypatch.setattr(os, "fsync", refuse_fsync)
    with caplog.at_level(logging.WARNING, logger="recoverage"):
        documents._fsync_dir(db)
    assert caplog.text.count("cannot fsync directory") == 1

    caplog.clear()
    real_open = os.open

    def refuse_open(path: Any, flags: int, *args: Any) -> int:
        if Path(path) == db:
            raise PermissionError(13, "Permission denied")
        return real_open(path, flags, *args)

    monkeypatch.setattr(os, "open", refuse_open)
    monkeypatch.undo()
    monkeypatch.setattr(os, "fsync", refuse_fsync)
    monkeypatch.setattr(os, "open", refuse_open)
    with caplog.at_level(logging.WARNING, logger="recoverage"):
        documents._fsync_dir(db)
    assert caplog.text.count("cannot open directory") == 1


# Rebrew warns about the binary this test removes on purpose; only that warning is expected.
@pytest.mark.filterwarnings("ignore:target binary not found:rebrew.config.ConfigWarning")
def test_a_live_target_that_fails_names_no_absolute_path(tmp_path: Path) -> None:
    """``/api/targets`` reports a failed live target by its project-relative paths."""
    import json

    from conftest import decode_body, wsgi_get
    from test_ops import _project

    from recoverage._paths import project_override

    root = _project(tmp_path / "project", document=False).resolve()
    (root / "FAKEDLL.dll").unlink()
    with project_override(root):
        status, headers, body = wsgi_get("/api/targets")
    assert status.startswith("200"), status
    [row] = json.loads(decode_body(body, headers))["unreadable"]
    assert row["target"] == "FAKEDLL"
    assert row["error"] == "FAKEDLL: target binary missing: FAKEDLL.dll"


def test_a_live_snapshot_failing_the_integrity_checks_is_unreadable(
    db: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Live mode holds its snapshots to the portable reader's rules.

    ``_load`` refuses overlapping cells before a snapshot is served, because
    the bucket fold would double-count the overlap, and the same rows must
    not serve live either. ``load_project_coverage`` derives the live
    snapshot itself, so this drives the check through a stubbed view
    carrying the corrupt rows a derivation bug would hand back: the corrupt
    target is filed unreadable (never served, never a 500), a clean sibling
    still serves, and the verdict is memoized per snapshot object -- a
    second read of the same view does not re-walk its cells.
    """
    from rebrew.coverage.project import ProjectCoverageView
    from rebrew.coverage.toml import load_coverage_from

    write_coverage(
        db,
        "BAD",
        {".text": {"va": 0x1000, "size": 64, "cells": [cell(0, 16, "none"), cell(8, 24, "exact")]}},
    )
    write_coverage(
        db,
        "GOOD",
        {".text": {"va": 0x1000, "size": 16, "cells": [cell(0, 16, "exact")]}},
    )
    view = ProjectCoverageView(
        snapshots={
            "BAD": load_coverage_from(db, "BAD"),
            "GOOD": load_coverage_from(db, "GOOD"),
        },
        failures={},
        refused={},
        versions=(),
    )
    root = db.parent
    (root / "rebrew-project.toml").write_text("[project]\nname = 'x'\n")
    monkeypatch.setattr(documents, "load_project_coverage", lambda _source: view)
    monkeypatch.setattr(documents, "_LIVE_CHECKED", {})

    snapshots, unreadable, _versions = documents.snapshot_set(root)
    assert sorted(snapshots) == ["GOOD"]
    [(name, target, why)] = unreadable
    assert (name, target, why) == (
        "rebrew-project.toml",
        "BAD",
        "cell 8..24 in section '.text' overlaps a cell ending at 16",
    )
    snapshots2, unreadable2, _versions2 = documents.snapshot_set(root)
    assert sorted(snapshots2) == ["GOOD"]
    assert unreadable2 == unreadable
    assert len(documents._LIVE_CHECKED) == 2


def test_replace_with_retry_retries_only_the_windows_refusal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """On ``nt`` a destination locked by another process refuses once and clears.

    ``MoveFileEx`` fails with a sharing violation while the slot is open
    elsewhere; POSIX renames over an open file, so the bare rename the
    cache write used succeeded on Linux and failed the whole write on
    Windows. The retry must clear a transient refusal, must not spin on
    a persistent one, and must not retry at all off ``nt`` (where a
    ``PermissionError`` is a real refusal, not a closing handle).
    """
    src = tmp_path / "tmp"
    dst = tmp_path / "slot"
    src.write_text("payload", encoding="utf-8")
    real_replace = Path.replace
    calls: list[int] = []

    def locked_twice(path: Path, target: Path) -> Path:
        calls.append(1)
        if len(calls) <= 2:
            raise PermissionError(13, "Permission denied")
        return real_replace(path, target)

    # Off nt: the refusal propagates on the first attempt.
    monkeypatch.setattr(Path, "replace", locked_twice)
    monkeypatch.setattr(documents.os, "name", "posix")
    monkeypatch.setattr(documents.clock, "sleep", lambda _seconds: None)
    with pytest.raises(PermissionError):
        documents._replace_with_retry(src, dst)
    assert len(calls) == 1
    # On nt: the same refusal is retried until the handle closes.
    monkeypatch.setattr(documents.os, "name", "nt")
    documents._replace_with_retry(src, dst)
    assert dst.read_text(encoding="utf-8") == "payload"
    assert len(calls) == 3  # 1 posix refusal + 1 nt refusal + 1 nt success


def test_a_bom_prefixed_document_parses_like_the_plain_one(tmp_path: Path) -> None:
    """A UTF-8 BOM is an encoding artefact, not malformed TOML.

    Read as strict UTF-8 the BOM survives as U+FEFF and tomllib refuses it
    at column 1, so every snapshot-keyed route answered 503 for a document
    that is valid TOML. utf-8-sig strips the BOM and is plain UTF-8 without
    one, so the BOM-prefixed and plain spellings parse to one dict.
    """
    path = tmp_path / "coverage-GAME.toml"
    plain = documents._parse_toml(path, b"version = 1\n", "a" * 64)
    bommed = documents._parse_toml(path, b"\xef\xbb\xbfversion = 1\n", "b" * 64)
    assert bommed == plain == {"version": 1}
