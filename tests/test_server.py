"""`recoverage.server`: the shared kernel below the route modules, and the SPA
contract it pins.

Everything here is one of four things, and the shape of a test says which:

- **A pure helper.** Folding (`fold_text`, `fold_match`), path guards
  (`is_plain_relative`, `match_filesystem_spelling`), the integer parses, the
  percentage and ETag builders, the access-key claim. Called directly with the
  input that breaks it, including the boundary: a non-ASCII digit, a value past
  a typed array's range, a filename carrying a byte outside UTF-8, a name whose
  zone cannot place the wall clock it names.
- **A WSGI request.** The compression/encoding/ETag groups drive the real app
  and read the response bytes, so a negotiation or a `Vary`/`ETag` bug fails
  rather than passes.
- **The shipped SPA.** The `TestSpa*` classes read `web/app` sources, the built
  `assets/app.js`/`style.css`, and where a claim is about behaviour rather than
  spelling they run the shipped TypeScript under bun/node — colour contrast,
  the fold table, numeric bounds, URL encoding, bidirectional layout, the
  topbar reflow. Reading a source is a pin on the rule, not on the rendered
  page, and each class says which of the two it is doing.
- **A restatement.** The reconciliation, vocabulary and agreement classes
  recompute the expected answer from the document (a per-cell walk, Python's
  own `casefold`, the container-header format) rather than reading the same
  helper the code reads, because comparing the two would be true by
  construction.

The whole file is the invariant that one response describes one snapshot: the
memo, ETag and cache-key groups drive a rebuild from inside a read and require
the answer to stay the first build's, and `TestConfigDerivedMemosFollowTheConfig
Stat` holds the `rebrew-project.toml`-derived memos to the one invalidation
signal they share.
"""

from __future__ import annotations

import gzip
import inspect
import itertools
import json
import logging
import math
import os
import queue
import re
import shutil
import subprocess
import tempfile
import threading
import time
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import IO, Any, ClassVar, cast
from urllib.parse import parse_qs, quote

import brotli
import pytest
import zstandard as zstd
from conftest import (
    HAS_DB,
    SYNTHETIC_DB_DIR,
    WSGI_PEER,
    path_the_filesystem_holds,
    pe_image,
    security_policy,
    skip_or_fail_without_bun,
    skip_or_fail_without_capstone,
    skip_or_fail_without_node,
)
from coverage_fixture import (
    TOML_VERSION,
    cell,
    coverage_dir,
    known_cell_states,
    known_storage_kinds,
    rebrew_export,
    write_coverage,
)
from rebrew.coverage.toml import CoverageSnapshot, CoverageTomlError, load_coverage_from

from recoverage import clock
from recoverage.server import (
    _BUCKET_FOLD,
    DLL_DATA,
    DLL_LOCK,
    HSTS_MAX_AGE_SECONDS,
    MIN_COMPRESS_BYTES,
    SUPPORTED_ENCODINGS,
    _best_encoding,
    _project_dir,
    clear_target_cache,
    compress_payload,
    compress_static_bodies,
    coverage_source,
    find_dll_path,
    fold_can_match_decimal,
    fold_can_match_hex,
    fold_match,
    fold_match_folded,
    fold_needle,
    fold_text,
    folded_columns_match,
    folded_row_columns,
    folded_va_columns,
    functions_by_name,
    globals_by_name,
    globals_by_va,
    hex_addr,
    load_dll,
    lookup_function,
    lookup_global,
    mtime_ns_to_utc,
    origin_is_this_dashboard,
    select_static_variant,
    static_variant_key,
    truncate_text,
    verify_by_va,
)
from recoverage.server import (
    strip_ascii_whitespace as srv_strip,
)


def _coverage_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Point the server at a test-local coverage directory and return it.

    Every test that serves its own documents goes through this, rather than
    setting the variable and hoping the two readers land in the same place.
    """
    directory = coverage_dir(tmp_path)
    monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(directory))
    return directory


def _snapshot_for(sections: dict[str, dict[str, Any]], **kwargs: Any) -> CoverageSnapshot:
    """One target's snapshot, built by the reader the server actually uses.

    Written to a throwaway directory rather than hand-constructed: ``buckets``,
    ``covered_bytes``, ``coverage_pct`` and ``function_stats`` are all derived,
    and a snapshot assembled in the test would be a second formula to keep in
    step with the reader's.
    """
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        write_coverage(root / "db", "T", sections, **kwargs)
        return load_coverage_from(root / "db", "T")


def _cell_section(
    states: Sequence[str], *, name: str = ".text", va: int = 0x1000
) -> dict[str, Any]:
    """A section table holding one one-byte cell per state, in order."""
    return {
        "va": va,
        "size": len(states),
        "fileOffset": 0,
        "unitBytes": 1,
        "columns": 1,
        "cells": [cell(i, i + 1, state) for i, state in enumerate(states)],
    }


# ── Advisory-lock probe ────────────────────────────────────────────


def _probe_free_lock(fh: IO[bytes]) -> None:
    """Raise BlockingIOError unless *fh*'s advisory lock is free.

    Mirrors the split the production lock makes (rebrew's
    ``file_handle_lock``: ``fcntl`` on POSIX, ``msvcrt`` elsewhere), so the
    caller probes the same mechanism the server takes on this platform —
    importing fcntl unconditionally would fail the run on the Windows
    CI runner.
    """
    try:
        import fcntl
    except ImportError:  # Windows
        import msvcrt

        fh.seek(0)
        try:
            msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError as exc:
            raise BlockingIOError(str(exc)) from exc
        fh.seek(0)
        msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
        return
    fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
    fcntl.flock(fh, fcntl.LOCK_UN)


# ── _best_encoding ─────────────────────────────────────────────────


class TestBestEncoding:
    def test_prefers_zstd(self) -> None:
        assert _best_encoding("gzip, br, zstd") == "zstd"

    def test_prefers_br_over_gzip(self) -> None:
        assert _best_encoding("gzip, br") == "br"

    def test_falls_back_to_gzip(self) -> None:
        assert _best_encoding("gzip") == "gzip"

    def test_empty_returns_empty(self) -> None:
        assert _best_encoding("") == ""

    def test_identity_returns_empty(self) -> None:
        assert _best_encoding("identity") == ""

    def test_strips_quality_values(self) -> None:
        assert _best_encoding("gzip;q=0.5, br;q=1.0") == "br"

    def test_case_insensitive(self) -> None:
        assert _best_encoding("GZIP, BR") == "br"

    def test_no_false_substring_match(self) -> None:
        """Encoding token 'not-zstd' should not match 'zstd'."""
        assert _best_encoding("not-zstd") == ""

    def test_whitespace_handling(self) -> None:
        assert _best_encoding("  gzip  ,  br  ") == "br"

    # ── Adversarial Accept-Encoding inputs ─────────────────────────

    def test_null_byte_in_encoding(self) -> None:
        """Null bytes in header must not crash or produce false match."""
        result = _best_encoding("gzip\x00, br")
        # "gzip\x00" is not "gzip" — null byte prevents match; "br" is clean
        assert result == "br"

    def test_very_long_header(self) -> None:
        """Header with many tokens should still work."""
        tokens = ", ".join(f"enc{i}" for i in range(1000)) + ", gzip"
        assert _best_encoding(tokens) == "gzip"

    def test_semicolons_only(self) -> None:
        assert _best_encoding(";;;") == ""

    def test_commas_only(self) -> None:
        assert _best_encoding(",,,") == ""

    def test_duplicate_encodings(self) -> None:
        assert _best_encoding("gzip, gzip, gzip") == "gzip"

    def test_non_finite_qvalue_is_not_acceptable(self) -> None:
        """A q-value that is not a finite number in 0..1 refuses the token.

        ``float("nan")`` parses, and ``min(1.0, nan)`` is 1.0, so a header
        spelling ``gzip;q=nan`` used to select gzip: the one parse that
        produces a value no comparison can order let the token through the
        ``> 0`` gate.  ``inf`` is the same class: ``q=inf`` is not a qvalue
        any client sends, and it outranks every real exclusion beside it.
        """
        assert _best_encoding("gzip;q=nan") == ""
        assert _best_encoding("gzip;q=inf") == ""
        assert _best_encoding("gzip;q=-inf") == ""
        assert _best_encoding("zstd;q=nan, gzip") == "gzip"
        assert _best_encoding("gzip;q=nan, br") == "br"

    @pytest.mark.parametrize(
        ("header", "expected"),
        [
            ("*", ""),
            ("zstd, br, gzip, deflate, sdch", "zstd"),
            ("br;q=1.0, gzip;q=0.5, zstd;q=0.9", "zstd"),
        ],
    )
    def test_various_real_world_headers(self, header: str, expected: str) -> None:
        assert _best_encoding(header) == expected

    def test_qvalue_is_ascii_digits_only(self) -> None:
        """A q-value in a non-ASCII digit spelling is not acceptable.

        ``float()`` accepts every code point ``str.isdigit()`` calls a
        digit (Arabic-Indic, fullwidth), so ``gzip;q=<Arabic-Indic 1>``
        selected gzip for a header that names no valid qvalue in any
        spelling RFC 9110 documents.  A byte count already holds the
        query string to ASCII digits
        (``test_byte_counts_reject_non_ascii_digits``); a q-value does
        the same, and a value that is not an ASCII 0..1 qvalue refuses
        the token the way ``q=nan`` does.
        """
        assert _best_encoding("gzip;q=\u0661") == ""
        assert _best_encoding("gzip;q=\uff10.5") == ""
        assert _best_encoding("gzip;q=\u0661, br") == "br"


# ── compress_payload ───────────────────────────────────────────────


class TestCompressPayload:
    def test_gzip_roundtrip(self) -> None:
        data = b"hello world" * 100
        compressed, encoding = compress_payload(data, "gzip")
        assert encoding == "gzip"
        assert gzip.decompress(compressed) == data

    def test_no_compression(self) -> None:
        data = b"hello"
        result, encoding = compress_payload(data, "identity")
        assert encoding == ""
        assert result == data

    def test_brotli_returns_br(self) -> None:
        data = b"x" * (MIN_COMPRESS_BYTES + 100)
        _, encoding = compress_payload(data, "br")
        assert encoding == "br"

    def test_zstd_returns_zstd(self) -> None:
        data = b"x" * (MIN_COMPRESS_BYTES + 100)
        _, encoding = compress_payload(data, "zstd")
        assert encoding == "zstd"

    # ── Compression roundtrip fuzz ────────────────────────────────

    def test_brotli_roundtrip(self) -> None:
        data = b"decompression test data " * 50
        compressed, encoding = compress_payload(data, "br")
        assert encoding == "br"
        assert brotli.decompress(compressed) == data

    def test_zstd_roundtrip(self) -> None:
        data = b"zstandard roundtrip " * 50
        compressed, encoding = compress_payload(data, "zstd")
        assert encoding == "zstd"
        dctx = zstd.ZstdDecompressor()
        assert dctx.decompress(compressed) == data

    def test_empty_payload(self) -> None:
        compressed, encoding = compress_payload(b"", "gzip")
        assert encoding == ""
        assert compressed == b""

    def test_a_body_under_the_floor_is_served_whole(self) -> None:
        """Below the floor the frame costs more than the squeeze saves."""
        data = b"hello world" * 4
        assert len(data) < MIN_COMPRESS_BYTES
        for accept in ("gzip", "br", "zstd"):
            result, encoding = compress_payload(data, accept)
            assert encoding == "", accept
            assert result == data, accept

    def test_single_byte_payload(self) -> None:
        data = b"\xff" * (MIN_COMPRESS_BYTES + 1)
        compressed, encoding = compress_payload(data, "br")
        assert encoding == "br"
        assert brotli.decompress(compressed) == data

    def test_binary_payload(self) -> None:
        """Full byte range should compress and decompress correctly."""
        data = bytes(range(256)) * 10
        compressed, _encoding = compress_payload(data, "gzip")
        assert gzip.decompress(compressed) == data

    def test_unknown_encoding_passes_through(self) -> None:
        data = b"passthrough"
        result, encoding = compress_payload(data, "deflate")
        assert encoding == ""
        assert result == data

    def test_concurrent_zstd_roundtrip(self) -> None:
        """compress_payload must be safe under concurrent request threads.

        A shared module-level ZstdCompressor is not supported by
        python-zstandard (the C extension releases the GIL during compress,
        so threads shared one ZSTD_CCtx and the process segfaulted).  Each
        thread compresses its own payload; every output must round-trip.
        """
        payloads = [bytes([i % 256]) * 4096 + b"payload-%d" % i for i in range(16)]
        results: list[tuple[bytes, str] | None] = [None] * len(payloads)
        errors: list[BaseException] = []

        def worker(idx: int) -> None:
            try:
                results[idx] = compress_payload(payloads[idx], "zstd")
            except BaseException as exc:
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(len(payloads))]
        for t in threads:
            t.start()
        # Bounded join, as in TestAuthThrottle: a wedged compressor thread
        # must fail this test, never hang the suite on an unbounded join().
        for t in threads:
            t.join(timeout=30)
        assert [t for t in threads if t.is_alive()] == [], "worker thread wedged"

        assert not errors
        dctx = zstd.ZstdDecompressor()
        for idx, (data, res) in enumerate(zip(payloads, results, strict=True)):
            assert res is not None
            compressed, encoding = res
            assert encoding == "zstd"
            assert dctx.decompress(compressed) == data, f"thread {idx} payload corrupted"


# ── Precompressed static variants ───────────────────────────────────


class TestStaticVariantSelection:
    """A precompressed body is chosen by SIZE among what the client accepts.

    Handing a client a body in an encoding it did not advertise is the failure
    this exists to prevent, and a fixed preference is what caused it: every
    zstd-capable browser was served 3 KB more than the shell needed.
    """

    #: Shorter wins; the lengths are arbitrary, only their order is the test.
    _CANDIDATES: ClassVar[dict[str, bytes]] = {
        "zstd": b"z" * 10,
        "br": b"b" * 20,
        "gzip": b"g" * 30,
    }

    def test_smallest_accepted_wins(self) -> None:
        body, encoding = select_static_variant(self._CANDIDATES, "gzip, br, zstd", b"identity")
        assert encoding == "zstd"
        assert body == self._CANDIDATES["zstd"]

    def test_a_smaller_body_the_client_did_not_accept_is_never_served(self) -> None:
        """zstd is the smallest candidate; a gzip-only client must not get it."""
        body, encoding = select_static_variant(self._CANDIDATES, "gzip", b"identity")
        assert encoding == "gzip"
        assert body == self._CANDIDATES["gzip"]

    def test_a_tie_goes_to_the_earlier_supported_encoding(self) -> None:
        """Equal lengths are served under one name, so the cache stays keyed."""
        tied = {"zstd": b"z" * 16, "br": b"b" * 16, "gzip": b"g" * 40}
        assert select_static_variant(tied, "br, zstd", b"identity") == (tied["zstd"], "zstd")
        assert select_static_variant(tied, "gzip, br", b"identity") == (tied["br"], "br")

    def test_nbsp_padded_encoding_token_selects_nothing(self) -> None:
        """``str.strip()`` removed U+00A0, so an NBSP-padded ``gzip`` used to
        select gzip. HTTP optional whitespace is SP/HTAB; an NBSP is part
        of the token, which then names no supported encoding."""
        from recoverage.server import accepted_encodings

        assert accepted_encodings("\u00a0gzip\u00a0") == frozenset()
        assert accepted_encodings(" gzip ") == frozenset({"gzip"})

    @pytest.mark.parametrize("header", ["", "identity", "deflate", "*"])
    def test_nothing_accepted_returns_the_identity_body(self, header: str) -> None:
        """An empty encoding name is the caller's signal to set no header."""
        body, encoding = select_static_variant(self._CANDIDATES, header, b"identity")
        assert (body, encoding) == (b"identity", "")

    def test_static_variant_key_names_the_accepted_subset_in_a_fixed_order(self) -> None:
        """The key is itself a valid Accept-Encoding, so a cache can pre-build it."""
        assert static_variant_key("br, gzip") == "br, gzip"
        assert static_variant_key("gzip, br") == "br, gzip"
        assert static_variant_key("deflate") == ""
        assert static_variant_key("") == ""

    def test_static_variant_key_is_bounded_by_the_supported_alphabets(self) -> None:
        """Whatever the client sends, at most 2**3 keys can exist.

        The header is attacker-controlled and the key is what precompressed
        bodies are cached and pre-built under, so an unbounded key space is an
        unbounded cache and an unbounded set of compressions.
        """
        keys = {
            static_variant_key(header)
            for header in itertools.chain(
                ("gzip", "br", "zstd", "gzip, br", "br, zstd", "gzip, zstd"),
                (
                    ", ".join(subset)
                    for subset in itertools.chain.from_iterable(
                        itertools.combinations(SUPPORTED_ENCODINGS, n) for n in range(4)
                    )
                ),
            )
        }
        assert len(keys) == 2 ** len(SUPPORTED_ENCODINGS)
        assert static_variant_key(", ".join(SUPPORTED_ENCODINGS)) in keys

    def test_every_supported_encoding_decompresses_to_the_same_body(self) -> None:
        """The precompressed set is one body in three encodings, not three bodies."""
        body = b"the quick brown fox jumps over the lazy dog " * 64
        bodies = compress_static_bodies(body)
        assert set(bodies) == set(SUPPORTED_ENCODINGS)
        assert zstd.ZstdDecompressor().decompress(bodies["zstd"]) == body
        assert brotli.decompress(bodies["br"]) == body
        assert gzip.decompress(bodies["gzip"]) == body


# ── Path helpers ───────────────────────────────────────────────────


class TestPathHelpers:
    def test_project_dir_is_absolute(self) -> None:
        assert _project_dir().is_absolute()

    def testcoverage_source_is_the_coverage_directory(self) -> None:
        """The storage layer names a DIRECTORY now: one document per target.

        ``RECOVERAGE_SNAPSHOTS`` used to name ``coverage.db`` itself; the name is kept
        and names the directory that file used to live in, so every consumer
        that wants "where does the coverage live" still has one answer.
        """
        assert coverage_source() == SYNTHETIC_DB_DIR

    def testfind_dll_path_none_for_unconfigured_target(self) -> None:
        """A target with no [targets.<tid>].binary must return None, not a
        silently-served fallback (SERVER's DLL) — the caller then reports a
        target-specific error instead of plausible-but-wrong disassembly."""
        clear_target_cache()
        assert find_dll_path("NONEXISTENT") is None

    def testfind_dll_path_resolves_configured_binary(self) -> None:
        from unittest.mock import patch

        from recoverage import server as srv

        with (
            patch.object(srv, "_project_dir", return_value=Path("/proj")),
            patch.object(
                srv, "_get_targets_config", return_value={"GAME": {"filename": "bin/game.dll"}}
            ),
        ):
            assert find_dll_path("GAME") == Path("/proj/bin/game.dll")

    def testfind_dll_path_refuses_a_binary_outside_the_tree(self) -> None:
        """A configured binary naming a file outside the project is refused.

        rebrew-project.toml arrives in the checkout, and `load_dll` READS the
        path it names and `/asm` and `/bytes` serve the bytes, so a parent hop
        or an anchor is a read of any file the process can open.  Each value
        below is one of the shapes that gets out of the tree, and the answer is
        the refusal the /src and /original routes give a path that escapes
        theirs.
        """
        from unittest.mock import patch

        from recoverage import server as srv

        escaping = (
            "/etc/hostname",
            "../../outside.dll",
            "..",
            "bin/../../outside.dll",
            "./../outside.dll",
        )
        for filename in escaping:
            with (
                patch.object(srv, "_project_dir", return_value=Path("/proj")),
                patch.object(
                    srv, "_get_targets_config", return_value={"GAME": {"filename": filename}}
                ),
            ):
                assert find_dll_path("GAME") is None, f"{filename!r} was served from outside /proj"

    def testfind_dll_path_refuses_a_symlink_out_of_the_tree(self, tmp_path: Path) -> None:
        """Containment is decided on the RESOLVED path, so a link out of the
        tree is refused too: ``bin/game.dll`` inside the project is plain and
        relative, and the file it names is not."""
        from unittest.mock import patch

        from recoverage import server as srv

        root = tmp_path.resolve()
        outside = root.parent / f"outside-{root.name}.dll"
        outside.write_bytes(b"MZ")
        (root / "bin").mkdir(parents=True, exist_ok=True)
        (root / "bin" / "game.dll").symlink_to(outside)
        try:
            with (
                patch.object(srv, "_project_dir", return_value=root),
                patch.object(
                    srv,
                    "_get_targets_config",
                    return_value={"GAME": {"filename": str(root / "bin" / "game.dll")}},
                ),
            ):
                assert find_dll_path("GAME") is None
        finally:
            outside.unlink()


# ── DB-freshness ETags ─────────────────────────────────────────────


class TestDbEtag:
    """DB-freshness ETags must key on the WHOLE coverage directory.

    A rebuild writes one ``coverage-<target>.toml`` per target, so a target
    added, rewritten or removed anywhere in the directory has to move the change
    token behind every ETag.  A token derived from one file (the raw ``st_mtime``
    the WAL-aware ``coverage.db`` snapshot replaced) would keep answering 304
    while another target's ``/data``, ``/asm``, ``/bytes`` and ``/potato``
    responses were stale.
    """

    @staticmethod
    def _doc(directory: Path, target: str) -> Path:
        return write_coverage(directory, target, {".text": _cell_section(["exact"])})

    def test_snapshot_tracks_a_rewritten_document(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import recoverage.server as srv

        directory = _coverage_dir(tmp_path, monkeypatch)
        first = self._doc(directory, "FAKEDLL")
        self._doc(directory, "OTHER")
        before = srv._snapshot_db_mtime()
        assert before is not None

        # Appending moves BOTH halves of the stat the token folds, so the test
        # does not depend on the filesystem's mtime granularity.
        first.write_text(first.read_text(encoding="utf-8") + "# rebuilt\n", encoding="utf-8")
        after = srv._snapshot_db_mtime()
        assert after is not None
        assert after != before

    def test_snapshot_tracks_a_document_that_disappears(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A target deleted by a scoped rebuild must invalidate the token too."""
        import recoverage.server as srv

        directory = _coverage_dir(tmp_path, monkeypatch)
        self._doc(directory, "FAKEDLL")
        gone = self._doc(directory, "OTHER")
        before = srv._snapshot_db_mtime()

        gone.unlink()
        assert srv._snapshot_db_mtime() != before

    def test_etag_changes_on_a_document_rewrite(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The /asm//bytes/potato ETag input must move when a document does."""
        import recoverage.server as srv

        directory = _coverage_dir(tmp_path, monkeypatch)
        first = self._doc(directory, "FAKEDLL")
        before = srv._etag_or_304(srv._snapshot_db_mtime(), "FAKEDLL", ".text", 16)
        assert before is not None

        first.write_text(first.read_text(encoding="utf-8") + "# rebuilt\n", encoding="utf-8")
        after = srv._etag_or_304(srv._snapshot_db_mtime(), "FAKEDLL", ".text", 16)
        assert after is not None
        assert after != before

    def test_a_part_carrying_the_separator_does_not_collide(self) -> None:
        """A validator must name exactly one response, not a family of them.

        The parts are a flat list, so a separator alone lets a value that
        CONTAINS it read as several parts.  Two function-list requests with
        free-text ``?search=`` and ``?sort=`` shift their own boundaries that
        way and shape two different pages, which then shared one strong
        validator: a client holding the first page's body revalidating the
        second was answered 304 and kept rendering the first page's rows.
        """
        import recoverage.server as srv

        by_search = srv.safe_etag(1, "T", "functions", "exact", "a|va:asc|5|3", "va", 5, 3)
        by_sort = srv.safe_etag(1, "T", "functions", "exact", "a", "va:asc|5|3|va", 5, 3)
        assert by_search != by_sort

    def test_a_shifted_part_list_does_not_collide(self) -> None:
        """The part COUNT is part of the key, not just the joined text."""
        import recoverage.server as srv

        assert srv.safe_etag(1, "T", "a|b") != srv.safe_etag(1, "T", "a", "b")
        assert srv.safe_etag(1, "T", "a") != srv.safe_etag(1, "T", "a", None)

    def test_part_types_do_not_collide(self) -> None:
        """``None`` and its spelling, and a flag and its number, are
        different requests that used to share one strong validator.

        ``/data`` passes the section filter as ``None`` (no filter) or the
        string a request named, so ``?section=None`` collided with the
        section-less request; the ``index``/``cells`` flags are bools whose
        ``str()`` spells ``True``/``1`` apart only by luck of length."""
        import recoverage.server as srv

        assert srv.safe_etag(1, "T", None, True, True) != srv.safe_etag(1, "T", "None", True, True)
        assert srv.safe_etag(1, "T", True) != srv.safe_etag(1, "T", 1)
        assert srv.safe_etag(1, "T", 1) == srv.safe_etag(1, "T", 1)

    def test_a_filename_outside_utf8_still_yields_a_token(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A legal Linux filename must not 500 every endpoint that keys on it.

        ``coverage-ca\\xff.toml`` is a name ext4 holds and a checkout, an
        archive or a copy from a Windows tool produces.  Python reads it as
        U+DCFF (os.fsdecode is surrogateescape), and the strict ``encode`` the
        token was built with raised, so one such file turned /potato and every
        other snapshot-keyed route into a 500 with a traceback.
        """
        import recoverage.server as srv

        directory = _coverage_dir(tmp_path, monkeypatch)
        self._doc(directory, "FAKEDLL")
        body = (directory / "coverage-FAKEDLL.toml").read_bytes()
        raw = path_the_filesystem_holds(directory, b"coverage-ca\xffx.toml")
        if raw is None:
            pytest.skip("the filesystem cannot name a file with a byte outside UTF-8")
        raw.write_bytes(body)

        token = srv._snapshot_db_mtime()
        assert token is not None
        # Still a fingerprint of the DIRECTORY: removing the odd file moves it.
        raw.unlink()
        assert srv._snapshot_db_mtime() != token

    def test_a_link_quotes_a_filename_outside_utf8(self) -> None:
        """The write side of :func:`fs_url_quote`, and what it must not do.

        ``urllib.parse.quote`` encodes a ``str`` through UTF-8, so it raised
        ``UnicodeEncodeError`` on the U+DCFF a ``coverage-GAME\\xff.toml``
        arrives as. Every rendered link embeds the target id, so one such file
        in the coverage directory took Potato Mode down with a 500 rather than
        narrowing the picker to one row.

        The escape is the byte the filesystem holds, not U+FFFD: the reader
        (below) resolves the link back to the id the filesystem already
        resolved it to, and a U+FFFD would resolve to no target at all.
        """
        import recoverage.server as srv

        assert srv.fs_url_quote("GAME\udcff") == "GAME%FF"
        assert srv.fs_url_quote("GAME\udc80") == "GAME%80"
        # Every value that DECODES is byte-for-byte what urllib spells, so no
        # URL this package builds changes for any document a TOML file can
        # hold (tomllib rejects \uD800).
        for value in ("GAME", "caf\u00e9", "\u65e5", "\U0001f600", ".text", "a b/c#d", "%41"):
            assert srv.fs_url_quote(value) == quote(value), value

    def test_a_quoted_filename_outside_utf8_resolves_back_to_itself(self) -> None:
        """The read half, which is the only claim the write half makes.

        ``path_param`` decodes escapes that are not valid UTF-8 with
        ``surrogateescape`` — the inverse of :func:`fs_url_quote` and of
        the ``os.fsdecode`` the name was read with — so a link built by
        :func:`fs_url_quote` resolves back to the value on the API and
        file routes exactly as Potato Mode's own query reader already
        resolved it.  Returning the segment unchanged instead named a
        literal ``GAME%FF`` no snapshot is keyed by, which answered an
        unbuilt target's empty snapshot rather than the target on disk.
        """
        import recoverage.server as srv

        quoted = srv.fs_url_quote("GAME\udcff")
        assert srv.path_param(quoted) == "GAME\udcff"
        # ...the same value the reader Potato Mode uses recovers.
        parsed = parse_qs(
            f"target={quoted}", keep_blank_values=True, encoding="utf-8", errors="surrogateescape"
        )
        assert parsed["target"][0] == "GAME\udcff"
        # The decode it replaced spelled it U+FFFD, so the page resolved no
        # target at all and two ids that differ stopped being distinguishable.
        assert parse_qs(f"target={quoted}", keep_blank_values=True)["target"][0] != "GAME\udcff"

    def test_an_unpaired_high_surrogate_is_not_invented_a_byte(self) -> None:
        """Only U+DC80..U+DCFF is recoverable; nothing else becomes a byte.

        ``surrogateescape`` is the whole reason the helper exists, and its
        alphabet is exactly that range - ``os.fsdecode`` never produces an
        unpaired high surrogate. Masking one to its low byte would spell
        ``%00`` and put a NUL in a URL, so the strict encode's refusal is the
        answer there, exactly as it is for every other digest in the package.
        """
        import recoverage.server as srv

        with pytest.raises(UnicodeEncodeError):
            srv.fs_url_quote("\ud800")

    def test_two_filenames_differing_only_in_an_undecodable_byte_differ(self) -> None:
        """The escape is lossless, so surrogateescape keeps the two apart."""
        import recoverage.server as srv

        assert srv.fs_text_bytes("a\udcffb") != srv.fs_text_bytes("a\udcfe b")

    def test_etag_none_when_the_directory_is_empty(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """No document is the old missing-file answer: no token, so no ETag."""
        import recoverage.server as srv

        _coverage_dir(tmp_path, monkeypatch)
        assert srv._snapshot_db_mtime() is None
        assert srv._etag_or_304(srv._snapshot_db_mtime(), "T") is None

    def test_matching_if_none_match_raises_304(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import recoverage.server as srv

        directory = _coverage_dir(tmp_path, monkeypatch)
        self._doc(directory, "T")
        etag = srv._etag_or_304(srv._snapshot_db_mtime(), "T")

        class _Req:
            headers: ClassVar[dict[str, str]] = {"If-None-Match": etag}

        monkeypatch.setattr(srv, "request", _Req())
        with pytest.raises(srv.HTTPResponse) as excinfo:
            srv._etag_or_304(srv._snapshot_db_mtime(), "T")
        assert excinfo.value.status_code == 304


# ── clear_target_cache ─────────────────────────────────────────────


class TestClearTargetCache:
    def test_clear_is_safe_when_empty(self) -> None:
        """Clearing an already-empty cache is a no-op, not a KeyError.

        Asserting the resulting state rather than "did not raise" also pins
        the part that is easy to get wrong: a second clear must leave every
        global None, not a half-reset pair.
        """
        import recoverage.server as srv

        clear_target_cache()
        srv._TOML_CONFIG_CACHE = {"a": 1}
        srv._TOML_CACHE_MTIME = (1, 2)
        srv._RESOLVED_TARGETS_CACHE = ["T"]

        clear_target_cache()
        assert srv._TOML_CONFIG_CACHE is None
        assert srv._TOML_CACHE_MTIME is None
        assert srv._RESOLVED_TARGETS_CACHE is None

        # Idempotent: a second clear over the emptied state changes nothing.
        clear_target_cache()
        assert srv._TOML_CONFIG_CACHE is None
        assert srv._RESOLVED_TARGETS_CACHE is None

    def test_thread_safety(self) -> None:
        errors: list[Exception] = []

        def _clear() -> None:
            try:
                for _ in range(100):
                    clear_target_cache()
            except Exception as e:
                errors.append(e)

        threads = [threading.Thread(target=_clear) for _ in range(4)]
        for t in threads:
            t.start()
        # Bounded join, as in TestAuthThrottle: a wedged worker must fail
        # this test, never hang the suite on an unbounded join().
        for t in threads:
            t.join(timeout=30)
        assert [t for t in threads if t.is_alive()] == [], "worker thread wedged"
        assert not errors


# ── Search folding ─────────────────────────────────────────────────


class TestSearchFolding:
    """A search term is TEXT, matched caselessly, never a pattern.

    This is the guarantee the SQLite-era LIKE escaping protected, restated over
    the in-memory folding that replaced it.  The escaping existed because the
    term was interpolated into a LIKE pattern; the documents are read into
    Python now, so there is no pattern to escape — and the property that has to
    survive the move is the same one: `%`, `_` and `\\` are ordinary characters
    a user may search for, `ß` matches `ss`, and the NFD spelling of a name
    matches its NFC twin.
    """

    def test_match_is_case_insensitive(self) -> None:
        assert fold_match("_func_a", "FUNC")

    @pytest.mark.parametrize("space", ["\u00a0", "\u2009", "\u3000", "\ufeff"])
    def test_a_unicode_space_is_part_of_the_term(self, space: str) -> None:
        """``str.strip`` is not the trim, and a term is not whitespace.

        Stripping every code point Unicode calls whitespace turned a search for
        a non-breaking space into an EMPTY search, which answers with every row
        instead of the one whose name carries the space.  Only the ASCII run
        comes off.
        """
        assert srv_strip(space) == space
        assert srv_strip(f"{space}func_a{space}") == f"{space}func_a{space}"
        assert fold_match(f"sub{space}name", space)
        assert srv_strip("  func_a\t") == "func_a"

    def test_percent_is_a_literal(self) -> None:
        assert fold_match("100%", "%")
        assert not fold_match("1000", "%")

    def test_underscore_is_a_literal(self) -> None:
        assert fold_match("foo_bar", "_")
        assert not fold_match("fooxbar", "_")

    def test_backslash_is_a_literal(self) -> None:
        assert fold_match("c:\\path", "\\")
        assert not fold_match("c:path", "\\")

    def test_a_run_of_wildcards_is_matched_whole(self) -> None:
        assert fold_match("%%%", "%%%")
        assert not fold_match("---", "%%%")

    def test_empty_term_matches_anything(self) -> None:
        assert fold_match("alloc", "")
        assert fold_match(None, "")

    def test_absent_column_matches_no_nonempty_term(self) -> None:
        """NULL folded as the empty string, which is what COALESCE gave it."""
        assert not fold_match(None, "x")

    def test_unicode_term_is_matched_literally(self) -> None:
        assert fold_match("日本語", "日本語")
        assert not fold_match("日本語", "語日")

    def test_sql_injection_spelling_is_ordinary_text(self) -> None:
        """Nothing is interpolated into SQL now; the spelling that used to need
        escaping must still be searchable, and must not match anything else."""
        injection = "' OR 1=1; DROP TABLE--"
        assert fold_match(injection, injection)
        assert not fold_match("harmless", injection)

    def test_casefold_expansion_matches_both_spellings(self) -> None:
        """ß casefolds to ss, so either spelling finds the one row."""
        assert fold_match("straße", "STRASSE")
        assert fold_match("STRASSE", "straße")

    def test_nfd_spelling_matches_its_nfc_twin(self) -> None:
        """A name written by a macOS-side tool is NFD; the stored one is NFC."""
        import unicodedata

        nfd = unicodedata.normalize("NFD", "café")
        assert nfd != "café"
        assert fold_match("café", nfd)
        assert fold_match(nfd, "café")

    def test_fold_text_passes_an_absent_column_through(self) -> None:
        assert fold_text(None) is None
        assert fold_text("_Func_A") == "_func_a"

    def test_the_prefolded_needle_answers_as_the_whole_needle_does(self) -> None:
        """A collection scan folds the term once; the answers must not move."""
        for haystack, needle in (
            ("_func_a", "FUNC"),
            ("straße", "STRASSE"),
            ("100%", "%"),
            ("日本語", "日本語"),
            (None, "x"),
            (None, ""),
        ):
            assert fold_match_folded(haystack, fold_needle(needle)) == fold_match(haystack, needle)


class TestTruncateText:
    """The cap must not sever a grapheme cluster.

    ``value[:limit]`` cuts code points, so a cap can land between a base
    and its combining mark, inside a ZWJ emoji sequence, or between the
    two Regional Indicators of a flag.  The fixed helper carries the
    continuation with the base, like ``ops._bounded`` does.
    """

    def test_combining_mark_is_kept_with_its_base(self) -> None:
        combining_acute = "\u0301"
        value = "x" * 399 + "e" + combining_acute + "tail"
        assert truncate_text(value, 400).endswith("e" + combining_acute)

    def test_zwj_sequence_is_kept_whole(self) -> None:
        woman_technologist = "\U0001f469\u200d\U0001f4bb"
        value = "x" * 398 + woman_technologist + "tail"
        assert truncate_text(value, 400).endswith(woman_technologist)

    def test_skin_tone_modifier_is_kept_with_its_base(self) -> None:
        wave_medium = "\U0001f44b\U0001f3fd"
        value = "x" * 399 + wave_medium + "tail"
        assert truncate_text(value, 400).endswith(wave_medium)

    def test_lone_regional_indicator_is_dropped(self) -> None:
        flag = "\U0001f1e6\U0001f1e7"
        value = "x" * 399 + flag + "tail"
        result = truncate_text(value, 400)
        assert chr(0x1F1E6) not in result
        assert result.endswith("x")

    def test_ascii_and_short_values_pass_through(self) -> None:
        assert truncate_text("hello world", 5) == "hello"
        assert truncate_text("short", 10) == "short"

    def test_a_negative_limit_returns_empty(self) -> None:
        assert truncate_text("hello", -1) == ""
        assert truncate_text("hello", -5) == ""

    def test_cr_lf_is_kept_together(self) -> None:
        # CR LF is one grapheme cluster: a cut after the CR leaves a lone
        # carriage return, which reads as a line break of its own.
        assert truncate_text("ab\r\ncd", 3) == "ab\r\n"
        assert truncate_text("ab\r\ncd", 2) == "ab"

    def test_hangul_jamo_syllable_is_kept_together(self) -> None:
        # A syllable spelled as jamo (the NFD form a decomposed Korean
        # name carries) is initial + medial + final, all category Lo:
        # a cut after the initial left an orphaned vowel, and after the
        # vowel an orphaned final, each rendering as an isolated glyph.
        syllable = "\u1100\u1161\u11a8"
        assert truncate_text(syllable + "xyz", 1) == syllable
        assert truncate_text(syllable + "xyz", 2) == syllable
        assert truncate_text("x" + syllable + "xyz", 2) == "x" + syllable
        # An initial after a completed syllable opens a new one.
        assert truncate_text(syllable + "\u1100\u1161x", 3) == syllable

    def test_grapheme_twin_counts_and_cuts_the_same_clusters(self) -> None:
        """``grapheme_len``/``truncate_graphemes`` share ``truncate_text``'s walk.

        Their docstrings promise one walk: a Hangul syllable spelled as jamo
        is one cluster and CR LF is one cluster, so a grapheme-capped search
        term carrying either is neither split mid-cluster nor counted as
        several clusters the code-point twin keeps whole.
        """
        from recoverage.reporting import grapheme_len, truncate_graphemes

        syllable = "\u1100\u1161\u11a8"
        assert grapheme_len(syllable) == 1
        assert grapheme_len("\r\n") == 1
        assert truncate_graphemes(syllable + "xyz", 1) == syllable
        assert truncate_graphemes("\r\nx", 1) == "\r\n"
        assert truncate_graphemes(syllable + "\u1100\u1161x", 1) == syllable


class TestSearchColumnGuards:
    """A skipped address column must be one the term could not have matched.

    The address arms build and fold a string per row per keystroke, so a term
    no address can hold skips them.  The guard is necessary, not sufficient:
    a term inside the alphabet can still match nothing, and then the columns
    are built and miss.  A term OUTSIDE it cannot match one, so skipping has
    to be the same answer the comparison gave.
    """

    @pytest.mark.parametrize("query", ["0x00401000", "0X401000", "401000", "0x", "deadbeef"])
    def test_a_hex_address_term_is_not_skipped(self, query: str) -> None:
        assert fold_can_match_hex(fold_needle(query))

    @pytest.mark.parametrize("query", ["sub_401000", "Sym_1", "100%", "café", "a b"])
    def test_a_name_term_skips_the_hex_columns(self, query: str) -> None:
        assert not fold_can_match_hex(fold_needle(query))

    @pytest.mark.parametrize("query", ["1000", "4194304"])
    def test_a_decimal_term_is_not_skipped(self, query: str) -> None:
        assert fold_can_match_decimal(fold_needle(query))

    @pytest.mark.parametrize("query", ["fn_1", "0x1000", "100%", ""])
    def test_a_non_decimal_term_skips_the_va_column(self, query: str) -> None:
        assert not fold_can_match_decimal(fold_needle(query))

    @pytest.mark.parametrize("query", ["0x00401000", "0x401000", "deadbeef", "1000"])
    def test_a_skipped_column_never_matched_in_the_first_place(self, query: str) -> None:
        """The guard is only sound because the column could not have matched.

        A term the guard rejects must find no address anywhere, so a caller
        that skipped the arm and one that built it answer the same.
        """
        needle = fold_needle(query)
        spellings = (f"0x{0x401000:08x}", f"0x{0x401000:x}", str(0x401000))
        for spelling in spellings:
            matched = fold_match_folded(spelling, needle)
            guarded = fold_can_match_hex(needle) or fold_can_match_decimal(needle)
            assert not (matched and not guarded), f"{query!r} matched {spelling!r} but was skipped"

    @pytest.mark.parametrize("needle", ["needle", "longer_than_every_column"])
    def test_the_folded_column_predicate_is_the_fold_match_answer(self, needle: str) -> None:
        """The three folded arms must answer exactly what folding each would.

        ``folded_columns_match`` is the ONE definition the API function list and
        both Potato function lists select rows by, and it exists so three copies
        of three substring tests cannot drift apart.  That is only true while it
        agrees column for column with :func:`fold_match_folded` on the raw text
        the columns were folded from — a column it dropped, or one it folded
        where the other arm folds per row, would search a different set than the
        one the guards above prove sound.
        """
        raw = ("first_column", "second_column", "third_column")
        columns = tuple(fold_text(value) for value in raw)
        expected = any(fold_match_folded(value, needle) for value in raw)
        assert folded_columns_match(columns, needle) is expected, (
            f"{needle!r}: folded {columns!r} disagreed with the raw {raw!r}"
        )

    def test_a_null_column_folds_to_empty_and_matches_nothing(self) -> None:
        """A NULL column folds as the empty string, and no term matches it.

        rebrew stores a missing symbol as null and an empty one as ``""``; both
        have to fold to text no non-empty search term can hit, which is what
        ``fold_match_folded``'s own contract says of the raw path.
        """
        assert folded_columns_match(("", "name", ""), "name") is True
        assert folded_columns_match(("", "", ""), "name") is False
        assert folded_columns_match(("", "", ""), "") is True

    def test_no_list_surface_carries_its_own_copy_of_the_three_tests(self) -> None:
        """The API list and Potato Mode select through the one predicate.

        A private copy in a route module is how the API list and Potato Mode came
        to try the columns in different orders; every arm is an ``in`` test so
        the answer could not differ, but the next reader has no way to know that,
        and a fourth arm added to one copy would.
        """
        import recoverage.api as api
        import recoverage.potato as potato

        assert api._server.folded_columns_match is folded_columns_match
        assert potato.folded_columns_match is folded_columns_match
        # Both Potato list surfaces select through the one row predicate,
        # `_folded_row_matches`, which is where `folded_columns_match` now
        # lives: a source-text count on the two callers reads 0 since the
        # extraction and would stay 0 however the predicate changed. The
        # function-list path used to spell the three arms inline and the
        # grid path now shares `_folded_row_matches`, so the count rides
        # on that helper rather than on each caller spelling it twice.
        assert inspect.getsource(potato._folded_row_matches).count("folded_columns_match") == 1
        assert "_folded_row_matches" in inspect.getsource(potato._search_functions)
        assert "_folded_row_matches" in inspect.getsource(potato._render_function_list)
        assert "folded_columns_match" in inspect.getsource(potato._folded_row_matches)


class TestSnapshotVaIndices:
    """The by-VA indices a snapshot does not carry answer as the scan did.

    rebrew's snapshot has ``functions_by_va`` and nothing for ``globals`` or
    ``verify_results``, so the batch endpoint and the detail panel built their
    own index per request or walked the array outright.  These pin the
    lookups and the per-snapshot memo.
    """

    def test_globals_resolve_by_va(self) -> None:
        snap = _snapshot_for(
            {},
            globals_=[
                {"va": 0x2000, "name": "g_first"},
                {"va": 0x2004, "name": "g_second"},
            ],
        )
        index = globals_by_va(snap)
        assert index[0x2000].name == "g_first"
        assert index[0x2004].name == "g_second"
        assert lookup_global(snap, "0x2004").name == "g_second"
        assert 0x2008 not in index

    def test_a_name_resolves_by_exact_spelling_then_by_folded_match(self) -> None:
        """Both name arms are index hits, in the order the SQL lookup used.

        The exact spelling wins outright, and a case that differs only in case
        still resolves, which is the fold the scan used to apply per row.
        """
        snap = _snapshot_for(
            {},
            functions=[{"va": 0x1000, "name": "Straße"}, {"va": 0x1004, "name": "other"}],
        )
        index = functions_by_name(snap)
        assert index.exact["Straße"].va == 0x1000
        assert lookup_function(snap, "Straße").va == 0x1000
        assert lookup_function(snap, "STRASSE").va == 0x1000
        assert lookup_function(snap, "nope") is None

    def test_the_folded_arm_matches_the_composed_form_of_a_decomposed_name(self) -> None:
        """A decomposed name is found by either spelling, as the scan found it."""
        snap = _snapshot_for(
            {},
            functions=[{"va": 0x1000, "name": "café"}, {"va": 0x1004, "name": "x"}],
        )
        assert lookup_function(snap, "café").va == 0x1000
        assert lookup_function(snap, "café").va == 0x1000

    def test_a_repeated_name_keeps_the_first_row_on_both_arms(self) -> None:
        """First-row-wins is the semantics the linear scan this index replaced had."""
        snap = _snapshot_for(
            {},
            functions=[
                {"va": 0x1000, "name": "dup"},
                {"va": 0x1004, "name": "dup"},
            ],
        )
        assert functions_by_name(snap).exact["dup"].va == 0x1000
        assert lookup_function(snap, "dup").va == 0x1000
        assert lookup_function(snap, "DUP").va == 0x1000

    def test_a_repeated_global_name_keeps_the_first_row(self) -> None:
        snap = _snapshot_for(
            {},
            globals_=[
                {"va": 0x2000, "name": "dup"},
                {"va": 0x2004, "name": "dup"},
            ],
        )
        assert globals_by_name(snap).exact["dup"].va == 0x2000
        assert lookup_global(snap, "dup").va == 0x2000

    def test_verify_rows_index_by_va_and_repeat_calls_reuse_the_memo(self) -> None:
        snap = _snapshot_for(
            {},
            functions=[{"va": 0x1000, "name": "f"}],
            verify_results=[{"va": 0x1000, "byte_delta": 3}, {"va": 0x1004, "byte_delta": 9}],
        )
        index = verify_by_va(snap)
        assert index[0x1000]["byte_delta"] == 3
        assert index[0x1004]["byte_delta"] == 9
        assert verify_by_va(snap) is index
        # Compared against a held reference, not against a second call:
        # `f() is f()` is satisfied by any deterministic function, so it
        # would hold for a memo that rebuilt the index on every read.
        globals_index = globals_by_va(snap)
        assert globals_by_va(snap) is globals_index

    def test_two_snapshots_do_not_share_one_index(self) -> None:
        first = _snapshot_for({}, globals_=[{"va": 0x2000, "name": "g_first"}])
        second = _snapshot_for({}, globals_=[{"va": 0x2000, "name": "g_other"}])
        assert globals_by_va(first)[0x2000].name == "g_first"
        assert globals_by_va(second)[0x2000].name == "g_other"


class TestFoldedSearchColumns:
    """The per-snapshot fold answers exactly what the per-row fold answered.

    A search loop used to fold each column of each row on each keystroke.  The
    folds are pure functions of the frozen snapshot, so they are computed once
    and the loop tests the folded text.  This class is the differential that
    makes that a refactor and not a behaviour change: for every term, the two
    paths must select the same rows.
    """

    @staticmethod
    def _snap() -> Any:
        return _snapshot_for(
            {},
            functions=[
                {"va": 0x401000, "name": "sub_401000", "symbol": "Sym_1"},
                {"va": 0x402000, "name": "Straße", "symbol": "STRASSE"},
                {"va": 0x403000, "name": "café", "symbol": ""},
                {"va": 0x404000, "name": "plain", "symbol": "other"},
            ],
            globals_=[
                {"va": 0x402000, "name": "g_first"},
                {"va": 0x403000, "name": "g_second"},
            ],
        )

    @pytest.mark.parametrize(
        "term",
        ["", "sub", "SUB_401000", "0x00401000", "401000", "stras", "STRASSE", "café", "%", "nope"],
    )
    def test_the_folded_columns_answer_as_the_per_row_fold_did(self, term: str) -> None:
        snap = self._snap()
        needle = fold_needle(term)
        match_hex = fold_can_match_hex(needle)
        fn_columns = folded_row_columns(snap, snap.functions)
        va_columns = folded_va_columns(snap, snap.functions)
        for fn in snap.functions:
            columns = fn_columns[id(fn)]
            folded_names = needle in columns[0] or needle in columns[2] or needle in columns[1]
            per_row = (
                fold_match_folded(fn.name, needle)
                or fold_match_folded(fn.vaStart, needle)
                or fold_match_folded(fn.symbol, needle)
            )
            assert folded_names == per_row, fn.name
            folded_va = va_columns[id(fn)]
            assert (needle in folded_va[0] or needle in folded_va[1]) == (
                match_hex
                and (
                    fold_match_folded(f"0x{fn.va:08x}", needle)
                    or fold_match_folded(f"0x{fn.va:x}", needle)
                )
            ), fn.name
        gl_columns = folded_row_columns(snap, snap.globals)
        gl_va = folded_va_columns(snap, snap.globals)
        for gl in snap.globals:
            columns = gl_columns[id(gl)]
            assert (needle in columns[0]) == fold_match_folded(gl.name, needle), gl.name
            assert (needle in gl_va[id(gl)][0] or needle in gl_va[id(gl)][1]) == (
                match_hex
                and (
                    fold_match_folded(f"0x{gl.va:08x}", needle)
                    or fold_match_folded(f"0x{gl.va:x}", needle)
                )
            ), gl.name

    def test_a_function_and_a_global_never_share_a_table(self) -> None:
        """The two arrays are one memo each, or a function VA answers a global.

        A function VA and a global VA share the ``id()`` key space, so one
        table would hand a row the other array's folded addresses and a term
        pasted from a global's panel would match the wrong row.
        """
        snap = self._snap()
        fn_va = folded_va_columns(snap, snap.functions)
        gl_va = folded_va_columns(snap, snap.globals)
        assert fn_va is not gl_va
        assert set(fn_va) != set(gl_va)
        assert fn_va[id(snap.functions[0])] == ("0x00401000", "0x401000")
        assert gl_va[id(snap.globals[0])] == ("0x00402000", "0x402000")
        # The name tables are the same shape over the same two arrays, and do
        # not collide either.
        assert folded_row_columns(snap, snap.functions) is not folded_row_columns(
            snap, snap.globals
        )

    def test_a_repeat_call_reuses_the_memo(self) -> None:
        """A memo that rebuilt per call would make the per-keystroke saving nil.

        Compared against a held reference rather than a second call: ``f() is
        f()`` holds for any deterministic function, so it would not catch a
        memo that rebuilt the table on every read.
        """
        snap = self._snap()
        held = folded_row_columns(snap, snap.functions)
        assert folded_row_columns(snap, snap.functions) is held
        held_va = folded_va_columns(snap, snap.functions)
        assert folded_va_columns(snap, snap.functions) is held_va

    def test_two_snapshots_do_not_share_one_table(self) -> None:
        first = self._snap()
        second = self._snap()
        assert folded_row_columns(first, first.functions) is not folded_row_columns(
            second, second.functions
        )

    def test_the_decimal_column_is_the_folded_decimal_va(self) -> None:
        """``folded_decimal_match`` reads column 3, and only column 3.

        The differential above checks columns 0-2 and the hex pair; the
        decimal needle path (``fold_can_match_decimal`` -> ``folded_decimal_match``)
        is what the API/Potato search arms actually call, so a column-index
        slip there (reading the name column) would match "sub" and miss the
        VA digits, and no existing assert would notice.
        """
        from recoverage.server import folded_decimal_match

        snap = self._snap()
        columns = folded_row_columns(snap, snap.functions)
        first = snap.functions[0]
        row = columns[id(first)]
        assert row[3] == str(first.va), row
        assert folded_decimal_match(row, fold_needle(str(first.va)[1:4]))
        assert not folded_decimal_match(row, fold_needle("sub")), (
            "the decimal arm matched the name column"
        )
        assert not folded_decimal_match(row, fold_needle("nope"))
        # The guard that decides whether the arm runs at all.
        assert fold_can_match_decimal(fold_needle("41984"))
        assert not fold_can_match_decimal(fold_needle("sub"))
        assert not fold_can_match_decimal(fold_needle("0x401000"))


class TestSectionKeyIdentity:
    """``section_key`` joins NFD/NFC spellings but never folds case."""

    def test_nfc_and_nfd_spellings_are_one_key(self) -> None:
        import unicodedata

        from recoverage.server import section_key

        nfc = unicodedata.normalize("NFC", ".café")
        nfd = unicodedata.normalize("NFD", ".café")
        assert nfc != nfd
        assert section_key(nfd) == nfc
        assert section_key(nfc) == section_key(nfd)

    def test_case_is_not_folded(self) -> None:
        from recoverage.server import section_key

        assert section_key(".TEXT") != section_key(".text")
        assert section_key(".Text") == ".Text"

    def test_ascii_name_is_unchanged(self) -> None:
        from recoverage.server import section_key

        assert section_key(".text") == ".text"
        assert section_key("") == ""

    def test_the_spa_resolves_the_requested_spelling_by_nfc(self) -> None:
        """App.tsx resolves a link's section spelling against the served names.

        The server joins on ``section_key`` (NFC, case-sensitive), so an NFC
        link naming an NFD document section is served. The SPA map is keyed
        by the document's spelling, and a raw ``sections[section]`` missed,
        fell back to the first section and rewrote the URL to it. The
        resolution compares under NFC alone — the ``section_key`` mirror —
        and reads the row and fetches cells by the document's spelling.
        """
        app = _web("App.tsx")
        assert 'name.normalize("NFC") === section.normalize("NFC")' in app
        assert "sections[resolvedSection]" in app
        assert "coverage.ensureCells(resolvedSection)" in app
        # Case stays significant: no lowercase joins the resolution.
        resolution = app.split("resolvedSection =")[1].split(";")[0]
        assert "toLowerCase" not in resolution
        assert "casefold" not in resolution


class TestCanonicalFnStatusDirect:
    """``canonical_fn_status`` never returns "" for an absent status."""

    @pytest.mark.parametrize(
        ("stored", "expected"),
        [
            ("", "UNKNOWN"),
            ("   ", "UNKNOWN"),
            ("exact", "EXACT"),
            ("  stub  ", "STUB"),
            ("near_match", "NEAR_MATCHING"),
        ],
    )
    def test_absent_and_alias_spellings(self, stored: str, expected: str) -> None:
        from types import SimpleNamespace

        from recoverage.server import canonical_fn_status

        assert canonical_fn_status(SimpleNamespace(status=stored)) == expected  # type: ignore[arg-type]


class TestCoverageDocumentShapeGuard:
    """A document that is not shaped like this schema must not serve.

    The SQLite reader stamped a schema version into a ``metadata`` row and
    probed the objects that version implied (``PRAGMA table_info``, the
    ``section_cell_stats`` view, the v6 optional columns), reporting
    ``<incomplete>`` so the endpoints answered the 503 contract instead of
    failing at query time.  A document carries its own ``version`` and its
    shape is checked as it is parsed: a foreign version, a non-table
    ``sections`` and a ``cells`` value that is not an array of tables are all
    the same answer — this target is not readable, and the caller gets
    ``db_unavailable``.
    """

    def test_well_formed_document_reports_its_version(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import recoverage.server as srv

        directory = _coverage_dir(tmp_path, monkeypatch)
        write_coverage(directory, "GAME", {".text": _cell_section(["exact"])})
        snap = srv.coverage_snapshots()["GAME"]
        assert srv.coverage_version(snap) == str(TOML_VERSION)
        assert srv.known_schema_versions() == [str(TOML_VERSION)]

    @pytest.mark.parametrize(
        ("label", "body"),
        [
            # A version this reader does not implement: reading it the way the
            # vocabulary happens to line up is how a foreign layout is guessed at.
            ("foreign_version", 'version = 42\ntarget = "GAME"\n'),
            # `sections` written as a scalar: the table the whole payload hangs
            # off is not a table.
            ("sections_not_a_table", "sections = 4\n"),
            # A cells row that is not a table: the row shape is not this
            # schema's, so no field can be trusted.
            (
                "cells_row_not_a_table",
                'version = 1\ntarget = "GAME"\n[sections.".text"]\nva = 0\ncells = [1, 2]\n',
            ),
            # `functions` as a table instead of the array of tables the writer
            # emits.
            ("functions_not_an_array", "functions = { va = 1 }\n"),
        ],
    )
    def test_a_shape_violation_is_unreadable(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, label: str, body: str
    ) -> None:
        import recoverage.server as srv

        directory = _coverage_dir(tmp_path, monkeypatch)
        directory.mkdir(parents=True, exist_ok=True)
        (directory / f"coverage-{label}.toml").write_text(body, encoding="utf-8")

        with pytest.raises(CoverageTomlError):
            srv.coverage_snapshots()


class TestCoverageVersionGate:
    """The version this server writes and reads is the one it advertises."""

    def test_fixture_version_is_what_the_reader_accepts(self) -> None:
        """The fixture's TOML_VERSION is the format both sides are written to.

        ``known_schema`` is served to the SPA so it can tell "no section rows
        yet" from "this build does not understand the file"; a version in that
        list that no reader accepts would make that message wrong.
        """
        import rebrew.coverage.toml as cov

        assert cov._TOML_VERSION == TOML_VERSION

    def test_known_schema_names_only_readable_versions(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A version the reader refuses never reaches the served list.

        The SQLite reader accepted a RANGE of stamps and reported which one it
        found; a document carries exactly one version and either parses or does
        not, so the list has to be read off the snapshots that were built rather
        than off a constant.  Naming a version nothing serves is what makes the
        SPA's "this build does not understand the file" message lie.
        """
        import recoverage.server as srv

        directory = _coverage_dir(tmp_path, monkeypatch)
        write_coverage(directory, "GAME", {".text": _cell_section(["exact"])})
        (directory / "coverage-FOREIGN.toml").write_text(
            'version = 42\ntarget = "FOREIGN"\n', encoding="utf-8"
        )

        assert srv.known_schema_versions() == [str(TOML_VERSION)]
        assert srv.db_target_ids() == ["GAME"]

    def test_the_served_cell_payload_has_no_surrogate_id(self) -> None:
        """The stored cell is served as the file holds it and nothing more.

        ``build_db``'s ``cells`` table had a surrogate ``id`` (dropped again in
        the current producer); a client never saw it and must not start.  The
        keys are the whole contract — the document's own columns, minus the two
        optional ones the payload omits when empty.
        """
        import recoverage.server as srv

        snap = _snapshot_for(
            {".text": _cell_section(["exact"])},
            functions=[{"va": 0x1000, "name": "f", "status": "EXACT", "size": 1}],
        )
        stored = json.loads(srv.cells_json(snap.sections[".text"].cells))
        assert stored == [{"start": 0, "end": 1, "state": "exact"}]
        assert "id" not in stored[0]
        assert srv._bucket_row(snap.sections[".text"])["exact"] == 1

    def test_cells_json_never_leaves_a_lone_surrogate_for_the_encode(self) -> None:
        """A lone surrogate in a cell label becomes U+FFFD, not a 500.

        ``cells_json`` emits with ``ensure_ascii=False`` and the splice that
        follows encodes strict UTF-8; a surrogate literal between them raised
        ``UnicodeEncodeError`` and took the whole ``/data`` payload down.  The
        sanitizer lives in ``_plain``, the JSON-shape boundary every other
        path already clears (where ``ensure_ascii=True`` escaped instead).
        """
        import recoverage.server as srv
        from recoverage.server import Cell

        cell = Cell(
            start=0,
            end=1,
            span=1,
            state="exact",
            label="bad\udcff",
            functions=(),
            parent_function=None,
        )
        text = srv.cells_json([cell])
        stored = json.loads(text)
        assert stored == [{"start": 0, "end": 1, "state": "exact", "label": "bad\ufffd"}]
        text.encode("utf-8")  # must not raise
        assert srv._plain("a\ud800b\udfff") == "a\ufffdb\ufffd"
        assert srv._plain({"k\udcff": "v\udcff"}) == {"k\ufffd": "v\ufffd"}
        # The state took the same sanitiser: it was the one string field
        # spelled raw ("vocabulary word by construction"), so an unknown
        # state carrying a surrogate reached the strict encode unsanitised.
        state_cell = Cell(
            start=0,
            end=1,
            span=1,
            state="bad\udcff",
            label="",
            functions=(),
            parent_function=None,
        )
        state_text = srv.cells_json([state_cell])
        assert json.loads(state_text)[0]["state"] == "bad\ufffd"
        state_text.encode("utf-8")  # must not raise

    def test_function_and_global_json_never_leave_a_lone_surrogate(self) -> None:
        """A lone surrogate in a function/global string becomes U+FFFD.

        ``function_json``/``global_json`` passed document strings through
        raw while their int fields took ``_plain``; ``ensure_ascii=True``
        escaped the surrogate on the detail/batch paths, but any
        ``ensure_ascii=False`` encode (the one ``cells_json`` uses) raised
        ``UnicodeEncodeError`` and took the whole payload down.  Every
        string field now clears ``_plain`` at the builder, and
        ``verify_payload``'s ``verified_at`` with it.
        """
        import recoverage.server as srv
        from recoverage.server import Function, Global

        fn = Function(
            va=0x1000,
            name="bad\udcffname",
            vaStart=0x1000,
            size=1,
            fileOffset=0,
            status="ex\ud800act",
            module="m\udcff",
            cflags="",
            symbol="s\udfff",
            markerType="",
            ghidra_name="",
            list_name="",
            is_thunk=0,
            is_export=0,
            sha256="",
            files=["f\udcff.c"],
            detected_by=["d\ud800"],
            size_by_tool={},
            textOffset=0,
            blocker="b\udcff",
            blockerDelta=None,
            size_reason="r\ud800",
            similarity=None,
            updated_by="u\udcff",
            updated_at="2026-01-01T00:00:00\ud800",
        )
        payload = srv.function_json(fn)
        assert payload["name"] == "bad\ufffdname"
        assert payload["blocker"] == "b\ufffd"
        assert payload["files"] == ["f\ufffd.c"]
        assert payload["status"] == "EX\ufffdACT"
        json.dumps(payload, ensure_ascii=False).encode("utf-8")  # must not raise

        gl = Global(
            va=0x2000,
            name="g\udcff",
            decl="d\ud800",
            files=["f\udcff"],
            module="m",
            size=1,
            status="x\ud800",
            owners=["o\udcff"],
            referenced_in=["r\ud800"],
            declared_in=[],
            storage_kind="object\udcff",
            backing="b\ud800",
        )
        gpayload = srv.global_json(gl)
        assert gpayload["name"] == "g\ufffd"
        assert gpayload["owners"] == ["o\ufffd"]
        json.dumps(gpayload, ensure_ascii=False).encode("utf-8")  # must not raise

        vpayload = srv.verify_payload({"verified_at": "2026-01-01\udcff", "effective_match": 1})
        assert vpayload["verified_at"] == "2026-01-01\ufffd"
        json.dumps(vpayload, ensure_ascii=False).encode("utf-8")  # must not raise

    def test_cells_json_omits_only_the_default_span(self) -> None:
        """`span: 1` is the reader default, so it is not spelled; any other
        value keeps its key, in cells_json and _cell_json alike."""
        import recoverage.server as srv
        from recoverage.server import Cell

        def one(span: int) -> Cell:
            return Cell(
                start=0,
                end=16,
                span=span,
                state="exact",
                label="",
                functions=(),
                parent_function=None,
            )

        assert json.loads(srv.cells_json([one(1)])) == [{"start": 0, "end": 16, "state": "exact"}]
        assert srv._cell_json(one(1)) == {"start": 0, "end": 16, "state": "exact"}
        for span in (0, 2, 65535):
            assert json.loads(srv.cells_json([one(span)]))[0]["span"] == span
            assert srv._cell_json(one(span))["span"] == span

    def test_plain_keeps_dict_keys_hashable(self) -> None:
        """A tuple key must stay a valid dict key, not become a list.

        ``_plain`` thaws containers for JSON, but a tuple key turned into a
        list is unhashable and raised ``TypeError: cannot use 'list' as a dict
        key`` when the dict was rebuilt, taking the payload down.  A tuple
        key's string form is what ``json.dumps`` would have failed on too, so
        the key is rendered as its plain string spelling.
        """
        import recoverage.server as srv

        assert srv._plain({("a", "b"): "v"}) == {"['a', 'b']": "v"}
        assert srv._plain({1: "v", "k": "w"}) == {1: "v", "k": "w"}

    def test_section_stats_byte_sums_past_the_spellable_bound_serve_as_none(self) -> None:
        """Ten cells of 10**4299 bytes sum past ``json``'s digit bound.

        Each cell size is a legal TOML int (4300 digits at most), but the
        derived sums in ``_section_stats``/``_summary``/``_section_summary``
        are not: ``json.dumps`` raises ``ValueError`` past 4300 digits, so
        an unguarded sum took ``/stats`` (and ``/data``'s summary) down
        with a 500.  The byte figures serve as ``_plain``'s ``None`` --
        the spelling ``_section_row`` already gives an unspellable size --
        while the counts and the floored percentage stay exact.
        """
        import recoverage.server as srv

        huge = 10**4299
        # Overlapping cells: every end stays a spellable TOML int while the
        # folded byte sums reach 10 * 10**4299.
        cells = [cell(0, huge, "exact") for _ in range(10)]
        snap = _snapshot_for(
            {
                ".text": {
                    "va": 0x1000,
                    "size": huge,
                    "fileOffset": 0,
                    "unitBytes": 1,
                    "columns": 1,
                    "cells": cells,
                }
            },
            functions=[{"va": 0x1000, "name": "f", "status": "EXACT", "size": 1}],
        )
        stats = srv._section_stats(snap)
        section = stats["sections"][".text"]
        assert section["covered_bytes"] is None
        # The declared size is one TOML int of 4300 digits: spellable, kept.
        assert section["total_bytes"] == huge
        assert section["size_bytes"] == huge
        assert section["exact"] == 10
        assert stats["summary"]["coveredBytes"] is None
        assert stats["summary"]["textSize"] == huge
        assert stats["summary"]["coveragePercent"] == 100.0
        per_section = srv._section_summary(snap.sections[".text"])
        assert per_section["coveredBytes"] is None
        assert per_section["exactBytes"] is None
        assert per_section["size"] == huge
        # The whole payload spells: the handlers' encoders must not raise.
        assert isinstance(srv._json_ok({"target": "T", **stats}), bytes)


class TestCoverageReadsAreSideEffectFree:
    """Reading coverage must not write to the directory the operator owns.

    ``_open_db`` opened ``coverage.db`` read-only (``immutable=1``) and took a
    shared advisory lock, so a running dashboard could not corrupt the file a
    build was replacing and left a stray ``.lock`` behind.  The documents need
    neither — the reader only stats and reads them — and that is the property
    worth pinning on this side: a full read path leaves the directory
    byte-identical, so the dashboard can run beside the builder that owns it.
    """

    def test_a_read_leaves_the_directory_untouched(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import recoverage.server as srv

        directory = _coverage_dir(tmp_path, monkeypatch)
        write_coverage(directory, "GAME", {".text": _cell_section(["exact"])})

        def listing() -> dict[str, tuple[int, bytes]]:
            return {
                p.name: (p.stat().st_mtime_ns, p.read_bytes()) for p in sorted(directory.iterdir())
            }

        before = listing()
        srv.coverage_snapshots()
        srv.resolve_targets()
        srv._bucket_row(srv.coverage_for("GAME").sections[".text"])
        assert listing() == before

    def test_the_lock_sidecar_is_not_part_of_the_format(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A ``coverage.db.lock`` left over from the SQLite era is ignored.

        The reader globs ``coverage-*.toml``, so a stale sidecar is neither read
        nor mistaken for a target, and nothing recreates one.
        """
        import recoverage.server as srv

        directory = _coverage_dir(tmp_path, monkeypatch)
        write_coverage(directory, "GAME", {".text": _cell_section(["exact"])})
        (directory / "coverage.db.lock").write_bytes(b"")

        assert srv.db_target_ids() == ["GAME"]
        assert not (directory / "coverage-GAME.toml.lock").exists()


class TestSnapshotIsTheReadPin:
    """A multi-statement read must see ONE build.

    Python's sqlite3 opened a deferred transaction per statement, so a rebuild
    committing between two reads of the same table answered the second from the
    new build; ``read_snapshot`` pinned the version for the whole block instead.
    A snapshot is frozen and memoized on the directory's own stat, so the same
    consistency is held by the type and the reader: two reads inside one
    response get THE SAME snapshot, and a rebuild that lands between them
    cannot be observed by the first one.
    """

    @staticmethod
    def _write(directory: Path, size: int) -> None:
        write_coverage(
            directory,
            "GAME",
            {
                ".text": {
                    "va": 0x1000,
                    "size": size,
                    "fileOffset": 0x200,
                    "unitBytes": 16,
                    "columns": 8,
                    "cells": [cell(0, 16, "exact")],
                }
            },
        )

    def test_a_rebuild_mid_read_is_invisible(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import recoverage.server as srv

        directory = _coverage_dir(tmp_path, monkeypatch)
        self._write(directory, 16)
        pinned = srv.coverage_snapshots()["GAME"]
        before = pinned.sections[".text"].size

        # The rebuild lands between the two reads.  Its size field is longer,
        # so the document's byte count moves even when the rewrite lands in
        # the same mtime tick (NTFS's clock is that coarse).
        self._write(directory, 4096)
        during = pinned.sections[".text"].size
        # Outside the pin the next read sees the committed rebuild.
        after = srv.coverage_snapshots()["GAME"].sections[".text"].size

        assert before == during == 16
        assert after == 4096

    def test_an_unchanged_directory_returns_the_same_snapshot(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The identity is the change token every DB-derived memo keys on."""
        import recoverage.server as srv

        directory = _coverage_dir(tmp_path, monkeypatch)
        self._write(directory, 16)
        assert srv.coverage_snapshots()["GAME"] is srv.coverage_snapshots()["GAME"]

    def test_a_snapshot_cannot_be_mutated(self) -> None:
        """The freeze is what replaces the read transaction: a caller cannot
        publish half of one build alongside half of the next."""
        snap = _snapshot_for({".text": _cell_section(["exact"])})
        with pytest.raises(AttributeError):
            snap.target = "OTHER"  # type: ignore[misc]
        with pytest.raises(TypeError):
            snap.sections[".text"] = None  # type: ignore[index]


class TestSpaFilterControls:
    """The status filters match what the two renderers share.

    A filter name no button offers dims every painted cell and lights none, and
    a pill with no key in the state table isolates nothing: the toolbar, the
    deep link, the dimming pass and Potato Mode all read the same vocabulary.
    """

    def test_both_keys_leave_out_the_same_absent_states(self) -> None:
        from recoverage.potato import _NO_VERDICT

        named = re.search(r"NO_VERDICT[^=]*= new Set\(\[(.*?)\]\)", _web("states.ts"))
        assert named is not None
        assert set(re.findall(r'"([a-z]+)"', named.group(1))) == _NO_VERDICT
        strip = _web("components/StatsStrip.tsx")
        assert "blocks === 0 && !on && NO_VERDICT.has(entry.key) ? null" in strip

    def test_filter_url_names_are_allowlisted(self) -> None:
        from recoverage.potato import FILTER_STATES

        states = _web("states.ts")
        raw = re.search(r"export const FILTER_KEY = \[(.*?)\];", states).group(1)
        keys = set(re.findall(r'"([a-z_]*)"', raw))
        assert keys - {""} == set(FILTER_STATES)

    def test_every_filter_key_has_a_button(self) -> None:
        """The pills come from the shared STATE_FILTERS table, so the check
        reads the table the shell spreads rather than a copy of the keys that
        used to sit in App.tsx. A pill the table drops would leave a filter
        unreachable exactly as before."""
        from recoverage.potato import FILTER_STATES

        states = _web("states.ts")
        raw = re.search(
            r"export const STATE_FILTERS = \[(.*?)\] as const;", states, re.DOTALL
        ).group(1)
        buttons = set(re.findall(r'key: "([a-z_]+)"', raw))
        assert buttons == set(FILTER_STATES)
        strip = _web("components/StatsStrip.tsx")
        assert "STATE_FILTERS.map(" in strip

    def test_each_pill_says_the_legends_word(self) -> None:
        """A pill prints its state's word, the one `STATE_LABEL` gives the same
        slot in the map's readout. It used to print one
        letter with a key line spelling the letters out, which was legible on
        hover, to a screen reader and to nobody reading the toolbar."""
        states = _web("states.ts")
        filters = states.split("export const STATE_FILTERS = [", 1)[1].split("] as const;", 1)[0]
        labels = dict(re.findall(r'key: "([a-z_]+)", label: "([^"]+)"', filters))
        assert len(labels) == 11, "a state the map paints has no pill"
        label_block = states.split("export const STATE_LABEL = [", 1)[1].split("];", 1)[0]
        legend = re.findall(r'"([^"]+)"', label_block)
        raw = re.search(r"export const FILTER_KEY = \[(.*?)\];", states).group(1)
        keys = re.findall(r'"([a-z_]*)"', raw)
        assert labels == dict(zip(keys[1:], legend[1:], strict=True)), (
            "a pill spells a state in words the map's readout does not use"
        )
        strip = _web("components/StatsStrip.tsx")
        assert "{entry.label}" in strip

    def test_the_headline_and_the_key_name_their_units(self) -> None:
        """The headline counts functions by verdict and the key counts blocks,
        with a library function's block under LIBRARY, so EXACT plus RELOC in
        the key is not the matched figure. Each says what it counts."""
        strip = " ".join(_web("components/StatsStrip.tsx").split())
        assert "matched (EXACT or RELOC, library functions included)" in strip
        assert "> All blocks </Button>" in strip

    def test_every_packed_state_survives_a_filter(self) -> None:
        """A "" in FILTER_KEY means the cell is dimmed by every pill and lit by
        none, which is the state the two missing buttons were for."""
        states = _web("states.ts")
        raw = re.search(r"export const FILTER_KEY = \[(.*?)\];", states, re.DOTALL).group(1)
        keys = [value.strip().strip('"') for value in raw.split(",") if value.strip()]
        assert keys[:6] == ["", "exact", "reloc", "near_match", "stub", "padding"]
        assert keys[6:] == ["proven", "problem", "library", "size_mismatch", "data", "thunk"]


class TestSpaDimmedMapSaysSo:
    """A map dimmed to nothing says so, and says what to do about it.

    The moment this answers: a reader picks a status (or types a term) that
    this section happens not to hold, and the lattice goes blank. Dimming
    alone reads as "this section is empty", and the status strip's counts are
    per state over the whole target rather than over the section on screen, so
    neither surface said how much of THIS section was still shown or which of
    the two rules hid the rest. The way back was to find the "All blocks" pill
    or the search box's Clear by eye.

    The caption is the fix, and these pin it from both sides: the map renders
    it from the one count, and the count is walked through the same dim rule
    the paint uses, so the sentence and the picture cannot drift apart.
    """

    def test_the_map_paints_and_the_caption_count_through_one_rule(self) -> None:
        """`CoverageMap.paint` had the dim rule inline and nothing else had it.

        A second spelling of "which block is dimmed" is how the caption and the
        canvas come to disagree: one says three blocks are shown over a
        lattice painting two. The count therefore walks `isDimmed`, and the
        paint calls the same function rather than re-deriving the predicate.
        """
        map_source = _web("components/CoverageMap.tsx")
        assert 'from "@/states"' in map_source
        assert "isDimmed," in map_source, "the paint does not read the shared dim rule"
        # The inline copy the fix removed: an arm the shared rule replaced.
        assert "survivesFilter(states[index]" not in map_source, (
            "the paint re-spells the dim rule inline, so the caption can disagree with it"
        )
        assert "survivesFilter" not in map_source, "the map imports the half-rule directly"

    def test_the_caption_is_rendered_from_the_survivor_count(self) -> None:
        map_source = _web("components/CoverageMap.tsx")
        assert "const summary = useMemo(" in map_source
        assert (
            "dimSummary(visible.lit, visible.total, visible.ground, filters, matchedFns !== null)"
            in map_source
        ), "the caption is not the survivor count it claims to be"
        assert "const visible = useMemo(" in map_source
        # It counts the SAME column the paint reads. `isDimmed` runs once per
        # cell when the filter or the search changes; the paint reads the byte.
        assert "isDimmed(pack.states[i] ?? 0" in map_source
        assert "bucketPlacements(geo, pack, dimmed)" in map_source
        assert "dimmed[index] === 1" in _web("grid/lens.ts")
        # The indexed walk that replaced `dimmed.entries()`: it counts the
        # same column, without allocating an iterator pair per cell.
        assert "for (let index = 0; index < dimmed.length; index += 1)" in map_source
        assert "if (dimmed[index] === 0)" in map_source
        assert "dimmed.entries()" not in map_source.replace("`dimmed.entries()` allocates", ""), (
            "the count walk allocates an iterator and a pair array per cell"
        )

    def test_the_caption_separates_the_undocumented_ground(self, tmp_path: Path) -> None:
        """A status filter never dims the undocumented ground, so those blocks
        are lit without matching it. Counting them as matches put
        "268 of 821 blocks" under a filter whose pill said 0. The
        caption names the ground apart, and says outright when
        nothing matched. A search dims the ground like any other block, so its
        caption is unchanged. Skipped without bun."""
        bun = shutil.which("bun")
        if bun is None:
            skip_or_fail_without_bun()
        cases = [
            # lit, total, groundLit, filters, searching
            (268, 821, 268, ["stub"], False),
            (309, 821, 268, ["exact"], False),
            (41, 821, 0, ["exact"], True),
            (0, 821, 0, ["stub"], False),
            (821, 821, 268, ["stub"], False),
            (1, 1, 1, ["stub"], False),
            (1, 1, 1, [], False),
        ]
        driver = (
            "import { dimSummary } from "
            + json.dumps((WEB_APP / "states.ts").resolve().as_uri())
            + ";\n"
            + "const cases = JSON.parse(await Bun.file(process.argv[2]).text());\n"
            + "console.log(JSON.stringify(cases.map(([l, t, g, f, s]) =>"
            + " dimSummary(l, t, g, new Set(f), s))));\n"
        )
        script = tmp_path / "dim.ts"
        script.write_text(driver, encoding="utf-8")
        payload = tmp_path / "cases.json"
        payload.write_text(json.dumps(cases), encoding="utf-8")
        proc = subprocess.run(
            [bun, "run", str(script), str(payload)],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        assert proc.returncode == 0, f"dimSummary harness failed to run: {proc.stderr}"
        nothing, some, searched, none_lit, full, only_ground, no_filter = json.loads(proc.stdout)
        assert nothing == (
            "No block matches the filter. A filter does not dim the 268 undocumented blocks."
        )
        assert some == (
            "41 of 821 blocks match. The others are dimmed, except the 268 undocumented blocks."
        )
        assert searched == "41 of 821 blocks match. The others are dimmed."
        assert none_lit == "No block matches the filter."
        assert full is None
        # Every block of `.data` can be undocumented: the filter dims none of them.
        assert only_ground == (
            "No block matches the filter. A filter does not dim the 1 undocumented block."
        )
        assert no_filter is None

    def test_the_caption_is_hidden_when_nothing_is_dimmed(self) -> None:
        """The ordinary read of a full map is unchanged: the caption is a
        response to a filter, not furniture beside one."""
        map_source = _web("components/CoverageMap.tsx")
        assert "{summary !== null && (" in map_source
        states = _web("states.ts")
        assert "total === 0 || (lit >= total &&" in states, (
            "a full map would carry a caption saying nothing is dimmed"
        )

    def test_the_caption_names_the_rule_and_offers_the_way_back(self) -> None:
        """An all-dimmed map names what dimmed it, and a button beside the
        sentence undoes each rule that is on."""
        states = _web("states.ts")
        for phrase in ('"the filter"', '"the search"', '"the filter and the search"'):
            assert phrase in states, f"the caption cannot say {phrase}"
        map_source = " ".join(_web("components/CoverageMap.tsx").split())
        assert "onClick={onClearFilters}> Clear filter </Button>" in map_source
        assert "onClick={onClearSearch}> Clear search </Button>" in map_source

    def test_the_caption_counts_through_the_locale_helpers(self) -> None:
        """A figure the page prints by hand is a figure that reads in the C
        locale beside one that reads in the reader's own."""
        states = _web("states.ts")
        block = states.split("export function dimSummary(", 1)[1].split("\n}", 1)[0]
        assert "count(matching)" in block and "count(total)" in block
        assert "toLocaleString" not in block

    def test_the_caption_click_does_not_select_a_block(self) -> None:
        """The caption hangs below the lattice inside the map's own click
        region, so a click on it reached `hitTest` as canvas coordinates.

        The caption's padding sits within the canvas box on a short lattice,
        and a reader reaching for the text selected whatever block was under
        it. The pointer handler now refuses anything outside the canvas rect,
        which also covers the horizontal scroll the wrapper allows.
        """
        map_source = _web("components/CoverageMap.tsx")
        assert "clientY < rect.top ||" in map_source, (
            "a click outside the canvas still reaches the hit test"
        )
        assert "clientY > rect.bottom ||" in map_source
        assert "clientX < rect.left ||" in map_source

    def test_states_takes_only_the_leaf_format_import(self) -> None:
        """`states.ts` is the one spelling of the cell vocabulary and must not
        come to depend on the geometry it describes. `@/lib/format` imports
        nothing, so it cannot close a cycle; anything else would."""
        states = _web("states.ts")
        imports = re.findall(r'^import .* from "(.*?)";', states, re.MULTILINE)
        assert imports == ["@/lib/format"], f"states.ts grew an import: {imports}"


# ── Token auth & security headers ──────────────────────────────────


class TestAuthTokenMatches:
    """_auth_token_matches must accept the right token only, in constant time."""

    def test_correct_token_accepted(self, monkeypatch: Any) -> None:
        import recoverage.server as srv

        monkeypatch.setattr(srv, "_SECURITY_POLICY", security_policy(token="hunter2"))
        assert srv._auth_token_matches("hunter2") is True

    def test_wrong_token_rejected(self, monkeypatch: Any) -> None:
        import recoverage.server as srv

        monkeypatch.setattr(srv, "_SECURITY_POLICY", security_policy(token="hunter2"))
        assert srv._auth_token_matches("hunter3") is False

    def test_empty_config_token_never_matches(self, monkeypatch: Any) -> None:
        """No --token configured means the helper must not authenticate."""
        import recoverage.server as srv

        monkeypatch.setattr(srv, "_SECURITY_POLICY", security_policy(token=""))
        assert srv._auth_token_matches("") is False

    def test_surrogate_credential_is_a_mismatch_not_a_crash(self, monkeypatch: Any) -> None:
        """A credential decoded with surrogateescape must not raise.

        A strict UTF-8 encode raises UnicodeEncodeError on the
        U+DC80..U+DCFF a surrogateescape decode produces, turning a wrong
        token into a 500 instead of a 401.
        """
        import recoverage.server as srv

        monkeypatch.setattr(srv, "_SECURITY_POLICY", security_policy(token="hunter2"))
        assert srv._auth_token_matches("hunter\udcff") is False

    def test_surrogate_token_matches_its_own_byte(self, monkeypatch: Any) -> None:
        """A configured token holding a non-UTF-8 byte matches that byte."""
        import recoverage.server as srv

        monkeypatch.setattr(srv, "_SECURITY_POLICY", security_policy(token="hunter\udcff"))
        assert srv._auth_token_matches("hunter\udcff") is True
        assert srv._auth_token_matches("hunterÿ") is False


class TestTokenAuthEndpoint:
    """WSGI-level behavior of the --token gate, incl. guess throttling."""

    @pytest.fixture(autouse=True)
    def _token(self, monkeypatch: Any) -> None:
        import recoverage.server as srv

        monkeypatch.setattr(srv, "_SECURITY_POLICY", security_policy(token="unit-test-token"))
        yield
        srv._clear_auth_failures(WSGI_PEER)

    def test_missing_token_is_401(self) -> None:
        import json

        from conftest import wsgi_get

        status, _headers, body = wsgi_get("/api/health")
        assert status.startswith("401")
        payload = json.loads(body)
        assert payload["error"] == "unauthorized"
        assert payload["code"] == "unauthorized"
        assert payload["detail"] == "missing or invalid token"

    def test_failed_auth_is_audit_logged(self, caplog: pytest.LogCaptureFixture) -> None:
        """A rejected token attempt must leave an audit trail (brute-force
        visibility) without ever logging the attempted token value."""
        from conftest import wsgi_get

        with caplog.at_level(logging.WARNING, logger="recoverage"):
            wsgi_get("/api/health", headers={"Authorization": "Bearer wrong-guess-123"})
        warnings = [r for r in caplog.records if r.levelno == logging.WARNING]
        assert any("invalid auth token" in r.getMessage() for r in warnings)
        assert all("wrong-guess-123" not in r.getMessage() for r in caplog.records)

    def test_bearer_token_accepted(self) -> None:
        import json

        from conftest import wsgi_get

        status, _headers, body = wsgi_get(
            "/api/health", headers={"Authorization": "Bearer unit-test-token"}
        )
        assert status.startswith("200")
        # The health payload itself, not an error envelope a 200 could carry.
        payload = json.loads(body)
        assert payload["status"] == "healthy"
        assert payload["version"]

    @pytest.mark.parametrize(
        ("path", "content_type", "magic"),
        [
            ("/archivo.woff2", "font/woff2", b"wOF2"),
            ("/jetbrains-mono.woff2", "font/woff2", b"wOF2"),
            ("/favicon.svg", "image/svg+xml", b"<svg"),
        ],
    )
    def test_the_brand_fonts_answer_without_a_token(
        self, path: str, content_type: str, magic: bytes
    ) -> None:
        """The 401 and browser-error pages draw in these, and a peer reading
        one has no token; the favicon is a committed brand asset on the same
        argument (no project data), so the error tab carries the mark."""
        from conftest import wsgi_get

        import recoverage.server as srv

        failures = srv.metrics.AUTH.snapshot()["failures"]
        status, headers, body = wsgi_get(path, headers={"Accept": "*/*"})
        assert status.startswith("200"), status
        assert headers.get("Content-Type") == content_type
        assert body[:4] == magic
        # A font fetch is not a guess at the token: it charges no failure.
        assert not srv._auth_failures.get(WSGI_PEER)
        assert srv.metrics.AUTH.snapshot()["failures"] == failures

    @pytest.mark.parametrize("path", ["/style.css", "/app.js", "/highlight.js", "/potato"])
    def test_every_other_asset_stays_gated(self, path: str) -> None:
        from conftest import decode_body, wsgi_get

        status, headers, body = wsgi_get(path)
        assert status.startswith("401"), (path, status)
        # The auth arm's envelope, not any 401: a gate that refused every
        # request (including the font above) would pass on status alone.
        data = json.loads(decode_body(body, headers))
        assert data["code"] == "unauthorized"

    def test_rate_limit_after_max_failures(self) -> None:
        from conftest import wsgi_get

        from recoverage.server import _AUTH_FAIL_MAX

        codes = []
        for _ in range(_AUTH_FAIL_MAX + 2):
            status, _, _ = wsgi_get("/api/health")
            codes.append(status.split()[0])
        assert codes[:_AUTH_FAIL_MAX] == ["401"] * _AUTH_FAIL_MAX
        assert all(c == "429" for c in codes[_AUTH_FAIL_MAX:])

    def test_query_param_token_accepted(self) -> None:
        """The documented share-link flow: /?token=<token> authenticates."""
        import json

        from conftest import wsgi_get

        status, _headers, body = wsgi_get("/api/health?token=unit-test-token")
        assert status.startswith("200")
        assert json.loads(body)["status"] == "healthy"

    def test_cookie_token_accepted(self) -> None:
        """After the SPA cookie is set, plain navigation authenticates."""
        import json

        from conftest import wsgi_get

        status, _headers, body = wsgi_get(
            "/api/health", headers={"Cookie": "recoverage_token=unit-test-token"}
        )
        assert status.startswith("200")
        assert json.loads(body)["status"] == "healthy"

    def test_the_cookie_the_page_sets_is_the_one_the_gate_reads(self) -> None:
        """The share-link round trip, end to end and by NAME rather than by literal.

        ``/?token=`` is the only way a browser hands this dashboard a
        credential, and the cookie that request sets is the only thing carrying
        it to the fetches and the relative links that follow. The two
        neighbouring cases each pin ONE half with the literal cookie name, so a
        rename of either side alone leaves both green: a writer that emits a
        different name authenticates nothing, and a reader that looks for a
        different one 401s a perfectly good cookie. This case takes the name
        off the ``Set-Cookie`` the server actually produced and presents it
        back, which is the one comparison that can fail.
        """
        import http.cookies

        from conftest import wsgi_get

        import recoverage.server as srv

        status, headers, _ = wsgi_get("/?token=unit-test-token")
        assert status.startswith("200")
        raw = headers.get("Set-Cookie", "")
        assert raw, "the share-link request set no cookie"
        jar = http.cookies.SimpleCookie()
        jar.load(raw)
        morsel = jar.get(srv.AUTH_COOKIE_NAME)
        assert morsel is not None, f"{raw!r} carries no cookie under the shared name"
        assert morsel.value == "unit-test-token", morsel.value
        assert morsel["httponly"], raw

        # The cookie exactly as emitted authenticates the next request.
        status, _, _ = wsgi_get("/api/health", headers={"Cookie": morsel.OutputString()})
        assert status.startswith("200"), status
        # And the SAME value under a name the server does not write is a
        # refusal: the pair is one name, so a second spelling is a bypass.
        other = http.cookies.SimpleCookie()
        other["not_the_name_the_server_writes"] = "unit-test-token"
        wrong_name = other["not_the_name_the_server_writes"].OutputString()
        status, _, _ = wsgi_get("/api/health", headers={"Cookie": wrong_name})
        assert status.startswith("401"), status

    def test_ui_route_gets_html_401_page(self) -> None:
        """A browser asking for a page gets the human-readable 401 page,
        not a raw JSON blob with no instructions."""
        from conftest import wsgi_get

        status, headers, body = wsgi_get("/", headers={"Accept": "text/html"})
        assert status.startswith("401")
        assert "text/html" in headers.get("Content-Type", "")
        assert headers.get("Cache-Control") == "no-store"
        assert b"Access token required" in body

    def test_html_401_page_is_compressed_and_varies(self) -> None:
        """The 401 page is an HTML body like `_html_error`'s: compressed on
        the dynamic path when the client negotiates an encoding, identity
        otherwise, and `Vary: Accept-Encoding` either way so a shared cache
        cannot hand one client's body to another."""
        from conftest import wsgi_get

        import recoverage.server as srv

        status, headers, body = wsgi_get(
            "/",
            headers={"Accept": "text/html", "Accept-Encoding": "zstd, br, gzip"},
        )
        assert status.startswith("401")
        assert headers.get("Vary") == "Accept-Encoding", headers
        assert headers.get("Content-Encoding"), headers
        assert b"Access token required" not in body
        assert len(body) < len(srv._UNAUTHORIZED_HTML)
        status, headers, body = wsgi_get("/", headers={"Accept": "text/html"})
        assert status.startswith("401")
        assert headers.get("Vary") == "Accept-Encoding", headers
        assert not headers.get("Content-Encoding"), headers
        assert b"Access token required" in body

    def test_api_route_stays_json_401_despite_html_accept(self) -> None:
        """API consumers keep the JSON error contract even when they send
        Accept: text/html — only UI routes get the page."""
        from conftest import wsgi_get

        status, headers, body = wsgi_get(
            "/api/health",
            headers={"Accept": "text/html,application/xhtml+xml"},
        )
        assert status.startswith("401")
        assert headers.get("Content-Type", "").startswith("application/json")
        data = json.loads(body)
        assert data["code"] == "unauthorized"

    def test_valid_token_on_index_sets_httponly_cookie(self) -> None:
        """Opening / as /?token=<token> must set the SPA's HttpOnly cookie."""
        from conftest import wsgi_get

        status, headers, _ = wsgi_get("/?token=unit-test-token")
        assert status.startswith("200")
        cookie = headers.get("Set-Cookie", "")
        assert "recoverage_token=" in cookie
        assert "HttpOnly" in cookie

    def test_valid_token_on_potato_sets_httponly_cookie(self) -> None:
        """Potato Mode links are relative, so the share-link token has to
        survive the first click — the page itself must set the same cookie the
        SPA shell does.  Without it /potato?token=... rendered once and every
        link on it answered the 401 page."""
        from conftest import wsgi_get

        status, headers, _ = wsgi_get("/potato?target=FAKEDLL&token=unit-test-token")
        assert status.startswith("200")
        cookie = headers.get("Set-Cookie", "")
        assert "recoverage_token=" in cookie
        assert "HttpOnly" in cookie

    def test_potato_without_a_token_sets_no_cookie(self, monkeypatch: Any) -> None:
        """Cookie-setting is a no-op on an unauthenticated request, so a
        browser that visits /potato with no --token in play never gets one."""
        from conftest import wsgi_get

        import recoverage.server as srv

        # The class fixture installs a token; this test runs without one.
        monkeypatch.setattr(srv, "_SECURITY_POLICY", security_policy())
        status, headers, _ = wsgi_get("/potato?target=FAKEDLL&token=anything")
        assert status.startswith("200")
        assert "Set-Cookie" not in headers


def _concrete_path(rule: str) -> str:
    """A path a Bottle ``rule`` actually matches, for a structural route sweep.

    Every ``<placeholder>`` becomes a single ``sample`` segment; a
    ``<name:re:...>`` placeholder takes the first alternative of its own
    filter, because a value the regex does not match would 404 the route out
    of the sweep and hide the assertion it is there to make.
    """

    def substitute(match: re.Match[str]) -> str:
        token = match.group(0)
        if ":re:" not in token:
            return "sample"
        return re.split(r"\|", token.split(":re:", 1)[1])[0].replace("\\", "")

    return re.sub(r"<[^>]+>", substitute, rule)


class TestEveryRouteIsBehindTheTokenGate:
    """The deny side of the matrix, pinned over the whole route table.

    ``_require_auth`` is a ``before_request`` hook on the one shared Bottle
    app, so every route it serves is behind the gate by construction.  The
    per-route tests sample that (a page, the API, Potato), which cannot
    notice an endpoint added later off the hook chain: the route is mounted,
    nothing refuses it, and the suite stays green.  This enumerates
    ``app.routes`` instead, so a new route has to earn its 401 like the rest.
    """

    @pytest.fixture(autouse=True)
    def _token(self, monkeypatch: Any) -> None:
        import recoverage.server as srv

        monkeypatch.setattr(srv, "_SECURITY_POLICY", security_policy(token="unit-test-token"))
        yield
        srv._clear_auth_failures(WSGI_PEER)

    def test_no_route_serves_an_unauthenticated_request(self) -> None:
        from conftest import wsgi_request

        from recoverage.server import app

        served: list[str] = []
        for route in app.routes:
            path = _concrete_path(route.rule)
            for method in route.method:
                # No Origin and no Access-Control-Request-Method, so the
                # CORS preflight exemption cannot answer for any of these:
                # the exemption is for the handshake, not the route behind it.
                status, _, _ = wsgi_request(method, path)
                served.append(f"{method} {path}")
                # 429 once the sweep outruns the failed-token window, which is
                # the gate answering as designed, not a served route.
                assert status.startswith(("401", "429")), (
                    f"{method} {path} answered {status} with no token; "
                    "every route must be behind _require_auth"
                )
        # A rule table that emptied (a rename, a mis-scoped import) would
        # satisfy the loop above without testing anything.
        assert len(served) >= 20, f"route sweep covered only {sorted(served)}"

    def test_the_same_routes_answer_200_with_the_token(self) -> None:
        """The sweep above is only evidence because each route also works.

        Without it, a table of rules the router never dispatches would pass
        the 401 assertion by 404ing everything. The status is pinned to 2xx
        rather than merely "not refused": a route that raised on every
        request answers 500, and a gate that turned into a blanket refusal
        answers 401, and both say nothing about the route behind it. 405
        counts as dispatchable for the same reason: the router matched the
        rule and declined the method, which a 404 does not do.
        """
        from conftest import wsgi_request

        from recoverage.server import app

        auth = {"Authorization": "Bearer unit-test-token"}
        served: list[str] = []
        for route in app.routes:
            path = _concrete_path(route.rule)
            method = next(iter(route.method))
            status, _, _ = wsgi_request(method, path, headers=auth)
            served.append(f"{method} {path}")
            assert status.startswith(("2", "405")), (
                f"{method} {path} is unroutable or broken ({status}) but registered"
            )
        assert len(served) >= 20, f"route sweep covered only {sorted(served)}"


class TestUnauthorizedPageMatchesTheTokenLayer:
    """The 401 page is painted from the SPA's tokens, not a private palette.

    It is a page of this product, served before anyone has authenticated, and
    it is written as a byte string because it has to answer with no stylesheet
    and no bundle. A colour hand-typed into it is therefore a colour nothing
    else in the project can find, which is how a lockout page ends up a
    different brand from the dashboard that serves it. Each colour has to be a
    `light-dark()` pair the token layer already publishes, so the page follows
    the OS theme the way the dashboard does, and it prints the faces the rest
    of the product uses.
    """

    @staticmethod
    def _page() -> str:
        from recoverage.server import _UNAUTHORIZED_HTML

        return _UNAUTHORIZED_HTML.decode("utf-8")

    def test_every_colour_on_the_page_is_a_token_pair(self) -> None:
        published = set(_token_pairs().values())
        used = {
            (light.lower(), dark.lower())
            for light, dark in re.findall(
                r"light-dark\((#[0-9a-fA-F]{6}),(#[0-9a-fA-F]{6})\)", self._page()
            )
        }
        assert used, "the 401 page painted no colour at all"
        assert used <= published, (
            f"401 page colours not in the token layer: {sorted(used - published)}"
        )
        bare = re.sub(r"light-dark\([^)]*\)", "", self._page())
        # The theme-color metas are the one spelling outside light-dark():
        # a <meta> cannot take a light-dark() value, so each scheme is named
        # by its own meta, and each half has to be the token it names (bg).
        bg = _token_pairs()["bg"]
        themed = re.findall(
            r'<meta name="theme-color" media="\(prefers-color-scheme: (light|dark)\)" '
            r'content="(#[0-9a-fA-F]{6})">',
            self._page(),
        )
        assert {scheme for scheme, _ in themed} == {"light", "dark"}, themed
        for scheme, value in themed:
            expected = bg[0] if scheme == "light" else bg[1]
            assert value.lower() == expected, f"theme-color {scheme} is not --color-bg"
            bare = bare.replace(value, "")
        assert re.findall(r"#[0-9a-fA-F]{3,8}\b", bare) == [], "a colour outside light-dark()"

    def test_the_page_follows_the_os_theme(self) -> None:
        page = self._page()
        assert '<meta name="color-scheme" content="light dark">' in page
        assert "color-scheme:light dark" in page

    def test_the_page_prints_the_product_faces(self) -> None:
        from recoverage.potato import MONO_FONT, SANS_FONT

        page = self._page()
        assert f"font:1rem/calc(22 / 14) {SANS_FONT.replace(', ', ',')}" in page
        assert f"font-family:{MONO_FONT.replace(', ', ',')}" in page
        assert "system-ui" not in page

    def test_the_page_carries_the_word_spacing_of_its_faces(self) -> None:
        """The page loads no token file, so it repeats the two values and resets code."""
        tokens = _web("system/tokens.css")
        page = self._page()
        for name, rule in (("text", r"body\{[^}]*"), ("display", r"\.brand,h1\{[^}]*")):
            value = re.search(rf"--word-spacing-{name}: 0(\.\d+em);", tokens)
            assert value is not None, f"tokens.css declares no --word-spacing-{name}"
            assert re.search(rf"{rule}word-spacing:{re.escape(value.group(1))}[;}}]", page), name
        assert re.search(r"body\{[^}]*text-rendering:geometricPrecision[;}]", page)
        assert re.search(r"code\{[^}]*word-spacing:0\}", page)
        # The brand's rule for WebKit, which leaves that space out of an underline.
        assert "@supports (hanging-punctuation:first){a{word-spacing:0}}" in page

    def test_the_page_loads_the_faces_it_names_from_ungated_paths(self) -> None:
        from recoverage.server import _UNGATED_ASSETS

        loaded = set(re.findall(r'@font-face\{[^}]*src:url\("([^"]+)"\)', self._page()))
        assert loaded == {"/archivo.woff2", "/archivo-display.woff2", "/jetbrains-mono.woff2"}
        assert loaded <= _UNGATED_ASSETS, "a face the 401 page loads sits behind the gate"

    def test_the_page_uses_no_obsolete_markup(self) -> None:
        page = self._page().lower()
        for tag in ("<font", "<tt", "<table", "bgcolor=", "align="):
            assert tag not in page, tag

    def test_the_page_still_explains_the_share_link(self) -> None:
        page = self._page()
        assert "Access token required" in page
        assert "?token=YOUR_TOKEN" in page

    def test_the_page_carries_the_product_mark_and_tab_icon(self) -> None:
        """The lockout page is recognised before it is read.

        It is the one page a locked-out operator sees, so it draws the mark
        beside the wordmark, as `html_error` does, and links the tab icon every
        other surface carries. Both are `/favicon.svg`, which rides
        `_UNGATED_ASSETS`, so naming it here cannot 401."""
        from recoverage.server import _UNGATED_ASSETS

        page = self._page()
        assert '<link rel="icon" href="/favicon.svg" type="image/svg+xml">' in page
        assert "/favicon.svg" in _UNGATED_ASSETS
        assert '<img src="/favicon.svg" width="32" height="32" alt="">recoverage' in page

    def test_the_page_carries_the_large_share_card(self) -> None:
        """The lockout page previews at the size its 1200x630 card earns.

        ``summary`` crops that drawing to a thumbnail; the card is a large
        image, so the page names its type and dimensions and the twitter
        image beside it, matching the shell and Potato Mode rather than
        inventing a third preview shape."""
        page = self._page()
        assert '<meta property="og:image:type" content="image/svg+xml">' in page
        assert '<meta property="og:image:width" content="1200">' in page
        assert '<meta property="og:image:height" content="630">' in page
        assert '<meta name="twitter:card" content="summary_large_image">' in page
        assert '<meta name="twitter:image" content="/og-image.svg">' in page

    def test_the_page_code_box_takes_the_card_corner(self) -> None:
        """The one boxed element before login has the corner every card has."""
        assert "--radius-card: 8px;" in _web("system/tokens.css")
        page = self._page()
        assert "border-radius:8px" in page
        assert set(re.findall(r"border-radius:([^;}]+)", page)) == {"8px"}


class TestCorsPreflightBypassesTheTokenGate:
    """A CORS preflight carries no credentials, so the gate must not apply.

    A browser sends ``Origin`` and ``Access-Control-Request-Method`` on the
    preflight and withholds every credential, so a token-gated server that
    answered 401 killed the ``--cors`` + ``--token`` combination the API
    documents: the browser aborted at the handshake and never sent the
    request.  Only the handshake is exempt; the request it precedes is
    authenticated by the same gate, which is what these tests pin.
    """

    @pytest.fixture(autouse=True)
    def _cors(self, monkeypatch: Any) -> None:
        import recoverage.server as srv

        monkeypatch.setattr(
            srv,
            "_SECURITY_POLICY",
            security_policy(cors=True, origins=("http://localhost:5173",), token="unit-test-token"),
        )
        yield
        srv._clear_auth_failures(WSGI_PEER)

    def test_preflight_without_credentials_is_answered(self) -> None:
        from conftest import wsgi_request

        status, headers, _ = wsgi_request(
            "OPTIONS",
            "/api/health",
            headers={
                "Origin": "http://localhost:5173",
                "Access-Control-Request-Method": "GET",
            },
        )
        assert status.startswith("200")
        assert headers.get("Access-Control-Allow-Origin") == "http://localhost:5173"

    def test_the_request_the_preflight_precedes_is_still_gated(self) -> None:
        """The exemption covers the handshake, not the work it authorises."""
        from conftest import decode_body, wsgi_get

        status, headers, body = wsgi_get("/api/health", headers={"Origin": "http://localhost:5173"})
        assert status.startswith("401")
        data = json.loads(decode_body(body, headers))
        assert data["code"] == "unauthorized"

    def test_bare_options_is_not_a_preflight_and_stays_gated(self) -> None:
        """Without the Origin/A-C-R-M pair this is a plain OPTIONS request.

        A client that can name both headers gets the empty preflight body; it
        must not thereby read anything, so the gate holds for a request that
        merely shares the verb.
        """
        from conftest import decode_body, wsgi_request

        status, headers, body = wsgi_request("OPTIONS", "/api/health")
        assert status.startswith("401")
        data = json.loads(decode_body(body, headers))
        assert data["code"] == "unauthorized"

    def test_the_exemption_does_not_leak_a_privileged_route(self) -> None:
        """A preflight for the one state-changing route reveals nothing.

        ``/api/regen`` answers a preflight from the same catch-all that
        answers every path, so the verb a cross-origin page asks about is not
        a capability it can then exercise.
        """
        from conftest import wsgi_request

        status, _headers, body = wsgi_request(
            "OPTIONS",
            "/api/regen",
            headers={
                "Origin": "http://localhost:5173",
                "Access-Control-Request-Method": "POST",
            },
        )
        assert status.startswith("200")
        assert body == b""
        assert "regen" not in body.decode("utf-8", "replace")

    def test_exempt_preflight_does_not_clear_the_failure_window(self) -> None:
        """An unauthenticated preflight must not count as a good credential.

        ``_clear_auth_failures`` runs only on a verified token; if the
        exemption reached it, any client could reset the brute-force window
        with a header pair it controls.
        """
        from conftest import wsgi_request

        import recoverage.server as srv

        wsgi_request(
            "OPTIONS",
            "/api/health",
            headers={
                "Origin": "http://localhost:5173",
                "Access-Control-Request-Method": "GET",
            },
        )
        assert len(srv._auth_failures) == 0
        # A real bad credential still records, so the window still fills.
        status, _, _ = wsgi_request("GET", "/api/health")
        assert status.startswith("401")
        assert len(srv._auth_failures) == 1


class TestAuthFailureLimiter:
    """Unit behavior of the failure window."""

    # Far above what the in-process burst below needs, low enough that a wedged
    # worker fails the test instead of stalling the run.
    _WORKER_TIMEOUT_SECONDS = 30.0

    def test_success_clears_failures(self, monkeypatch: Any) -> None:
        """A request carrying the right token empties a FULL window.  Only
        _require_auth calls _clear_auth_failures, so the assertion is made
        after a real WSGI request: calling the helper here instead would stay
        green with the production call deleted."""
        from conftest import wsgi_get

        import recoverage.server as srv

        monkeypatch.setattr(srv, "_SECURITY_POLICY", security_policy(token="tok"))
        try:
            for _ in range(srv._AUTH_FAIL_MAX):
                srv._auth_throttle(WSGI_PEER, time.monotonic(), reserve_slot=True)
            # The window is full, so the next failure is a 429 ...
            assert srv._auth_throttle(WSGI_PEER, time.monotonic(), reserve_slot=False)
            status, _, _ = wsgi_get("/api/health?token=tok")
            assert status.startswith("200")
            # ... and the verified request wiped the slate.
            assert not srv._auth_throttle(WSGI_PEER, time.monotonic(), reserve_slot=False)
        finally:
            srv._clear_auth_failures(WSGI_PEER)

    def test_old_entries_expire_from_window(self) -> None:
        import recoverage.server as srv

        try:
            old = time.monotonic() - srv._AUTH_FAIL_WINDOW_SECONDS * 2
            for _ in range(srv._AUTH_FAIL_MAX):
                srv._auth_throttle(WSGI_PEER, old, reserve_slot=True)
            assert not srv._auth_throttle(WSGI_PEER, time.monotonic(), reserve_slot=False)
        finally:
            srv._clear_auth_failures(WSGI_PEER)

    def test_concurrent_reserves_never_exceed_cap(self) -> None:
        """A burst of simultaneous bad-token requests must not slip past the
        cap: the cap check and the slot append share one critical section
        (_auth_throttle), so exactly _AUTH_FAIL_MAX reservations succeed no
        matter how many threads race the window.

        A wedged worker must FAIL the test, never hang the run: the barrier
        bounds how long the workers wait for one another and the join bounds
        how long this test waits for them.  Each worker flags its own Event
        after recording, so a worker that died without recording is caught
        too (Thread.ident cannot detect that: start() sets it permanently).
        """
        import recoverage.server as srv

        workers = srv._AUTH_FAIL_MAX * 6
        barrier = threading.Barrier(workers)
        reserved: list[bool] = []
        lock = threading.Lock()
        done = [threading.Event() for _ in range(workers)]

        def worker(finished: threading.Event) -> None:
            barrier.wait(timeout=self._WORKER_TIMEOUT_SECONDS)
            got = srv._auth_throttle(WSGI_PEER, time.monotonic(), reserve_slot=True)
            with lock:
                reserved.append(got)
            finished.set()

        threads = [threading.Thread(target=worker, args=(ev,)) for ev in done]
        try:
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=self._WORKER_TIMEOUT_SECONDS)
        finally:
            srv._clear_auth_failures(WSGI_PEER)

        assert [t for t in threads if t.is_alive()] == [], "worker thread wedged"
        assert all(ev.is_set() for ev in done)
        assert len(reserved) == workers
        assert reserved.count(False) == srv._AUTH_FAIL_MAX
        assert reserved.count(True) == workers - srv._AUTH_FAIL_MAX


class TestSnapshotIndexHoldsOneSnapshotsWorkingSet:
    """The per-snapshot derived-index memo must be able to hold ONE snapshot.

    Two constraints meet here and a literal bound can only satisfy one of them
    by luck.  A page that searches, opens a cell and hits the batch endpoint
    touches every kind, and the bound this replaces was smaller than the kind
    count, so the store evicted entries a request had just built: the second
    identical pass rebuilt all six, re-folding every row of a 50k-function
    array each time.  A memo that cannot hit is worse than none, because it
    reads as one.  The bound is therefore written as a function of the kind
    count (server._SNAPSHOT_INDEX_MAX), and this is what fails when a new kind
    is added without it.
    """

    def test_one_snapshots_working_set_survives_a_second_pass(self, tmp_path: Path) -> None:
        import recoverage.server as srv

        write_coverage(tmp_path / "db", "T", {".text": _cell_section(["exact"])})
        snapshot = load_coverage_from(tmp_path / "db", "T")

        kinds = sorted(srv._SNAPSHOT_INDEX_KINDS)
        assert kinds, "the kind list went empty, so the bound under it means nothing"

        srv._SNAPSHOT_INDEX.clear()
        built: list[str] = []

        def builder(kind: str) -> Any:
            built.append(kind)
            return {kind: kind}

        for kind in kinds:
            srv._snapshot_index(snapshot, kind, lambda k=kind: builder(k))
        assert len(built) == len(kinds)

        # The same sweep again, with the builders still wired: everything the
        # first pass built is still resident, so nothing is rebuilt.
        built.clear()
        for kind in kinds:
            srv._snapshot_index(snapshot, kind, lambda k=kind: builder(k))
        assert built == [], (
            f"a second pass over one snapshot rebuilt {built}: the bound "
            f"({srv._SNAPSHOT_INDEX_MAX}) cannot hold the working set of one "
            f"snapshot ({len(kinds)} kinds), so this memo never hits"
        )

    def test_dead_build_claims_cannot_grow_the_claim_map_without_bound(
        self, tmp_path: Path
    ) -> None:
        """At the claim ceiling a caller builds unclaimed instead of filing.

        A claim whose builder was killed between claiming and publishing
        is reclaimed only by a follower of the same key, so claims filed
        for snapshots a rebuild superseded accumulate for the life of
        the process unless filing stops at the ceiling.  There the value
        is still built (a pure fold of the snapshot) and returned, filed
        nowhere: a duplicate build costs time, never correctness.
        """
        import recoverage.server as srv

        write_coverage(tmp_path / "db", "T", {".text": _cell_section(["exact"])})
        snapshot = load_coverage_from(tmp_path / "db", "T")

        srv._SNAPSHOT_INDEX.clear()
        with srv._SNAPSHOT_INDEX_LOCK:
            srv._SNAPSHOT_INDEX_BUILDING.clear()
            for n in range(srv._SNAPSHOT_INDEX_BUILDING_MAX):
                srv._SNAPSHOT_INDEX_BUILDING[(n, "summary")] = (n, threading.Event())
        try:
            built = srv._snapshot_index(snapshot, "dead-claim-kind", lambda: {"k": 1})
            assert built == {"k": 1}
            with srv._SNAPSHOT_INDEX_LOCK:
                assert len(srv._SNAPSHOT_INDEX_BUILDING) == srv._SNAPSHOT_INDEX_BUILDING_MAX
        finally:
            with srv._SNAPSHOT_INDEX_LOCK:
                srv._SNAPSHOT_INDEX_BUILDING.clear()
            srv._SNAPSHOT_INDEX.clear()

    def test_the_bound_covers_every_kind_the_routes_ask_for(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The kind list is the bound's input, so it must not fall behind.

        ``_SNAPSHOT_INDEX_MAX`` is derived from ``_SNAPSHOT_INDEX_KINDS`` so
        that adding a kind widens the bound instead of quietly making the memo
        smaller than its working set.  The kinds are recorded from the routes a
        page, a search, a batch and a name lookup drive, so a kind passed
        through a variable (the name indices) is seen too.

        Gated on ``HAS_DB`` this verdict skipped inside a real project --
        the only checkout where a merge verdict is read -- so a kind added
        to the Literal without the bound (or a route that stopped asking
        for the two name indices) passed there with every assertion
        behind the skip.  The routes run against this test's own
        documents instead: the fixture document is written here and
        ``RECOVERAGE_SNAPSHOTS`` points at it, so the gate decides on
        every machine rather than on the absence of a project.
        """
        from conftest import wsgi_get, wsgi_post
        from coverage_fixture import FUNCTIONS, GLOBALS

        import recoverage.server as srv

        directory = tmp_path / "db"
        write_coverage(
            directory,
            "T",
            {".text": _cell_section(["exact"])},
            functions=FUNCTIONS,
            globals_=GLOBALS,
        )
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(directory))
        clear_target_cache()

        asked: set[str] = set()
        real = srv._snapshot_index

        def recording(snap: Any, kind: Any, build: Any) -> Any:
            asked.add(kind)
            return real(snap, kind, build)

        monkeypatch.setattr(srv, "_snapshot_index", recording)
        target = "T"
        function_name, global_name = FUNCTIONS[0]["name"], GLOBALS[0]["name"]
        for path in (
            f"/api/targets/{target}/stats",
            f"/api/targets/{target}/data?section=.text",
            f"/api/targets/{target}/functions?search=func",
            f"/api/targets/{target}/functions/{function_name}",
            f"/api/targets/{target}/functions/{global_name}",
            f"/potato?target={target}&section=.text&search=func&idx=0",
        ):
            status, _headers, _body = wsgi_get(path)
            assert status.startswith("200"), (path, status)
        status, _headers, _body = wsgi_post(
            f"/api/targets/{target}/functions",
            headers={"Content-Type": "application/json"},
            body=json.dumps({"vas": [FUNCTIONS[0]["va"], GLOBALS[0]["va"]]}),
        )
        assert status.startswith("200"), status
        assert {"functions_by_name", "globals_by_name"} <= asked, asked
        missing = asked - set(srv._SNAPSHOT_INDEX_KINDS)
        assert not missing, (
            "these kinds are memoized but absent from _SNAPSHOT_INDEX_KINDS, "
            "so the bound does not account for them: " + ", ".join(sorted(missing))
        )

    def test_two_snapshots_still_fit(self) -> None:
        """Two is the reason for the multiplier: a superseding build lands
        somewhere while the build a request is serving is still being read."""
        import recoverage.server as srv

        kinds = srv._SNAPSHOT_INDEX_KINDS
        snapshots_held = srv._SNAPSHOT_INDEX_MAX // max(len(kinds), 1)
        assert snapshots_held >= 2, (
            f"the bound holds {snapshots_held} snapshot(s) of {len(kinds)} "
            "kinds; two are needed so a superseding build lands somewhere "
            "while the build a request is serving is still being read"
        )


class TestEvictOldest:
    """Bounded-cache arithmetic shared by the /data memo and Potato cells
    memo: callers invoke it BEFORE inserting, so at-capacity caches shed
    exactly one entry."""

    def test_under_cap_is_noop(self) -> None:
        from recoverage.server import _evict_oldest

        cache = dict.fromkeys(range(5))
        _evict_oldest(cache, 8)
        assert len(cache) == 5
        # Length alone also passes a wrong-eviction bug that drops the
        # newest entry, or evicts-and-restores a different key: under cap
        # nothing may leave, in any order.
        assert list(cache) == list(range(5))

    def test_empty_cache_is_noop(self) -> None:
        from recoverage.server import _evict_oldest

        cache: dict[int, int] = {}
        _evict_oldest(cache, 8)
        assert cache == {}

    def test_at_cap_evicts_single_oldest(self) -> None:
        from recoverage.server import _evict_oldest

        cache = dict.fromkeys(range(8))
        _evict_oldest(cache, 8)
        assert len(cache) == 7
        assert 0 not in cache  # insertion-order oldest dropped first

    def test_far_over_cap_drops_down_below_cap(self) -> None:
        from recoverage.server import _evict_oldest

        cache = dict.fromkeys(range(20))
        _evict_oldest(cache, 8)
        assert len(cache) < 8
        assert set(cache) == set(range(13, 20))  # newest kept, oldest gone


class TestStaticAssetRevalidation:
    """Static assets answer If-None-Match with a 304 and no body.

    Cache-Control is no-cache, so the browser revalidates on every load; with
    no validator the only answer was the full body again (45 KB of hljs.min.js
    per visit). The ETag must be stable
    across requests, distinct per encoding, and must reject a stale tag.

    wsgiref title-cases header names on the way out, so the tag arrives as
    "Etag"; HTTP field names are case-insensitive either way.
    """

    def test_asset_carries_an_etag(self) -> None:
        from conftest import wsgi_get

        status, headers, body = wsgi_get("/app.js", headers={"Accept-Encoding": "gzip"})
        assert status == "200 OK"
        assert headers["Etag"]
        assert body

    def test_identity_encoding_carries_the_same_contract(self) -> None:
        """The one-hour lifetime + strong ETag contract is the asset's, not
        the negotiated encoding's: a client that names no shared encoding
        gets bottle's static_file, and it sends no validator at all."""
        from conftest import wsgi_get

        status, headers, body = wsgi_get("/app.js", headers={"Accept-Encoding": "identity"})
        assert status == "200 OK"
        assert body
        etag = headers["Etag"]
        assert etag
        assert headers["Cache-Control"] == "public, max-age=3600, stale-while-revalidate=86400"
        status_304, headers_304, body_304 = wsgi_get(
            "/app.js", headers={"Accept-Encoding": "identity", "If-None-Match": etag}
        )
        assert status_304 == "304 Not Modified"
        assert body_304 == b""
        assert headers_304["Etag"] == etag

    def test_matching_if_none_match_returns_empty_304(self) -> None:
        from conftest import wsgi_get

        _, headers, _ = wsgi_get("/app.js", headers={"Accept-Encoding": "gzip"})
        etag = headers["Etag"]
        status, headers_304, body = wsgi_get(
            "/app.js",
            headers={"Accept-Encoding": "gzip", "If-None-Match": etag},
        )
        assert status == "304 Not Modified"
        assert body == b""
        assert headers_304["Etag"] == etag
        assert headers_304["Vary"] == "Accept-Encoding"

    def test_nbsp_padded_etag_does_not_match(self) -> None:
        """``str.strip()`` removed U+00A0, so an NBSP-padded validator used
        to match and answer 304. Only SP/HTAB padding is optional
        whitespace; the NBSP is part of the validator, which then differs."""
        from recoverage.server import _if_none_match_matches

        assert not _if_none_match_matches('\u00a0"abc"\u00a0', '"abc"')
        assert _if_none_match_matches(' "abc" ', '"abc"')

    def test_weak_validator_still_matches(self) -> None:
        from conftest import wsgi_get

        _, headers, _ = wsgi_get("/app.js", headers={"Accept-Encoding": "gzip"})
        weak = f"W/{headers['Etag']}"
        status, _, _ = wsgi_get(
            "/app.js", headers={"Accept-Encoding": "gzip", "If-None-Match": weak}
        )
        assert status == "304 Not Modified"

    def test_stale_etag_gets_the_full_body(self) -> None:
        """A validator that does not match re-sends the asset, and the fresh
        response carries the CURRENT tag, not the stale one the client sent.
        `assert body` alone is satisfied by a 200 that echoed the stale tag."""
        from conftest import decode_body, wsgi_get

        _, current_headers, _ = wsgi_get("/app.js", headers={"Accept-Encoding": "gzip"})
        status, headers, body = wsgi_get(
            "/app.js",
            headers={"Accept-Encoding": "gzip", "If-None-Match": '"not-the-tag"'},
        )
        assert status == "200 OK"
        assert headers["Etag"] == current_headers["Etag"]
        assert decode_body(body, headers)

    def test_etag_differs_per_encoding(self) -> None:
        """br and zstd are different representations of the same file: a
        strong validator must not match across them."""
        from conftest import wsgi_get

        _, br_headers, _ = wsgi_get("/app.js", headers={"Accept-Encoding": "br"})
        _, zstd_headers, _ = wsgi_get("/app.js", headers={"Accept-Encoding": "zstd"})
        assert br_headers["Etag"] != zstd_headers["Etag"]

    def test_index_revalidates_instead_of_resending(self) -> None:
        """The shell is static, so a repeat visit must answer 304.

        It used to be the one response served no-store with no validator, so
        every reload re-downloaded the whole document while every subordinate
        asset answered 304.
        """
        from conftest import wsgi_get

        status, headers, _ = wsgi_get("/", headers={"Accept-Encoding": "gzip"})
        assert status == "200 OK"
        assert headers["Cache-Control"] == "no-cache, must-revalidate"
        etag = headers["Etag"]

        status_304, headers_304, body_304 = wsgi_get(
            "/", headers={"Accept-Encoding": "gzip", "If-None-Match": etag}
        )
        assert status_304 == "304 Not Modified"
        assert body_304 == b""
        assert headers_304["Etag"] == etag
        assert headers_304["Vary"] == "Accept-Encoding"

    def test_the_highlighter_is_not_inlined_into_the_shell(self) -> None:
        """The highlighter is a separate, lazy asset, and the shell must not
        carry it.

        `app.js` is an IIFE the shell inlines, and an IIFE cannot code-split, so
        the highlighter is a second Vite build fetched on the first code pane
        rather than a dynamic `import()`. The property this pins is the one that
        was actually wrong: a highlighter left inside the entry puts ~10 KB
        brotli of a library no first frame reads back onto the critical path,
        and nothing else in the tree would notice. A regression that re-merges
        the two entries is invisible in a size assertion on `app.js` alone, so
        this reads the shell and asks what is IN it."""
        from conftest import decode_body, wsgi_get

        _, headers, body = wsgi_get("/", headers={"Accept-Encoding": "gzip"})
        html = decode_body(body, headers).decode("utf-8")
        # The loader is in the shell: it is the thing that fetches the rest.
        assert "/highlight.js" in html
        # The highlighter is not: its own language name appears nowhere, so an
        # entry that merged the grammar tables back in fails here.
        assert "X86 Assembly" not in html

    def test_the_highlighter_is_served_as_a_cacheable_asset(self) -> None:
        """/highlight.js is a first-class static asset.

        It is the whole payload of the lazy path, so it has to carry the same
        contract as `app.js`: a content type a script tag will execute, a
        strong validator that revalidates rather than re-sends, `Vary` on the
        negotiated encoding, and a 304 for a matching `If-None-Match`."""
        from conftest import wsgi_get

        status, headers, body = wsgi_get("/highlight.js", headers={"Accept-Encoding": "br"})
        assert status.startswith("200")
        assert headers["Content-Type"] == "application/javascript; charset=utf-8"
        assert "Accept-Encoding" in headers["Vary"]
        # A one-hour freshness lifetime on top of the strong ETag: a repeat
        # pane answers from cache with no round trip, and the ETag still
        # revalidates after the hour so a deploy is never pinned.
        assert headers["Cache-Control"] == "public, max-age=3600, stale-while-revalidate=86400"
        assert body
        etag = headers["Etag"]
        revalidated, _, revalidated_body = wsgi_get(
            "/highlight.js", headers={"Accept-Encoding": "br", "If-None-Match": etag}
        )
        assert revalidated == "304 Not Modified"
        assert not revalidated_body
        assert (
            wsgi_get("/highlight.js", headers={"Accept-Encoding": "br"})[1]["Cache-Control"]
            == "public, max-age=3600, stale-while-revalidate=86400"
        )

    def test_the_lazy_assets_are_low_priority_and_the_binary_is_not_high(self) -> None:
        """First-use-only fetches must not outrank the map's own fetches.

        The highlighter (44,681 B raw) paints over text already on screen,
        and the original binary (megabytes) only backs byte slices behind
        a pane: at high priority both delayed the `/data` request the
        first frame waits on. The text/asm panes the reader is looking
        at stay high."""
        hl = _web("lib/highlight.ts")
        assert 'script.fetchPriority = "low"' in hl
        api = _web("api.ts")
        assert 'priority: "low"' in api
        # The selection panes keep the high arm.
        assert api.count('priority: "high"') >= 2

    def test_index_etag_differs_per_encoding(self) -> None:
        """Same rule as the static assets: a strong validator must not match
        across representations."""
        from conftest import wsgi_get

        _, br_headers, _ = wsgi_get("/", headers={"Accept-Encoding": "br"})
        _, zstd_headers, _ = wsgi_get("/", headers={"Accept-Encoding": "zstd"})
        assert br_headers["Etag"] != zstd_headers["Etag"]

    def test_identity_static_assets_name_their_type(self) -> None:
        """A client that accepts no encoding still gets a real Content-Type.

        The compressed arm names its type from the route's table; the
        identity arm used to hand bottle `mimetype="auto"`, which guesses
        from the name and puts the literal `auto` on the wire for every
        asset the stdlib table misses (all seven route names miss it).
        """
        from conftest import wsgi_get

        expected = {
            "/app.js": "application/javascript; charset=utf-8",
            "/style.css": "text/css; charset=utf-8",
            "/print.css": "text/css; charset=utf-8",
            "/favicon.svg": "image/svg+xml",
            "/archivo.woff2": "font/woff2",
        }
        for path, content_type in expected.items():
            status, headers, _ = wsgi_get(path, headers={"Accept-Encoding": "identity"})
            assert status.startswith("200"), path
            assert headers["Content-Type"] == content_type, path

    def test_the_print_sheet_loads_off_the_critical_path(self) -> None:
        """The print stylesheet is reader-initiated work, fetched once idle.

        It was a `media="print"` link in the head: 840 B brotli and a request
        ahead of the fonts and the `/api/targets` preload first paint waits
        on, for styles no screen frame reads. The shell now creates the link
        on `requestIdleCallback` (with a `beforeprint` arm so a print issued
        inside that window still lands styled), and the template's comments
        never reach the wire at all.
        """
        from conftest import decode_body, wsgi_get

        _, headers, body = wsgi_get("/", headers={"Accept-Encoding": "gzip"})
        html = decode_body(body, headers).decode("utf-8")
        assert '<link rel="stylesheet" href="/print.css"' not in html
        assert "beforeprint" in html
        assert "requestIdleCallback" in html
        assert "<!--" not in html
        status, _, _ = wsgi_get("/print.css", headers={"Accept-Encoding": "br"})
        assert status.startswith("200")

    def test_index_inlines_the_bundle_and_the_stylesheet(self) -> None:
        """The shell carries both, so the first paint takes no render-blocking
        subresource request: one script, one style, and no link to either."""
        from conftest import decode_body, wsgi_get

        _, headers, body = wsgi_get("/", headers={"Accept-Encoding": "gzip"})
        html = decode_body(body, headers).decode("utf-8")
        assert "<script>" in html
        assert "<style>" in html
        assert 'href="/app.js"' not in html
        assert 'href="/style.css"' not in html
        assert '<div id="root">' in html

    def test_index_paints_before_the_bundle_runs(self) -> None:
        """The shell is not blank while the dashboard loads.

        Nothing is visible until the inline bundle has been parsed and run, and
        the dashboard it draws is serialized behind `/api/targets` and `/data`,
        so an empty `#root` holds a blank screen for the whole of that. The
        boot block is in the HTML for that reason, and its status line is a
        status region so it is announced rather than merely shown."""
        from conftest import decode_body, wsgi_get

        _, headers, body = wsgi_get("/", headers={"Accept-Encoding": "gzip"})
        html = decode_body(body, headers).decode("utf-8")
        assert '<div id="boot">' in html
        assert 'role="status">Loading coverage' in html
        # The bundle clears the host before mounting (preact/hooks#render
        # appends rather than replaces), so the boot line cannot survive
        # above a live dashboard.
        bundle = html.split("<script>", 1)[1]
        assert "replaceChildren" in bundle

    def test_the_boot_block_names_the_fallback_a_failed_bundle_needs(self) -> None:
        """A bundle that never runs leaves the boot line over a blank page.

        The inline script can fail to parse or run (a stale cached shell, a
        policy blocking it, a truncated stream) while the shell itself
        loaded fine, and until now that state read as "Loading coverage…"
        forever with no next step named. The boot block now carries a timer
        that reveals the Potato Mode link — the same fallback the
        `<noscript>` arm names — and `main.tsx` removing the block before
        mounting is what keeps the timer from appending it to a live
        dashboard. Removing either half reopens the dead end, so both are
        pinned here."""
        from conftest import decode_body, wsgi_get

        _, headers, body = wsgi_get("/", headers={"Accept-Encoding": "gzip"})
        html = decode_body(body, headers).decode("utf-8")
        boot = html.split('<div id="boot">', 1)[1].split("</div>", 1)[0]
        assert 'class="boot-fallback"' in boot
        assert "hidden" in boot
        assert 'href="/potato"' in boot
        assert "Open Potato Mode" in boot
        assert "setTimeout" in boot
        assert ".boot-fallback[hidden]" in html

    def test_the_shell_carries_the_product_identity_metadata(self) -> None:
        """The tab and the share card name this product, in its colours.

        A shell with no ``theme-color`` is tinted by whatever the browser
        guesses, and a shared link previews as a blank card: the two places a
        link to this dashboard is seen before it is opened.  The chrome
        colours are ``--color-bg`` in each scheme (the same pair the 401
        page's gate holds), and the share image is the mark the shell itself
        serves, so no view of the product has to invent an identity the
        others do not carry."""
        from conftest import decode_body, wsgi_get

        _, headers, body = wsgi_get("/", headers={"Accept-Encoding": "gzip"})
        html = decode_body(body, headers).decode("utf-8")
        themed = dict(
            re.findall(
                r'<meta name="theme-color" media="\(prefers-color-scheme: (light|dark)\)" '
                r'content="(#[0-9a-fA-F]{6})">',
                html,
            )
        )
        bg = _token_pairs()["bg"]
        assert themed.get("light", "").lower() == bg[0], themed
        assert themed.get("dark", "").lower() == bg[1], themed
        assert '<meta property="og:title" content="recoverage">' in html
        assert '<meta property="og:image" content="/og-image.svg">' in html
        assert '<meta property="og:image:type" content="image/svg+xml">' in html
        assert '<meta property="og:image:width" content="1200">' in html
        assert '<meta property="og:image:height" content="630">' in html
        assert '<meta name="twitter:card" content="summary_large_image">' in html
        assert '<meta name="twitter:image" content="/og-image.svg">' in html

    def test_the_share_card_is_the_mark_on_the_token_ground(self) -> None:
        """The og:image target carries the product's own face, served.

        Pointing og:image at the 32px favicon previewed a shared link as a
        tab icon scaled up: the drawing the shell comment promises (the
        wordmark and the mark on the token ground) did not exist.  The card
        is the favicon's drawing at share size -- nine cells in glass, one lit, on
        ``--color-bg`` in each scheme -- and it is reachable on the asset
        route without the token, like the favicon it replaces, so a crawler
        prefetches the drawing rather than a login wall."""
        from conftest import wsgi_get

        status, headers, body = wsgi_get("/og-image.svg")
        assert status.startswith("200"), status
        assert headers["Content-Type"] == "image/svg+xml", headers
        card = body.decode("utf-8")
        pairs = _token_pairs()
        # The ground is --color-bg in both schemes. The mark is the brand's detailed
        # drawing on its 20-unit grid at 240px: nine cells, one of them lit.
        assert f".b{{fill:{pairs['bg'][0]}}}" in card, card
        assert f"@media (prefers-color-scheme:dark){{.b{{fill:{pairs['bg'][1]}}}" in card, card
        assert f".w{{fill:{pairs['text'][0]}}}" in card, card
        assert _glass("lamp-exact") in card, card
        assert _glass("panel") in card, card
        assert '<g transform="translate(110 195) scale(12)">' in card, card
        cells = set(re.findall(r'<rect (x="\d+" y="\d+") width="4" height="4" rx="1"', card))
        assert len(cells) == 9, card
        # The wordmark rides the card in the brand sans, not a raster.
        assert ">recoverage</text>" in card, card
        assert 'viewBox="0 0 1200 630"' in card, card

    def test_the_boot_block_wears_the_product(self) -> None:
        """The first paint is the dashboard's own face, not a system default.

        The boot block is what a reader sees between the shell landing and the
        bundle mounting, and it used to be a centred line in a hand-typed
        `system-ui` stack at a hardcoded size: a typeface swap on the way into
        the interface. It draws the relumea mark and the wordmark and reads the
        type scale, the ink and the brand face from the token layer, with
        literal fallbacks for the paint that happens before the stylesheet
        loads."""
        from conftest import decode_body, wsgi_get

        _, headers, body = wsgi_get("/", headers={"Accept-Encoding": "gzip"})
        html = decode_body(body, headers).decode("utf-8")
        boot = html.split('<div id="boot">', 1)[1].split("</div>", 1)[0]
        # The boot wordmark is the page's h1 before the bundle mounts, so the
        # heading outline is present from first paint (WCAG 1.3.1).
        assert '<h1 class="boot-word">' in boot
        assert '<p class="boot-word">' not in boot
        assert "recoverage" in boot
        assert 'class="boot-mark" aria-hidden="true"' in boot
        # The mark is nine cells in a glass housing, one of them lit.
        assert boot.count("<rect") == 10
        assert boot.count('class="glass"') == 1
        assert boot.count('class="lit"') == 1
        # The shell's own rules, which is where a hand-typed stack would live.
        rules = html.split("<style>", 1)[1].split("</style>", 1)[0]
        assert "system-ui" not in rules
        for token in ("--font-display", "--text-figure", "--color-text", "--color-lamp-exact"):
            assert token in rules, f"the boot block hardcodes {token} instead of reading it"

    def test_index_preloads_the_target_list(self) -> None:
        """The target list is on the first-paint path and cannot be discovered
        until app.js runs, so the shell advertises it as a fetch preload; the
        plain same-origin fetch() in app.js then reuses it rather than
        issuing a second request.

        Reuse needs the preload's mode and credentials to match the fetch's.
        fetch() is a cors-mode request with same-origin credentials, which is
        what `crossorigin` (anonymous) gives the preload; without it the
        preload is no-cors, Chrome logs "credentials mode does not match" and
        downloads the list twice (checked in Chromium 2026-09-29)."""
        from conftest import decode_body, wsgi_get

        _, headers, body = wsgi_get("/", headers={"Accept-Encoding": "gzip"})
        html = decode_body(body, headers).decode("utf-8")
        assert (
            '<link rel="preload" href="/api/targets" as="fetch" crossorigin fetchpriority="high">'
            in html
        )
        assert "credentials:" not in _web("api.ts")

    def test_index_preloads_only_archivo(self) -> None:
        """Archivo is preloaded; JetBrains Mono is not.

        Archivo paints the boot block, so the first paint is in its own
        type rather than a swap later. JetBrains Mono is deliberately left
        to CSS discovery: its 28 KB used the connection before the first
        live frame, and with `font-display: swap` text paints in the mono
        fallback without it — the face still arrives from the `@font-face`
        rule once the stylesheet is parsed, one request later and off the
        critical path. `crossorigin` matches the @font-face fetch's mode;
        without it the font is fetched twice. Priority stays low: the face
        is `font-display: swap` with a metric-matched fallback, so text
        paints without it and its ~29 KB must not outrank the shell stream
        or the /api/targets fetch preload that the first usable frame
        waits on."""
        from conftest import decode_body, wsgi_get

        _, headers, body = wsgi_get("/", headers={"Accept-Encoding": "gzip"})
        html = decode_body(body, headers).decode("utf-8")
        assert (
            '<link rel="preload" href="/archivo.woff2" as="font" type="font/woff2" '
            'crossorigin fetchpriority="low">' in html
        )
        assert 'href="/jetbrains-mono.woff2" as="font"' not in html


class TestHostnameOf:
    """_hostname_of is the parser behind BOTH the DNS-rebinding Host
    allowlist and the regen Origin check — values that browsers never emit
    (userinfo, escapes, control bytes) must parse as "" so they can never
    match an allowlist entry."""

    def test_bare_host_with_port(self) -> None:
        from recoverage.server import _hostname_of

        assert _hostname_of("localhost:8001") == "localhost"

    def test_origin_url(self) -> None:
        from recoverage.server import _hostname_of

        assert _hostname_of("http://localhost:5173") == "localhost"

    def test_uppercase_lowered(self) -> None:
        from recoverage.server import _hostname_of

        assert _hostname_of("HTTP://LOCALHOST:8001") == "localhost"

    @pytest.mark.parametrize(
        "origin",
        [
            "http://evil@localhost",  # userinfo spoofing
            "http://local\\\\host",  # backslash confusion
            "http://loc%61lhost",  # percent-encoding
            "http://loc\x01alhost",  # control byte
            "http://[::1",  # unparsable IPv6
            "",
        ],
    )
    def test_non_plain_values_parse_empty(self, origin: str) -> None:
        from recoverage.server import _hostname_of

        assert _hostname_of(origin) == ""

    def test_junk_host_never_matches_allowlist(self) -> None:
        """Garbage without scheme separators parses as a literal hostname;
        the contract that matters is that it can never equal an allowlisted
        loopback name."""
        from recoverage.server import LOOPBACK_HOSTS, _hostname_of

        junk = _hostname_of("not a url at all")
        assert junk not in LOOPBACK_HOSTS

    def test_ipv6_literal_kept(self) -> None:
        from recoverage.server import _hostname_of

        assert _hostname_of("http://[::1]:8001") == "::1"


class TestSecurityHeaders:
    """Every response carries the hardening header set."""

    EXPECTED: ClassVar[dict[str, str]] = {
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
    }

    @pytest.mark.parametrize(("header", "value"), sorted(EXPECTED.items()))
    def test_headers_on_api_response(self, header: str, value: str) -> None:
        from conftest import wsgi_get

        _, headers, _ = wsgi_get("/api/health")
        assert headers.get(header) == value

    def test_csp_on_api_response(self) -> None:
        from conftest import wsgi_get

        _, headers, _ = wsgi_get("/api/health")
        csp = headers.get("Content-Security-Policy", "")
        assert "default-src 'self'" in csp
        assert "object-src 'none'" in csp
        assert "base-uri 'none'" in csp
        # The SPA inlines its built bundle; the policy names it by hash
        # (style-src keeps 'unsafe-inline' for the inlined sheet).
        script_src = csp.split("script-src ", 1)[1].split(";", 1)[0]
        assert "'unsafe-inline'" not in script_src

    def test_csp_hashes_the_served_inline_scripts(self, monkeypatch: Any) -> None:
        """``script-src`` names the shell's inline scripts by their hashes.

        ``'unsafe-inline'`` would run ANY injected inline script with the
        dashboard's authority; a hash runs only the scripts the shell
        actually serves.  The pin is end-to-end: every ``<script>`` body in
        the served ``/`` document -- the template's boot blocks and the
        inlined bundle -- must hash to a source in the policy that same
        response carries, and no ``'unsafe-inline'`` may appear in
        ``script-src`` (``style-src`` keeps its own, for the inlined sheet).

        The shell memo is cleared first so this test publishes the real
        shipped shell itself: an earlier test may have published a
        tmp-asset shell (and restored the payload memo without restoring
        the CSP hashes that publication registered), and the invariant
        under test is served-body <-> same-response policy, not whatever
        stale global an earlier test left behind.
        """
        import base64
        import hashlib
        import re

        from conftest import wsgi_get

        import recoverage.ui as ui

        monkeypatch.setattr(ui, "CACHED_INDEX_PAYLOAD", None)
        monkeypatch.setattr(ui, "CACHED_INDEX_COMPRESSED", {})
        monkeypatch.setattr(ui, "_INDEX_GENERATION", None)

        _, headers, body = wsgi_get("/")
        csp = headers.get("Content-Security-Policy", "")
        script_src = csp.split("script-src ", 1)[1].split(";", 1)[0]
        assert "'unsafe-inline'" not in script_src
        assert "connect-src 'self'" in csp
        scripts = re.findall(rb"<script>(.*?)</script>", body, flags=re.DOTALL)
        assert scripts, "the shell served no inline script to hash"
        for script in scripts:
            digest = base64.b64encode(hashlib.sha256(script).digest()).decode("ascii")
            assert f"'sha256-{digest}'" in script_src, script[:80]

    def test_a_discarded_shell_build_cannot_replace_the_csp_hashes(
        self, monkeypatch: Any, tmp_path: Path
    ) -> None:
        """Building a shell does not trust it; publishing it does.

        A build over a patched asset directory (or a cold-miss build that
        loses a generation race) produces a payload nobody serves.
        Registering its scripts at build time replaced the served shell's
        hashes with the discarded one's -- the dashboard then ran under a
        policy naming scripts it never served and blocking the ones it
        did.  Registration happens only at the publish sites, from the
        published payload's own bytes.
        """
        import base64
        import hashlib

        import recoverage.server as srv
        import recoverage.ui as ui

        def digest_of(script: bytes) -> str:
            return "'sha256-" + base64.b64encode(hashlib.sha256(script).digest()).decode() + "'"

        # A real shell is published first (the served generation).
        monkeypatch.setattr(ui, "CACHED_INDEX_PAYLOAD", None)
        monkeypatch.setattr(ui, "CACHED_INDEX_COMPRESSED", {})
        monkeypatch.setattr(ui, "_INDEX_GENERATION", None)
        ui.warm_index_cache()
        served_csp = srv.dashboard_csp()
        assert "sha256-" in served_csp

        # A discarded build over foreign assets changes nothing.
        (tmp_path / "index.html").write_text(
            "<html><script>var discarded = 1;</script><!-- INJECT_CSS --><!-- INJECT_JS --></html>",
            encoding="utf-8",
        )
        (tmp_path / "app.js").write_text("console.log('discarded');", encoding="utf-8")
        (tmp_path / "style.css").write_text("body{}", encoding="utf-8")
        monkeypatch.setattr(ui, "assets_dir", lambda: tmp_path)
        discarded = ui._build_index_payload()
        assert b"discarded" in discarded
        assert srv.dashboard_csp() == served_csp
        assert digest_of(b"var discarded = 1;") not in served_csp

        # Publishing that payload (the memo files it as served) does
        # register its scripts -- the hash follows the publication, not
        # the build.
        ui._register_published_shell_scripts(discarded)
        assert digest_of(b"var discarded = 1;") in srv.dashboard_csp()

    @pytest.mark.parametrize(
        "path",
        [
            "/src/foo.c",
            "/original/target.dll",
            "/files/FAKEDLL/source/x.html",
            "/files/FAKEDLL/binary",
        ],
    )
    def test_project_files_are_answered_inert(self, path: str) -> None:
        """A file out of the project tree must not be a same-origin document.

        ``/src`` and ``/original`` are served with the content type guessed from
        the file's own suffix, so an ``.html`` or ``.svg`` there is a document
        the browser renders at the dashboard's origin, under a policy that allows
        inline script.  The hook answers project file prefixes with a policy that
        scripts nothing and denies every subresource, so a file the project tree
        happens to carry cannot run with the dashboard's authority (or ride the
        auth cookie onto /api/*).  The path is enough here: the answer is the
        same for the 200 a real file gets and the 404 a missing one gets, so the
        wiring is pinned without depending on a fixture file existing.
        """
        from conftest import wsgi_get

        _, headers, _ = wsgi_get(path)
        csp = headers.get("Content-Security-Policy", "")
        assert "connect-src" not in csp
        assert "script-src 'self'" not in csp
        assert "default-src 'none'" in csp
        assert "sandbox" in csp
        assert "script-src" not in csp
        # The rest of the hardening set is unchanged: this is a stricter
        # policy on one path, not a different header set.
        assert headers.get("X-Frame-Options") == "DENY"
        assert headers.get("X-Content-Type-Options") == "nosniff"

    def test_the_dashboard_documents_keep_the_owning_policy(self) -> None:
        """The narrower policy is scoped to project file routes: the SPA shell,
        Potato Mode and the API are the documents the dashboard's own scripts run
        in, so a change that reached them would break the app rather than harden
        it."""
        from recoverage.server import csp_for_path

        for path in ("/", "/index.html", "/potato", "/api/health", "/app.js"):
            assert "connect-src 'self'" in csp_for_path(path), path

    def test_potato_page_forces_revalidation(self) -> None:
        """Potato Mode is the one DB-derived response that used to carry no
        cache directive at all, leaving heuristic freshness to the browser and
        storage-plus-replay to any shared cache in front of the dashboard."""
        from conftest import wsgi_get

        _, headers, _ = wsgi_get("/potato")
        assert headers.get("Cache-Control") == "no-cache, must-revalidate"
        # bottle normalizes header names to Title-Case ("Etag").
        assert headers.get("Etag")


class TestTransportSecurityFollowsTheConnection:
    """Secure and HSTS are properties of how the request arrived, not constants.

    The bundled listener speaks no TLS, so a fixed `Secure` on the auth cookie
    would stop it being stored on the loopback install it serves; a fixed
    absence of it would hand the token to whoever was on the wire the moment a
    reader followed an http:// link to a host that also answers https://.  Both
    are answered off the request, so each is driven here from the two sources
    ``server.request_is_https`` reads.
    """

    @pytest.fixture(autouse=True)
    def _token(self, monkeypatch: Any) -> None:
        import recoverage.server as srv

        monkeypatch.setattr(srv, "_SECURITY_POLICY", security_policy(token="unit-test-token"))
        yield
        srv._clear_auth_failures(WSGI_PEER)

    def test_no_transport_headers_over_plaintext(self) -> None:
        """A request that arrived over http gets neither: an HSTS header over
        http is discarded by every browser, and a Secure cookie there is a
        cookie the reader's browser will not send back."""
        from conftest import wsgi_request

        status, headers, _ = wsgi_request("GET", "/?token=unit-test-token")
        assert status.startswith("200")
        assert "Strict-Transport-Security" not in headers
        assert "Secure" not in headers.get("Set-Cookie", "")

    def test_scheme_from_the_wsgi_environ(self) -> None:
        from conftest import wsgi_request

        _, headers, _ = wsgi_request(
            "GET",
            "/?token=unit-test-token",
            environ_extra={"wsgi.url_scheme": "https"},
        )
        assert headers.get("Strict-Transport-Security") == f"max-age={HSTS_MAX_AGE_SECONDS}"
        assert "Secure" in headers.get("Set-Cookie", "")

    def test_forwarded_proto_is_ignored_over_plaintext(self) -> None:
        """X-Forwarded-Proto is client-supplied: any peer can send it, so it
        must not make the server think the request arrived over TLS.  A
        plaintext request carrying the header must get neither HSTS nor a
        Secure cookie — believing it self-DoSes the legitimate user."""
        from conftest import wsgi_request

        _, headers, _ = wsgi_request(
            "GET",
            "/?token=unit-test-token",
            headers={"X-Forwarded-Proto": "https"},
            environ_extra={"wsgi.url_scheme": "http"},
        )
        assert "Strict-Transport-Security" not in headers
        assert "Secure" not in headers.get("Set-Cookie", "")

    def test_every_response_carries_hsts_where_the_request_was_secure(self) -> None:
        """Not just the page routes: an API response is the one a cross-origin
        reader holds a cached copy of, and HSTS is what stops the next request
        for it leaving over plaintext."""
        from conftest import wsgi_request

        _, headers, _ = wsgi_request(
            "GET",
            "/api/health",
            environ_extra={"wsgi.url_scheme": "https"},
        )
        assert headers.get("Strict-Transport-Security") == f"max-age={HSTS_MAX_AGE_SECONDS}"

    def test_the_flag_cannot_relax_anything(self) -> None:
        """A client that claims https over plaintext gets NO transport
        hardening: the spoofed header is ignored entirely."""
        from conftest import wsgi_request

        _, headers, _ = wsgi_request(
            "GET",
            "/?token=unit-test-token",
            headers={"X-Forwarded-Proto": "https"},
            environ_extra={"wsgi.url_scheme": "http"},
        )
        cookie = headers.get("Set-Cookie", "")
        assert cookie
        assert "Strict-Transport-Security" not in headers
        assert "Secure" not in cookie
        assert headers.get("X-Frame-Options") == "DENY"
        assert headers.get("Content-Security-Policy")


class TestUndecodableRequestHeader:
    """A header the app cannot read as text reads as absent, on every path.

    ``_header`` runs in the before_request hook, ahead of the auth gate, so a
    header value that raised there was a 500 with a traceback on every request
    rather than on the one request that carried it.  Bottle re-encodes the
    environ value to latin-1 before decoding it as UTF-8, so the failure is
    UnicodeEncodeError as well as UnicodeDecodeError; the guard covers both.
    """

    @pytest.mark.parametrize(
        "value",
        [
            "\U0001f600",  # above U+00FF: bottle's latin-1 encode raises
            "中文",
            "�",  # not valid UTF-8 once bottle re-decodes
        ],
    )
    @pytest.mark.parametrize("path", ["/api/health", "/api/targets", "/", "/potato"])
    def test_request_still_served(self, path: str, value: str) -> None:
        from conftest import wsgi_get

        status, headers, body = wsgi_get(path, {"X-Request-ID": value})
        # Every path here is served by its route in the synthetic
        # fixture (fresh documents, so /api/health is healthy, not merely
        # not-degraded). "Not 5xx" let a 503 db_unavailable or a 500
        # /potato render pass while never reaching the handler the guard
        # exists to protect -- and a 401/404/400 provoked by the broken
        # header would have cleared it too. Pin 200.
        assert status.startswith("200"), (path, status)
        # The minted (hex) request id is the marker that before_request
        # ran past the unreadable value.
        assert set(headers["X-Request-Id"]) <= set("0123456789abcdef")
        if path == "/api/health":
            assert json.loads(body)["status"] == "healthy"

    def test_header_reads_as_absent_not_as_the_value(self) -> None:
        """The value is dropped, not passed through: an unreadable one cannot
        become the request id, and a well-formed one still can."""
        from conftest import wsgi_get

        _, headers, _ = wsgi_get("/api/health", {"X-Request-ID": "\U0001f600"})
        # A minted id is hex; the undecodable value never reaches the header.
        assert set(headers["X-Request-Id"]) <= set("0123456789abcdef")


class TestLogInjection:
    """Request-derived log fields cannot forge multi-line entries: the path
    is percent-decoded by the time it reaches the app, so %0A arrives as a
    raw newline unless escaped before logging."""

    def test_log_safe_escapes_control_characters(self) -> None:
        from recoverage.server import _log_safe

        assert _log_safe("normal/path?q=1") == "normal/path?q=1"
        assert _log_safe("a\nb\rc\x00d\x7f") == "a\\x0ab\\x0dc\\x00d\\x7f"

    def test_peer_label_escapes_remote_addr_and_falls_back(self, monkeypatch: Any) -> None:
        """``peer_label`` is the one spelling every request log line uses.

        ``REMOTE_ADDR`` arriving through a proxy can carry a newline; leaving
        it raw would forge a second log line naming a different peer. A
        missing or empty peer reads ``unknown peer`` rather than ``""``.
        """
        import recoverage.server as srv

        class _Req:
            def __init__(self, environ: dict[str, str]) -> None:
                self.environ = environ

        monkeypatch.setattr(srv, "request", _Req({"REMOTE_ADDR": "evil\nforged"}))
        assert srv.peer_label() == "evil\\x0aforged"
        monkeypatch.setattr(srv, "request", _Req({"REMOTE_ADDR": "192.0.2.1"}))
        assert srv.peer_label() == "192.0.2.1"
        monkeypatch.setattr(srv, "request", _Req({}))
        assert srv.peer_label() == "unknown peer"
        monkeypatch.setattr(srv, "request", _Req({"REMOTE_ADDR": ""}))
        assert srv.peer_label() == "unknown peer"

    def test_log_safe_escapes_every_line_terminator(self) -> None:
        """C1 controls and U+2028/U+2029 break a log line the same way \\n does.

        A header value is not percent-encoded on the wire, so %C2%85 (NEL)
        and %E2%80%A8 (LINE SEPARATOR) reach _log_safe as themselves; every
        consumer that splits a log on \\n splits on these too.  chr(), not a
        literal: the separators are invisible in a diff.
        """
        from recoverage.server import _log_safe

        value = "a" + chr(0x85) + "b" + chr(0x2028) + "c" + chr(0x2029) + "d" + chr(0x9F)
        assert _log_safe(value) == "a\\x85b\\x2028c\\x2029d\\x9f"

    def test_log_safe_keeps_ordinary_non_ascii(self) -> None:
        """Escaping is for line breaks, not for text: a CJK target id or an
        accented symbol name must stay readable in the log."""
        from recoverage.server import _log_safe

        line = "/api/targets/日本語/functions/café"
        assert _log_safe(line) == line

    def test_log_safe_escapes_bidi_and_format_controls(self) -> None:
        """Bidi/format controls reorder a rendered line without splitting it.

        U+202E (RIGHT-TO-LEFT OVERRIDE) in a caller-supplied X-Request-ID
        or a logged peer makes the operator read the exact reverse of the
        value sent, so the echoed id and the log line must carry the
        escape, not the raw control.  chr(), not a literal: invisible.
        """
        from recoverage.server import _log_safe

        value = "a" + chr(0x202E) + "b" + chr(0x200B) + "c" + chr(0xFEFF) + "d"
        assert _log_safe(value) == "a\\x202eb\\x200bc\\xfeffd"

    def test_bidi_host_is_not_a_plain_authority(self) -> None:
        """A Cf character in the hostname is no host a browser can emit.

        ``urlsplit`` carries U+202E into the hostname verbatim, so without
        the rejection ``local<U+202E>host`` normalized onto a spelling that
        reads as a different authority to a human and compares unequal to
        the real one -- a spoof the allowlist/Host readers must refuse.
        """
        from recoverage.server import _hostname_of, _normalize_origin

        assert _normalize_origin("http://local" + chr(0x202E) + "host:5173") == ""
        assert _hostname_of("http://lo" + chr(0x200B) + "calhost") == ""
        assert _normalize_origin("http://local" + chr(0xFFFD) + "host:5173") == ""

    def test_request_id_cannot_carry_a_line_separator(self, monkeypatch: Any) -> None:
        """The echoed X-Request-ID is the request's identity in the log."""
        import recoverage.server as srv

        class _Req:
            headers: ClassVar[dict[str, str]] = {"X-Request-ID": "abc" + chr(0x2028) + "forged"}

        monkeypatch.setattr(srv, "request", _Req())
        assert srv._new_request_id() == "abc\\x2028forged"

    def test_newline_in_path_stays_one_log_line(self, caplog: pytest.LogCaptureFixture) -> None:
        from conftest import wsgi_get

        with caplog.at_level(logging.DEBUG, logger="recoverage"):
            wsgi_get("/api/health\nX-Forged: yes")
        msgs = [r.getMessage() for r in caplog.records if r.name == "recoverage"]
        assert any("X-Forged" in m for m in msgs), "request was not logged at all"
        assert all("\n" not in m and "\r" not in m for m in msgs)

    def test_target_id_cannot_forge_a_dll_log_line(self, caplog: pytest.LogCaptureFixture) -> None:
        """Target ids are routable request data and originate in analyzed
        binary names, so the DLL loader's warnings carry them through
        _log_safe like every other request-derived log field does."""
        with caplog.at_level(logging.WARNING, logger="recoverage"):
            with DLL_LOCK:
                DLL_DATA.clear()
            assert load_dll("evil\nX-Forged: yes") is None
        msgs = [r.getMessage() for r in caplog.records if r.name == "recoverage"]
        assert any("X-Forged" in m for m in msgs), "failure was not logged at all"
        assert all("\n" not in m and "\r" not in m for m in msgs)
        with DLL_LOCK:
            DLL_DATA.clear()


class TestLoadDllTransientFailure:
    """A transient DLL read failure must NOT be negative-cached: caching
    ``DLL_DATA[target] = None`` would keep the target's /asm and /bytes
    endpoints failing until the next rebuild broadcast clears the cache,
    even after the file comes back."""

    def test_os_failure_not_cached_and_self_heals(self, tmp_path: Path, monkeypatch: Any) -> None:
        import recoverage.server as srv

        key = "__transient_test_target__"
        holder: dict[str, Path] = {"p": tmp_path / "missing.dll"}
        monkeypatch.setattr(srv, "find_dll_path", lambda target: holder["p"])
        try:
            # stat() on the absent path raises FileNotFoundError inside
            # load_dll's OSError handler: logged, returned as None, NOT stored.
            assert srv.load_dll(key) is None
            assert key not in srv.DLL_DATA

            # The file comes back (build finished, lock released): retrying on
            # the next request self-heals with no cache invalidation in between.
            real = tmp_path / "real.dll"
            real.write_bytes(b"MZ-fake-binary")
            holder["p"] = real
            assert srv.load_dll(key) == b"MZ-fake-binary"
            assert srv.DLL_DATA[key] == b"MZ-fake-binary"

            # A later transient failure cannot poison the cached success.
            holder["p"] = tmp_path / "gone-again.dll"
            assert srv.load_dll(key) == b"MZ-fake-binary"
        finally:
            with srv.DLL_LOCK:
                srv.DLL_DATA.pop(key, None)


class TestBinaryIsPartOfTheCacheKey:
    """A replaced original binary must reach /asm, /bytes and the byte memo.

    The coverage change token keys on document content, and a data-section edit
    leaves every rebuilt document byte-identical, so the binary has to key
    itself: ``server.binary_stamp``.
    """

    @staticmethod
    def _binary(tmp_path: Path, monkeypatch: Any, key: str) -> Path:
        import recoverage.server as srv

        path = tmp_path / "game.dll"
        monkeypatch.setattr(srv, "find_dll_path", lambda target: path)
        with srv.DLL_LOCK:
            srv.DLL_DATA.pop(key, None)
            srv._DLL_STAMPS.pop(key, None)
        return path

    def test_a_replaced_binary_is_reloaded(self, tmp_path: Path, monkeypatch: Any) -> None:
        import recoverage.server as srv

        key = "__replaced_binary_target__"
        path = self._binary(tmp_path, monkeypatch, key)
        path.write_bytes(b"MZ-old-bytes")
        try:
            assert srv.load_dll(key) == b"MZ-old-bytes"
            # Same size, new inode: the shape of a rebuilt binary landing by
            # rename, which a size comparison alone would miss.
            replacement = tmp_path / "game.dll.new"
            replacement.write_bytes(b"MZ-new-bytes")
            replacement.replace(path)
            assert srv.load_dll(key) == b"MZ-new-bytes"
        finally:
            with srv.DLL_LOCK:
                srv.DLL_DATA.pop(key, None)
                srv._DLL_STAMPS.pop(key, None)

    def test_an_unchanged_binary_is_read_once(self, tmp_path: Path, monkeypatch: Any) -> None:
        import recoverage.server as srv

        key = "__unchanged_binary_target__"
        path = self._binary(tmp_path, monkeypatch, key)
        path.write_bytes(b"MZ-bytes")
        reads: list[Path] = []
        real_open = Path.open

        def counting(self: Path, *args: Any, **kwargs: Any) -> Any:
            if self == path:
                reads.append(self)
            return real_open(self, *args, **kwargs)

        monkeypatch.setattr(Path, "open", counting)
        try:
            # The cold arm reads once: a counter wired to a read that never
            # happens (a memo restored from an earlier test, a loader that
            # moved to ``os.open``) would otherwise read ``reads == []``
            # against a warm-only verdict and the ``== [path]`` below would
            # be the only thing refusing it -- which it does, but only
            # after the verdict has already been taken from two hits.
            # Name the cold read explicitly so a failure says the counter
            # never saw the work, not that the memo re-read the file.
            assert srv.load_dll(key) == b"MZ-bytes"
            assert reads == [path], (
                "the cold load never opened the binary through Path.open, so "
                "the read-once verdict below decides nothing about the "
                "second load -- the counter is not wired to the read the "
                "production loader performs"
            )
            assert srv.load_dll(key) == b"MZ-bytes"
        finally:
            with srv.DLL_LOCK:
                srv.DLL_DATA.pop(key, None)
                srv._DLL_STAMPS.pop(key, None)
        assert reads == [path], (
            f"an unchanged binary was read {len(reads)} times across two "
            "loads; the second load must be served from DLL_DATA"
        )

    def test_a_smaller_binary_replaces_a_refused_oversize_one(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        import recoverage.server as srv

        key = "__oversize_binary_target__"
        path = self._binary(tmp_path, monkeypatch, key)
        monkeypatch.setattr(srv, "_MAX_DLL_SIZE", 8)
        path.write_bytes(b"MZ-way-too-large")
        try:
            assert srv.load_dll(key) is None
            path.write_bytes(b"MZ-ok")
            assert srv.load_dll(key) == b"MZ-ok"
        finally:
            with srv.DLL_LOCK:
                srv.DLL_DATA.pop(key, None)
                srv._DLL_STAMPS.pop(key, None)

    def test_a_stamp_less_entry_is_retired_by_a_concrete_stamp(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        """A stamp-less DLL entry must not serve a replaced binary forever.

        An entry filed without a stamp (a successful read whose stat failed,
        so no version was recorded) carries no provenance: once the file can
        be statted again, its concrete stamp must retire the entry and force
        a reload, not match it forever and serve the old bytes.
        """
        import recoverage.server as srv

        key = "__stamp_less_binary_target__"
        path = self._binary(tmp_path, monkeypatch, key)
        path.write_bytes(b"MZ-old")
        try:
            assert srv.load_dll(key) == b"MZ-old"
            # Simulate the stamp-less filing: bytes cached with no version.
            with srv.DLL_LOCK:
                srv._DLL_STAMPS.pop(key, None)
            replacement = tmp_path / "game.dll.new"
            replacement.write_bytes(b"MZ-new-bytes-longer")
            replacement.replace(path)
            assert srv.load_dll(key) == b"MZ-new-bytes-longer"
        finally:
            with srv.DLL_LOCK:
                srv.DLL_DATA.pop(key, None)
                srv._DLL_STAMPS.pop(key, None)

    def test_the_stamp_moves_with_the_binary_and_is_none_without_one(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        import recoverage.server as srv

        key = "__stamped_binary_target__"
        path = self._binary(tmp_path, monkeypatch, key)
        assert srv.binary_stamp(key) is None
        path.write_bytes(b"MZ-a")
        first = srv.binary_stamp(key)
        assert first is not None
        path.write_bytes(b"MZ-bb")
        assert srv.binary_stamp(key) != first

    def test_the_disassembly_memo_follows_the_binary(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        import recoverage.disasm as disasm
        import recoverage.server as srv

        if (reason := disasm.capstone_unavailable_reason()) is not None:
            skip_or_fail_without_capstone(reason)
        key = "__disasm_replaced_binary_target__"
        path = self._binary(tmp_path, monkeypatch, key)
        path.write_bytes(b"\x90\x90\x90\x90")  # nop x4
        try:
            before = disasm.get_disassembly(0x1000, 4, 0, key)
            path.write_bytes(b"\xcc\xcc\xcc\xcc")  # int3 x4, same size
            os.utime(path, ns=(2 * 10**18, 2 * 10**18))
            after = disasm.get_disassembly(0x1000, 4, 0, key)
        finally:
            disasm._disassemble_loaded.cache_clear()
            with srv.DLL_LOCK:
                srv.DLL_DATA.pop(key, None)
                srv._DLL_STAMPS.pop(key, None)
        assert "nop" in before
        assert "int3" in after

    def test_a_resolved_pair_skips_the_second_binary_resolution(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        """A caller that already loaded the binary hands over its pair.

        The ``/asm`` handler loads the binary for its missing-binary verdict;
        resolving it again inside ``get_disassembly`` paid a second config
        fingerprint stat, path resolve and stat for the same bytes on every
        text request.  The pair must still file under the stamp it was
        resolved with, so the handed-over call answers exactly what the
        resolving call does.
        """
        import recoverage.disasm as disasm
        import recoverage.server as srv

        if (reason := disasm.capstone_unavailable_reason()) is not None:
            skip_or_fail_without_capstone(reason)
        key = "__disasm_resolved_pair_target__"
        path = self._binary(tmp_path, monkeypatch, key)
        path.write_bytes(b"\x90\x90\x90\x90")  # nop x4
        pair = (srv.binary_stamp(key), path.read_bytes())

        def forbidden_load(target: str) -> bytes | None:
            raise AssertionError("resolved_pair call must not load the binary again")

        real_load = disasm.load_dll
        monkeypatch.setattr(disasm, "load_dll", forbidden_load)
        try:
            handed_over = disasm.get_disassembly(0x1000, 4, 0, key, resolved_pair=pair)
            monkeypatch.setattr(disasm, "load_dll", real_load)
            plain = disasm.get_disassembly(0x1000, 4, 0, key)
        finally:
            disasm._disassemble_loaded.cache_clear()
            with srv.DLL_LOCK:
                srv.DLL_DATA.pop(key, None)
                srv._DLL_STAMPS.pop(key, None)
        assert "nop" in handed_over
        assert handed_over == plain

    def test_clear_derived_caches_resets_the_dll_fingerprint(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        """The rebuild broadcast must re-adopt the next project's config.

        `_clear_derived_caches` emptied `DLL_DATA` but left
        `_DLL_CONFIG_MTIME` naming the previous project, so the next
        `load_dll` read the mismatch as a herd straddling a rebuild and
        handed back its bytes uncached without ever adopting the new
        fingerprint — a re-pointed project served the pre-edit binary
        indefinitely (the order-dependent suite failure this pins:
        `test_target_files` before the asm slice tests answering 422).
        """
        import recoverage.api
        import recoverage.server as srv

        key = "__dll_fingerprint_reset_target__"
        path = self._binary(tmp_path, monkeypatch, key)
        path.write_bytes(b"MZ-generation-one")
        try:
            assert srv.load_dll(key) == b"MZ-generation-one"
            assert srv._DLL_CONFIG_MTIME is not None
            recoverage.api._clear_derived_caches()
            assert srv._DLL_CONFIG_MTIME is None, (
                "the broadcast left the previous project's fingerprint adopted, "
                "so the next load is refused caching as a straddling herd"
            )
            # And the next load adopts the new generation and caches again:
            # a second read must be a memo hit, not another uncached load.
            assert srv.load_dll(key) == b"MZ-generation-one"
            assert srv._DLL_CONFIG_MTIME is not None
        finally:
            with srv.DLL_LOCK:
                srv.DLL_DATA.pop(key, None)
                srv._DLL_STAMPS.pop(key, None)
            recoverage.api._clear_derived_caches()


class TestGetDisassemblyNoNegativeCache:
    """get_disassembly must not memoize the "" result of a DLL-load failure.

    The memo sits BELOW the load guard: caching "" under (va, size,
    file_offset, target) would pin a transient read failure past recovery
    (the exact scenario load_dll's no-negative-cache contract exists for),
    replaying empty disassembly until the next rebuild broadcast.
    """

    def test_load_failure_bypasses_memo_and_self_heals(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        import recoverage.disasm as disasm
        import recoverage.server as srv

        key = "__disasm_transient_target__"
        holder: dict[str, Path] = {"p": tmp_path / "missing.dll"}
        monkeypatch.setattr(srv, "find_dll_path", lambda target: holder["p"])

        calls: list[tuple[int, int, int, str]] = []

        def fake_impl(
            va: int, size: int, file_offset: int, target: str, stamp: object, data: object = None
        ) -> str:
            calls.append((va, size, file_offset, target))
            return f"disasm:{va:#x}"

        monkeypatch.setattr(disasm, "_disassemble_loaded", fake_impl)
        try:
            # Load fails: the caller sees "" and the memo was never consulted.
            assert disasm.get_disassembly(0x1000, 4, 0, key) == ""
            assert calls == []

            # The binary comes back: the same slice disassembles for real
            # instead of replaying the pinned "".
            real = tmp_path / "real.dll"
            real.write_bytes(b"MZ-fake-binary")
            holder["p"] = real
            assert disasm.get_disassembly(0x1000, 4, 0, key) == "disasm:0x1000"
            assert calls == [(0x1000, 4, 0, key)]
        finally:
            with srv.DLL_LOCK:
                srv.DLL_DATA.pop(key, None)

    def test_invalidation_during_a_build_leaves_no_stale_memo_entry(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        """A rebuild broadcast that lands mid-build must not be outlived by it.

        lru_cache stores the result on return, so a clear that runs while the
        build is still disassembling cannot retract it: the entry lands after
        the invalidation and nothing clears it again until the NEXT rebuild.
        The generation counter in get_disassembly is what catches that, and it
        has to catch it for the whole in-flight herd, not one request.
        """
        import recoverage.disasm as disasm
        import recoverage.server as srv

        key = "__disasm_midbuild_target__"
        dll = tmp_path / "real.dll"
        dll.write_bytes(b"MZ-fake-binary")
        monkeypatch.setattr(srv, "find_dll_path", lambda target: dll)

        built: list[str] = []

        @disasm.functools.lru_cache(maxsize=16)
        def fake_impl(
            va: int, size: int, file_offset: int, target: str, stamp: object, data: object = None
        ) -> str:
            built.append(f"{va:#x}")
            if len(built) == 1:
                # The rebuild's invalidation lands while this build runs: the
                # bytes behind the answer are the ones it is meant to drop.
                disasm.clear_disassembly_cache()
            return f"disasm-build-{len(built)}"

        monkeypatch.setattr(disasm, "_disassemble_loaded", fake_impl)
        try:
            # Served answer is the post-rebuild one, not the raced build.
            assert disasm.get_disassembly(0x3000, 1, 0, key) == "disasm-build-2"
            assert len(built) == 2
            # And the raced build left nothing behind: the repeat is a memo
            # hit on the fresh entry, still without a third build.
            assert disasm.get_disassembly(0x3000, 1, 0, key) == "disasm-build-2"
            assert len(built) == 2
        finally:
            with srv.DLL_LOCK:
                srv.DLL_DATA.pop(key, None)
            fake_impl.cache_clear()

    def test_clear_derived_caches_clears_disassembly_memo(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        """Rebuilds must evict memoized disassembly through the shared
        invalidation entry point (wiring guard for the split cache)."""
        import recoverage.api
        import recoverage.disasm as disasm
        import recoverage.server as srv

        key = "__disasm_invalidation_target__"
        holder: dict[str, Path] = {"p": tmp_path / "missing.dll"}
        monkeypatch.setattr(srv, "find_dll_path", lambda target: holder["p"])
        real = tmp_path / "real.dll"

        @disasm.functools.lru_cache(maxsize=16)
        def _prime(
            va: int, size: int, file_offset: int, target: str, stamp: object, data: object = None
        ) -> str:
            return "cached"

        monkeypatch.setattr(disasm, "_disassemble_loaded", _prime)
        try:
            holder["p"] = real
            real.write_bytes(b"MZ-fake-binary")
            assert disasm.get_disassembly(0x2000, 1, 0, key) == "cached"
            assert _prime.cache_info().currsize == 1
            recoverage.api._clear_derived_caches()
            assert _prime.cache_info().currsize == 0
        finally:
            with srv.DLL_LOCK:
                srv.DLL_DATA.pop(key, None)
        _prime.cache_clear()

    def test_a_concurrent_move_does_not_relabel_this_calls_verdict(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        """Another thread's hit during this call must not read as its hit.

        ``cache_info`` counters are process-wide, so between the before and
        after reads another request thread can move either counter. The old
        arm read any rise in hits as this call's hit, so a cold miss racing
        one warm hit was filed as a hit and a memo that had stopped hitting
        read healthy. Both counters moving decides nothing and counts
        neither; only this call's own move, alone, is its verdict.
        """
        import recoverage.disasm as disasm
        import recoverage.metrics as metrics
        import recoverage.server as srv

        if (reason := disasm.capstone_unavailable_reason()) is not None:
            skip_or_fail_without_capstone(reason)
        key = "__disasm_delta_race_target__"
        dll = tmp_path / "real.dll"
        dll.write_bytes(b"MZ-fake-binary")
        monkeypatch.setattr(srv, "find_dll_path", lambda target: dll)
        metrics.CACHES.reset()
        try:
            # Prime one slice so a concurrent lookup of it is a hit.
            assert disasm.get_disassembly(0x4000, 1, 0, key)
            disasm._disassemble_loaded.cache_clear()
            warm = disasm.get_disassembly(0x4000, 1, 0, key)
            assert warm
            metrics.CACHES.reset()
            # A miss on a fresh slice while the warm slice is read again:
            # the concurrent hit must not relabel the miss, and the racing
            # pair must move the row by at most the unambiguous verdicts.
            assert disasm.get_disassembly(0x5000, 1, 0, key)
            assert disasm.get_disassembly(0x4000, 1, 0, key)
            row = metrics.CACHES.snapshot().get(metrics.DISASSEMBLY_CACHE, {})
            assert row.get("hits", 0) + row.get("misses", 0) <= 2, row
            assert row.get("misses", 0) >= 1, f"the cold miss vanished: {row}"
        finally:
            disasm._disassemble_loaded.cache_clear()
            with srv.DLL_LOCK:
                srv.DLL_DATA.pop(key, None)
                srv._DLL_STAMPS.pop(key, None)

    def test_invalidation_bumps_the_generation_under_its_lock(self) -> None:
        """The generation is a read-modify-write, so it needs a lock.

        ``clear_disassembly_cache`` is reached from the SSE watcher thread (the
        db-updated broadcast) and from the regen request thread (both ends of
        ``_do_regen``), so two threads bump this counter at once and ``g += 1``
        is not atomic under the GIL.  A lost update moves the counter once
        where two invalidations happened, and the counter is the only thing
        that retracts a memo entry a build stored after an invalidation: the
        build compares the generation it read with the one it sees on return,
        and a build that overlaps a lost update is told the wrong thing.

        Pinned by holding the lock and asserting the bump cannot land through
        it, which is the property a lost update breaks and which a thread
        barrier cannot demonstrate deterministically.
        """
        import threading

        import recoverage.disasm as disasm

        before = disasm._DISASSEMBLY_GENERATION
        started = threading.Event()
        bumped = threading.Event()

        def bump() -> None:
            started.set()
            disasm.clear_disassembly_cache()
            bumped.set()

        with disasm._GENERATION_LOCK:
            thread = threading.Thread(target=bump)
            thread.start()
            # started rendezvous, not a timed wait: the bump thread sets
            # started, then heads for the lock only clear_disassembly_cache
            # takes, which this block holds, so bumped cannot be set and the
            # counter cannot have moved yet however the scheduler interleaves
            # it. The wait(0.2) this replaces proved only that the thread had
            # not run within 0.2s -- a slow start read as blocked, so it
            # passed on a thread that never contended at all.
            assert started.wait(timeout=5)
            assert not bumped.is_set()
            assert before == disasm._DISASSEMBLY_GENERATION
        thread.join(timeout=5)
        assert not thread.is_alive(), "bump thread wedged"
        assert bumped.is_set()
        assert before + 1 == disasm._DISASSEMBLY_GENERATION

    def test_a_width_is_never_filed_under_another_builds_stamp(self) -> None:
        """A stamp resolved beside different bytes must not poison the memo.

        ``get_disassembly`` stats-then-loads and ``api`` loads-then-stats, so
        a rebuild between the two reads hands one build's bytes beside the
        other's stamp.  Keying the width memo on the stamp filed the first
        build's width under the second's stamp, and every later request for
        the new binary decoded it at the old architecture.
        """
        import recoverage.disasm as disasm

        disasm.clear_width_cache()
        try:
            assert disasm._target_width_bits(pe_image(0x014C)) == 32
            assert disasm._target_width_bits(pe_image(0x8664)) == 64
        finally:
            disasm.clear_width_cache()

    def test_concurrent_hits_do_not_misattribute_a_miss(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        """Another thread's hit between the snapshots must not flip a miss.

        ``get_disassembly`` reads the lru counters before its own call and
        after it.  Under load a second thread's hit lands in that window, so
        reading ``hits`` alone counted this caller's miss as a hit.  The
        verdict is attributable only when this call is the sole increment:
        total delta one, decided by which counter moved.
        """
        import recoverage.disasm as disasm
        import recoverage.server as srv
        from recoverage import metrics

        key = "__disasm_counter_race_target__"
        dll = tmp_path / "real.dll"
        dll.write_bytes(b"MZ-fake-binary")
        monkeypatch.setattr(srv, "find_dll_path", lambda target: dll)

        metrics.CACHES.reset()
        try:
            # Prime one entry so the interleaved call below is a hit.
            assert disasm.get_disassembly(0x5000, 1, 0, key) != ""
            assert disasm.get_disassembly(0x5000, 1, 0, key) != ""
            baseline = metrics.CACHES.snapshot().get(metrics.DISASSEMBLY_CACHE, {})
            base_hits = baseline.get("hits", 0)
            base_misses = baseline.get("misses", 0)

            # A miss whose window a concurrent hit (same key, already
            # primed) lands in: drive it deterministically by wrapping the
            # impl so the hit fires while the miss is "in flight", between
            # the before-snapshot and the after-read.
            fired: list[bool] = []

            @disasm.functools.lru_cache(maxsize=16)
            def racing_impl(
                va: int,
                size: int,
                file_offset: int,
                target: str,
                stamp: object,
                target_data: bytes | None = None,
            ) -> str:
                if not fired:
                    fired.append(True)
                    # The concurrent hit, on the SAME memo the outer call
                    # reads: a completed primed-key call inside this miss's
                    # window.  (Calling the replaced-out impl would move a
                    # different counter pair and prove nothing.)
                    racing_impl(0x5000, 1, 0, key, stamp, target_data)
                    return f"disasm:{va:#x}"
                return f"disasm:{va:#x}"

            # Prime the racing memo's 0x5000 entry through itself (a miss
            # there, uncounted by metrics: only get_disassembly counts).
            racing_impl.cache_clear()
            fired.clear()
            prime_stamp = srv.binary_stamp(key)
            racing_impl(0x5000, 1, 0, key, prime_stamp, dll.read_bytes())
            fired.clear()
            monkeypatch.setattr(disasm, "_disassemble_loaded", racing_impl)
            assert disasm.get_disassembly(0x6000, 1, 0, key) != ""
            row = metrics.CACHES.snapshot().get(metrics.DISASSEMBLY_CACHE, {})
            # The interleaved call moved two counters, so this call records
            # neither -- it must not record the other thread's hit as its own.
            assert row.get("hits", 0) == base_hits, row
            assert row.get("misses", 0) == base_misses, row

            # Uncontended again: a miss records a miss, a hit records a hit.
            monkeypatch.setattr(disasm, "_disassemble_loaded", racing_impl)
            assert disasm.get_disassembly(0x7000, 1, 0, key) != ""
            assert disasm.get_disassembly(0x7000, 1, 0, key) != ""
            row = metrics.CACHES.snapshot().get(metrics.DISASSEMBLY_CACHE, {})
            assert row.get("misses", 0) == base_misses + 1, row
            assert row.get("hits", 0) == base_hits + 1, row
        finally:
            with srv.DLL_LOCK:
                srv.DLL_DATA.pop(key, None)
            metrics.CACHES.reset()

    def test_a_negative_file_offset_does_not_slice_from_the_end(self, monkeypatch: Any) -> None:
        """A negative index counts back from the END of the buffer.

        `data[-10:-5]` is five bytes near the tail of the binary, and the
        length check below it passes, so a document carrying a negative
        `fileOffset` answered the Potato panel with the disassembly of
        unrelated bytes at the requested VA. api.py's /asm and /bytes both
        refuse a negative file offset for this reason; the panel hands this
        function the document's own value, so the refusal belongs where both
        paths arrive.
        """
        import recoverage.disasm as disasm

        binary = b"MZ" + bytes(range(64))
        monkeypatch.setattr(disasm, "load_dll", lambda target: binary)
        try:
            assert disasm._disassemble_loaded(0x1000, 5, -10, "__neg_offset__", None) == ""
            assert disasm._disassemble_loaded(0x1000, -5, 0, "__neg_size__", None) == ""
        finally:
            disasm._disassemble_loaded.cache_clear()

    def test_a_negative_va_does_not_render_an_unsigned_address(self, monkeypatch: Any) -> None:
        """The same guard on the ADDRESS rather than on the slice.

        Capstone's `insn.address` is unsigned, so a decode started below zero
        rendered every line at a `0xfffffffffff...` address beside the byte
        dump of the very bytes it describes — and a VA is a virtual address
        in the image, so there is no reading of a negative one. The panel
        hands this function the document's own `va`, which nothing else checks.
        """
        import recoverage.disasm as disasm

        body = b"\x90\x90\x90\x90"
        monkeypatch.setattr(disasm, "load_dll", lambda target: b"MZ" + bytes(64) + body)
        try:
            assert disasm._disassemble_loaded(-0x1000, 4, 66, "__neg_va__", None) == ""
            positive = disasm._disassemble_loaded(0x1000, 4, 66, "__pos_va__", None)
            assert "0x00001000" in positive, positive
        finally:
            disasm._disassemble_loaded.cache_clear()

    def test_a_va_past_the_address_space_does_not_wrap_to_zero(self, monkeypatch: Any) -> None:
        """Capstone takes the start address as a C `uint64_t`.

        A document VA of 2**64 (or a slice whose tail crosses it) decoded at
        0x0 — lines outside the window the caller asked for, at addresses
        the reader never named. The slice must fit under 2**64 whole: a
        start at 2**64 - 2 with two bytes of valid code still renders, but
        the same start with three bytes names a third address of exactly
        2**64 and is refused. `va + size == 2**64` is the last legal slice.
        """
        import recoverage.disasm as disasm

        body = b"\x90\x90\x90\x90"
        monkeypatch.setattr(disasm, "load_dll", lambda target: b"MZ" + bytes(64) + body)
        try:
            assert disasm._disassemble_loaded(2**64, 1, 66, "__top_va__", None) == ""
            assert disasm._disassemble_loaded(2**64 - 1, 2, 66, "__top_wrap__", None) == ""
            at_top = disasm._disassemble_loaded(2**64 - 2, 2, 66, "__at_top__", None)
            assert "0xfffffffffffffffe" in at_top, at_top
            assert "0xffffffffffffffff" in at_top, at_top
            last = disasm._disassemble_loaded(2**64 - 1, 1, 66, "__last__", None)
            assert "0xffffffffffffffff" in last, last
        finally:
            disasm._disassemble_loaded.cache_clear()


class TestRetryAfterWaits:
    """A told delay must never be shorter than the server's own window."""

    def test_waits_are_ceiled_never_truncated(self) -> None:
        """`int()` truncation told a client to retry inside the window.

        The fixed arms (lock busy, cross-process busy, in progress, SSE cap)
        spelled their constants with `int()`: integral today, but 2.5s would
        have promised 2 and a 0.04s poll interval 0 — retry now, into a
        second refusal. The cooldown's own remainder already ceiled; every
        delay now goes through the one helper so the header and the body
        cannot promise less than the window.
        """
        import recoverage.api as api

        assert api._retry_after_seconds(5.0) == 5
        assert api._retry_after_seconds(2.0) == 2
        assert api._retry_after_seconds(2.5) == 3
        assert api._retry_after_seconds(0.04) == 1
        assert api._retry_after_seconds(0.0) == 1


class TestBucketReconciliation:
    """total_cells must equal the sum of the counted buckets.

    rebrew's build_db wrote an `other_count` catch-all into
    section_cell_stats for exactly this reason: without it the residual states
    (compile_error, extract_error, invalid_va, missing_file, missing_size,
    skip, unknown, and the data drift/unchecked verdicts) vanished and the
    buckets silently undercounted.  The document format stores facts, not
    counts, so the catch-all is now the `else` arm of the one fold that turns a
    section's cells into buckets — and that fold is what every reader goes
    through.
    """

    # Every short key _bucket_row emits except total_cells, which is the sum
    # they must reconcile with.
    BUCKET_KEYS = (
        "exact",
        "reloc",
        "near_match",
        "stub",
        "padding",
        "data",
        "thunk",
        "none",
        "proven",
        "size_mismatch",
        "other",
    )

    # One cell per named bucket, plus three the buckets leave to `other`.
    CELL_STATES = (
        "exact",
        "reloc",
        "near_match",
        "stub",
        "padding",
        "data",
        "thunk",
        "none",
        "proven",
        "size_mismatch",
        "compile_error",
        "skip",
        "unknown",
    )

    @staticmethod
    def _reconciles(sec: dict[str, Any]) -> None:
        assert sum(sec[k] for k in TestBucketReconciliation.BUCKET_KEYS) == sec["total_cells"]

    @classmethod
    def _snap(cls, states: Sequence[str] | None = None) -> CoverageSnapshot:
        return _snapshot_for({".text": _cell_section(states or cls.CELL_STATES)})

    def test_residual_states_land_in_other(self) -> None:
        import recoverage.server as srv

        # 'near_matching' is the other spelling of 'near_match'; 'verified'
        # folds into exact.  Neither may reach `other`.
        snap = self._snap((*self.CELL_STATES, "near_matching", "verified", "drift"))
        section = srv._section_stats(snap)["sections"][".text"]
        assert section["other"] == 4
        assert section["near_match"] == 2
        assert section["exact"] == 2
        self._reconciles(section)

    def test_the_bucket_row_always_emits_other(self) -> None:
        """A section with nothing residual keeps the key, at 0.

        The served shape is fixed: a client reading ``other`` off a payload must
        not have to guess whether the producer omitted it.
        """
        import recoverage.server as srv

        snap = self._snap(("exact", "none"))
        assert srv._bucket_row(snap.sections[".text"])["other"] == 0

    def test_a_function_in_two_rows_of_the_grid_is_two_cells(self) -> None:
        """rebrew 6.191.0 counts it once; the map draws two cells and /data lists two.

        With the function in the library, its verdict's count fell below zero.
        """
        import recoverage.server as srv

        section = _cell_section(("exact", "exact", "stub", "none"))
        section["cells"][0]["functions"] = section["cells"][1]["functions"] = ["0x1000"]
        text = _snapshot_for({".text": section}).sections[".text"]
        assert text.bucket_counts["exact"] == 1, "rebrew no longer joins the cells of a function"
        row = srv._bucket_row(text)
        assert (row["exact"], row["stub"], row["total_cells"]) == (2, 1, 4)
        assert "library" not in row
        painted = srv._painted_bucket_row(text, frozenset({"0x1000"}))
        assert (painted["exact"], painted["library"], painted["total_cells"]) == (0, 2, 4)
        assert srv.section_summary(text)["exactMatches"] == 2

    def test_section_stats_reuses_the_bucket_row(self) -> None:
        """One fold: the section entry is the bucket row plus byte sums."""
        import recoverage.server as srv

        snap = self._snap()
        section = snap.sections[".text"]
        buckets = srv._bucket_row(section)
        served = srv._section_stats(snap)["sections"][".text"]
        assert {k: served[k] for k in (*self.BUCKET_KEYS, "total_cells")} == buckets
        self._reconciles(served)

    #: The cell-state to bucket fold, written out here rather than read back
    #: from ``server._BUCKET_FOLD`` (which reads it off
    #: ``rebrew.coverage.toml._BUCKET_OF_STATE``), so the walks below are
    #: checked against a literal and the two can be held against each other.
    _FOLD_BY_STATE: ClassVar[dict[str, str]] = {
        "data": "data",
        "exact": "exact",
        "near_match": "near_match",
        "near_matching": "near_match",
        "none": "none",
        "padding": "padding",
        "proven": "proven",
        "reloc": "reloc",
        "size_mismatch": "size_mismatch",
        "stub": "stub",
        "thunk": "thunk",
        "verified": "exact",
    }

    def test_the_state_to_bucket_fold_is_the_one_this_package_writes_down(self) -> None:
        """``_BUCKET_FOLD`` is read off rebrew, not spelled out here any more.

        A hand-written second copy of the fold was a vocabulary this package
        drifted from silently: a state rebrew added was absent from the copy,
        so it summed into no counted bucket while ``Section.covered_bytes``
        still counted it, and the served byte figures stopped reconciling with
        nothing failing. Reading the owner removes the drift; this holds what
        the owner hands over against the mapping this package documents, so a
        rebrew that changes the grouping says so here.
        """
        assert {bucket: set(states) for bucket, states in _BUCKET_FOLD.items()} == {
            bucket: {state for state, b in self._FOLD_BY_STATE.items() if b == bucket}
            for bucket in set(self._FOLD_BY_STATE.values())
        }

    def test_the_bucket_row_matches_a_walk_of_the_cells(self) -> None:
        """The served row is a copy of what rebrew derived; prove they agree.

        ``_bucket_row`` reads ``Section.bucket_counts`` rather than counting
        the cells again, so the fold that decides which state lands in which
        bucket is rebrew's rather than this module's.  Counting the cells here
        is the independent check that the two folds are the same fold.
        """
        import recoverage.server as srv

        snap = self._snap((*self.CELL_STATES, "near_matching", "verified", "drift"))
        section = snap.sections[".text"]
        counts: dict[str, int] = dict.fromkeys(self.BUCKET_KEYS, 0)
        other = 0
        for c in section.cells:
            bucket = self._FOLD_BY_STATE.get(c.state)
            if bucket is None:
                other += 1
            else:
                counts[bucket] += 1
        assert srv._bucket_row(section) == {
            "total_cells": len(section.cells),
            **counts,
            "other": other,
        }

    def test_the_section_summary_matches_a_walk_of_the_cells(self) -> None:
        """The same for the per-section summary, byte sums included.

        ``_section_summary`` reads the reader's ``buckets`` and
        ``bucket_counts`` and keeps its own count of the function NAMES the
        covered cells carry.  Both halves are recomputed here from the cells.
        """
        import recoverage.server as srv

        snap = self._snap(
            ("exact", "verified", "none", "reloc", "data", "thunk", "proven", "size_mismatch")
        )
        section = snap.sections[".text"]
        named = ("exact", "reloc", "near_match", "stub", "padding")
        counts = dict.fromkeys(named, 0)
        sizes = dict.fromkeys(named, 0)
        covered = 0
        total_functions = 0
        for c in section.cells:
            if c.state == "none":
                continue
            covered += c.size
            total_functions += len(c.functions)
            bucket = self._FOLD_BY_STATE.get(c.state)
            if bucket in counts:
                counts[bucket] += 1
                sizes[bucket] += c.size
        assert srv._section_summary(section) == {
            "exactMatches": counts["exact"],
            "relocMatches": counts["reloc"],
            "nearMatchCount": counts["near_match"],
            "stubCount": counts["stub"],
            "paddingCount": counts["padding"],
            "exactBytes": sizes["exact"],
            "relocBytes": sizes["reloc"],
            "nearMatchBytes": sizes["near_match"],
            "stubBytes": sizes["stub"],
            "paddingBytes": sizes["padding"],
            "otherBytes": 0,
            "coveredBytes": covered,
            "totalFunctions": total_functions,
            "size": section.size,
        }

    def test_other_bytes_reconcile_with_covered_bytes(self) -> None:
        """States in the ``other`` catch-all carry bytes ``coveredBytes`` counts.

        ``Section.covered_bytes`` is total-minus-``none`` while the named
        byte buckets only sum the states ``BUCKET_OF_STATE`` names, so a
        ``drift`` or ``compile_error`` cell contributed to ``coveredBytes``
        and to no named byte sum.  ``otherBytes`` is the byte arm of the same
        catch-all ``_bucket_row`` already serves for counts.
        """
        import recoverage.server as srv

        snap = self._snap(("exact", "drift", "compile_error", "none", "skip"))
        section = snap.sections[".text"]
        summary = srv._section_summary(section)
        assert summary["otherBytes"] == 3
        assert summary["coveredBytes"] == 4
        named = sum(
            summary[k]
            for k in ("exactBytes", "relocBytes", "nearMatchBytes", "stubBytes", "paddingBytes")
        )
        assert (
            named
            + summary["otherBytes"]
            + sum(section.buckets.get(s, 0) for s in ("data", "thunk", "proven", "size_mismatch"))
            == summary["coveredBytes"]
        )

    def test_other_bucket_states_are_the_unmapped_known_states(self) -> None:
        """``_OTHER_BUCKET_STATES`` is the complement of the fold in the known vocabulary."""
        import recoverage.server as srv
        from tests.coverage_fixture import known_cell_states

        assert set(srv._OTHER_BUCKET_STATES) == known_cell_states() - set(srv.BUCKET_OF_STATE)

    def test_verified_cells_count_as_exact(self) -> None:
        """'verified' is a match, and every surface must agree on that.

        build_db folded VERIFIED into exact_count, the grid palette paints it in
        the exact slot, and covered_bytes already counts its bytes.  A
        cells-side 'exact'-only count would drop every VERIFIED cell from every
        bucket: the served total would no longer reconcile with the bucket sum,
        /stats would disagree with /data and Potato Mode over the same
        documents, and the header would understate coverage.
        """
        import recoverage.server as srv

        snap = self._snap(("exact", "verified", "verified", "none", "skip"))
        section = srv._section_stats(snap)["sections"][".text"]
        assert section["exact"] == 3
        assert section["other"] == 1
        self._reconciles(section)
        # A VERIFIED byte is covered, so it is a match: matched counts it too.
        assert section["matched"] == 3
        assert section["coverage_pct"] == 80.0


class TestCoveragePercentIsFloored:
    """A coverage percentage must never round UP into "complete".

    ``round(covered / total * 100, 2)`` puts 999_997 of 1_000_000 covered
    bytes at ``100.0``: the dashboard, the Potato header and `check --json`
    then all report a project with three bytes still unmatched as fully
    covered.  rebrew floors this figure everywhere else (``rebrew.utils.
    floor_pct``), and ``summary.coveragePercent`` did too, so the per-section
    number was the one surface that disagreed with its own response.
    """

    #: 999_997 exact bytes then 3 uncovered, a section one part in 333_333
    #: short of complete — well inside the range of rounding to 100.0.
    NEARLY_COMPLETE: ClassVar[dict[str, Any]] = {
        "va": 0x1000,
        "size": 1_000_000,
        "fileOffset": 0,
        "unitBytes": 1,
        "columns": 1,
        "cells": [cell(0, 999_997, "exact"), cell(999_997, 1_000_000, "none")],
    }

    def test_section_row_does_not_read_complete(self) -> None:
        import recoverage.server as srv

        snap = _snapshot_for({".text": self.NEARLY_COMPLETE})
        stats = srv._section_stats(snap)
        assert stats["sections"][".text"]["coverage_pct"] == 99.99
        # The summary field over the same bytes already floored; the two are
        # the same quantity, so they must be the same number.
        assert stats["summary"]["coveragePercent"] == stats["sections"][".text"]["coverage_pct"]

    def test_potato_header_reads_the_same_number(self) -> None:
        import recoverage.potato as pot
        import recoverage.server as srv

        snap = _snapshot_for({".text": self.NEARLY_COMPLETE})
        summary = srv._summary(snap)
        sections = {".text": {"size": 1_000_000}}
        assert pot._section_pct(summary, sections, ".text") == 99.99

    def test_a_section_with_no_bytes_is_zero_not_an_error(self) -> None:
        import recoverage.reporting as rep

        assert rep.coverage_pct(0, 0) == 0.0
        # Rounds down, never up: 99.9999 is 99.99 at 2dp, and a value that is
        # already at 2dp is untouched (no float drift on the way through).
        assert rep.coverage_pct(999_999, 1_000_000) == 99.99
        assert rep.coverage_pct(875, 1_000) == 87.5

    def test_the_1dp_rendering_floors_rather_than_rounds_back_up(self) -> None:
        """``pct_1dp`` is what the one-decimal surfaces print.

        ``"%.1f" % coverage_pct(999_999, 1_000_000)`` is ``"100.0"``: the 2dp
        value is 99.99 and the format rounds it back over the line the
        flooring drew, so a section three bytes short of complete reads as
        complete in the stats table, the Markdown export and the Potato header.
        """
        import recoverage.reporting as rep

        assert f"{rep.pct_1dp(rep.coverage_pct(999_999, 1_000_000)):.1f}" == "99.9"
        # 99.999% of 100_000 bytes floors to 99.99 the same way.
        assert f"{rep.pct_1dp(rep.coverage_pct(99_999, 100_000)):.1f}" == "99.9"
        # A complete section, and one already at 1dp, pass through unchanged.
        assert rep.pct_1dp(100.0) == 100.0
        assert rep.pct_1dp(0.0) == 0.0
        assert rep.pct_1dp(87.5) == 87.5
        assert rep.pct_1dp(87.45) == 87.4


class TestEveryDeclaredSectionIsServed:
    """A section the directory declares must never be dropped from the response.

    rebrew's `section_cell_stats` and `section_cells_json` were materialized
    caches over `cells`, read in preference to a live aggregation; a cache that
    covered only SOME of a target's sections dropped the rest — no stats at all,
    and an empty grid that reads as a whole section of `none` bytes, which is a
    wrong answer rather than a slow one.  The document format carries no cache,
    so that particular failure cannot be produced any more; what is left to pin
    is the property the gap fills protected, which is stronger here: every
    section of the file is served, and each one's numbers come from ITS OWN
    cells and nobody else's.
    """

    SECTIONS = (".text", ".data")
    #: .text gets two exact cells, .data one exact and one none, so the two
    #: sections' numbers differ and a dropped section cannot pass unnoticed.
    CELL_STATES: ClassVar[dict[str, tuple[str, ...]]] = {
        ".text": ("exact", "exact"),
        ".data": ("exact", "none"),
    }

    @classmethod
    def _snap(cls) -> CoverageSnapshot:
        return _snapshot_for(
            {
                name: _cell_section(states, va=0x1000 + 0x1000 * idx)
                for idx, (name, states) in enumerate(cls.CELL_STATES.items())
            }
        )

    def test_every_declared_section_reports_its_own_cells(self) -> None:
        import recoverage.server as srv

        stats = srv._section_stats(self._snap())["sections"]
        assert set(stats) == set(self.SECTIONS)
        # .data reports what its own two cells say: one covered byte of two,
        # both cells bucketed.
        assert stats[".data"]["total_cells"] == 2
        assert stats[".data"]["exact"] == 1
        assert stats[".data"]["none"] == 1
        assert stats[".data"]["covered_bytes"] == 1
        assert stats[".data"]["total_bytes"] == 2
        assert stats[".data"]["coverage_pct"] == 50.0

    def test_one_section_cannot_borrow_another_s_cells(self) -> None:
        """The two sections' numbers differ, so a spliced payload shows up."""
        import recoverage.server as srv

        stats = srv._section_stats(self._snap())["sections"]
        assert stats[".text"]["total_cells"] == 2
        assert stats[".text"]["none"] == 0

    def test_the_cell_payload_keeps_every_stored_cell(self) -> None:
        """The grid is built from the section's own cells, in spatial order."""
        import recoverage.server as srv

        snap = self._snap()
        payload = json.loads(srv.cells_json(snap.sections[".data"].cells))
        assert [entry["state"] for entry in payload] == ["exact", "none"]
        assert [entry["start"] for entry in payload] == [0, 1]

    def test_a_section_with_no_cells_serves_no_bucket_row_and_an_empty_grid(self) -> None:
        """A declared section with no cells is not a section of `none` bytes.

        The old ``GROUP BY section_name`` produced no row for it, and that is
        the answer pinned here: no bucket row to count, an empty cell payload
        rather than an absent one, so the grid renders nothing instead of
        inventing a section-wide miss.
        """
        import recoverage.server as srv

        snap = _snapshot_for(
            {
                ".text": _cell_section(["exact"]),
                ".empty": {
                    "va": 0x2000,
                    "size": 0x100,
                    "fileOffset": 0,
                    "unitBytes": 0,
                    "columns": 0,
                    "cells": [],
                },
            }
        )
        assert ".empty" in snap.sections
        assert ".empty" not in srv._section_stats(snap)["sections"]
        assert srv.cells_json(snap.sections[".empty"].cells) == "[]"


class TestBucketVocabularyIsShared:
    """The bucket keys and their fold are ONE definition for every reader.

    ``section_bucket_rows`` carried the cache-first policy for /stats, /data and
    the Potato map header, so a rule that changed reached all three.  The
    documents carry no cache and the policy is gone with it; what remains is the
    reason it was centralized — a reader that restates the fold drifts from the
    others — and these are the three rules that survive: every section serves
    the same key set, the keys reconcile with ``total_cells``, and the summary's
    per-section counts are the same numbers the section entry reports.
    """

    SECTIONS = (".text", ".data")

    def _snap(self) -> CoverageSnapshot:
        return _snapshot_for(
            {
                ".text": _cell_section(["exact", "verified", "reloc", "stub", "padding"]),
                ".data": _cell_section(["exact", "none", "skip"], va=0x2000),
            }
        )

    def test_every_section_serves_the_same_key_set(self) -> None:
        import recoverage.server as srv

        stats = srv._section_stats(self._snap())["sections"]
        expected = {"total_cells", *TestBucketReconciliation.BUCKET_KEYS}
        for name in self.SECTIONS:
            assert expected <= set(stats[name]), f"{name} is missing bucket keys"

    def test_a_state_outside_the_fold_keeps_the_sum_reconciling(self) -> None:
        import recoverage.server as srv

        stats = srv._section_stats(self._snap())["sections"][".data"]
        assert stats["other"] == 1
        assert sum(stats[k] for k in TestBucketReconciliation.BUCKET_KEYS) == stats["total_cells"]

    def test_the_summary_reports_the_section_s_buckets(self) -> None:
        """``_section_summary`` reports the same counts /stats serves.

        It is what Potato renders a non-``.text`` section's header from and the
        section entry is what its own map reports, so a second fold there would
        let a rebuild's header disagree with its own grid.
        """
        import recoverage.server as srv

        snap = self._snap()
        stats = srv._section_stats(snap)
        entry = stats["sections"][".data"]
        summary = srv._section_summary(snap.sections[".data"])
        assert summary["exactMatches"] == entry["exact"]
        assert summary["relocMatches"] == entry["reloc"]
        assert summary["stubCount"] == entry["stub"]
        assert summary["paddingCount"] == entry["padding"]
        assert summary["nearMatchCount"] == entry["near_match"]
        # And the top-level entry is the .text grid the SPA falls back to, read
        # off the section's own cells rather than a second count of them.
        text = snap.sections[".text"]
        assert stats["summary"]["textSize"] == text.size
        assert stats["summary"]["coveredBytes"] == text.covered_bytes

    def test_the_summary_s_covered_bytes_are_the_section_s_own(self) -> None:
        """Every section's summary entry carries the reader's covered bytes.

        ``coveredBytes`` is the one figure a section shows in three places at
        once: the summary entry, ``/stats``'s ``covered_bytes``, and Potato's
        header.  rebrew's ``Section`` derives it once, in ``__post_init__``,
        and this package used to re-derive it twice more from the raw cell
        states — with the "every state but ``none`` counts as covered" rule
        spelled out as a literal each time.  A cell state rebrew moved into or
        out of the uncovered set then left the summary and the stats entry
        disagreeing inside a single response, with no test able to see it,
        because the fixture vocabulary is fixed.  The `.data` fixture here is
        half covered, so a fold that dropped its ``none`` cell is caught.
        """
        import recoverage.server as srv

        snap = self._snap()
        for name, section in snap.sections.items():
            entry = srv._summary(snap) if name == ".text" else srv._section_summary(section)
            assert entry["coveredBytes"] == section.covered_bytes, name
            # And it is the non-``none`` bytes, not the whole section: .data is
            # one exact cell of two, so reading the total would pass the
            # equality above for .text and fail here.
        data = snap.sections[".data"]
        data_summary = srv._section_summary(data)
        assert data_summary["coveredBytes"] == sum(
            cell.size for cell in data.cells if cell.state != "none"
        )
        assert data_summary["coveredBytes"] < data.size


class TestSummaryHoldsOnlyTheTextFigures:
    """`summary` is the `.text` block alone (D-engines10-701).

    Section names come from the binary, so a per-section entry filed under the
    section's own name beside the `.text` keys was replaced by, or replaced, a
    figure whenever a section was named like one (`coveredBytes`, `textSize`).
    Per-section figures are `/stats` `sections`; Potato builds its own.
    """

    TEXT_KEYS: ClassVar[frozenset[str]] = frozenset(
        {
            "totalFunctions",
            "matchedFunctions",
            "exactMatches",
            "relocMatches",
            "nearMatchCount",
            "stubCount",
            "coveredBytes",
            "paddingBytes",
            "dataBytes",
            "thunkBytes",
            "coveragePercent",
            "textSize",
        }
    )

    def test_a_section_named_like_a_summary_key_leaves_the_figures(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from conftest import decode_body, wsgi_get

        directory = _coverage_dir(tmp_path, monkeypatch)
        write_coverage(
            directory,
            "T",
            {
                ".text": _cell_section(["exact", "none"]),
                "coveredBytes": _cell_section(["exact"], va=0x2000),
            },
        )
        status, headers, body = wsgi_get("/api/targets/T/stats")
        assert status.startswith("200"), status
        stats = json.loads(decode_body(body, headers))
        assert set(stats["summary"]) == self.TEXT_KEYS
        assert stats["summary"]["coveredBytes"] == 1
        assert stats["summary"]["coveragePercent"] == 50.0
        assert stats["sections"]["coveredBytes"]["covered_bytes"] == 1

        for section, header in (
            (".text", "50.0% covered, 2 bytes"),
            ("coveredBytes", "100.0% covered, 1 bytes"),
        ):
            status, headers, body = wsgi_get(f"/potato?target=T&section={section}")
            assert status.startswith("200"), (section, status)
            # The figure rides the bar image's alt text (see
            # test_potato.py's progressbar test): the same sentence, at
            # the same place, now on the element a reader actually meets.
            assert f'alt="{header}' in decode_body(body, headers).decode(), section


class TestLibraryRowsPaintAsLibrary:
    """A cell naming a `markerType = "LIBRARY"` function row is painted LIBRARY.

    rebrew 6.143.0 writes no `library` cell state; identified library code is a
    function row's `markerType` (D-engines10-719, rebrew row D-engines10-055).
    The dashboard paths read that field: `/data` serves such a cell as
    `library` and counts it under `library` instead of its verdict, and Potato
    paints and filters it the same way. The ops replies keep rebrew's state.
    """

    def _serve(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str) -> None:
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(rebrew_export(tmp_path, kind=kind)))

    def _data(self) -> dict[str, Any]:
        from conftest import decode_body, wsgi_get

        status, headers, body = wsgi_get("/api/targets/sample/data?section=.text")
        assert status.startswith("200"), status
        return cast(dict[str, Any], json.loads(decode_body(body, headers)))

    @staticmethod
    def _add_cell(data: dict[str, Any]) -> dict[str, Any]:
        cells = data["sections"][".text"]["cells"]
        return next(c for c in cells if "0x00401120" in c.get("functions", ()))

    def test_a_real_export_s_library_row_is_painted_library(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from conftest import decode_body, wsgi_get

        import recoverage.potato as potato

        self._serve(tmp_path, monkeypatch, "LIBRARY")
        data = self._data()
        assert self._add_cell(data)["state"] == "library"
        buckets = data["section_cell_stats"][".text"]
        assert (buckets["library"], buckets["stub"]) == (1, 0)

        status, headers, body = wsgi_get("/api/targets/sample/stats")
        stats = json.loads(decode_body(body, headers))
        assert (stats["sections"][".text"]["library"], stats["sections"][".text"]["stub"]) == (1, 0)

        status, headers, body = wsgi_get("/potato?target=sample&section=.text&filter=library")
        assert status.startswith("200"), status
        assert f'bgcolor="{potato.COLORS["library"]}"' in decode_body(body, headers).decode()

    def test_the_ops_map_keeps_rebrew_s_state(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The backend reads ops cells as rebrew stores them; its buckets have no `library`."""
        import hashlib

        from typer.testing import CliRunner

        from recoverage.cli import app

        rebrew_export(tmp_path, kind="LIBRARY")
        project = tmp_path / "project"
        digest = hashlib.sha256((project / "original/sample").read_bytes()).hexdigest()
        monkeypatch.delenv("RECOVERAGE_SNAPSHOTS", raising=False)
        request = json.dumps({"project_dir": str(project), "sha256": digest})
        result = CliRunner().invoke(app, ["ops", "call", "recoverage.coverage_map"], input=request)
        assert result.exit_code == 0, result.stdout
        reply = json.loads(result.stdout)
        assert self._add_cell(reply)["state"] == "stub"
        assert "library" not in reply["section_cell_stats"][".text"]
        assert reply["section_cell_stats"][".text"]["stub"] == 1

    def test_a_function_row_keeps_its_verdict(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self._serve(tmp_path, monkeypatch, "FUNCTION")
        data = self._data()
        assert self._add_cell(data)["state"] == "stub"
        buckets = data["section_cell_stats"][".text"]
        assert (buckets["library"], buckets["stub"]) == (0, 1)


class TestSortColumnVocabularyIsShared:
    """The function list's sort columns are ONE vocabulary, narrowed per surface.

    The API page and the Potato table order the same rows, and both reject a
    column they do not carry by answering the default order rather than by
    refusing, so a stale spelling of the column list is invisible: a reader
    asks for a column the surface dropped and gets a list in va order with
    nothing to say so.  Each surface therefore narrows
    `server.FUNCTION_SORT_COLUMNS` instead of writing its own list, and these
    are the three facts that keep the narrowing honest: the package's list is
    the union of the two surfaces', each surface's is a subset of it, and the
    key table covers every column but the one that has an arm of its own.
    """

    def test_the_package_list_is_the_union_of_the_two_surfaces(self) -> None:
        import recoverage.api as api_
        import recoverage.potato as potato_
        import recoverage.server as srv

        rendered = set(potato_.FUNCTION_LIST_COLUMNS)
        assert rendered == {"va", "name", "size", "status"}
        assert set(api_._ALLOWED_SORT) == set(srv.FUNCTION_SORT_COLUMNS)
        assert set(srv.FUNCTION_SORT_COLUMNS) >= rendered

    def test_every_column_but_size_resolves_to_an_attribute(self) -> None:
        """A column with no key would raise on the first row it ordered.

        `size` is the exception and has an arm of its own, because its NULL
        needs a tuple the plain attribute keys do not build.
        """
        import recoverage.server as srv

        assert set(srv.FUNCTION_SORT_FIELDS) | {"size"} == set(srv.FUNCTION_SORT_COLUMNS)
        for field in srv.FUNCTION_SORT_COLUMNS:
            assert callable(srv.function_sort_key(field)), field


class TestUnreadableDocumentIsNotAnEmptyTarget:
    """A document that cannot be read must surface, never degrade to empty.

    The SQLite-era fallbacks caught every ``sqlite3.Error`` so a pre-v7 database
    kept serving from ``cells``; a locked or truncated ``coverage.db`` took the
    same branch and produced a correct-looking cells-derived payload with
    nothing in the log and nothing in the response to say the database could not
    be read.  A document cannot be partially read: one that does not parse is
    NOT a target with no sections, and every reader has to say so with the 503
    ``db_unavailable`` contract.  The one legible degradation left is the one
    the reader owns — a broken document beside a good one is skipped, so the
    good target still serves.
    """

    BROKEN = "version = = 1\n"

    def test_a_malformed_document_is_not_an_empty_directory(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import recoverage.server as srv

        directory = _coverage_dir(tmp_path, monkeypatch)
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "coverage-BROKEN.toml").write_text(self.BROKEN, encoding="utf-8")

        with pytest.raises(CoverageTomlError):
            srv.coverage_snapshots()
        with pytest.raises(CoverageTomlError):
            srv.resolve_targets()

    def test_a_missing_document_is_a_503(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import recoverage.server as srv

        _coverage_dir(tmp_path, monkeypatch)
        assert srv.db_target_ids() == []
        with pytest.raises(CoverageTomlError):
            srv.coverage_snapshots()

    def test_the_error_names_the_command_that_writes_the_documents(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """`rebrew coverage build` runs the catalog analysis in process.

        An advice string naming a separate `rebrew catalog` step sends the
        operator after a command they do not have to run.
        """
        import recoverage.server as srv

        _coverage_dir(tmp_path, monkeypatch)
        with pytest.raises(CoverageTomlError) as excinfo:
            srv.coverage_snapshots()
        message = str(excinfo.value)
        assert "inspect project inputs or offline snapshots" in message
        assert "rebrew catalog" not in message

    def test_the_endpoint_answers_the_db_unavailable_contract(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The failure reaches the client as JSON 503, not as a 500 or an empty
        target that never built."""
        from conftest import wsgi_get

        directory = _coverage_dir(tmp_path, monkeypatch)
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "coverage-BROKEN.toml").write_text(self.BROKEN, encoding="utf-8")

        status, headers, body = wsgi_get("/api/targets/BROKEN/stats")
        assert status.startswith("503"), status
        assert headers.get("Content-Type", "").startswith("application/json")
        payload = json.loads(body)
        assert payload["code"] == "db_unavailable"
        assert "CoverageDocumentError" in payload["detail"]

    def test_one_broken_document_beside_a_good_one_still_serves(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The degradation the reader owns: two of three targets beat a 500."""
        from conftest import wsgi_get

        import recoverage.server as srv

        directory = _coverage_dir(tmp_path, monkeypatch)
        write_coverage(directory, "GOOD", {".text": _cell_section(["exact"])})
        (directory / "coverage-BROKEN.toml").write_text(self.BROKEN, encoding="utf-8")

        assert srv.db_target_ids() == ["GOOD"]
        status, _, body = wsgi_get("/api/targets/GOOD/stats")
        assert status.startswith("200"), status
        assert json.loads(body)["sections"][".text"]["exact"] == 1

    def test_the_target_list_names_a_document_it_could_not_read(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A directory whose only document is corrupt is not an empty project.

        `/api/targets` lists no target for it either way, so the reason rides
        beside the list: the file name, the target id it carries and the
        parse error, without the absolute path the log line already holds.
        """
        from conftest import wsgi_get

        directory = _coverage_dir(tmp_path, monkeypatch)
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "coverage-BROKEN.toml").write_text(self.BROKEN, encoding="utf-8")

        status, _, body = wsgi_get("/api/targets")
        assert status.startswith("200"), status
        payload = json.loads(body)
        assert payload["targets"] == []
        [entry] = payload["unreadable"]
        assert entry["file"] == "coverage-BROKEN.toml"
        assert entry["target"] == "BROKEN"
        assert entry["error"].startswith("malformed TOML (")
        assert str(directory) not in body.decode("utf-8")

    def test_a_readable_directory_lists_nothing_unreadable(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from conftest import wsgi_get

        directory = _coverage_dir(tmp_path, monkeypatch)
        write_coverage(directory, "GOOD", {".text": _cell_section(["exact"])})
        payload = json.loads(wsgi_get("/api/targets")[2])
        assert [t["id"] for t in payload["targets"]] == ["GOOD"]
        assert payload["unreadable"] == []

    def test_a_broken_document_beside_a_good_one_is_named_and_degrades_health(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Every route still answers 200 here, so the list and the probe are
        the only places the missing target can be noticed."""
        from conftest import wsgi_get

        directory = _coverage_dir(tmp_path, monkeypatch)
        write_coverage(directory, "GOOD", {".text": _cell_section(["exact"])})
        (directory / "coverage-BROKEN.toml").write_text(self.BROKEN, encoding="utf-8")

        payload = json.loads(wsgi_get("/api/targets")[2])
        assert [t["id"] for t in payload["targets"]] == ["GOOD"]
        assert [d["file"] for d in payload["unreadable"]] == ["coverage-BROKEN.toml"]

        health = json.loads(wsgi_get("/api/health")[2])
        assert health["db"]["unreadable"] == ["coverage-BROKEN.toml"]
        assert health["status"] == "degraded"

    def test_a_byte_count_wider_than_a_float_is_unreadable_not_a_500(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A cell ending at 10**400 lies past its 10-byte section.  Rebrew reads
        the row without a bound check (and since 6.30.0 folds it without the
        OverflowError that used to refuse it), so recoverage's own check must
        file the document as unreadable (503) rather than a 500 on every route."""
        from conftest import wsgi_get

        import recoverage.server as srv

        directory = _coverage_dir(tmp_path, monkeypatch)
        directory.mkdir(parents=True, exist_ok=True)
        big = "1" + "0" * 400
        (directory / "coverage-BROKEN.toml").write_text(
            "version = 1\n"
            'target = "BROKEN"\n'
            "[metadata]\npaths = {}\n"
            '[sections.".text"]\n'
            "va = 0\nsize = 10\nfileOffset = 0\nunitBytes = 1\ncolumns = 1\n"
            "cells = [{start = 0, end = "
            + big
            + ', span = 1, state = "exact", functions = [], label = "", '
            'parent_function = ""}]\n',
            encoding="utf-8",
        )

        with pytest.raises(CoverageTomlError):
            srv.coverage_snapshots()

        status, _, body = wsgi_get("/api/targets/BROKEN/stats")
        assert status.startswith("503"), status
        assert json.loads(body)["code"] == "db_unavailable"

    def test_a_byte_count_comparison_group_answers_a_wide_int(self) -> None:
        """The floored percentage over two 10**400 counts is 100.0, not an
        OverflowError out of the float conversion the fold path takes."""
        from recoverage.reporting import coverage_pct

        assert coverage_pct(10**400, 10**400) == 100.0
        assert coverage_pct(10**400, 1) == 1000000.0
        assert coverage_pct(1, 10**400) == 0.0
        assert coverage_pct(29, 100) == 29.0
        assert coverage_pct(999_997, 1_000_000) == 99.99

    def test_a_gate_with_a_wide_int_quotes_its_capped_percent(self) -> None:
        """A section verdict over wide-int counts quotes the display cap.

        ``section_verdict`` compares and quotes from the counts in integers,
        so a covered count wider than a float reaches its PASS line at the
        cap instead of overflowing a float conversion.  ``gate`` itself
        never sees such a pair: a covered count past its total reads as no
        signal first (covered bytes are a subset of the section's bytes),
        which ``test_cli.py`` pins for 150 of 100.
        """
        from recoverage.reporting import gate, section_verdict

        stats = [("t", {"sections": {".text": {"covered_bytes": 10**400, "total_bytes": 1}}})]
        out = gate(stats, min_coverage=50.0)
        [verdict] = out.verdicts
        assert verdict.status == "SKIP"
        assert out.passed is False

        wide = section_verdict(
            False,
            False,
            50.0,
            target="t",
            section=".text",
            covered=10**400,
            total=1,
        )
        assert wide.status == "PASS"
        assert wide.human == "coverage 1000000.00% >= 50.00%"
        verdict = section_verdict(
            False, False, 50.0, target="t", section=".text", covered=0, total=100
        )
        assert verdict.status == "FAIL"

    def test_fixing_the_document_moves_the_target_list_etag(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A cached list naming the broken file must not outlive the fix."""
        from conftest import wsgi_get

        directory = _coverage_dir(tmp_path, monkeypatch)
        write_coverage(directory, "GOOD", {".text": _cell_section(["exact"])})
        broken = directory / "coverage-BROKEN.toml"
        broken.write_text(self.BROKEN, encoding="utf-8")
        _, headers, _ = wsgi_get("/api/targets")
        etag = {k.lower(): v for k, v in headers.items()}["etag"]

        broken.unlink()
        write_coverage(directory, "BROKEN", {".text": _cell_section(["stub"])})
        status, _, body = wsgi_get("/api/targets", headers={"If-None-Match": etag})
        assert status.startswith("200"), status
        assert json.loads(body)["unreadable"] == []

    def test_a_foreign_version_is_refused_not_guessed(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import recoverage.server as srv

        directory = _coverage_dir(tmp_path, monkeypatch)
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "coverage-FUTURE.toml").write_text(
            'version = 99\ntarget = "FUTURE"\n', encoding="utf-8"
        )
        with pytest.raises(CoverageTomlError):
            srv.coverage_snapshots()


REPO_ROOT = Path(__file__).resolve().parents[1]
#: The largest integer a JavaScript Number holds exactly.
JS_MAX_SAFE_INTEGER = 2**53 - 1
WEB_APP = REPO_ROOT / "web" / "app"


class TestHexAddr:
    """``server.hex_addr``: the one spelling of an address this package renders.

    A negative VA is document data, not a programming error: ``Function.va``
    and ``Global.va`` are ints the reader takes as stored, and a cell's
    ``start`` is added to a section's ``va`` to make one.  ``f"{v:08x}"`` puts
    the SIGN inside the field, so the panel, the search index, the hex dump
    and the disassembly each printed ``0x-0000001`` -- a string that is not a
    hex address, and that resolves to nothing in a debugger.
    """

    def test_a_negative_reads_as_its_unsigned_bits(self) -> None:
        assert hex_addr(-1) == "0xffffffff"
        assert hex_addr(-0x1000) == "0xfffff000"
        assert hex_addr(-0x1000_1000) == "0xeffff000"

    def test_a_positive_is_untouched(self) -> None:
        assert hex_addr(0) == "0x00000000"
        assert hex_addr(0x1000_1000) == "0x10001000"
        assert hex_addr(255, 1) == "0xff"

    def test_the_asm_boundary_details_spell_through_hex_addr(self) -> None:
        """`/asm`'s 422 details formatted the section VA with a bare format spec.

        A section va is a document int taken as stored, so a negative one (or
        the `va - 1` a zero size names) spelled a signed hex string no
        debugger resolves, beside the padded addresses the rest of the
        surface carries. The details go through `hex_addr`, the one spelling;
        a hand-rolled hex format on a document address here drifts back.
        """
        api_source = (REPO_ROOT / "src" / "recoverage" / "api.py").read_text(encoding="utf-8")
        asm = api_source.split('"/api/targets/<target>/asm"', 1)[1]
        asm = asm.split('@app.get("/api/targets/<target>/sections/<section>/bytes")', 1)[0]
        assert "_server.hex_addr(sec_va)" in asm
        assert "_server.hex_addr(sec_va + sec['size'] - 1)" in asm
        assert "_server.hex_addr(va)" in asm
        assert "0x{sec_va:x}" not in asm
        assert "0x{va:x}" not in asm
        assert hex_addr(-0x1000) == "0xfffff000"

    def test_the_width_is_a_floor_not_a_cap(self) -> None:
        """A 64-bit image's VA is wider than the eight digits a 32-bit one is
        padded to, and the format it replaces already printed all sixteen of
        them.  Reading EVERY value at the width masks the high bits off a
        positive, so the distinction between the two arms is the whole point.
        """
        assert hex_addr(0x7FF6_1234_5678, 8) == "0x7ff612345678"
        assert hex_addr(0x7FF6_1234_5678, 16) == "0x00007ff612345678"
        assert hex_addr(-1, 16) == "0xffffffffffffffff"

    def test_width_zero_spells_the_bare_magnitude(self) -> None:
        """The second of the two search columns ``f"{v:x}"`` builds."""
        assert hex_addr(0x1234_5678_9ABC, 0) == "0x123456789abc"
        assert hex_addr(-1, 0) == "0x1"

    def test_every_address_this_package_renders_reads_through_it(self) -> None:
        """One spelling, or two surfaces drift apart the moment a format needs
        changing.  ``potato._format_va`` and the disassembler's rendered line
        are the two that were open-coding ``f"{v:08x}"`` themselves.
        """
        import recoverage.disasm as disasm

        assert disasm.hex_addr is hex_addr, "disasm holds its own copy of the spelling"
        source = (REPO_ROOT / "src" / "recoverage" / "disasm.py").read_text(encoding="utf-8")
        assert 'f"0x{insn.address:08x}' not in source, (
            "disasm spells an address itself again rather than through hex_addr"
        )
        potato = (REPO_ROOT / "src" / "recoverage" / "potato.py").read_text(encoding="utf-8")
        assert 'f"0x{val:08x}"' not in potato, (
            "potato._format_va spells an address itself again rather than through hex_addr"
        )


_WEB_CACHE: dict[str, tuple[tuple[int, int], str]] = {}


def _web(relative: str) -> str:
    """One frontend source file, as written.

    The dashboard ships as a built bundle (`src/recoverage/assets/app.js`), so
    the contracts below are pinned against the sources the bundle is built from
    rather than against minified output.  Behaviour a browser can observe has
    moved to `tests/test_playwright.py`, which drives the served page.

    Memoized per path on the file's stat: ~160 callers re-read the same
    sources (``format.ts`` alone is 64 KiB and is read by dozens of guards),
    and the stat is the invalidation signal -- a path-only key served the
    first read forever, so a guard run after a source edit in the same
    process judged the pre-edit text and passed a regression it never saw.
    """
    path = WEB_APP / relative
    stat = path.stat()
    fingerprint = (stat.st_size, stat.st_mtime_ns)
    cached = _WEB_CACHE.get(relative)
    if cached is not None and cached[0] == fingerprint:
        return cached[1]
    text = path.read_text(encoding="utf-8")
    _WEB_CACHE[relative] = (fingerprint, text)
    return text


def _packed_slots() -> dict[str, int]:
    """`STATE_SLOTS` from `states.ts`, as state -> palette slot."""
    states_ts = _web("states.ts")
    block = re.search(
        r"const STATE_SLOTS = new Map<string, number>\(\[(.*?)\]\);", states_ts, re.DOTALL
    )
    assert block is not None, "states.ts no longer defines STATE_SLOTS"
    return {name: int(slot) for name, slot in re.findall(r'\["(\w+)",\s*(\d+)\]', block.group(1))}


def _array_items(source: str, name: str) -> list[str]:
    """The string items of one exported array literal in *source*."""
    match = re.search(rf"export const {name} = \[(.*?)\];", source, re.DOTALL)
    assert match is not None, f"{name} is no longer an array literal"
    return [item for item in re.findall(r'"([^"]+)"', match.group(1)) if item != ""]


def _full_fold_pairs() -> list[tuple[str, str]]:
    """The entries of `FULL_FOLD` in `lib/format.ts`, as (key, folded) pairs."""
    source = _web("lib/format.ts")
    body = source.split("const FULL_FOLD = new Map", 1)[1].split("]);", 1)[0]
    return re.findall(r'\["([^"]+)", "([^"]+)"\]', body)


def _filter_keys() -> list[str]:
    """`FILTER_KEY` from `states.ts`, empty first slot included.

    The empty string is load-bearing: it is the key every cell in palette slot
    0 carries, and the SPA never puts it in a filter set, so a slot-0 cell is
    dimmed by any active filter unless a filter exempts it by hand.
    """
    states_ts = _web("states.ts")
    block = re.search(r"export const FILTER_KEY = \[(.*?)\];", states_ts, re.DOTALL)
    assert block is not None, "states.ts no longer defines FILTER_KEY"
    return re.findall(r'"([^"]*)"', block.group(1))


def _spa_ground_state() -> str:
    """The cell state `packSection` marks as the ground a status filter never dims.

    Read from the source rather than restated here, so the pin below is a
    statement about what the map does and not a second copy of it.
    """
    match = re.search(r'ground\[i\] = cell\.state === "(\w+)" \? 1 : 0;', _web("grid/pack.ts"))
    assert match is not None, "pack.ts no longer marks a ground cell in the pack"
    assert "ground === 1" in _web("states.ts"), (
        "survivesFilter no longer exempts the ground, so a status filter dims it again"
    )
    return match.group(1)


def _spa_survives_filter(state: str, active: set[str]) -> bool:
    """The map's status-filter rule, as `states.ts` states it."""
    if not active or state == _spa_ground_state():
        return True
    return _filter_keys()[_packed_slots().get(state, 7)] in active


# Tailwind's stock steps, in the four scales the token layer replaces. A utility
# from one of them is a value nobody chose: the same `text-sm` reads 14px here
# because it happens to coincide with `--text-title` and 12px the day the scale
# moves, and the same `indigo-500` is a color the phosphor ground has no name
# for. The token spellings (`rounded-hair`, `text-label`, `bg-panel`) are not in
# these lists, which is what lets the scan be a plain word-boundary match.
_STOCK_TAILWIND_UTILITIES = re.compile(
    r"\b(?:text|bg|border|ring|fill|stroke|outline|decoration|from|to|via)-"
    r"(?:slate|gray|zinc|neutral|stone|red|orange|amber|yellow|lime|green|emerald"
    r"|teal|cyan|sky|blue|indigo|violet|purple|fuchsia|pink|rose)-"
    r"(?:50|[1-9]00)\b"
    r"|\btext-(?:xs|sm|base|lg|xl|[2-9]xl)\b"
    r"|\brounded-(?:sm|md|lg|xl|[2-3]xl|full)\b"
    r"|\bshadow-(?:sm|md|lg|xl|[2-9]xl|inner)\b"
)

# The `bg-*` and `fill-*` names that are not tokens: `transparent` and the two
# `clip-*` names set no hue, `none` paints nothing, and `current` is the inherited text colour.
_BUILTIN_UTILITY_NAMES = frozenset({"transparent", "none", "clip-path", "clip-border", "current"})


class TestSpaCarriesNoStockTailwindUtilities:
    """Every color, size, radius and shadow the dashboard paints is a token.

    The identity is the relumea brand, and it is written down in
    `web/app/system/tokens.css`: one accent, one neutral family, a radius
    ladder, a named type scale. A stock utility is the one thing that
    reintroduces the framework's palette beside it, and it does so invisibly,
    because `indigo-500` beside `bg-surface` is a correct-looking Tailwind class
    rather than a visible bug. The token file clears Tailwind's stock scales and
    `shadcn/no-unknown-classes` fails a class that generates nothing, so this
    scan is the second of two gates. One such utility
    is a choice; a page of them is the default look the tokens exist to replace,
    so the rule is held here rather than left to review.
    """

    @staticmethod
    def _sources() -> list[Path]:
        return sorted(p for p in WEB_APP.rglob("*") if p.suffix in (".ts", ".tsx"))

    def test_every_frontend_source_is_scanned(self) -> None:
        # Exact floor, not ``>= 10``: at 28 sources a regression that
        # pointed WEB_APP at a sibling tree (or a glob that stopped
        # descending into components/) would still clear 10 while
        # silently unscanning the files the two tests below exist to
        # judge. Name the load-bearing paths so a missing file fails
        # here instead of passing the scan vacuously over fewer files.
        sources = {p.relative_to(WEB_APP).as_posix() for p in self._sources()}
        load_bearing = {
            "App.tsx",
            "main.tsx",
            "api.ts",
            "states.ts",
            "components/CoverageMap.tsx",
            "components/CoveragePanel.tsx",
            "components/StatsStrip.tsx",
            "components/ui/button.tsx",
            "components/ui/copy-button.tsx",
            "hooks/useCoverage.ts",
            "hooks/useSelection.ts",
            "lib/format.ts",
            "grid/pack.ts",
        }
        missing = sorted(load_bearing - sources)
        assert not missing, (
            f"frontend sources the token scan must judge are missing: {missing}; "
            f"the scan saw {len(sources)} file(s), so its empty result below "
            "would prove nothing about the files that disappeared"
        )
        assert len(sources) >= 20, "the scan found fewer sources than the tree ships"

    def test_no_source_uses_a_stock_utility(self) -> None:
        found: list[str] = []
        for path in self._sources():
            found.extend(
                f"{path.relative_to(REPO_ROOT)}:{number}: {match.group(0)}"
                for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1)
                for match in _STOCK_TAILWIND_UTILITIES.finditer(line)
            )
        message = "stock Tailwind utilities outside the token layer:\n  " + "\n  ".join(found)
        assert found == [], message

    def test_every_color_utility_names_a_published_token(self) -> None:
        """A color a component names has to exist, or the utility is a no-op.

        Tailwind 4 resolves a class at build time and silently drops one whose
        theme entry is absent, so a misspelled `bg-pannel` compiles away and
        the panel paints the ground behind it. The scan above cannot see that,
        because the class is not a stock utility: it is a typo in a token name.
        """
        published = set(re.findall(r"--color-([a-z0-9-]+):", _web("system/tokens.css")))
        assert published, "tokens.css published no --color-* token; scan judges nothing"
        missing: list[str] = []
        judged: set[str] = set()
        for path in self._sources():
            for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                # Not the SVG attributes spelled the same way (`stroke-width=`).
                for name in re.findall(r"\b(?:bg|fill|stroke)-([a-z][a-z0-9-]*)\b(?!=)", line):
                    judged.add(name)
                    if name in _BUILTIN_UTILITY_NAMES or name in published:
                        continue
                    missing.append(f"{path.relative_to(REPO_ROOT)}:{number}: {name}")
        # Non-vacuous base: if the regex stopped matching (or _sources
        # emptied), ``missing == []`` passes over zero judged utilities
        # while a typo'd class ships. The live tree judges real names.
        assert judged & published, (
            "no bg-/fill-/stroke- utility in any source named a published "
            "token; the scan judged no colour utility at all"
        )
        assert missing == [], "color utilities no token publishes:\n  " + "\n  ".join(missing)


class TestSpaFunctionTypeRows:
    """The detail panel's thunk and export rows render for the flags the server sends.

    Behaviour, not spelling: the served function detail is fed to the shipped
    `FunctionMeta` under bun and the rendered text is read.  Skipped without bun.
    """

    def test_a_served_thunk_and_export_render_their_rows(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from conftest import decode_body, wsgi_get

        bun = shutil.which("bun")
        if bun is None:
            skip_or_fail_without_bun()
        directory = coverage_dir(tmp_path)
        write_coverage(
            directory,
            "T",
            {
                ".text": {
                    "va": 0x1000,
                    "size": 16,
                    "cells": [cell(0, 16, "thunk", functions=("0x00001000",))],
                }
            },
            functions=[
                {
                    "va": 0x1000,
                    "name": "thunk_a",
                    "vaStart": "0x00001000",
                    "size": 16,
                    "markerType": "FUNCTION",
                    "is_thunk": 1,
                    "is_export": 1,
                }
            ],
        )
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(directory))
        status, headers, body = wsgi_get("/api/targets/T/functions/0x00001000")
        assert status.startswith("200"), status
        detail = tmp_path / "detail.json"
        detail.write_bytes(decode_body(body, headers))
        driver = (
            "const { FunctionMeta } = await import("
            + json.dumps((WEB_APP / "components" / "CoveragePanel.tsx").resolve().as_uri())
            + ");\n"
            + "const fn = JSON.parse(await Bun.file(process.argv[2]).text());\n"
            + "const texts = [];\n"
            + "const walk = (node) => {\n"
            + '  if (typeof node === "string") texts.push(node);\n'
            + "  else if (Array.isArray(node)) node.forEach(walk);\n"
            + '  else if (node !== null && typeof node === "object" && "props" in node)\n'
            + "    walk(node.props.children);\n"
            + "};\n"
            + 'walk(FunctionMeta({ fn, target: "T", docs: null, onJumpToAddress: () => {} }));\n'
            + "console.log(JSON.stringify(texts));\n"
        )
        script = tmp_path / "meta.ts"
        script.write_text(driver, encoding="utf-8")
        proc = subprocess.run(
            [
                bun,
                "run",
                "--tsconfig-override",
                str(REPO_ROOT / "web" / "tsconfig.json"),
                str(script),
                str(detail),
            ],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        assert proc.returncode == 0, f"FunctionMeta harness failed to run: {proc.stderr}"
        texts = json.loads(proc.stdout)
        assert "FUNCTION (exported and import thunk)" in texts


class TestSpaDataInspectorSaysWhyItIsEmpty:
    """An empty Data inspector says what the bytes pane says, not always "uninitialized".

    The selection hook leaves the inspector empty while the binary downloads,
    after the download failed, for a slice outside the file, and for `.bss`;
    the bytes pane already carries the message for each.  Skipped without bun.
    """

    def test_the_inspector_shows_the_bytes_panes_message(self, tmp_path: Path) -> None:
        bun = shutil.which("bun")
        if bun is None:
            skip_or_fail_without_bun()
        assert "<DataInspector items={panes.inspector} missing={panes.bytes} />" in _web(
            "components/CoveragePanel.tsx"
        ), "the panel does not hand the inspector the bytes pane's message"
        driver = (
            "const { DataInspector } = await import("
            + json.dumps((WEB_APP / "components" / "DataInspector.tsx").resolve().as_uri())
            + ");\n"
            + "const { MSG } = await import("
            + json.dumps((WEB_APP / "lib" / "format.ts").resolve().as_uri())
            + ");\n"
            + "const messages = [MSG.LOADING, MSG.BINARY_MISSING('T'),\n"
            + "  MSG.BYTES_FAILED, MSG.BYTES_BSS];\n"
            + "const render = (missing) =>\n"
            + "  DataInspector({ items: null, missing }).props.children;\n"
            + "const shown = messages.map((missing) => [missing, render(missing)]);\n"
            + "console.log(JSON.stringify(shown));\n"
        )
        script = tmp_path / "inspector.ts"
        script.write_text(driver, encoding="utf-8")
        proc = subprocess.run(
            [
                bun,
                "run",
                "--tsconfig-override",
                str(REPO_ROOT / "web" / "tsconfig.json"),
                str(script),
            ],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        assert proc.returncode == 0, f"DataInspector harness failed to run: {proc.stderr}"
        for missing, shown in json.loads(proc.stdout):
            assert shown == missing


class TestSpaPanelRetryAfterAFailedFetch:
    """A pane that failed to load offers Retry for the same selection.

    The failure texts used to be dead ends: re-selecting the block or
    reloading the page were the only ways onward.  The
    panel carries a Retry beside the copy controls while any pane names a
    failure, and App bumps the reload token the selection hook refetches on.
    Absence messages ("No C source for this block.") must NOT offer it: no
    reload changes a settled fact about the document.
    """

    def test_the_panel_retries_only_failure_messages(self) -> None:
        panel = _web("components/CoveragePanel.tsx")
        assert "function isFailureMessage(text: string | null): boolean" in panel
        assert "text.startsWith(MSG.FAILED_PREFIX)" in panel
        fmt = _web("lib/format.ts")
        prefix = re.search(r'FAILED_PREFIX: "([^"]+)"', fmt)
        assert prefix is not None
        for name in (
            "ASM_FAILED",
            "DETAIL_FAILED",
            "FUNCTION_MISSING",
            "BINARY_MISSING",
            "FETCH_FAILED",
        ):
            text = re.search(rf"  {name}: \([^)]*\) =>\s+`([^`]*)`", fmt)
            assert text is not None and text.group(1).startswith(prefix.group(1)), name
        assert 'aria-label="Retry loading this block\'s detail"' in panel
        # Absence vocabulary stays out of the failure test itself.
        failure_fn = panel.split("function isFailureMessage", 1)[1].split(
            "/** The verdict word", 1
        )[0]
        assert "MSG.NO_C_SOURCE" not in failure_fn
        assert "MSG.BYTES_FAILED" not in failure_fn

    def test_app_bumps_the_selection_reload_token(self) -> None:
        app = _web("App.tsx")
        assert "reloadToken: panelReload" in app
        assert "onRetry={() => {" in app
        hook = _web("hooks/useSelection.ts")
        assert "reloadToken: number" in hook
        assert "[cellIndex, cells, section, target, reloadToken]" in hook

    def test_a_failed_disassembly_read_is_a_failure_not_an_absence(self) -> None:
        """A failed disassembly fetch must not settle as "no disassembly".

        The resting placeholder claims a settled fact about the block, so a
        network or refusal failure spelled with it sent the reader past the
        panel's Retry with no signal the fetch had failed. Both assembly
        arms render the failure (its prefix is what puts Retry beside
        it), while a block that settled with none keeps the
        placeholder and no Retry.
        """
        hook = _web("hooks/useSelection.ts")
        # The undocumented arm awaits the fetch in a catch; the documented
        # arm's loader returns the failure instead of rejecting.
        assert hook.count("MSG.ASM_FAILED(errorMessage(error))") == 2
        assert "return MSG.ASM_FAILED(errorMessage(error));" in hook

    def test_a_failed_highlighter_load_retries_in_the_pane(self) -> None:
        """The highlighter chunk failing left plain text with no way onward.

        `MSG.HIGHLIGHT_FAILED` is rendered inside `HighlightedCode`, below
        the pane messages the panel's Retry keys on, so a settled failure
        stranded the reader on this block until they re-selected another
        one and came back. The failure line now carries its own Retry,
        which re-runs the load effect (the loader's memo lives only while
        a load is in flight, so the retry re-asks rather than replaying
        the settled rejection).
        """
        pane = _web("components/HighlightedCode.tsx")
        assert 'aria-label="Retry loading the syntax highlighter"' in pane
        assert "setAttempt((n) => n + 1)" in pane
        assert "[attempt, language, plain, text]" in pane


class TestSpaStatusChipInk:
    """The panel's status chip inks the canonical status the server sends.

    The served detail is fed to the shipped `FunctionMeta` under bun and the
    chip's class is read.  Skipped without bun.
    """

    def test_a_near_matching_function_takes_the_near_match_ink(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from conftest import decode_body, wsgi_get

        bun = shutil.which("bun")
        if bun is None:
            skip_or_fail_without_bun()
        directory = coverage_dir(tmp_path)
        write_coverage(
            directory,
            "T",
            {
                ".text": {
                    "va": 0x1000,
                    "size": 16,
                    "cells": [cell(0, 16, "near_matching", functions=("0x00001000",))],
                }
            },
            functions=[
                {
                    "va": 0x1000,
                    "name": "near_a",
                    "vaStart": "0x00001000",
                    "size": 16,
                    "status": "NEAR_MATCHING",
                }
            ],
        )
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(directory))
        status, headers, body = wsgi_get("/api/targets/T/functions/0x00001000")
        assert status.startswith("200"), status
        detail = json.loads(decode_body(body, headers))
        assert detail["status"] == "NEAR_MATCHING"
        payload = tmp_path / "detail.json"
        payload.write_text(json.dumps(detail), encoding="utf-8")
        driver = (
            "const { FunctionMeta } = await import("
            + json.dumps((WEB_APP / "components" / "CoveragePanel.tsx").resolve().as_uri())
            + ");\n"
            + "const fn = JSON.parse(await Bun.file(process.argv[2]).text());\n"
            + "const found = [];\n"
            + "const walk = (node) => {\n"
            + "  if (Array.isArray(node)) node.forEach(walk);\n"
            + '  else if (node !== null && typeof node === "object" && "props" in node) {\n'
            + "    if (node.props.children === 'NEAR') found.push(node.props.className);\n"
            + "    walk(node.props.children);\n"
            + "  }\n"
            + "};\n"
            + 'walk(FunctionMeta({ fn, target: "T", docs: null, onJumpToAddress: () => {} }));\n'
            + "console.log(JSON.stringify(found));\n"
        )
        script = tmp_path / "chip.ts"
        script.write_text(driver, encoding="utf-8")
        proc = subprocess.run(
            [
                bun,
                "run",
                "--tsconfig-override",
                str(REPO_ROOT / "web" / "tsconfig.json"),
                str(script),
                str(payload),
            ],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        assert proc.returncode == 0, f"FunctionMeta harness failed to run: {proc.stderr}"
        (chip,) = json.loads(proc.stdout)
        assert "text-st-near" in chip.split(), chip


class TestSpaPanelTexts:
    """What the panel says: messages, dates, names. Skipped without bun."""

    @staticmethod
    def _module(name: str) -> str:
        return json.dumps((WEB_APP / name).resolve().as_uri())

    def _run(self, tmp_path: Path, program: str) -> Any:
        bun = shutil.which("bun")
        if bun is None:
            skip_or_fail_without_bun()
        script = tmp_path / "texts.ts"
        script.write_text(program, encoding="utf-8")
        tsconfig = str(REPO_ROOT / "web" / "tsconfig.json")
        proc = subprocess.run(
            [bun, "run", "--tsconfig-override", tsconfig, str(script)],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
            env={**os.environ, "TZ": "UTC", "LC_ALL": "en_US.UTF-8", "LANG": "en_US.UTF-8"},
        )
        assert proc.returncode == 0, proc.stderr
        return json.loads(proc.stdout)

    def test_a_missing_function_names_itself_and_the_target(self, tmp_path: Path) -> None:
        shown = self._run(
            tmp_path,
            f"""import {{ fetchAsm, fetchFunction }} from {self._module("api.ts")};
import {{ splitRequest }} from {self._module("lib/format.ts")};
const answer = (status, body) => {{
  globalThis.fetch = async () => new Response(JSON.stringify(body), {{
    status, headers: {{ "X-Request-ID": "000380" }},
  }});
}};
const out = [];
answer(404, {{ error: "Not found", detail: "no function or global matching 'f' for target 'T'" }});
try {{ await fetchFunction("DEMO", "inflate_table"); }}
catch (error) {{ out.push(splitRequest(error.message)); }}
answer(404, {{ error: "DLL not found", detail: "original binary for target 'x' not found;" }});
out.push(await fetchAsm("firmwareExe", 4096, 16, ".text"));
answer(501, {{ error: "capstone not available", detail: "capstone is not installed" }});
out.push(await fetchAsm("firmwareExe", 4096, 16, ".text"));
console.log(JSON.stringify(out).replaceAll("\\u2068", "").replaceAll("\\u2069", ""));
""",
        )
        plain = json.loads(
            json.dumps(shown, ensure_ascii=False).replace("\u2068", "").replace("\u2069", "")
        )
        assert plain == [
            {"body": "relumea could not find inflate_table in DEMO.", "request": "000380"},
            "relumea could not find the original binary of firmwareExe.",
            "No disassembly: capstone is not installed",
        ]

    def test_a_stamp_reads_as_the_web_app_prints_it(self, tmp_path: Path) -> None:
        shown = self._run(
            tmp_path,
            f"""import {{ dateTime }} from {self._module("lib/format.ts")};
console.log(JSON.stringify(dateTime("2026-12-20T16:30:00+00:00")));
""",
        )
        assert re.sub(r"\s", " ", shown) == "Dec 20, 2026, 4:30 PM"

    def test_a_stamp_takes_the_comma_from_every_engine(self, tmp_path: Path) -> None:
        """macOS joins a date and a time with "at", by styles and by named fields alike."""
        shown = self._run(
            tmp_path,
            f"""const Native = Intl.DateTimeFormat;
Intl.DateTimeFormat = function (locale, options) {{
  const native = new Native(locale, options);
  const asked = (...names) => names.some((name) => options?.[name] !== undefined);
  if (!asked("dateStyle", "day") || !asked("timeStyle", "hour")) return native;
  return {{ format: (when) => native.format(when).replace(/, (?=\\d+:)/, " at ") }};
}};
const {{ dateTime }} = await import({self._module("lib/format.ts")});
console.log(JSON.stringify(dateTime("2026-12-20T16:30:00+00:00")));
""",
        )
        assert re.sub(r"\s", " ", shown) == "Dec 20, 2026, 4:30 PM"

    def test_a_pane_opens_at_a_whole_line(self, tmp_path: Path) -> None:
        """20 lines of 10px under 12px of padding, in a pane 50px high."""
        shown = self._run(
            tmp_path,
            f"""import {{ scrollToLine }} from {self._module("components/HighlightedCode.tsx")};
const lines = Array.from({{ length: 20 }}, (_, i) => `line ${{i}}`).join("\\n");
const at = (topLine, text = lines) => {{
  const pane = {{
    scrollTop: 0, scrollLeft: 7, clientTop: 0, clientHeight: 50, scrollHeight: 224,
    getBoundingClientRect: () => ({{ top: 100 }}),
    firstElementChild: {{ clientHeight: 200, getBoundingClientRect: () => ({{ top: 112 }}) }},
  }};
  scrollToLine(pane, pane, text, topLine);
  return pane.scrollTop;
}};
console.log(JSON.stringify([at(0), at(3), at(19), at(3, `${{lines}}\\n`)]));
""",
        )
        # The last line cannot reach the top edge: line 16 is the last that can.
        # A file ends in a line break, which is not a 21st line.
        assert shown == [0, 42, 172, 42]

    def test_sections_an_elf_does_not_load_come_last(self, tmp_path: Path) -> None:
        shown = self._run(
            tmp_path,
            f"""import {{ computeSectionNames }} from {self._module("App.tsx")};
const at = (rows) => computeSectionNames(Object.fromEntries(rows.map(([n, va]) => [n, {{ va }}])));
console.log(JSON.stringify([
  at([[".comment", 0], [".strtab", 0], [".data", 8192], [".text", 4096], [".bss", null]]),
  at([[".data", 256], [".text", 0]]),
]));
""",
        )
        assert shown == [
            [".text", ".data", ".comment", ".strtab", ".bss"],
            [".text", ".data"],
        ]

    def test_the_close_button_ends_the_title_row(self) -> None:
        """Under `sm` the copy buttons go to a row of their own and the close
        button stays, so it never wraps to the panel's edge."""
        panel = " ".join(_web("components/CoveragePanel.tsx").split())
        actions, rest = panel.split("panel-actions", 1)[1].split("</div>", 1)
        assert "max-sm:order-last max-sm:w-full" in actions
        assert "Close block detail" not in actions
        assert "Close block detail" in rest


class TestSpaUnreadableListNamesTheTarget:
    """Live unreadable rows share one `file`; the list keys and labels them by target.

    The served rows are fed to the shipped `UnreadableList` under bun.  Skipped
    without bun.
    """

    @pytest.mark.filterwarnings("ignore::rebrew.config.constants.ConfigWarning")
    def test_two_failing_live_targets_render_two_rows_naming_them(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from conftest import decode_body, wsgi_get

        bun = shutil.which("bun")
        if bun is None:
            skip_or_fail_without_bun()
        (tmp_path / "rebrew-project.toml").write_text(
            '[targets.alpha]\nbinary = "alpha.exe"\n\n[targets.beta]\nbinary = "beta.exe"\n',
            encoding="utf-8",
        )
        monkeypatch.delenv("RECOVERAGE_SNAPSHOTS", raising=False)
        monkeypatch.chdir(tmp_path)
        status, headers, body = wsgi_get("/api/targets")
        assert status.startswith("200"), status
        unreadable = json.loads(decode_body(body, headers))["unreadable"]
        assert {row["file"] for row in unreadable} == {"rebrew-project.toml"}
        payload = tmp_path / "unreadable.json"
        payload.write_text(json.dumps(unreadable), encoding="utf-8")
        driver = (
            "const { UnreadableList } = await import("
            + json.dumps((WEB_APP / "App.tsx").resolve().as_uri())
            + ");\n"
            + "const documents = JSON.parse(await Bun.file(process.argv[2]).text());\n"
            + "const text = (node) => typeof node === 'string' ? node\n"
            + "  : Array.isArray(node) ? node.map(text).join('')\n"
            + "  : node !== null && typeof node === 'object' && 'props' in node\n"
            + "    ? text(node.props.children) : '';\n"
            + "const rows = UnreadableList({ documents }).props.children;\n"
            + "console.log(JSON.stringify(rows.map((row) => [row.key, text(row)])));\n"
        )
        script = tmp_path / "unreadable.ts"
        script.write_text(driver, encoding="utf-8")
        proc = subprocess.run(
            [
                bun,
                "run",
                "--tsconfig-override",
                str(REPO_ROOT / "web" / "tsconfig.json"),
                str(script),
                str(payload),
            ],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        assert proc.returncode == 0, f"UnreadableList harness failed to run: {proc.stderr}"
        rows = json.loads(proc.stdout)
        assert len({key for key, _text in rows}) == 2, rows
        assert {("(alpha)" in text, "(beta)" in text) for _key, text in rows} == {
            (True, False),
            (False, True),
        }


class TestHealthNamesFailedLiveTargets:
    """Every live unreadable row's `file` is the project file; health names the target."""

    @pytest.mark.filterwarnings("ignore::rebrew.config.constants.ConfigWarning")
    def test_two_failing_live_targets_are_named_in_health(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from conftest import decode_body, wsgi_get

        (tmp_path / "rebrew-project.toml").write_text(
            '[targets.alpha]\nbinary = "alpha.exe"\n\n[targets.beta]\nbinary = "beta.exe"\n',
            encoding="utf-8",
        )
        monkeypatch.delenv("RECOVERAGE_SNAPSHOTS", raising=False)
        monkeypatch.chdir(tmp_path)
        status, headers, body = wsgi_get("/api/health")
        assert status.startswith("200"), status
        assert json.loads(decode_body(body, headers))["db"]["unreadable"] == ["alpha", "beta"]


class TestSpaStateVocabulary:
    """The map's state table must cover every state rebrew can write.

    An unmapped state falls to slot 7 (the tooling-failure catch-all) rather
    than to 0, because slot 0 is an undocumented gap and `verified` counts as an
    exact match in /stats: painting one as the other contradicts the number
    beside it. PALETTE_VARS and FILTER_KEY are indexed by the same slots, so all
    three tables have to be the same length.
    """

    def test_status_labels_are_uppercase_tokens_in_both_dashboards(self) -> None:
        from recoverage.potato import FILTER_OPTS, LEGEND_ITEMS

        labels = _array_items(_web("states.ts"), "STATE_LABEL")
        labels.extend(label for _, label in LEGEND_ITEMS)
        labels.extend(label for _, _, label in FILTER_OPTS)
        assert all(re.fullmatch(r"[A-Z][A-Z0-9_]*", label) for label in labels)
        assert labels.count("NEAR") == 3
        assert "NEAR_MATCHING" not in labels
        assert "PADDING" in labels

    def test_state_slots_cover_every_known_cell_state(self) -> None:
        missing = sorted(known_cell_states() - set(_packed_slots()))
        assert missing == [], f"cell states the map paints as undocumented: {missing}"

    def test_status_ink_covers_every_function_status(self) -> None:
        """Every status `?status=` accepts paints in a verdict ink, not muted.

        `api._FUNCTION_STATUSES` is rebrew's vocabulary plus UNKNOWN, and
        `canonical_fn_status` serves only those spellings, so a status the
        panel's STATUS_INK table does not name read muted beside the same
        word in Potato Mode's problem ink (INVALID_VA, MISSING_FILE,
        MISSING_SIZE, SKIP, UNKNOWN did). A rebrew status added without a
        row here fails this pin rather than inheriting the muted fallback.
        """
        from recoverage import api as _api

        panel = _web("components/CoveragePanel.tsx")
        inked = set(re.findall(r'\["([A-Z_]+)", "text-st-', panel))
        missing = sorted(set(_api._FUNCTION_STATUSES) - inked)
        assert missing == [], f"function statuses with no verdict ink: {missing}"

    def test_storage_kind_labels_cover_every_validated_kind(self) -> None:
        """The SPA panel labels every storage_kind rebrew validates.

        ``server._STORAGE_KIND_LABELS`` is the Python spelling; the SPA's
        ``STORAGE_KIND_LABELS`` map in CoveragePanel.tsx is its twin.
        ``object`` (the ordinary data symbol) is deliberately absent from
        both and reads as "Global variable"; any other kind rebrew adds
        without a row in either map would silently inherit that default
        on the panel, so both unlabelled sets must be exactly
        ``{object}`` and the two maps must spell the same labels.
        """
        import recoverage.server as srv

        kinds = known_storage_kinds()
        assert kinds - set(srv._STORAGE_KIND_LABELS) == {"object"}, (
            f"storage kinds with no panel label (render as 'Global variable'): "
            f"{sorted(kinds - set(srv._STORAGE_KIND_LABELS))}"
        )
        assert tuple(sorted(srv.DATA_STORAGE_KIND_TYPES)) == tuple(sorted(kinds))
        panel = _web("components/CoveragePanel.tsx")
        spa_labels = dict(re.findall(r'^\s+(\w+): "([^"]+)",$', panel, re.MULTILINE))
        spa_labels = {
            kind: label
            for kind, label in spa_labels.items()
            if kind in kinds and label in srv._STORAGE_KIND_LABELS.values()
        }
        assert spa_labels == dict(srv._STORAGE_KIND_LABELS), (
            f"SPA storage labels drifted from server's: {spa_labels!r} "
            f"vs {dict(srv._STORAGE_KIND_LABELS)!r}"
        )

    def test_verified_is_not_packed_as_none(self) -> None:
        slots = _packed_slots()
        assert slots["verified"] == 1
        assert slots["none"] == 0

    def test_palette_filter_and_label_tables_match_the_state_count(self) -> None:
        """Slot 11 is THUNK; every lookup table must be twelve long.

        A short table makes `palette[slot]` undefined (silently `--none`) and
        `FILTER_KEY[slot]` undefined (a filter mismatch on every such cell),
        while a short `STATE_LABEL` prints "undefined" in the hover title.
        """
        states = _web("states.ts")
        assert len(_array_items(states, "PALETTE_VARS")) == 12
        raw_filters = re.search(r"export const FILTER_KEY = \[(.*?)\];", states).group(1)
        assert len(re.findall(r'"([a-z_]*)"', raw_filters)) == 12
        assert len(_array_items(states, "STATE_LABEL")) == 12
        assert _packed_slots()["library"] == 8
        assert _packed_slots()["size_mismatch"] == 9
        assert _packed_slots()["data"] == 10
        assert _packed_slots()["thunk"] == 11
        assert max(_packed_slots().values()) == 11

    def test_every_palette_variable_is_a_published_token(self) -> None:
        """The canvas resolves each name at paint time, and a name the token
        file does not declare resolves to nothing: the slot paints black."""
        tokens = _web("system/tokens.css")
        for name in _array_items(_web("states.ts"), "PALETTE_VARS"):
            assert f"{name}:" in tokens, f"{name} is not a token"

    def test_every_painted_slot_has_a_word(self) -> None:
        """A state the map paints into a slot the label table does not reach has
        no word in the readout."""
        states = _web("states.ts")
        labels = len(_array_items(states, "STATE_LABEL"))
        assert set(_packed_slots().values()) <= set(range(labels))
        word = states.split("export function stateWord", 1)[1].split("\n}", 1)[0]
        assert "STATE_LABEL[stateSlot(state)]" in word

    def test_the_status_filter_agrees_with_potato_mode_cell_for_cell(self) -> None:
        """One filter rule in both renderers, not two that happened to match once.

        The vocabulary was already pinned state by state, and the SURVIVAL rule
        was not, which is how the undocumented ground came to be the one cell
        the two renderers disagreed about: `potato._state_survives_filter`
        exempts it by raw state, and the map used to read the exemption off the
        paint slot. Same cell, same `?filter=`, two answers.
        """
        from recoverage.potato import FILTER_STATES, _state_survives_filter

        mismatched = [
            (state, key)
            for state in sorted(_packed_slots())
            for key in sorted(FILTER_STATES)
            if _spa_survives_filter(state, {key}) != _state_survives_filter(state, {key})
        ]
        assert mismatched == [], f"the map and Potato Mode filter these apart: {mismatched}"

    def test_the_undocumented_ground_survives_every_status_filter(self) -> None:
        """The one exemption, asserted on both sides.

        The ground is the background the statuses are read against. Dimming it
        turns a filtered map into one where the undocumented regions have
        vanished rather than receded, which reads as absence of data.
        """
        from recoverage.potato import FILTER_STATES, _state_survives_filter

        ground = _spa_ground_state()
        assert _spa_survives_filter(ground, set()) and all(
            _spa_survives_filter(ground, {key}) for key in FILTER_STATES
        )
        assert all(_state_survives_filter(ground, {key}) for key in FILTER_STATES)

    def test_data_and_thunk_are_not_the_ground(self) -> None:
        """Each has its own lamp and its own filter in both renderers: a data
        block is not an undocumented gap, and a reader can isolate it."""
        from recoverage.potato import FILTER_STATES, _state_survives_filter

        for state in ("data", "thunk"):
            assert _packed_slots()[state] != _packed_slots()["none"]
            assert state != _spa_ground_state()
            for key in FILTER_STATES:
                assert _spa_survives_filter(state, {key}) == (key == state), (state, key)
                assert _state_survives_filter(state, {key}) == (key == state), (state, key)

    def test_the_key_and_the_map_read_one_set_of_lamps(self) -> None:
        """The key draws a lamp by name and the canvas resolves the same lamp's
        token, slot for slot, and both etch the same mark into it."""
        states = _web("states.ts")
        palette = _array_items(states, "PALETTE_VARS")
        lamps = _lamps()
        assert palette == [f"--color-lamp-{lamp}" for lamp in lamps]
        keys = re.findall(
            r'key: "([a-z_]+)", label: "[^"]+", title: "[^"]+", lamp: "([a-z]+)", mark: "([^"]*)"',
            states,
        )
        slots = _filter_keys()
        assert len(keys) == 11
        for key, lamp, mark in keys:
            slot = slots.index(key)
            assert (lamps[slot], _marks()[slot]) == (lamp, mark), key

    def test_only_proof_gives_off_light(self) -> None:
        """EXACT, RELOC and PROVEN are lit. Every other state is tinted glass:
        a halo on a near match would claim a result nobody proved."""
        states = _web("states.ts")
        lit = re.search(r"LIT_SLOTS[^=]*= new Set\(\[([\d, ]+)\]\)", states)
        assert lit is not None
        slots = {int(slot) for slot in lit.group(1).split(",")}
        assert {_filter_keys()[slot] for slot in slots} == {"exact", "reloc", "proven"}
        assert "LIT_SLOTS.has(slot)" in _web("grid/lens.ts")

    def test_the_readout_names_the_state_and_the_function(self) -> None:
        """The readout says what the block is, not a 0/1 flag."""
        map_source = _web("components/CoverageMap.tsx")
        assert "Block ${count(index)}" in map_source
        assert "stateWord(section.cells?.[index]?.state" in map_source
        assert "NO_FUNCTION" in map_source


class TestSpaNumericBoundaries:
    """The dashboard's own arithmetic: a range, a fraction and a lattice width,
    each read off the coverage document and each with a bound the Python
    surfaces already applied.

    `rebrew.coverage.toml` reads these columns as plain ints and whatever the
    document spells (only a non-finite FLOAT is nulled on the wire, by
    `server._plain`), so every narrowing the SPA does on them is a place a
    hand-edited or hostile document silently becomes a different number. The
    map and Potato Mode render the same document, so the two apply one bound.
    """

    def test_the_va_lookup_treats_the_cell_end_as_exclusive(self) -> None:
        """`cellIndexForVa` resolved a boundary address to the PREVIOUS cell.

        rebrew's grid writes `cur = cell_end` for the next cell and a cell's
        size is `end - start` (the slice in `useSelection`, `potato`'s hex
        dump), so `end` is the first byte of the NEXT block. Read as
        inclusive, every address on a boundary matched the cell before it,
        and a function's entry VA is exactly a boundary, so every search hit
        and every parent-function link opened the block before the one named.
        """
        source = _web("hooks/useSelection.ts")
        body = source.split("export function cellIndexForVa", 1)[1].split("\nfunction ", 1)[0]
        assert "relative >= cell.start && relative < cell.end" in body
        assert "relative <= cell.end" not in body

    def test_cell_offsets_are_not_narrowed_to_32_bits(self) -> None:
        """`starts`/`ends` hold section-relative byte offsets, read with no
        ceiling in the reader, and were `Uint32Array`: an offset past 2^32
        wrapped to `offset % 2^32` and the map announced an address in a
        different section. A double holds every offset a PE file can."""
        packed = _web("grid/pack.ts").split("export type Packed = {", 1)[1].split("};", 1)[0]
        for column in ("starts", "ends"):
            declared = re.search(rf"{column}: (\w+);", packed)
            assert declared is not None, f"Packed no longer declares {column}"
            assert declared.group(1) == "Float64Array", (
                f"{column} is a {declared.group(1)}: a document offset past its "
                "range wraps silently"
            )

    def test_a_span_past_the_typed_range_saturates(self) -> None:
        """`spans` is a `Uint16Array` and `span` is unbounded in the reader, so
        a stored span above 65535 wrapped to `span % 65536` and the cell was
        laid out over the wrong number of dots."""
        stored = re.search(r"spans\[i\] = (.*?);\n", _web("grid/pack.ts"), re.DOTALL)
        assert stored is not None, "packSection no longer fills spans[i]"
        assert "Math.min(" in stored.group(1), (
            f"spans[i] = {stored.group(1)}: a span past 65535 wraps silently"
        )

    def test_span_saturation_is_executed_not_pattern_matched(self) -> None:
        """Run the shipped `packSection` store, and pin every wrap arm.

        The assertions above (and the NaN-span source test below) hold while
        the guard TEXT is present; they say nothing about what is stored. An
        inverted bound, a dropped floor, or a `% 65536` store all keep
        `"Math.min("` in the source and pass, while the cell is laid out over
        the wrong number of dots — or, for a negative span stored unwrapped,
        over 65535 dots claimed by one cell. The table is the execution
        oracle the geometry walk cannot be: its oracle saturates spans
        itself before comparing, so a wrong store is saturated identically
        on both sides and reads as agreement. NaN takes the reader's
        default (1), an infinite span saturates at the ceiling, and a
        fractional span floors, matching the server's `int()` truncation.
        """
        bun = shutil.which("bun")
        if bun is None:
            skip_or_fail_without_bun()
        pack_uri = (WEB_APP / "grid" / "pack.ts").resolve().as_uri()
        driver = (
            f"import {{ packSection }} from {json.dumps(pack_uri)};\n"
            "const spansIn = [1, 0, -1, -70000, 65535, 65536, 100000, 2.9,"
            " NaN, Infinity, -Infinity, null, undefined];\n"
            "const want = [1, 1, 1, 1, 65535, 65535, 65535, 2, 1, 65535,"
            " 1, 1, 1];\n"
            "const p = packSection({cells: spansIn.map((s) =>"
            " ({start: 0, end: 1, span: s, state: 'none', functions: []}))});\n"
            "const got = [...p.spans];\n"
            "if (got.length !== want.length"
            " || got.some((v, i) => v !== want[i])) {\n"
            "  console.error('FAIL', JSON.stringify(spansIn), got, want);\n"
            "  process.exit(1);\n"
            "}\n"
            "console.log('ok');\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "spans.ts"
            script.write_text(driver, encoding="utf-8")
            proc = subprocess.run(
                [bun, "run", str(script)],
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
        assert proc.returncode == 0, f"packSection harness failed: {proc.stdout} {proc.stderr}"
        assert proc.stdout.strip() == "ok"

    def test_the_lattice_width_is_clamped_to_what_potato_clamps_it_to(self) -> None:
        """`columns` is unbounded in the reader, and `layoutSection` sizes a
        `new Int32Array(rows * cols)` from it, so a document declaring 1e9
        columns asks the renderer for gigabytes. Potato Mode has clamped to
        256 all along; the map drew the same document unbounded."""
        from recoverage.potato import _MAX_GRID_COLUMNS

        exported = re.search(r"export const MAX_GRID_COLUMNS = (\d+);", _web("grid/pack.ts"))
        assert exported is not None, "pack.ts no longer exports MAX_GRID_COLUMNS"
        assert int(exported.group(1)) == _MAX_GRID_COLUMNS
        # And the map has to APPLY it, not merely export it.
        assert "MAX_GRID_COLUMNS" in _web("components/CoverageMap.tsx")

    def test_similarity_is_scaled_only_when_it_is_a_number(self) -> None:
        """Both similarity columns are 0-1 fractions, so the SPA scales by 100.
        The declared type is `number | null`, but the value is document data:
        a string passed `server._plain` untouched, and `"87.3" * 100` is 8730,
        so the panel read `8,730.0%` where Potato omits the row outright."""
        helper = _web("lib/format.ts").split("export function similarityPct", 1)[1].split("}", 1)[0]
        assert 'typeof fraction !== "number"' in helper
        assert "Number.isFinite(fraction)" in helper
        # Every surface that renders one goes through the helper, rather than
        # repeating the unguarded `similarity * 100`.
        panel = _web("components/CoveragePanel.tsx")
        assert "similarityPct(" in panel
        assert "similarity * 100" not in panel

    def test_similarity_pct_is_executed_not_pattern_matched(self) -> None:
        """Run the shipped `similarityPct`, and pin its boundary table.

        The source assertions above hold while the guard text is present; they
        say nothing about what the function returns. A guard inverted
        (`typeof fraction === "number"`), a `percent1` that rounded instead
        of flooring (99.99% -> "100.0%"), or a locale formatter that dropped
        the bidi isolation would all pass them and render a wrong figure.
        The table below is the execution oracle: in-range fractions floor at
        1dp, non-numbers, non-finite values and out-of-range fractions are
        null. The 0..1 guard matches `potato._similarity_pct`, so both
        surfaces agree on every value the document can spell.
        """
        bun = shutil.which("bun")
        if bun is None:
            skip_or_fail_without_bun()

        driver = (
            "import { similarityPct } from "
            + json.dumps((WEB_APP / "lib" / "format.ts").resolve().as_uri())
            + ";\n"
            "const cases = [[0.873,'87.3%'],[0.9999,'99.9%'],[0.99999,'99.9%'],"
            "[1,'100.0%'],[0,'0.0%'],[NaN,null],[Infinity,null],[-Infinity,null],"
            "['0.5',null],[true,null],[null,null],[undefined,null]];\n"
            "for (const [v, want] of cases) {\n"
            "  const got = similarityPct(v);\n"
            "  const label = got === null ? null : got.replace(/[\\u2068\\u2069]/g,'');\n"
            "  if (label !== want) { console.error('FAIL', String(v), label, want);"
            " process.exit(1); }\n"
            "}\n"
            "console.log(JSON.stringify({outOfRange:"
            " [similarityPct(-0.1), similarityPct(1.1), similarityPct(5)]}));\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "sim.ts"
            script.write_text(driver, encoding="utf-8")
            proc = subprocess.run(
                [bun, "run", str(script)],
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
        assert proc.returncode == 0, f"similarityPct harness failed: {proc.stdout} {proc.stderr}"
        # Out-of-range fractions are refused (the 0..1 guard both surfaces hold).
        out_of_range = json.loads(proc.stdout)["outOfRange"]
        assert out_of_range == [None, None, None], (
            f"similarityPct refused the wrong values: {out_of_range!r}"
        )

    def test_the_search_row_the_box_names_cannot_be_off_the_list(self) -> None:
        """`aria-activedescendant` and Enter both name the row the arrows walked to.

        The row index is state, and the list it indexes is not derived from the
        term alone: a live reload (`reload()` retires the search index and
        refetches it) or a section switch replaces `coverage.searchIndex` while
        the term and the walked row stand. A rebuild that dropped a match left
        the index past the end of a shorter list, so the id it named was carried
        by no row and Enter fell through to the map's own first match — the row
        the reader did not aim at. The index is clamped to the live list, so the
        invariant `searchResultOptionId` documents holds for every path that
        rebuilds the list, not only the ones that also clear the row.
        """
        source = _web("App.tsx")
        clamped = re.search(r"const activeRow =\s*(.+?);\n", source, re.DOTALL)
        assert clamped is not None, "App.tsx no longer derives a clamped active row"
        assert "searchResults.length" in clamped.group(1), (
            f"activeRow = {clamped.group(1)}: it does not check the index against "
            "the list on screen"
        )
        # Every RENDERED use goes through the clamp. The raw state still drives
        # the arrows (whose modulo keeps them in range) and the resets.
        assert "aria-activedescendant" in source
        # The ARIA 1.2 combobox owns its listbox (`aria-owns`): the listbox is
        # a DOM sibling outside the field's subtree, so `aria-controls` alone
        # names a popup a browse-mode reader never traverses into (WCAG 4.1.2).
        assert "aria-owns" in source, (
            "the combobox names its listbox with aria-controls but does not own "
            "it, so the options are unreachable in the virtual buffer"
        )
        assert "searchResultOptionId(activeResult)" not in source
        assert "searchResults[activeResult]" not in source
        assert "activeIndex={activeResult}" not in source

    def test_a_span_the_bounds_cannot_catch_does_not_vanish(self) -> None:
        """A NaN span stored 0, and a cell laid out over no dots is a cell the
        map never draws and no click ever reaches.

        `Math.max` and `Math.min` both RETURN a NaN rather than passing it
        through an argument, so neither the floor of 1 nor the ceiling caught
        it, and the Uint16Array store turned it into a 0 that
        `forEachPlacement`'s `while (left > 0)` skipped whole."""
        pack = _web("grid/pack.ts")
        stored = re.search(r"Number\.isNaN\(rawSpan\)(.*?);\n", pack, re.DOTALL)
        assert stored is not None, "packSection no longer narrows a NaN span"
        assert "MAX_SPAN" in stored.group(1), (
            "a NaN span falls through to the reader's default instead of the bounded store"
        )

    def test_a_non_finite_column_count_cannot_size_the_lattice(self) -> None:
        """`columns` is document data, and a NaN beats every bound it meets:
        `Math.min(NaN, 256)` is NaN, `Math.max(1, NaN, n)` is NaN, and
        `new Int32Array(rows * NaN)` is a zero-length array, so the section
        rendered as a blank canvas instead of a merely narrow one."""
        layout = _web("grid/pack.ts").split("export function layoutSection", 1)[1]
        narrowed = re.search(r"const declared = (.*?);\n", layout, re.DOTALL)
        assert narrowed is not None, "layoutSection no longer narrows declaredColumns"
        assert "Number.isFinite(declaredColumns)" in narrowed.group(1)
        assert "DEFAULT_GRID_COLUMNS" in narrowed.group(1)
        # The narrowed value is the one the lattice is measured from.
        assert "Math.max(1, declared," in layout

    def test_the_declared_column_ceiling_is_executed_not_pattern_matched(self) -> None:
        """Run the shipped `layoutSection` at the ceiling and past it.

        The source assertions above hold while the narrowing text is
        present; they say nothing about the width the lattice is actually
        sized from. A dropped ceiling keeps `"Number.isFinite(...)"` in the
        source and sizes `new Int32Array(rows * cols)` from the document's
        1e9, while a dropped finite arm sizes it from NaN (zero-length map,
        blank canvas). The fractional test below pins the floor arm at
        256.9; this pins the ceiling arm itself and the non-finite default
        the source test only pattern-matches.
        """
        from recoverage.potato import _MAX_GRID_COLUMNS

        bun = shutil.which("bun")
        if bun is None:
            skip_or_fail_without_bun()
        pack_uri = (WEB_APP / "grid" / "pack.ts").resolve().as_uri()
        driver = (
            f"import {{ layoutSection, packSection, DEFAULT_GRID_COLUMNS }}"
            f" from {json.dumps(pack_uri)};\n"
            "const mk = () => packSection({cells: [{start: 0, end: 1,"
            " span: 1, state: 'none', functions: []}]});\n"
            f"const wide = layoutSection(mk(), 2000, 1e9, 1024);\n"
            f"if (wide.cols !== {_MAX_GRID_COLUMNS}"
            " || wide.map.length !== wide.rows * wide.cols) {\n"
            "  console.error('FAIL ceiling', wide.cols, wide.map.length);\n"
            "  process.exit(1);\n"
            "}\n"
            "for (const dc of [NaN, Infinity, -Infinity]) {\n"
            "  const g = layoutSection(mk(), 20, dc, 1024);\n"
            "  if (g.cols !== DEFAULT_GRID_COLUMNS"
            " || g.map.length !== g.rows * g.cols) {\n"
            "    console.error('FAIL nonfinite', dc, g.cols, g.map.length);\n"
            "    process.exit(1);\n"
            "  }\n"
            "}\n"
            "console.log('ok');\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "ceiling.ts"
            script.write_text(driver, encoding="utf-8")
            proc = subprocess.run(
                [bun, "run", str(script)],
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
        assert proc.returncode == 0, f"layoutSection harness failed: {proc.stdout} {proc.stderr}"
        assert proc.stdout.strip() == "ok"

    def test_a_fractional_column_count_stays_an_integer_lattice(self) -> None:
        """Run the shipped `layoutSection`, and pin that `cols` stays integral.

        The finite arm only clamped to the ceiling: a fractional declared
        count (2.9) made `cols` fractional, `take` fractional, and
        `map[row * cols + col]` a non-integer index — `Int32Array` stores at
        a fractional index are silent no-ops and reads return `undefined`,
        so the hit map lost placements and disagreed with Potato Mode, which
        truncates with `int()`. Flooring beside the ceiling keeps one
        integer lattice width on both surfaces. The source assertions above
        pin the guard text; this executes it, including the map length.
        """
        bun = shutil.which("bun")
        if bun is None:
            skip_or_fail_without_bun()

        pack_uri = (WEB_APP / "grid" / "pack.ts").resolve().as_uri()
        driver = (
            f"import {{ layoutSection, packSection }} from {json.dumps(pack_uri)};\n"
            "const mk = () => packSection({cells: Array.from({length: 10},"
            " () => ({start: 0, end: 1, span: 1, state: 'none', functions: []}))});\n"
            "const cases = [[2.9, 2], [3, 3], [2.5, 2], [0.9, 1], [-2.9, 1],"
            " [255.9, 255], [256.9, 256]];\n"
            "for (const [dc, want] of cases) {\n"
            "  const g = layoutSection(mk(), 20, dc, 1024);\n"
            "  if (g.cols !== want || !Number.isInteger(g.cols)"
            " || g.map.length !== g.rows * g.cols) {\n"
            "    console.error('FAIL', dc, g.cols, want, g.map.length, g.rows);\n"
            "    process.exit(1);\n"
            "  }\n"
            "}\n"
            "console.log('ok');\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "cols.ts"
            script.write_text(driver, encoding="utf-8")
            proc = subprocess.run(
                [bun, "run", str(script)],
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
        assert proc.returncode == 0, f"layoutSection harness failed: {proc.stdout} {proc.stderr}"
        assert proc.stdout.strip() == "ok"

    def test_a_non_finite_usable_width_cannot_tear_the_lattice(self) -> None:
        """`usable` had no narrowing: `Math.max(0, NaN)` is NaN, so `cols`,
        `cell` and the canvas size all became NaN and the hit-map array sized
        to zero (a blank map), while an infinite width threw RangeError
        sizing it. An unreadable width answers as a wrapper too narrow for
        one cell, the hidden-tab 0, and the geometry stays finite.
        """
        layout = _web("grid/pack.ts").split("export function layoutSection", 1)[1]
        narrowed = re.search(r"const usableWidth = (.*?);\n", layout, re.DOTALL)
        assert narrowed is not None, "layoutSection no longer narrows usable"
        assert "Number.isFinite(usable)" in narrowed.group(1)

        bun = shutil.which("bun")
        if bun is None:
            skip_or_fail_without_bun()
        pack_uri = (WEB_APP / "grid" / "pack.ts").resolve().as_uri()
        driver = (
            f"import {{ layoutSection, packSection }} from {json.dumps(pack_uri)};\n"
            "const mk = () => packSection({cells: Array.from({length: 5},"
            " () => ({start: 0, end: 1, span: 1, state: 'none', functions: []}))});\n"
            "const zero = layoutSection(mk(), 0, 64, 1024);\n"
            "for (const u of [NaN, Infinity, -Infinity]) {\n"
            "  const g = layoutSection(mk(), u, 64, 1024);\n"
            "  if (g.cols !== zero.cols || g.cell !== zero.cell"
            " || !Number.isFinite(g.width) || g.map.length !== g.rows * g.cols) {\n"
            "    console.error('FAIL', u, g.cols, g.cell, g.width, g.map.length);\n"
            "    process.exit(1);\n"
            "  }\n"
            "}\n"
            "console.log('ok');\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "usable.ts"
            script.write_text(driver, encoding="utf-8")
            proc = subprocess.run(
                [bun, "run", str(script)],
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
        assert proc.returncode == 0, f"layoutSection harness failed: {proc.stdout} {proc.stderr}"
        assert proc.stdout.strip() == "ok"

    def test_geometry_lanes_equal_a_scalar_dot_walk(self) -> None:
        """`layoutSection`'s two passes (the `latticeCount` closed form sizing
        the arrays, then the filling walk) must agree lane-for-lane with a
        scalar dot-by-dot walk: every placement count, every hit-map dot, and
        the first-placement index of each cell.  A count pass that undercounts
        drops placements past the array end (a typed-array store there is a
        silent no-op), and an overcount leaves zero-filled spare lanes the
        painter draws at the origin; neither is visible in `rows` alone, which
        several cases share.  The cases hit the row-boundary arms (a span
        ending exactly on `cols`, one filling whole rows plus a partial, the
        empty section) the closed form handles separately, and a seeded spread
        of spans/widths.  Stored geometry must stay finite; a lane the walks
        never wrote would read 0, which the per-lane map comparison catches
        through `cellFirst`/`parts` rather than through the coordinates.

        Every lane is compared, not only the counts: `pCell`/`pX`/`pY`/`pW`
        are what the painter draws and `cellRow`/`cellX`/`cellW` what the
        cursor scrolls to, as stored f32 bits, and `hitTest` must resolve
        each cell's first dot to that cell. A filling walk that filed a
        placement one row late, or dropped its first-placement write, kept
        the right counts and passed the finite check while painting and
        clicking the wrong block.
        """
        bun = shutil.which("bun")
        if bun is None:
            skip_or_fail_without_bun()
        pack_uri = (WEB_APP / "grid" / "pack.ts").resolve().as_uri()
        driver = (
            f"import {{ layoutSection, packSection, hitTest }}"
            f" from {json.dumps(pack_uri)};\n"
            "function oracle(spans, cols) {\n"
            "  let col = 0, row = 0; const placements = []; const cellFirst = [];\n"
            "  const expected = new Map();\n"
            "  for (let i = 0; i < spans.length; i += 1) {\n"
            "    let left = Math.max(1, spans[i]);\n"
            "    let first = true;\n"
            "    while (left > 0) {\n"
            "      const span = Math.min(left, cols - col);\n"
            "      if (first) { cellFirst[i] = placements.length; first = false; }\n"
            "      placements.push(i);\n"
            "      for (let k = 0; k < span; k += 1)"
            " expected.set(row * cols + col + k, i);\n"
            "      left -= span; col += span;\n"
            "      if (col >= cols) { col = 0; row += 1; }\n"
            "    }\n"
            "  }\n"
            "  return { parts: placements.length,"
            " rows: spans.length === 0 ? 0 : row + (col > 0 ? 1 : 0),"
            " cellFirst, expected, placements };\n"
            "}\n"
            # The coordinate lanes ship as Float32Array, so compare the
            # stored f32 bits: two doubles that round to one lane value are
            # the same lane, and two lane values that differ in any bit fail.
            "function bits(a) {\n"
            "  const buf = new ArrayBuffer(4); const f = new Float32Array(buf);"
            " const u = new Uint32Array(buf);\n"
            "  f[0] = a; return u[0];\n"
            "}\n"
            "function check(spans, usable, declared) {\n"
            "  const cells = spans.map((s) => ({start: 0, end: s, span: s,"
            " state: 'none', functions: []}));\n"
            "  const pack = packSection({cells});\n"
            "  const g = layoutSection(pack, usable, declared, 1024);\n"
            "  const exp = oracle(spans.map((s) =>"
            " Math.min(Math.max(Math.floor(s), 1), 65535)), g.cols);\n"
            "  const fail = (m) => { throw new Error(m + ' ' + JSON.stringify({spans,"
            " usable, declared, cols: g.cols, parts: g.parts, rows: g.rows,"
            " expParts: exp.parts, expRows: exp.rows})); };\n"
            # Every geometry lane, as bits: the painter reads pCell/pX/pY/pW,
            # the cursor reads cellRow/cellX/cellW, and a store that lands a
            # lane one row late (or a first-placement write that never lands)
            # passes a final-count or finite check while painting and
            # scrolling to the wrong block. Compare each lane against the
            # scalar walk's own rect, recomputed from the geometry the
            # shipped layout derived (PAD is 8, GAP is 2 in pack.ts).
            "  if (g.parts !== exp.parts || g.rows !== exp.rows) fail('count');\n"
            "  if (g.pCell.length !== g.parts) fail('pCell-length');\n"
            "  for (let i = 0; i < spans.length; i += 1)"
            " if (g.cellFirst[i] !== exp.cellFirst[i]) fail('cellFirst@' + i);\n"
            "  const firstRow = [], firstX = [];\n"
            "  for (const [dot, cellIdx] of exp.expected) {\n"
            "    const r = Math.floor(dot / g.cols), c = dot % g.cols;\n"
            "    if (firstRow[cellIdx] === undefined) {\n"
            "      firstRow[cellIdx] = r;\n"
            "      firstX[cellIdx] = 8 + c * (g.cell + 2);\n"
            "    }\n"
            "  }\n"
            "  for (let i = 0; i < spans.length; i += 1) {\n"
            "    if (g.cellRow[i] !== firstRow[i]) fail('cellRow@' + i);\n"
            "    if (bits(g.cellX[i]) !== bits(firstX[i])) fail('cellX@' + i);\n"
            "    const k0 = exp.cellFirst[i];\n"
            "    if (bits(g.cellW[i]) !== bits(g.pW[k0])) fail('cellW@' + i);\n"
            "  }\n"
            "  for (let k = 0; k < g.parts; k += 1) {\n"
            "    if (g.pCell[k] !== exp.placements[k]) fail('pCell@' + k);\n"
            "    if (!Number.isFinite(g.pX[k]) || !Number.isFinite(g.pY[k])"
            " || !Number.isFinite(g.pW[k])) fail('geometry-nonfinite@' + k);\n"
            "  }\n"
            "  for (let k = 0; k < g.map.length; k += 1) {\n"
            "    const want = exp.expected.has(k) ? exp.expected.get(k) : -1;\n"
            "    if (g.map[k] !== want) fail('map@' + k);\n"
            "  }\n"
            # Recompute every placement rect from the scalar walk: walk the
            # dots in order, opening a rect on each row run of a cell.
            "  const rects = [];\n"
            "  { let col = 0, row = 0;\n"
            "    for (let i = 0; i < spans.length; i += 1) {\n"
            "      let left = Math.min(Math.max(Math.floor(spans[i]), 1), 65535);\n"
            "      while (left > 0) {\n"
            "        const take = Math.min(left, g.cols - col);\n"
            "        rects.push([i, 8 + col * (g.cell + 2),"
            " 8 + row * (g.cell + 2), take * g.cell + (take - 1) * 2]);\n"
            "        left -= take; col += take;\n"
            "        if (col >= g.cols) { col = 0; row += 1; }\n"
            "      }\n"
            "    } }\n"
            "  if (rects.length !== g.parts) fail('rect-count');\n"
            "  for (let k = 0; k < rects.length; k += 1) {\n"
            "    const [ci, x, y, w] = rects[k];\n"
            "    if (g.pCell[k] !== ci) fail('pCell-rect@' + k);\n"
            "    if (bits(g.pX[k]) !== bits(x)) fail('pX@' + k);\n"
            "    if (bits(g.pY[k]) !== bits(y)) fail('pY@' + k);\n"
            "    if (bits(g.pW[k]) !== bits(w)) fail('pW@' + k);\n"
            "  }\n"
            # The click lane: hitTest resolves a canvas point through the
            # same map, so a dot the walk filed one row late answers the
            # cell before it. Probe each cell's first dot centre and the
            # gaps/edges around it.
            "  if (hitTest(null, 0, 0) !== -1) fail('hit-null');\n"
            "  for (let i = 0; i < spans.length; i += 1) {\n"
            "    const px = firstX[i] + g.cell / 2;\n"
            "    const py = 8 + firstRow[i] * (g.cell + 2) + g.cell / 2;\n"
            "    if (hitTest(g, px, py) !== i) fail('hit-cell@' + i);\n"
            "  }\n"
            "  if (hitTest(g, 0, 0) !== -1) fail('hit-pad');\n"
            "  if (hitTest(g, g.width + 100, 100) !== -1) fail('hit-wide');\n"
            "  if (hitTest(g, 100, g.height + 100) !== -1) fail('hit-tall');\n"
            "}\n"
            "for (const spans of [[64], [32, 32], [63, 1], [63, 2],"
            " [65535], [1, 65535], [2, 2, 2], []]) check(spans, 20, 64);\n"
            "let seed = 12345n;\n"
            # BigInt: seed * 1103515245 exceeds 2^53 once seed passes ~8e6, so a
            # double product rounds and % 2^31 hands back a corrupted (still
            # deterministic, but not the LCG's) sequence from the second draw
            # on -- the harness then fuzzes spans it never meant to generate.
            # The oracle comparison still holds either way; the point is that
            # the cases are the ones the constants name.
            "const rnd = () => { seed = (seed * 1103515245n + 12345n) % 2147483648n;"
            " return Number(seed) / 2147483648; };\n"
            "for (let t = 0; t < 120; t += 1) {\n"
            "  const n = Math.floor(rnd() * 24);\n"
            "  const spans = Array.from({length: n}, () =>"
            " rnd() < 0.08 ? 65535 : Math.floor(rnd() * 200));\n"
            "  check(spans, [0, 20, 700, 5000][Math.floor(rnd() * 4)],"
            " [1, 2, 3, 64, 256][Math.floor(rnd() * 5)]);\n"
            "}\n"
            "console.log('ok');\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "geometry.ts"
            script.write_text(driver, encoding="utf-8")
            proc = subprocess.run(
                [bun, "run", str(script)],
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
        assert proc.returncode == 0, f"geometry harness failed: {proc.stdout} {proc.stderr}"
        assert proc.stdout.strip() == "ok"

    def test_a_negative_address_is_not_spelled_as_a_signed_hex_string(self) -> None:
        """`hex` pads a LENGTH, and a sign is not padding.

        Every address the dashboard renders comes from a coverage document:
        `Function.va` and `Global.va` are ints the reader takes as stored, and
        `toVa` parses the `vaStart` hex spelling a document may carry a sign on.
        `(-4096).toString(16)` is `"-1000"`, and `padStart(8, "0")` pads the
        left of the MINUS — `"000-1000"` — so the panel, the search row and the
        map's own range read `0x000-1000` beside the eight digits every other
        address on the page carries, and a reader copying one into a debugger
        gets nothing back.

        A negative address is not a meaningful address, so the question is only
        which side of the sign it is rendered on: the unsigned two's-complement
        reading of the same bits, which keeps the column width, is the one that
        still parses.  Skipped without bun (CI installs it; see package.json
        `packageManager`).
        """
        bun = shutil.which("bun")
        if bun is None:
            skip_or_fail_without_bun()

        # The last three are the regression the fix is easy to reintroduce:
        # reading EVERY value at the width masks a positive whose image is
        # wider than its own field, so a 64-bit VA loses its high bits.
        cases = [
            (-1, 8),
            (-4096, 8),
            (-0x1000_1000, 8),
            (-255, 1),
            (-1, 16),
            (0, 8),
            (0x1000_1000, 8),
            (0x7FF6_1234_5678, 8),
            (0x7FF6_1234_5678, 16),
            (0xFFFF_FFFF_FFFF_FFFF, 16),
        ]
        driver = (
            "import { hex } from "
            + json.dumps((WEB_APP / "lib" / "format.ts").resolve().as_uri())
            + ";\n"
            + "const cases = JSON.parse(await Bun.file(process.argv[2]).text());\n"
            + "console.log(JSON.stringify(cases.map(([a, w]) => hex(a, w))));\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "hex.ts"
            script.write_text(driver, encoding="utf-8")
            path = Path(tmp) / "cases.json"
            path.write_text(json.dumps(cases), encoding="utf-8")
            proc = subprocess.run(
                [bun, "run", str(script), str(path)],
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
        assert proc.returncode == 0, f"hex harness failed to run: {proc.stderr}"
        rendered = json.loads(proc.stdout)
        for (address, width), text in zip(cases, rendered, strict=True):
            assert re.fullmatch(r"0x[0-9a-f]+", text), (
                f"hex({address}, {width}) = {text!r}: a signed digit string is not a hex address"
            )
            # The spelling Potato Mode and the disassembly print, so one
            # address reads one way on every surface. Only where a double holds
            # the value exactly: past 2**53 the browser never sees the int.
            if abs(address) <= JS_MAX_SAFE_INTEGER:
                assert text == hex_addr(address, width), (address, width, text)
            # The width is a floor, and the padded sign pushed it past: every
            # address on the page is at least `width` digits, which is the
            # alignment the panel, the map range and the search row all share.
            assert len(text) - 2 >= width, (
                f"hex({address}, {width}) = {text!r}: shorter than the width it pads to"
            )
        # The two's-complement reading, so the value is the one a reader pastes
        # into a debugger rather than a silent clamp that renumbers it.
        negatives = [(a, w) for a, w in cases if a < 0]
        assert rendered[: len(negatives)] == [
            "0x" + format(address & (2 ** (4 * width) - 1), f"0{width}x")
            for address, width in negatives
        ], "hex no longer renders a negative address as its unsigned bits"

    def test_the_hex_dump_gutter_reads_through_hex(self) -> None:
        """The dump's row offset is a document-derived address, and it was the
        same ``toString(16).padStart`` this just fixed in ``hex``.

        ``formatBytes(buffer, baseOffset)`` is handed ``section.va +
        cell.start``, and the guard above it refuses a negative SLICE start
        without ever looking at the base it renders, so a section declaring a
        negative ``va`` printed ``000-1000`` beside the eight-digit offsets its
        neighbours carry.  One spelling per address is the point: the fix
        belongs in ``formatBytes`` rather than in a second copy of the
        conversion, so this holds it there.
        """
        body = _web("lib/bytes.ts").split("export function formatBytes", 1)[1]
        body = body.split("const parts =", 1)[0]
        assert "hex(baseOffset + i" in body, (
            "formatBytes spells the row offset itself again: a negative base "
            "pads a minus sign instead of a digit"
        )
        assert "baseOffset + i).toString(16)" not in body, (
            "formatBytes still open-codes the hex conversion hex() owns"
        )


# The colour maths behind both token gates. Every relumea token is declared
# once as `light-dark(<light>, <dark>)` in `web/app/system/tokens.css`, a
# verbatim copy of ai.relumea.brand's; ai.relumea.brand's `check:contrast` owns the full
# matrix, and these two classes hold the pairs this dashboard actually paints,
# so a copy that drifted from a measured file fails here.

_THEMES = ("light", "dark")


def _token_pairs() -> dict[str, tuple[str, str]]:
    """`name -> (light, dark)` for every colour token the SPA can read."""
    return {
        name: (light.lower(), dark.lower())
        for name, light, dark in re.findall(
            r"--color-([a-z0-9-]+):\s*light-dark\(\s*(#[0-9a-fA-F]{6}),\s*(#[0-9a-fA-F]{6})\s*\);",
            _web("system/tokens.css"),
        )
    }


def _glass(name: str) -> str:
    """The one value of a glass or lamp token, which does not follow the theme."""
    found = re.search(
        rf"--color-{re.escape(name)}:\s*(#[0-9a-fA-F]{{6}});", _web("system/tokens.css")
    )
    assert found is not None, f"tokens.css declares no single-value --color-{name}"
    return found.group(1).lower()


def _token(name: str, theme: str) -> tuple[float, float, float]:
    pair = _token_pairs().get(name)
    value = _glass(name) if pair is None else pair[_THEMES.index(theme)]
    return tuple(int(value[index : index + 2], 16) / 255 for index in (1, 3, 5))  # type: ignore[return-value]


def _luminance(rgb: tuple[float, float, float]) -> float:
    def linear(channel: float) -> float:
        return channel / 12.92 if channel <= 0.04045 else ((channel + 0.055) / 1.055) ** 2.4

    red, green, blue = (linear(channel) for channel in rgb)
    return 0.2126 * red + 0.7152 * green + 0.0722 * blue


def _contrast(left: tuple[float, float, float], right: tuple[float, float, float]) -> float:
    darker, lighter = sorted((_luminance(left), _luminance(right)))
    return (lighter + 0.05) / (darker + 0.05)


def _lab(rgb: tuple[float, float, float]) -> tuple[float, float, float]:
    """CIELAB (D65) of an sRGB colour, for the ΔE between two fills."""

    def linear(channel: float) -> float:
        return channel / 12.92 if channel <= 0.04045 else ((channel + 0.055) / 1.055) ** 2.4

    red, green, blue = (linear(channel) for channel in rgb)
    x = (0.4124 * red + 0.3576 * green + 0.1805 * blue) / 0.95047
    y = 0.2126 * red + 0.7152 * green + 0.0722 * blue
    z = (0.0193 * red + 0.1192 * green + 0.9505 * blue) / 1.08883

    def f(value: float) -> float:
        return value ** (1 / 3) if value > 216 / 24389 else (24389 / 27 * value + 16) / 116

    return (116 * f(y) - 16, 500 * (f(x) - f(y)), 200 * (f(y) - f(z)))


def _delta_e(left: tuple[float, float, float], right: tuple[float, float, float]) -> float:
    """CIE76 colour difference."""
    return math.dist(_lab(left), _lab(right))


def _lamps() -> list[str]:
    """`LAMP` from `states.ts`, in slot order."""
    block = re.search(r"export const LAMP: [^=]*= \[(.*?)\];", _web("states.ts"), re.DOTALL)
    assert block is not None, "states.ts no longer defines LAMP"
    return re.findall(r'"([^"]*)"', block.group(1))


def _marks() -> list[str]:
    """`MARK_CLASS` from `states.ts`, empty slots included."""
    block = re.search(r"export const MARK_CLASS[^=]*= \[(.*?)\];", _web("states.ts"), re.DOTALL)
    assert block is not None, "states.ts no longer defines MARK_CLASS"
    return re.findall(r'"([^"]*)"', block.group(1))


class TestLensesReadOnTheGlass:
    """A lens is a graphic, so it owes 3:1 against the glass it is set in.

    The map is a well, and a well is one value in both themes, so a lamp is one
    value too. The unlit lens is the ground of an unread byte and is quiet on
    purpose; padding is that lens with a rule etched in it.

    The lamps differ mostly by hue, with a success family (EXACT, RELOC, PROVEN)
    and two grays among them, so a pair closer than `SAME_HUE_DELTA_E` must
    differ in its mark (`MARK_CLASS`), and the mark's ink must clear the floor on
    the lens it is etched in.
    """

    NON_TEXT_FLOOR = 3.0
    SAME_HUE_DELTA_E = 20.0
    # A mark is etched down to the glass; padding's rule is printed on an unlit
    # lens, so it takes the muted ink.
    MARK_INK: ClassVar[dict[str, str]] = {
        "mark-dots": "panel",
        "mark-hatch": "panel",
        "mark-rule": "panel-muted",
    }

    @staticmethod
    def _fills() -> list[str]:
        return sorted({f"lamp-{lamp}" for lamp in _lamps() if lamp != "unlit"})

    def test_a_lamp_is_one_value_in_both_themes(self) -> None:
        fills = self._fills()
        # Guard here, not just in the slot-count test: an emptied LAMP must fail
        # this test too, not pass it with zero iterations.
        assert len(fills) == 9, fills
        for name in (*fills, "lamp-unlit", "panel"):
            assert name not in _token_pairs(), f"{name} follows the theme"
            assert _glass(name)

    def test_every_lamp_clears_the_non_text_floor(self) -> None:
        # The floor is judged on the unrounded ratio: rounding first would
        # read a 2.999 fill as 3.0 and pass a fill below the floor.
        fills = self._fills()
        assert len(fills) == 9, fills
        low = {
            name: round(ratio, 2)
            for name in fills
            if (ratio := _contrast(_token(name, "dark"), _token("panel", "dark")))
            < self.NON_TEXT_FLOOR
        }
        assert not low, low

    def test_lamps_that_share_a_hue_carry_different_marks(self) -> None:
        palette = _array_items(_web("states.ts"), "PALETTE_VARS")
        marks = _marks()
        assert len(marks) == len(palette)
        slots = range(1, len(palette))
        clashes = [
            f"{palette[left]} / {palette[right]}: {marks[left]!r}"
            for left in slots
            for right in slots
            if left < right
            and marks[left] == marks[right]
            and _delta_e(
                _token(palette[left].removeprefix("--color-"), "dark"),
                _token(palette[right].removeprefix("--color-"), "dark"),
            )
            < self.SAME_HUE_DELTA_E
        ]
        assert clashes == [], "; ".join(clashes)

    def test_every_mark_is_drawn_in_an_ink_that_clears_the_floor(self) -> None:
        palette = _array_items(_web("states.ts"), "PALETTE_VARS")
        css = _web("index.css")
        low: dict[str, float] = {}
        for fill, mark in zip(palette, _marks(), strict=True):
            if mark == "":
                continue
            rule = re.search(rf"@utility {mark} {{(.*?)\n}}", css, re.DOTALL)
            assert rule is not None, mark
            assert f"var(--color-{self.MARK_INK[mark]})" in rule.group(1), mark
            ratio = _contrast(
                _token(self.MARK_INK[mark], "dark"), _token(fill.removeprefix("--color-"), "dark")
            )
            if ratio < self.NON_TEXT_FLOOR:
                low[mark] = round(ratio, 2)
        assert low == {}, low
        lens = _web("grid/lens.ts")
        assert 'panel: read("--color-panel")' in lens
        assert 'muted: read("--color-panel-muted")' in lens
        assert 'mark === "mark-rule" ? glass.muted : glass.panel' in lens

    def test_the_padding_slot_carries_a_mark(self) -> None:
        padding = _filter_keys().index("padding")
        assert _marks()[padding] != ""


class TestSpaTextTokensClearTheTextFloor:
    """Every text token the dashboard prints clears 4.5:1 where it prints it.

    The grounds are the ones the shell prints words on: the page, a card, a
    hover fill, a panel head and the code plate, the pressed control for the two
    inks a control takes, plus the two tints a message
    sits on (the notice on `live-soft`, the error on `fail-soft`).
    """

    TEXT_FLOOR = 4.5
    GROUNDS = ("bg", "surface", "surface-2", "raised", "code")
    #: A pressed control's fill, and the inks printed on it.
    PRESSED = "surface-3"
    PRESSED_INKS = ("text", "text-muted", "text-faint")
    INKS = (
        "text",
        "text-muted",
        "text-faint",
        "st-exact",
        "st-reloc",
        "st-proven",
        "st-library",
        "st-near",
        "st-stub",
        "st-fail",
        "syn-keyword",
        "syn-type",
        "syn-string",
        "syn-number",
        "syn-register",
        "syn-call",
        "syn-comment",
    )

    @pytest.mark.parametrize("theme", _THEMES)
    def test_every_ink_clears_the_floor_on_every_ground(self, theme: str) -> None:
        painted = [(ink, ground) for ink in self.INKS for ground in self.GROUNDS]
        painted += [(ink, self.PRESSED) for ink in self.PRESSED_INKS]
        low = [
            f"{ink} on {ground}: {ratio:.2f}"
            for ink, ground in painted
            if (ratio := _contrast(_token(ink, theme), _token(ground, theme))) < self.TEXT_FLOOR
        ]
        assert low == [], f"{theme}: " + "; ".join(low)

    @pytest.mark.parametrize("theme", _THEMES)
    @pytest.mark.parametrize(("ink", "tint"), [("text", "live-soft"), ("st-fail", "fail-soft")])
    def test_the_message_lines_clear_the_floor_on_their_tint(
        self, theme: str, ink: str, tint: str
    ) -> None:
        ratio = _contrast(_token(ink, theme), _token(tint, theme))
        assert ratio >= self.TEXT_FLOOR, f"{theme} {ink} on {tint}: {ratio:.2f}"

    def test_only_a_pressed_control_paints_the_pressed_fill(self) -> None:
        """No verdict word or listing sits on `surface-3`, which is why the test
        above leaves those pairs out. The brand's STUB word is 4.49:1 there, so
        a surface that starts to print one has to fail here first."""
        painted = [
            (path.relative_to(WEB_APP).as_posix(), line.strip())
            for path in sorted(WEB_APP.rglob("*"))
            if path.suffix in (".ts", ".tsx", ".css") and path.name != "tokens.css"
            for line in path.read_text(encoding="utf-8").splitlines()
            if self.PRESSED in line
        ]
        assert painted == [
            (
                "components/ui/button.tsx",
                'active: "border-control-line-hover bg-surface-3 text-text",',
            )
        ]

    def test_every_ink_is_one_the_sources_name(self) -> None:
        """An ink listed here and printed nowhere is a gate over nothing."""
        sources = "".join(
            path.read_text(encoding="utf-8")
            for path in sorted(WEB_APP.rglob("*"))
            if path.suffix in (".ts", ".tsx", ".css") and "system" not in path.parts
        )
        unused = [ink for ink in self.INKS if ink not in sources]
        assert unused == [], unused


class TestSpaTopbarReflowsAtTheNarrowViewport:
    """A topbar row that cannot break is content that cannot be reached.

    1.4.10 asks the page to reflow to 320 CSS px, and the shell clips its
    overflow (`body { overflow-x: clip }` in `index.css`) so no wide child can
    open a horizontal scrollbar. Clipping means a row
    wider than the viewport is not scrolled off to the side: whatever sits past
    the edge is gone, with no scroll position that brings it back. The rows that
    hold the controls therefore wrap, and the search column may shrink.
    """

    #: The topbar rows, and the utility each one needs so a row added beside
    #: them inherits the rule rather than a reviewer's memory of it.
    ROWS: ClassVar[tuple[str, str]] = (
        ("search-row", "flex-wrap"),
        ("actions", "flex-wrap"),
    )

    @staticmethod
    def _class_of(source: str, marker: str) -> str:
        line = next(
            (candidate for candidate in source.splitlines() if f'"{marker} ' in candidate),
            None,
        )
        assert line is not None, f"the topbar no longer renders a {marker!r} row"
        found = re.search(r'className="([^"]+)"', line)
        assert found is not None, f"the {marker!r} row carries no className"
        return found.group(1)

    def test_body_overflow_is_clipped(self) -> None:
        """The premise the rest of this class rests on: if the shell stopped
        clipping, a non-wrapping row would scroll instead of disappearing, and
        the wraps below would be belt rather than braces."""
        assert "overflow-x: clip" in _web("index.css")

    @pytest.mark.parametrize(("marker", "utility"), list(ROWS))
    def test_the_row_wraps(self, marker: str, utility: str) -> None:
        classes = self._class_of(_web("App.tsx"), marker)
        assert utility in classes.split(), f"{marker} cannot wrap: {classes}"

    def test_the_search_column_may_shrink(self) -> None:
        """`min-width: auto` on a flex item resolves to its content minimum, so
        without `min-w-0` the column is as wide as the widest fixed width any
        child declares and wraps nothing."""
        classes = self._class_of(_web("App.tsx"), "search")
        assert "min-w-0" in classes.split(), classes

    def test_the_search_field_is_capped_at_the_column(self) -> None:
        """The field fills its column and may shrink with it: a fixed width
        here is the one child that could hold the column wider than a 320px
        viewport, with the Clear button pushed past the edge."""
        source = _web("App.tsx")
        start = next(
            index for index, line in enumerate(source.splitlines()) if 'id="search-input"' in line
        )
        field = " ".join(source.splitlines()[start : start + 3])
        classes = re.search(r'className="([^"]+)"', field)
        assert classes is not None
        assert {"w-full", "min-w-0"} <= set(classes.group(1).split())


class TestSpaSurvivesTheTextSpacingOverrides:
    """1.4.12: the WCAG text-spacing overrides must not cost a reader content.

    Every other layout criterion here has a gate (1.4.10 in the class above,
    1.4.3 in `TestSpaTextTokensClearTheTextFloor`, 1.4.11 over the cell fills),
    and 1.4.12 is the one that had none. The override is four declarations a
    reader can apply from the browser or an OS setting: line-height 1.5, and
    0.12em of letter- and paragraph-spacing, 0.16em of word-spacing. Two shapes
    fail it, and neither needs a browser to see:

    - a control whose height is FIXED and whose text therefore has somewhere to
      go but the box, so the extra leading clips the label and the control
      answers no name;
    - an `overflow-hidden` box holding text that cannot grow a scroller.

    Neither is judged here by rendering: the check is the arithmetic. The tallest
    line a control can hold is its font-size under `line-height: 1.5 !important`,
    and a fixed-height control clears the override when that line fits its own
    box with the border, or when nothing clips what spills out. A control that
    centres its content (`items-center` on the flex box) spills symmetrically and
    loses nothing, which is the property this class pins rather than a height
    that could be widened later.
    """

    #: The 1.4.12 line-height, from the success criterion's own override block.
    LINE_HEIGHT = 1.5

    def _font_px(self, text_class: str) -> float:
        """A text-size utility's rem value, in px, read off the token file."""
        assert text_class.startswith("text-")
        size = text_class.removeprefix("text-")
        found = re.search(
            rf"^\s*--text-{re.escape(size)}:\s*([\d.]+)rem;",
            _web("system/tokens.css"),
            re.MULTILINE,
        )
        assert found is not None, f"{text_class} is not a text-size token"
        return float(found.group(1)) * 16

    def test_every_fixed_height_button_holds_its_label_under_the_override(self) -> None:
        """A `size` recipe pins its box in px, so the override has to fit.

        Each recipe is read out of `controlVariants` rather than restated, so a
        new size joins this check by being written down once and is held to the
        same arithmetic as the ones shipped.
        """
        recipes = dict(
            re.findall(
                r'^\s*(\w+):\s*"([^"]*)",?\s*$', _web("components/ui/button.tsx"), re.MULTILINE
            )
        )
        fixed: dict[str, tuple[float, str]] = {}
        for size, recipe in recipes.items():
            height = re.search(r"\b(?:h|size)-(\d+(?:\.\d+)?)\b", recipe)
            if height is None:
                continue
            text = re.search(r"\b(text-(?:micro|data|lg|intro))\b", recipe)
            assert text is not None, f"the {size} size names no text scale: {recipe}"
            fixed[size] = (float(height.group(1)) * 4, text.group(1))
        assert fixed, "the button recipe pins no height, so this class checks nothing"

        clipped = [
            f"{size}: a {box:.0f}px box holds a {line:.1f}px line under the override"
            for size, (box, text_class) in sorted(fixed.items())
            if (line := self._font_px(text_class) * self.LINE_HEIGHT) > box
        ]
        assert clipped == [], "; ".join(clipped)

    def test_a_button_centres_its_content_so_nothing_clips(self) -> None:
        """The property that makes a taller line harmless rather than hidden.

        `items-center` on the flex box means a line taller than the box spills
        equally above and below instead of being pushed out of one edge, and the
        recipe adds no `overflow-hidden` of its own to take it back.
        """
        head = _web("components/ui/button.tsx").split("variants:", 1)[0]
        assert "items-center" in head
        assert "overflow-hidden" not in head

    def test_no_clipped_box_with_a_height_cap_holds_text_without_an_inner_scroller(self) -> None:
        """`overflow-hidden` alone clips nothing: a box with no height cap grows
        with its content. It becomes a 1.4.12 failure only when the box also
        carries a height (or max-height) cap AND nothing inside it scrolls —
        then a line taller than the cap is gone with no scroll position that
        brings it back.

        The modal is the shape that has to stay right: `modal-content` is
        `max-h-full overflow-hidden`, and the code pane inside it is the
        `min-h-0 overflow-auto` region that keeps the long disassembly
        reachable. A cap without that inner scroller is the finding.
        """
        offenders: list[str] = []
        for path in sorted(WEB_APP.rglob("*.tsx")):
            source = path.read_text(encoding="utf-8")
            for tag in re.findall(r"<div\b[^>]*>", source):
                classes = re.search(r'className="([^"]*)"', tag)
                if classes is None:
                    continue
                tokens = classes.group(1).split()
                if "overflow-hidden" not in tokens:
                    continue
                if not any(re.fullmatch(r"(?:max-)?h-[\w.\[\]/]+", token) for token in tokens):
                    continue
                # A cap whose content has no scroller of its own is still lost
                # text. The modal is the case the check has to read correctly:
                # its scroller is the BODY, a sibling of the capped box, so the
                # element that carries the cap is exempt by name and every other
                # capped-and-clipped box is a finding.
                if any("overflow-auto" in t or "overflow-y-auto" in t for t in tokens):
                    continue
                if "modal-content" in tokens:
                    continue
                offenders.append(f"{path.relative_to(REPO_ROOT)}: {classes.group(1)}")
        assert offenders == [], "; ".join(offenders)


class TestSpaLocaleFormatting:
    """The numbers and the search fold the dashboard prints, not `toFixed`.

    The server has one rule for both: a coverage figure is floored rather than
    rounded, so a project one byte short of complete never reads as complete.
    `format.percent1` is that rule in the browser, and it hands the digits to
    `toLocaleString`, so a served 99.99 reads as "99,9" to a reader whose
    locale writes a comma rather than as "100.0" to everyone. A component that
    formats its own figure undoes both halves of it.
    """

    def test_no_component_formats_a_number_itself(self) -> None:
        offenders = sorted(
            str(path.relative_to(REPO_ROOT))
            for path in WEB_APP.rglob("*")
            if path.suffix in {".ts", ".tsx"}
            and path.name != "format.ts"
            and (".toFixed(" in path.read_text(encoding="utf-8"))
        )
        assert offenders == [], f"toFixed outside lib/format.ts: {offenders}"

    def test_the_served_figures_go_through_the_helpers(self) -> None:
        strip = _web("components/StatsStrip.tsx")
        assert "percentLabel(summary.coveragePercent)" in strip
        assert "percentLabel(sectionPct)" in strip
        # The served total reaches `count` only through the `blockCount`
        # guard read (a fractional/negative/past-2^53 figure decides
        # nothing and omits the clause), never raw off the summary.
        assert "const totalFunctions = blockCount(summary.totalFunctions);" in strip
        assert "count(totalFunctions)" in strip

    def test_the_stats_failure_line_carries_its_retry(self) -> None:
        """A failed /stats read names the reason on the strip and stays
        missing until the read is re-run, so the line itself has to carry
        the way back. The map's own failure line has one; a strip with
        only the reason is a dead end the reader escapes by finding the
        map's Retry by eye. The retry re-runs /stats alone, not the cells,
        which are already on screen."""
        strip = _web("components/StatsStrip.tsx")
        failure = strip.index("Coverage summary unavailable: {error}")
        assert "onRetry" in strip[failure : failure + 400], (
            "the stats failure line names no way back"
        )
        coverage = _web("hooks/useCoverage.ts")
        assert "retryStats" in coverage
        effect = coverage.index("statsRetry")
        assert "retryStats" in coverage[effect : effect + 1200]
        app = _web("App.tsx")
        assert "onRetry={coverage.retryStats}" in app

    def test_the_section_figure_names_its_section(self) -> None:
        """The strip's last figure is the section's coverage, and on a project
        that is complete it reads word for word the same as the target's first
        figure. Unlabelled, one number printed twice reads as one number; the
        section's own name travels with its figure, and neither served value is
        dropped or divided again."""
        strip = _web("components/StatsStrip.tsx")
        assert "{section}</span> {percentLabel(sectionPct)}" in strip
        assert "sectionPct={row?.coverage_pct ?? null}" in strip

    def test_a_percentage_is_one_directional_run(self) -> None:
        """The sign travels with the digits it belongs to.

        `toLocaleString` spells the digits in the reader's script, and `%` is a
        bidi NEUTRAL, so a figure interpolated into a sentence kept the sign
        away from its own number wherever the text around it ran the other way.
        Every surface printing a percentage with a sign goes through the one
        helper that isolates the pair, rather than concatenating the sign at a
        call site.
        """
        fmt = _web("lib/format.ts")
        body = fmt.split("export function percentLabel", 1)[1].split("\n}", 1)[0]
        assert 'style: "percent"' in body
        # The floor is `floorPercent1`'s exact-repr fold, shared with
        # `percent1`: flooring the binary product read 50.3 beside the
        # scalar's 50.4 on a long-repr boundary value.
        assert "floorPercent1(" in body
        assert "isolate(" in body
        similarity = fmt.split("export function similarityPct", 1)[1].split("\n}", 1)[0]
        assert "percentLabel(fraction * 100)" in similarity
        # No call site spells the sign out beside its own figure.
        offenders = sorted(
            str(path.relative_to(REPO_ROOT))
            for path in WEB_APP.rglob("*")
            if path.suffix in {".ts", ".tsx"}
            and path.name != "format.ts"
            and any(needle in path.read_text(encoding="utf-8") for needle in ("}%", "percent1("))
        )
        assert offenders == [], f"percentage spelled at the call site: {offenders}"

    def test_percent1_floors_and_localizes(self) -> None:
        """The helper is the flooring and the locale, not a bare `toFixed`."""
        fmt = _web("lib/format.ts")
        body = fmt.split("export function percent1", 1)[1].split("\n}", 1)[0]
        # The floor is `floorPercent1`'s exact-repr fold, shared with
        # `percentLabel` (see `test_a_percentage_is_one_directional_run`).
        assert "floorPercent1(" in body
        assert "toLocaleString(" in body
        assert "toFixed(" not in body

    def test_the_spa_fold_expansions_are_the_servers_casefold(self) -> None:
        """Every entry of `FULL_FOLD` is what `str.casefold` does to that key.

        The map is the SPA's stand-in for the one-to-many mappings JavaScript
        has no operator for. A spelling Python folds differently leaves the two
        sides of a search disagreeing, which is the bug the table exists to
        close, so the table is checked against the server's own fold rather
        than against a list of expectations.
        """
        assert _full_fold_pairs(), "FULL_FOLD is no longer a map literal"
        for source, folded in _full_fold_pairs():
            assert source.casefold() == folded, source

    def test_the_spa_fold_expansions_cover_every_casefold(self) -> None:
        """The table holds EVERY case `toLowerCase` and `casefold` disagree on.

        The test above holds each entry CORRECT, which a table of one correct
        entry passes, and a correct table is not the same claim as a COMPLETE
        one: the set of disagreeing code points is `CharacterFolding.txt`, and
        a table written by hand from a handful of ligatures silently omits the
        rest. The omissions are not exotic. `µ` (MICRO SIGN) against `μ`
        (GREEK SMALL MU) is a unit a firmware symbol carries, U+017F (LATIN
        SMALL LETTER LONG S) against `s` is a letter a name can carry, and
        U+0587 (ARMENIAN SMALL LIGATURE ECH YIWN) and the U+1C80-U+1C88
        Old Cyrillic series each fold to a whole word. Each one is a row the API
        lists and the SPA reported "0 matches" for.

        The oracle is `str.casefold` itself, over every scalar code point, so
        this holds the table against the operator it stands in for rather than
        against a restatement of it. Regenerate with
        `tools/gen_full_fold.py --write` after a Unicode version bump.
        """
        #: One ``chr`` per code point, read once into ``char``: the
        #: comprehension spelled it four times per point over the whole
        #: scalar range (a one-off best-of-3 wall pair on the development
        #: machine with no A/A run and no saved samples; it decides nothing,
        #: and the invariant kept is one materialisation per code point,
        #: not that ratio).
        expected: dict[str, str] = {}
        for codepoint in range(0x110000):
            if 0xD800 <= codepoint <= 0xDFFF:
                continue
            char = chr(codepoint)
            # A code point `toLowerCase` rewrites is already rewritten by the
            # time `foldForSearch` reaches its replace pass, so it can never be
            # the character that matches and is not the table's business.
            if char.lower() == char:
                folded = char.casefold()
                if folded != char:
                    expected[char] = folded
        assert expected, "str.casefold diverged nowhere, so this asserts nothing"

        shipped = dict(_full_fold_pairs())
        missing = {key: value for key, value in expected.items() if key not in shipped}
        extra = {key: value for key, value in shipped.items() if key not in expected}
        assert not missing, "FULL_FOLD omits code points str.casefold rewrites: " + ", ".join(
            f"{key!r}->{value!r}" for key, value in sorted(missing.items())[:10]
        )
        assert not extra, "FULL_FOLD carries keys toLowerCase already rewrote: " + ", ".join(
            f"{key!r}->{value!r}" for key, value in sorted(extra.items())[:10]
        )

    def test_the_spa_fold_pattern_matches_the_table_exactly(self) -> None:
        """`FULL_FOLD_PATTERN` is the table's key set, and nothing else.

        The class is what makes the fold one `replace` pass; a key in the map
        the class does not name is an expansion that never runs, and a
        character in the class the map does not name expands to itself. The
        `full_fold_table()` in `tools/gen_full_fold.py` refuses a key needing
        an escape, so the class is compared verbatim.
        """
        fmt = _web("lib/format.ts")
        pattern = re.search(r"const FULL_FOLD_PATTERN = /\[(.*)\]/gu;", fmt)
        assert pattern is not None, "FULL_FOLD_PATTERN is no longer a character class"
        keys = set(pattern.group(1))
        assert keys == {key for key, _ in _full_fold_pairs()}, (
            "the pattern and the map name different characters"
        )
        assert len(pattern.group(1)) == len(keys), "the class names a character twice"


class TestSpaTimestampRendering:
    """`format.dateTime` renders a document's stamp in the reader's own zone.

    The coverage document's `updated_at` and `last_verify.verified_at` are
    rebrew-written UTC ISO strings carrying an offset, so they name an instant
    and the browser reads them correctly on its own. A stamp with no time of
    day names a CALENDAR DAY instead, and the two ISO forms `Date` reads by
    are not the same: a bare `2026-09-29` is UTC midnight, a naive
    `2026-09-29T00:00:00` is the reader's own midnight. Parsed as it arrived,
    a day-only stamp read as the day before for every reader west of UTC
    (America/Sao_Paulo, UTC-3, reads "Mon Sep 28" for a stamp that names the
    29th), which is the date-shift the format's own reading of a naive string
    is meant to prevent.
    """

    def test_a_day_only_stamp_is_read_as_a_calendar_day(self) -> None:
        body = _web("lib/format.ts").split("export function dateTime", 1)[1].split("\n}", 1)[0]
        assert "DATE_ONLY.test(stamp)" in body, "a day-only stamp has no reader-side anchor"
        assert "T00:00:00" in body, "the day is not anchored to the reader's midnight"

    def test_the_day_only_form_is_a_whole_date_and_nothing_else(self) -> None:
        """The pattern must not swallow a stamp that carries a time or an offset.

        A greedy `^\\d{4}-\\d{2}-\\d{2}` would rewrite `2026-09-29T12:00:00Z`
        into a value with no offset, and the instant rebrew stored would then
        be read as the reader's noon rather than as UTC noon.

        The `u` flag is required alongside: it is what makes the pattern the
        Unicode-aware parser the lint gate asks for, and it leaves `\\d` the
        ASCII digits it already was, so a non-ASCII digit spelling of a day
        still fails the test and falls back to the raw string.
        """
        match = re.search(r"const DATE_ONLY = /(.+?)/(\w*);", _web("lib/format.ts"))
        assert match is not None, "DATE_ONLY is no longer a pattern literal"
        # Flags ride after the closing delimiter, so only the pattern body is
        # compared: the `u` flag oxlint's require-unicode-regexp asks for does
        # not change what this pattern matches (`\d` is ASCII under `u` too).
        assert match.group(1) == r"^\d{4}-\d{2}-\d{2}$", match.group(1)
        assert "u" in match.group(2), f"DATE_ONLY lost its u flag: /{match.group(2)}/"

    #: The reader zones the render is driven in, and the calendar day each of
    #: them must show for the stamps below. One well west of UTC, one east of
    #: it, one on a zone that observes DST, so a reader whose own clock is a
    #: different offset from the writer's is exercised rather than assumed.
    ZONE_DAYS: ClassVar[dict[str, tuple[str, str]]] = {
        # (day-only stamp -> the day it names, instant stamp -> the reader's day)
        "America/Sao_Paulo": ("2026-09-29", "28"),
        "Europe/Warsaw": ("2026-09-29", "29"),
        "Pacific/Auckland": ("2026-09-29", "29"),
    }

    #: An instant two hours after UTC midnight on the 29th: still the 29th
    #: east of Greenwich, already the 28th west of it. The two renderings of it
    #: cannot both name one day, which is what makes the pair a real oracle.
    WEST_OF_UTC_STAMP = "2026-09-29T02:00:00+00:00"

    def test_the_rendered_day_is_the_readers_own_calendar_day(self) -> None:
        """The shipped function, run in a reader's zone, not a description of it.

        The two assertions above read `lib/format.ts` as text, so they hold
        whatever the code says about itself and say nothing about what a
        browser does with it: a `DATE_ONLY.test` inverted, or the anchor time
        half carrying an offset, both pass them and both move the day off the
        calendar for every reader outside the writer's zone. Running the
        module under a `TZ` is what proves the rendering.
        """
        bun = shutil.which("bun")
        if bun is None:
            skip_or_fail_without_bun()

        driver = (
            "import { dateTime } from "
            + json.dumps((WEB_APP / "lib" / "format.ts").resolve().as_uri())
            + ";\n"
            "console.log(JSON.stringify([dateTime(process.argv[2]), "
            "dateTime(process.argv[3]), dateTime('not a timestamp')]));\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "render.ts"
            script.write_text(driver, encoding="utf-8")
            rendered: dict[str, list[str]] = {}
            for zone, (day_only, _west_day) in self.ZONE_DAYS.items():
                proc = subprocess.run(
                    [bun, "run", str(script), day_only, self.WEST_OF_UTC_STAMP],
                    capture_output=True,
                    text=True,
                    timeout=60,
                    check=False,
                    env={**os.environ, "TZ": zone},
                )
                assert proc.returncode == 0, f"dateTime harness failed to run: {proc.stderr}"
                rendered[zone] = json.loads(proc.stdout)

        for zone, (_day_only, west_day) in self.ZONE_DAYS.items():
            as_written, instant, unreadable = rendered[zone]
            # A day-only stamp names a calendar day, so every reader's zone
            # shows that day. The digit guards are spelled as lookaround
            # because `toLocaleString` picks its own ordering and separators:
            # a bare "29" would be satisfied by a year or a clock that carried
            # one, and neither is the day under test.
            assert as_written != _day_only, f"{zone}: the stamp was not rendered ({as_written!r})"
            assert re.search(r"(?<!\d)29(?!\d)", as_written), (
                f"{zone}: day-only stamp lost its day ({as_written!r})"
            )
            assert not re.search(r"(?<!\d)28(?!\d)", as_written), (
                f"{zone}: day-only stamp moved a day ({as_written!r})"
            )
            # The same function, given an instant, converts it: west of UTC the
            # 29th in the document is the 28th on the reader's wall clock. A
            # renderer that echoed the writer's zone fails this, and the zones
            # on both sides of Greenwich are what make it fail loudly.
            assert re.search(rf"(?<!\d){west_day}(?!\d)", instant), (
                f"{zone}: {instant!r} is not the reader's own day"
            )
            assert unreadable == "not a timestamp", f"{zone}: an unreadable stamp was rendered"


class TestSpaRefusesAWallTimeTheReadersZoneCannotPlace:
    """A stamp the reader's zone cannot place comes back as it arrived.

    `format.dateTime` reads a naive ISO string in the reader's own zone, which
    is the right reading of one and the whole of its correctness: `Date`
    resolves such a string LENIENTLY rather than refusing it, and the two
    shapes it substitutes for instead render as a confident, wrong date.

    Both arrive from the coverage document, which this package treats as
    untrusted input (docs/THREAT_MODEL.md), in `updated_at` and
    `last_verify.verified_at` as the SPA's `CoveragePanel` reads them:

    * a day the calendar does not have. `2026-02-30` is not invalid input to
      `Date`: the ISO parser carries the overflow into the next month, so the
      stamp rendered as `3/2/2026`, a real day the document never named.
      `2026-09-31` likewise reads as October 1st.
    * an hour a spring-forward transition SKIPPED. `Europe/Warsaw` jumps
      02:00 -> 03:00 on 2026-03-29 and `America/New_York` on 2026-03-08
      (verified with `zdump -v -c 2026,2027 <zone>` on this machine's zone
      database), so `2026-03-29T02:30:00` is a wall clock reading no clock in
      that zone ever had; `Date` moved it past the gap and rendered the
      03:30, which is a time on that day that also never happened. A reader in
      any other zone, where the hour DOES exist, still gets the reading.

    So the refusal is per ZONE, not a property of the stamp: each is rendered
    in the zone that can place it and refused in the zone that cannot, which
    is what a "reject this string outright" fix would get wrong the other way.

    The fall-back hour is deliberately absent from the refused list: the clocks
    reading 02:30 twice on 2026-10-25 in Warsaw is an AMBIGUOUS stamp rather
    than an impossible one, and `Date` picks the first occurrence, which is a
    policy this suite would have to name rather than assume.
    """

    #: zone -> (the stamp, whether that zone can place it)
    CASES: ClassVar[dict[str, tuple[str, bool]]] = {
        "Europe/Warsaw": ("2026-03-29T02:30:00", False),
        "America/New_York": ("2026-03-08T02:30:00", False),
        "UTC": ("2026-03-29T02:30:00", True),
    }

    #: Stamps no zone can place, because the calendar has no such day. True in
    #: every zone, unlike the gap above.
    IMPOSSIBLE_DAYS: ClassVar[tuple[str, ...]] = (
        "2026-02-30",
        "2026-09-31",
        "2026-02-30T00:00:00",
    )

    #: The same nonexistent fields spelled WITH an offset. `Date` resolves
    #: these leniently onto the next real day/hour in the UTC spelling too
    #: (`2026-02-29T00:00:00Z` is March 1st; 2026 is not a leap year, and
    #: `24:00` is January 2nd), so the zone-less round-trip above never saw
    #: them and each rendered as a day the document never named. An offset
    #: stamp names an instant, so there is no reader-zone gap to judge it
    #: against: existence is a property of the calendar fields alone, in
    #: every zone.
    IMPOSSIBLE_OFFSET_STAMPS: ClassVar[tuple[str, ...]] = (
        "2026-02-29T00:00:00+00:00",
        "2026-04-31T12:00:00+00:00",
        "2026-01-01T24:00:00+00:00",
        "2026-02-29T12:00:00+05:00",
        "2026-01-01T24:00:00Z",
        # The non-leap twin of the year-0 leap day above: judged at a
        # leap-year stand-in and rolled into March by `setUTCFullYear`,
        # so the construction change must not launder it into existing.
        "0100-02-29T00:00:00Z",
    )

    #: Offset stamps whose fields DO exist, leap day included, in every
    #: spelling the round-trip must not refuse.
    POSSIBLE_OFFSET_STAMPS: ClassVar[tuple[str, ...]] = (
        "2024-02-29T12:00:00+05:00",
        "2026-03-01T00:30:00+05:00",
        "0001-01-01T00:00:00+00:00",
        # Year 0 is a leap year (divisible by 400) but 1900, the year
        # `Date.UTC` maps a 0-99 literal onto, is not: building the
        # existence check at the literal year carried this real leap day
        # into March before `setUTCFullYear` could judge it in year 0.
        "0000-02-29T00:00:00Z",
    )

    def _render(self, stamp: str, zone: str) -> str:
        bun = shutil.which("bun")
        if bun is None:
            skip_or_fail_without_bun()
        driver = (
            "import { dateTime } from "
            + json.dumps((WEB_APP / "lib" / "format.ts").resolve().as_uri())
            + ";\n"
            "console.log(JSON.stringify(dateTime(process.argv[2])));\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "render.ts"
            script.write_text(driver, encoding="utf-8")
            proc = subprocess.run(
                [bun, "run", str(script), stamp],
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
                env={**os.environ, "TZ": zone},
            )
        assert proc.returncode == 0, f"dateTime harness failed to run: {proc.stderr}"
        return json.loads(proc.stdout)

    def test_an_hour_the_transition_skipped_is_refused_where_it_does_not_exist(self) -> None:
        for zone, (stamp, exists) in self.CASES.items():
            rendered = self._render(stamp, zone)
            if exists:
                # The zone HAS this reading, so the stamp is a real wall clock
                # time there and is rendered as one.
                assert rendered != stamp, f"{zone}: a real reading was refused ({rendered!r})"
            else:
                assert rendered == stamp, (
                    f"{zone}: a time the zone skipped rendered as {rendered!r}"
                )

    def test_a_day_the_calendar_does_not_have_is_refused_everywhere(self) -> None:
        for zone in ("Europe/Warsaw", "America/New_York", "UTC"):
            for stamp in self.IMPOSSIBLE_DAYS:
                rendered = self._render(stamp, zone)
                assert rendered == stamp, f"{zone}: impossible day {stamp} rendered as {rendered!r}"

    def test_an_impossible_offset_stamp_is_refused_everywhere(self) -> None:
        for zone in ("Europe/Warsaw", "America/New_York", "UTC"):
            for stamp in self.IMPOSSIBLE_OFFSET_STAMPS:
                rendered = self._render(stamp, zone)
                assert rendered == stamp, (
                    f"{zone}: impossible offset stamp {stamp} rendered as {rendered!r}"
                )

    def test_a_possible_offset_stamp_is_rendered_everywhere(self) -> None:
        for zone in ("Europe/Warsaw", "America/New_York", "UTC"):
            for stamp in self.POSSIBLE_OFFSET_STAMPS:
                rendered = self._render(stamp, zone)
                assert rendered != stamp, f"{zone}: a real offset stamp was refused ({rendered!r})"

    #: A bare day carrying an offset. `Date` refuses this spelling outright
    #: (Invalid Date in every engine checked: bun/JavaScriptCore and Node/V8),
    #: so it used to echo raw while the same instant spelled
    #: `2026-01-15T00:00:00+05:00` rendered -- a valid instant refused for its
    #: spelling alone. The rewrite inserts the midnight the day names.
    DAY_ONLY_WITH_OFFSET: ClassVar[tuple[str, ...]] = (
        "2026-01-15+05:00",
        "2026-01-15+0500",
        "2026-01-15-05:00",
        "2024-02-29Z",  # a real leap day, at UTC midnight
    )

    def test_a_day_only_stamp_with_an_offset_is_rendered(self) -> None:
        for zone in ("Europe/Warsaw", "America/New_York", "UTC"):
            for stamp in self.DAY_ONLY_WITH_OFFSET:
                rendered = self._render(stamp, zone)
                assert rendered != stamp, (
                    f"{zone}: day-only offset stamp {stamp} echoed raw instead of rendering"
                )

    def test_an_impossible_day_only_offset_stamp_is_still_refused(self) -> None:
        """The rewrite must not launder the impossible day it repairs.

        `2026-02-30+05:00` rewritten to `2026-02-30T00:00:00+05:00` is the
        offset-arm impossible stamp ``calendarFieldsExist`` already refuses,
        so the day-only spelling refuses with it rather than rendering as
        March 2nd. A seconds-bearing offset (`+05:00:30`) parses in no
        engine either way and stays raw, which is the honest answer for a
        spelling nobody reads.
        """
        for zone in ("Europe/Warsaw", "America/New_York", "UTC"):
            for stamp in ("2026-02-30+05:00", "2026-02-29+05:00", "2026-01-15+05:00:30"):
                rendered = self._render(stamp, zone)
                assert rendered == stamp, (
                    f"{zone}: impossible day-only offset stamp {stamp} rendered as {rendered!r}"
                )


class TestSpaCountsAgreeWithTheReadersLocale:
    """A count the reader's locale does not write is a wrong count.

    The SPA hands every number to `Intl` (`percent1`, `count`, `dateTime`),
    and two kinds of surface were the exceptions, each of them beside a call
    site that did it right:

    * the Data inspector's `float32` / `float64` cells used `toPrecision`,
      which spells a `.` and rounds: a de-DE reader had `3.141593` beside the
      `count`-formatted integers of the same control, an ar-EG reader had Latin
      digits in a row the rest of wrote in Arabic-Indic ones, and a
      `float64` holding `1234567.5` printed as `1234568` beside a hex dump
      that says otherwise;
    * the match, block and function counts spliced a `=== 1 ? one : many` test
      into the sentence. That is right in en-US and nowhere else: Polish,
      Russian and Arabic select between `one`, `few`, `many` and (for Arabic)
      six categories, so a translated surface reads "1 matches" or "5 match"
      beside a count that was itself right.

    `format.plural` and `format.reading` are the fixes, and both take a named
    locale, which is what the assertions below drive them with: they are the
    same code path a reader's own locale takes (the default argument), so
    naming one only makes the rendering observable from a test that cannot
    change the machine's locale.
    """

    #: One locale per shape the two-form test got wrong: en-US is the one that
    #: passed, de-DE the comma decimal, ar-EG the RTL locale with its own
    #: digits, pl and ru the `few` category a two-form test cannot name, and
    #: ja a CJK locale, which groups and pluralizes as en does and is here to
    #: prove the helpers do not branch on script.
    LOCALES = ("en-US", "de-DE", "ar-EG", "pl", "ru", "ja")

    #: The counts below are indexed by these, in order. Russian differs from
    #: Polish at 21 (`one`, the teens rule) and 101 (`one`, the hundreds rule),
    #: which is what keeps the two rows from being one table typed twice.
    SAMPLES = (0, 1, 2, 3, 5, 11, 21, 22, 101)

    #: The category CLDR names for each locale and count, and the rendering of
    #: the three readings a `float32`/`float64` cell prints. Written out
    #: rather than computed: the oracle is what a browser does, and a table
    #: recomputed by the same `Intl` the code calls would agree with itself
    #: through a regression.
    #: - pl/ru: `few` for 2-4 and a teen's parent (22), `many` for 0, 5 and 11;
    #:   ru alone reads 21 and 101 as `one`.
    #: - ar-EG: `zero`, `one`, `two`, then `few` to 10, `many` to 99, and
    #:   `other` beyond, which is where the six categories go.
    EXPECTED: ClassVar[dict[str, dict[str, list[str]]]] = {
        "en-US": {
            "plural": [
                "other",
                "one",
                "other",
                "other",
                "other",
                "other",
                "other",
                "other",
                "other",
            ],
            "readings": ["3.14159265358979", "1234567.5", "0.5"],
        },
        "de-DE": {
            "plural": [
                "other",
                "one",
                "other",
                "other",
                "other",
                "other",
                "other",
                "other",
                "other",
            ],
            "readings": ["3,14159265358979", "1234567,5", "0,5"],
        },
        "ar-EG": {
            "plural": ["zero", "one", "two", "few", "few", "many", "many", "many", "other"],
            "readings": [
                "\u0663\u066b\u0661\u0664\u0661\u0665\u0669\u0662\u0666\u0665\u0663\u0665\u0668\u0669\u0667\u0669",
                "\u0661\u0662\u0663\u0664\u0665\u0666\u0667\u066b\u0665",
                "\u0660\u066b\u0665",
            ],
        },
        "pl": {
            "plural": ["many", "one", "few", "few", "many", "many", "many", "few", "many"],
            "readings": ["3,14159265358979", "1234567,5", "0,5"],
        },
        "ru": {
            "plural": ["many", "one", "few", "few", "many", "many", "one", "few", "one"],
            "readings": ["3,14159265358979", "1234567,5", "0,5"],
        },
        "ja": {
            "plural": [
                "other",
                "other",
                "other",
                "other",
                "other",
                "other",
                "other",
                "other",
                "other",
            ],
            "readings": ["3.14159265358979", "1234567.5", "0.5"],
        },
    }

    def _render(self, driver_body: str = "") -> dict[str, object]:
        """Run *driver_body* over the shipped module and return its JSON.

        `node` rather than `bun`: bun's `Intl` carries no locale data beyond
        en-US, so it rendered `de-DE` and `ar-EG` through the en-US fallback
        and a harness run under it would have passed a `toPrecision`-shaped
        helper for a locale-aware one. `node` has read the CLDR tables, and it
        runs the module's TypeScript directly.
        """
        node = shutil.which("node")
        if node is None:
            skip_or_fail_without_node()
        driver = (
            "import { listJoin, plural, reading } from "
            + json.dumps((WEB_APP / "lib" / "format.ts").resolve().as_uri())
            + ";\n"
            "const forms = { zero: 'zero', one: 'one', two: 'two', few: 'few',"
            " many: 'many', other: 'other' };\n"
            "const samples = " + json.dumps(list(self.SAMPLES)) + ";\n"
            "const out = {};\n"
            "for (const locale of " + json.dumps(list(self.LOCALES)) + ") {\n"
            "  out[locale] = {\n"
            "    plural: samples.map((n) => plural(n, forms, locale)),\n"
            "    readings: [reading(3.14159265358979, locale), reading(1234567.5, locale),"
            " reading(0.5, locale)],\n"
            "  };\n"
            "}\n" + driver_body + "console.log(JSON.stringify(out));\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "locale.mts"
            script.write_text(driver, encoding="utf-8")
            proc = subprocess.run(
                [node, str(script)],
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=60,
                check=False,
            )
            assert proc.returncode == 0, f"locale harness failed to run: {proc.stderr}"
            return json.loads(proc.stdout)

    def test_the_plural_category_is_the_locales_own(self) -> None:
        """`plural` selects through `Intl.PluralRules`, so 2 in Polish is
        `few` and 0 is `many`: a two-form test can name neither, and 5 in
        Polish is `many` where en-US reads `other`."""
        rendered = self._render()
        for locale, expected in self.EXPECTED.items():
            assert rendered[locale]["plural"] == expected["plural"], (
                f"{locale}: the plural category is not the locale's own"
            )
        # The two-form test this replaced, spelled out: every locale but en-US
        # and ja would have got at least one of these wrong.
        english = self.EXPECTED["en-US"]["plural"]
        assert any(self.EXPECTED[loc]["plural"] != english for loc in self.LOCALES), (
            "the fixture no longer distinguishes a locale-aware selection"
        )

    def test_a_reading_is_spelled_the_locale_spells_it_and_keeps_its_digits(
        self,
    ) -> None:
        """The Data inspector's float cells went through `toPrecision`, which
        emits a `.` and rounds: beside the `count`-formatted integers of the
        same control, a de-DE reader had `3.141593` next to `1.234.567`, an
        ar-EG reader had Latin digits in a row the rest wrote in Arabic-Indic
        ones, and every reader had `1234568` for a `float64` that stored
        `1234567.5`."""
        rendered = self._render()
        for locale, expected in self.EXPECTED.items():
            assert rendered[locale]["readings"] == expected["readings"], (
                f"{locale}: a reading is not spelled the locale spells it, or was rounded"
            )
        # No locale rounds `1234567.5` to a whole number, which is the whole
        # of the `toPrecision` regression and the reason the helper carries
        # `maximumFractionDigits` rather than significant figures.
        for locale, out in rendered.items():
            assert "1234568" not in out["readings"], f"{locale}: the reading was rounded"

    def test_a_form_the_caller_omitted_falls_back_to_other(self) -> None:
        """A translator who has not reached a category yet gets the `other`
        form, not a missing noun: an English form table served in Polish or
        Arabic renders every count, because their `few`, `many` and `two` all
        fall through to the one form it carries."""
        driver = (
            "const twoForms = { one: 'match', other: 'matches' };\n"
            "out.twoForms = Object.fromEntries(['en-US', 'pl', 'ru', 'ar-EG'].map("
            "(loc) => [loc, [0, 1, 2, 3, 5].map((n) => plural(n, twoForms, loc))]));\n"
        )
        rendered = self._render(driver)
        two_forms = rendered["twoForms"]
        assert isinstance(two_forms, dict)
        for locale, row in two_forms.items():
            assert row == ["matches", "match", "matches", "matches", "matches"], (
                f"{locale}: a missing form took the wrong branch or lost the noun"
            )
        # The `one` form is still reached where the locale names it, so the
        # fallback is a fallback rather than the whole of the rule. This is
        # the assertion a two-form test cannot satisfy on its own: the forms
        # it is given ARE two, and what is being checked is that the
        # *selection* between them is the locale's.
        assert two_forms["en-US"][1] == "match"
        assert two_forms["pl"][1] == "match"
        assert two_forms["ar-EG"][1] == "match"

    def test_a_category_beyond_two_forms_is_reached(self) -> None:
        """The shape a `count === 1 ? one : other` can never produce: a Polish
        or Arabic form table carrying `few` and `many` renders them, because
        the selection is the locale's and not the caller's. Without this, a
        two-form helper passes every other assertion in this class by
        resolving `one` and falling through, which is exactly the regression
        the surfaces above were fixed for.
        """
        driver = (
            "const rich = { one: 'jeden', few: 'kilka', many: 'wiele', other: 'inne' };\n"
            "const arabic = { zero: 'zero', one: 'one', two: 'two', few: 'few',"
            " many: 'many', other: 'other' };\n"
            "out.rich = Object.fromEntries(['pl', 'ru'].map((loc) =>"
            " [loc, [0, 1, 2, 3, 5].map((n) => plural(n, rich, loc))]));\n"
            "out.arabic = [0, 1, 2, 3, 5].map((n) => plural(n, arabic, 'ar-EG'));\n"
        )
        rendered = self._render(driver)
        # Polish: 1 is `one`, 2 and 3 are `few`, 0 and 5 are `many`.
        assert rendered["rich"]["pl"] == ["wiele", "jeden", "kilka", "kilka", "wiele"]
        # Russian: the same three here, by a rule that differs at 11.
        assert rendered["rich"]["ru"] == ["wiele", "jeden", "kilka", "kilka", "wiele"]
        # Arabic names a category per leading digit: zero, one, two, few.
        assert rendered["arabic"] == ["zero", "one", "two", "few", "few"]

    def test_no_count_reaches_the_sentence_through_a_two_form_test(self) -> None:
        """The call sites, read as text: the hand-rolled `=== 1 ? "" : "es"` is
        the exact shape this class exists to keep out of the tree, and the
        helper has to be reachable from each of the surfaces that renders a
        count rather than present in the module alone."""
        app = _web("App.tsx")
        map_area = _web("components/MapArea.tsx")
        for relative in (
            "App.tsx",
            "components/MapArea.tsx",
            "components/SearchResults.tsx",
            "components/StatsStrip.tsx",
        ):
            source = _web(relative)
            assert "=== 1 ? " not in source, f"{relative} spells a count by hand"
            assert "plural(" in source, f"{relative} lost its plural helper"
        # Each surface's own count, named so a surface that stopped calling
        # the helper cannot pass on a sibling's use of it.
        assert "plural(matchedNames.size" in app, "the search count is unrouted"
        assert "active.cells.length" in map_area, "the map's block count is unrouted"
        # The helper's own call: `plural(\n    active.cells.length,` spans a
        # line break, so match the pair rather than either half of it.
        assert "plural(\n    active.cells.length" in map_area, (
            "the map's block count no longer goes through the helper"
        )
        assert "plural(hidden," in _web("components/SearchResults.tsx"), (
            "the capped-list count is unrouted"
        )
        # The unreadable-document counts are the same shape in the branch the
        # singular sentence does not cover: a bare "coverage documents" beside
        # the count read "1 coverage documents" at exactly one.
        assert "plural(unreadable.length," in map_area, "the unreadable count is unrouted"
        assert "plural(documents.length," in map_area, "the unreadable-notice count is unrouted"
        assert "${count(unreadable.length)} coverage documents" not in map_area
        assert "${count(documents.length)} coverage documents" not in map_area
        # The hidden count is arithmetic on a caller-supplied total: a
        # non-finite or fractional spelling read raw spells "Infinity more
        # matches" (or a fraction of one) beside the list, and a negative
        # remainder is a stale total, not a hidden match. The clamp keeps
        # the footer a count of matches either way.
        results_src = _web("components/SearchResults.tsx")
        assert "Math.max(0, Math.trunc(total) - results.length)" in results_src, (
            "the hidden count is no longer clamped to a whole, non-negative count"
        )
        assert "hidden > 0 && results.length > 0" in results_src, (
            "the narrow-the-search footer no longer requires rows on screen: "
            "with an empty list every match was dropped for having no "
            "address, which narrowing cannot reveal"
        )
        strip = _web("components/StatsStrip.tsx")
        assert "plural(blocks," in strip, "the section block count is unrouted"
        # The matched count reaches `plural` through the same `blockCount`
        # guard as its sibling total: raw off the summary, a fractional,
        # negative or past-2^53 served figure would print beside whole
        # sibling counts the guard already refused.
        assert "const matchedFunctions = blockCount(summary.matchedFunctions);" in strip, (
            "the matched-function count is unguarded"
        )
        assert "plural(matchedFunctions," in strip, "the matched-function count is unrouted"

    def test_lists_are_joined_through_the_locales_own_formatter(self) -> None:
        """The Owner/Users/Declarations rows and the filter line join with
        `Intl.ListFormat`, so the conjunction between items (`a, b, and c`,
        `a, b og c`) is the reader's locale's: a bare `", "` join hardcoded
        the English separator and dropped the pre-final conjunction in
        every locale, beside a panel whose every other number already went
        through `count`/`byteCount`/`percent1`."""
        driver = (
            "out.lists = Object.fromEntries(['en-US', 'da-DK', 'ar-EG'].map("
            "(loc) => [loc, listJoin(['a', 'b', 'c'], loc)]));\n"
            "out.emptyList = listJoin([], 'en-US');\n"
        )
        rendered = self._render(driver)
        lists = rendered["lists"]
        assert isinstance(lists, dict)
        assert lists["en-US"] == "a, b, and c"
        assert lists["da-DK"] == "a, b og c"
        assert rendered["emptyList"] == ""
        # The surfaces read through the helper rather than joining by hand,
        # so a new surface cannot reintroduce the hardcoded separator.
        panel = _web("components/CoveragePanel.tsx")
        assert "listJoin(fn.owners" in panel, "the Owner row no longer uses listJoin"
        assert 'join(", ")' not in panel, "the panel still hardcodes a separator"
        map_area = _web("components/MapArea.tsx")
        filtered = (
            map_area.split("Filtered by", 1)[1].split("`", 1)[0]
            if "Filtered by" in map_area
            else ""
        )
        assert "listJoin(" in filtered, "the filter line no longer uses listJoin"

    def test_the_data_inspector_reads_its_floats_through_the_helper(self) -> None:
        """`toPrecision` has no locale in it and rounded a binary reading; its one
        use, in `shortestFloat32`, is checked against the stored bits."""
        source = _web("lib/bytes.ts")
        assert "toPrecision(" not in source, "the float readings are back on toPrecision"
        assert "reading(" in source
        # A non-finite reading took `String(value)` beside the finite arm's
        # `reading`: an ar-EG reader had Latin "NaN"/"Infinity" beside
        # Arabic-Indic finite readings. `reading` itself spells the
        # non-finite arm through its formatter, so the finite test at the
        # call site is a second, locale-less spelling of the same value.
        assert "Number.isFinite(value) ? reading(value) : String(value)" not in source, (
            "a non-finite reading is back on the locale-less String spelling"
        )
        assert "reading(shortestFloat32(view.getFloat32" in source
        assert "reading(view.getFloat64" in source

    def test_a_very_small_or_large_reading_has_an_exponent(self) -> None:
        """They were plain decimals of up to 309 digits, over a dozen lines."""
        rendered = self._render(
            "out.far = [1.1754943508222875e-38, -2.5e228, 1e21, 0.000001, 123456789012]"
            ".map((n) => reading(n, 'en-US'));\n"
        )
        assert rendered["far"] == [
            "1.1754943508222875E-38",
            "-2.5E228",
            "1E21",
            "0.000001",
            "123456789012",
        ]

    def test_a_subnormal_reading_keeps_the_locales_own_digits(self) -> None:
        """The exact escape for magnitudes `Intl` cannot spell (`5e-324`
        flushes to `0` at any fraction cap) used to hand back the Latin
        `String` spelling raw: an ar-EG reader had `5e-324` in Latin digits
        beside a row of Arabic-Indic readings, and a de-DE reader a `.`
        decimal. The escape re-digits through the caller's formatter, so
        the digits, decimal separator and exponent marker are the locale's
        own and the value still round-trips."""
        rendered = self._render(
            "out.tiny = Object.fromEntries("
            "['en-US', 'de-DE', 'ar-EG'].map((loc) =>"
            " [loc, [5e-324, 9.9e-100, -5e-324].map((n) => reading(n, loc))]));\n"
        )
        tiny = rendered["tiny"]
        assert isinstance(tiny, dict)
        assert tiny["en-US"] == ["5E-324", "9.9E-100", "-5E-324"], tiny["en-US"]
        assert tiny["de-DE"] == ["5E-324", "9,9E-100", "-5E-324"], tiny["de-DE"]
        arabic = tiny["ar-EG"]
        assert isinstance(arabic, list) and len(arabic) == 3
        # Arabic-Indic digits and the locale's own exponent marker: no
        # Latin digit or `e` survives, and the value reads back to the
        # same magnitude once digits are folded.
        arabic_digits = "٠١٢٣٤٥٦٧٨٩"
        for spelling in arabic:
            assert isinstance(spelling, str)
            latin = "".join(
                str(arabic_digits.index(ch)) if ch in arabic_digits else ch for ch in spelling
            )
            assert "e" not in spelling and not any("0" <= ch <= "9" for ch in spelling), spelling
            assert latin.replace("\u0623\u0633", "e").replace("\u066b", ".") in (
                "5e-324",
                "9.9e-100",
                "-5e-324",
            ), spelling

    def test_the_map_cursor_and_the_tab_title_join_through_the_list_formatter(self) -> None:
        """Two lists spelled by hand: the map's cursor description joined its
        four facts with a hard-coded `", "`, and the tab title joined its
        parts with a hard-coded ` · ` — the English separators in every
        locale, beside a panel whose every other list already went through
        `listJoin`. Both now read through the helper, with the document's
        own name isolated inside the list rather than the joined string."""
        coverage_map = _web("components/CoverageMap.tsx")
        describe = coverage_map.split("const describe", 1)[1].split("const declaredColumns", 1)[0]
        assert "listJoin(" in describe, "the map cursor description no longer uses listJoin"
        assert 'join(", ")' not in describe, "the map cursor description hardcodes a separator"
        assert "isolate(String(name))" in describe, "the cursor name lost its isolation"
        app = _web("App.tsx")
        title = app.split("document.title", 1)[1].split("}, [", 1)[0]
        assert "listJoin(parts)" in title, "the tab title no longer uses listJoin"
        assert 'join(" · ")' not in title, "the tab title hardcodes a separator"

    def test_the_search_row_alignment_follows_the_writing_direction(self) -> None:
        """`text-left` is a physical alignment on a row whose name and symbol
        cells are `dir="auto"`, so an Arabic or Hebrew row's text pinned to
        the left while its own direction ran the other way."""
        assert "text-left" not in _web("components/SearchResults.tsx")
        assert "text-start" in _web("components/SearchResults.tsx")


class TestSpaSearchFoldsLikeTheServer:
    """The search box compares in the same form `server.fold_match` does.

    The dashboard runs its own search over the served `search_index` while
    `/functions?search=` and the Potato list run `server.fold_match`, so the
    two surfaces can disagree about a name they are both looking at. Both
    halves of the server's fold are reproduced in the browser: the composition
    by `normalize("NFC")` and the case half by `FULL_FOLD`, which is what
    `toLowerCase` has no operator for. The composition is the one that silently
    reports "0 matches" for a symbol a macOS-side tool wrote NFD.
    """

    def test_both_sides_of_the_search_go_through_the_shared_fold(self) -> None:
        """A needle folded one way and a haystack folded another never match."""
        app = _web("App.tsx")
        # The haystack is folded once per index (`foldedIndex`) and the needle
        # once per keystroke (`matchedNames`); the two together are the whole
        # comparison, and neither half may reach for a fold of its own.
        search = app.split("const foldedIndex", 1)[1].split("const matchedFns", 1)[0]
        assert search.count("foldForSearch(") == 2, "the needle and the haystack fold differently"
        assert "toLowerCase()" not in search, "the search folds somewhere other than foldForSearch"

    def test_the_haystack_is_folded_per_index_and_not_per_keystroke(self) -> None:
        """The fold is the cost, and only the index decides the haystack.

        `foldForSearch` is `normalize` + `toLowerCase` + a full-fold replace,
        so running it over every function in the target on every character
        typed is a main-thread task that grows with the target and never gets
        any cheaper (a past `bun` measurement over a synthetic index put
        the per-keystroke fold at 90 ms at 20k entries against 1.4 ms for a
        substring test over rows folded once; it was a one-off wall-clock
        pair with no A/A run and no saved samples, so it decides nothing —
        the gate below is the memo's dependency list, a work count, not
        that ratio). The memo's dependency list is what keeps the fold off
        the keystroke path, and the per-keystroke pass has to read the
        folded rows rather than rebuild them.
        """
        app = _web("App.tsx")
        folded = re.search(
            r"const foldedIndex = useMemo\(\(\) => \{.*?\}, \[(.*?)\]\);",
            app,
            re.DOTALL,
        )
        assert folded is not None, "the folded search index is no longer a memo"
        deps = [dep.strip() for dep in folded.group(1).split(",")]
        assert deps == ["coverage.searchIndex"], (
            "the haystack is rebuilt for something other than a new index"
        )
        matched = re.search(
            r"const matchedNames = useMemo\(\(\) => \{.*?\}, \[(.*?)\]\);",
            app,
            re.DOTALL,
        )
        assert matched is not None, "the match pass is no longer a memo"
        assert "foldedIndex" in matched.group(1), "the match pass does not read the folded rows"

    def test_the_fold_composes_to_nfc(self) -> None:
        """`toLowerCase` alone compares "café" NFD and NFC as different
        strings, which is the whole defect: the coverage document carries
        whichever spelling the tool that wrote it used, and the user types the
        composed one."""
        fmt = _web("lib/format.ts")
        body = re.search(
            r"export function foldForSearch\(text: string\): string \{(.*?)\n\}",
            fmt,
            re.DOTALL,
        )
        assert body is not None, "foldForSearch is no longer a helper"
        # The full fold stays verbatim past the ASCII gate, composing first:
        # an ASCII-only spelling needs none of it (NFC is the identity there,
        # no FULL_FOLD key is ASCII), and anything past 0x7f takes this arm.
        assert '.normalize("NFC")' in body.group(1)
        # Judge the order on the full-fold arm alone: the ASCII gate above it
        # lowercases first, on strings where composing is the identity.
        full_fold = body.group(1).split("return text", 1)[1]
        assert full_fold.index(".normalize(") < full_fold.index(".toLowerCase()"), (
            "lowercasing before composing is not the same fold"
        )
        assert "NON_ASCII.test(text)" in body.group(1), "the ASCII gate left the fold"
        assert "ASCII_UPPER.test(text)" in body.group(1), "the ASCII arm left the fold"

    def test_an_omitted_symbol_folds_and_renders_as_absent(self) -> None:
        """`search_index` omits `symbol` when it repeats the key it is filed
        under, which is the case for every function rebrew stores one symbol for
        and for every global. The two client reads of it have to treat the
        missing key as the absent value: a client that assumed the key was
        there lost every search row on such a document, and one that printed it
        beside an identical name printed the name twice.

        Server side is `api._build_search_index`, pinned by
        `tests/test_api.py::TestDataSearchIndexOptOut`; this is the half of the
        contract on the other side of the wire.
        """
        app = _web("App.tsx")
        folded = re.search(r"const foldedIndex = useMemo.*?\}, \[.*?\]\);", app, re.DOTALL)
        assert folded is not None, "the folded search index is no longer a memo"
        assert "entry.symbol ??" in folded.group(0), (
            "the search haystack dereferences entry.symbol without a fallback; "
            'an omitted key folds as "undefined" and never matches'
        )

        rows = _web("components/SearchResults.tsx")
        assert "entry.symbol ?? null" in rows, (
            "a result row must read the symbol through its own fallback"
        )

        # And the type has to admit the absent key, or `exactOptionalPropertyTypes`
        # fails the next surface that reads one.
        api = _web("api.ts")
        entry = re.search(r"export type SearchEntry = \{(.*?)\n\};", api, re.DOTALL)
        assert entry is not None, "SearchEntry is no longer an object type"
        assert re.search(r"^\s*symbol\?:", entry.group(1), re.MULTILINE), (
            "SearchEntry.symbol is required, so an omitted key is a type error"
        )

    def test_search_result_rows_match_the_full_sort_reference(self) -> None:
        """The bounded selection in `searchResultRows` returns the full sort's rows.

        `searchResultRows` keeps only the `limit` smallest rows instead of
        collecting and fully sorting every hit, and claims the kept set and
        its reading order are byte-identical to that full sort (VA, then the
        base-sensitivity name tie-break). Nothing executed that claim: a
        discard arm that compared on VA alone, or a tie-break that dropped
        the name, kept every source spelling below (`worst`, `compare`,
        `shown.length = cap`) while returning a different top-`limit` in a
        different order -- the verdict "same output, less work" passed on a
        changed output. The reference here is the full-sort form restated
        from the order the doc comment names, run over both, so agreement
        is recomputed rather than restated. Planted fault: discarding
        every equal-VA candidate at the cap (the name compare forced true)
        keeps the first-seen twin over the smaller-named row the full sort
        keeps first, and fails the twin cases below. The seeded sweep's
        tie lane is probabilistic (a 48-name draw over a 3-VA pool at
        limit 1-3 may never fill the cap with equal-VA twins on some
        seed), so the deterministic lane below constructs the arrival
        the planted fault refuses -- cap full of equal-VA rows, then a
        smaller-named twin -- and requires the reference and the shipped
        selection to agree on it; a sweep that never constructed that
        arrival decides nothing about the discard arm.
        """
        bun = shutil.which("bun")
        if bun is None:
            skip_or_fail_without_bun()
        rows_uri = (WEB_APP / "components" / "SearchResults.tsx").resolve().as_uri()
        driver = (
            f"import {{ searchResultRows }} from {json.dumps(rows_uri)};\n"
            "const collator = new Intl.Collator(undefined, { sensitivity: 'base' });\n"
            "const reference = (names, index, sectionOf, limit) => {\n"
            "  const cap = Math.trunc(limit);\n"
            "  if (!(cap > 0)) return [];\n"
            "  const rows = [];\n"
            "  for (const name of names) {\n"
            "    const entry = index[name];\n"
            "    if (entry === undefined) continue;\n"
            "    const va = Number(entry.va);\n"
            "    if (!Number.isFinite(va)) continue;\n"
            "    rows.push({ name, symbol: entry.symbol ?? null, va, section: null });\n"
            "  }\n"
            "  rows.sort((a, b) => a.va !== b.va ? (a.va < b.va ? -1 : 1)\n"
            "    : collator.compare(a.name, b.name));\n"
            "  const kept = rows.slice(0, cap);\n"
            "  for (const row of kept) row.section = sectionOf(row.va);\n"
            "  return kept;\n"
            "};\n"
            "let seed = 987654321;\n"
            "const rnd = () => { seed = (seed * 1103515245 + 12345) & 0x7fffffff;"
            " return seed / 0x7fffffff; };\n"
            "let checked = 0;\n"
            "for (let trial = 0; trial < 120; trial++) {\n"
            "  const names = new Set(); const index = {};\n"
            "  const pool = [4096, 8192, 12288, 4096, 8192];\n"
            "  const total = 1 + Math.floor(rnd() * 48);\n"
            "  for (let i = 0; i < total; i++) {\n"
            "    const name = rnd() < 0.35\n"
            "      ? 'Fn' + Math.floor(rnd() * 4)\n"
            "      : 'fn_' + i + '_' + trial;\n"
            "    if (names.has(name)) continue;\n"
            "    names.add(name);\n"
            "    const va = pool[Math.floor(rnd() * pool.length)]\n"
            "      + Math.floor(rnd() * 3);\n"
            "    index[name] = rnd() < 0.25 ? { va } : { va, symbol: 'sym' + i };\n"
            "  }\n"
            "  names.add('ghost_missing_from_index');\n"
            "  names.add('bad_non_finite');\n"
            "  index.bad_non_finite = { va: Infinity, symbol: 'bad' };\n"
            "  const sectionOf = (va) => va < 10240 ? '.text' : null;\n"
            "  for (const limit of [0, 1, 2, 3, 7, 20, 2.5, -1, NaN, Infinity]) {\n"
            "    const got = searchResultRows(names, index, sectionOf, limit);\n"
            "    const want = reference(names, index, sectionOf, limit);\n"
            "    checked += 1;\n"
            "    if (JSON.stringify(got) !== JSON.stringify(want)) {\n"
            "      console.error('MISMATCH', trial, limit,\n"
            "        JSON.stringify(got), JSON.stringify(want));\n"
            "      process.exit(1);\n"
            "    }\n"
            "  }\n"
            "}\n"
            "// Deterministic tie-at-cap lane: the seeded sweep above may\n"
            "// never fill the cap with equal-VA rows, so construct the\n"
            "// arrival the planted fault refuses by construction -- cap\n"
            "// full of equal-VA twins, smaller-named twin arriving last,\n"
            "// plus the mirror (larger-named twin must be discarded).\n"
            "{\n"
            "  const tieNames = new Set(['zeta_fn', 'alpha_fn', 'mid_fn']);\n"
            "  const tieIndex = {\n"
            "    zeta_fn: { va: 8192, symbol: 'z' },\n"
            "    alpha_fn: { va: 8192, symbol: 'a' },\n"
            "    mid_fn: { va: 8192, symbol: 'm' },\n"
            "  };\n"
            "  const tieSection = (va) => va < 10240 ? '.text' : null;\n"
            "  for (const limit of [1, 2]) {\n"
            "    const got = searchResultRows(tieNames, tieIndex, tieSection, limit);\n"
            "    const want = reference(tieNames, tieIndex, tieSection, limit);\n"
            "    checked += 1;\n"
            "    if (JSON.stringify(got) !== JSON.stringify(want)) {\n"
            "      console.error('TIE-MISMATCH', limit,\n"
            "        JSON.stringify(got), JSON.stringify(want));\n"
            "      process.exit(1);\n"
            "    }\n"
            "  }\n"
            "}\n"
            "console.log(JSON.stringify({ checked }));\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "search_rows.ts"
            script.write_text(driver, encoding="utf-8")
            proc = subprocess.run(
                [
                    bun,
                    "run",
                    "--tsconfig-override",
                    str(REPO_ROOT / "web" / "tsconfig.json"),
                    str(script),
                ],
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
        assert proc.returncode == 0, f"searchResultRows harness failed: {proc.stdout} {proc.stderr}"
        checked = json.loads(proc.stdout)["checked"]
        assert checked == 1202, (
            f"the equivalence proof checked {checked} cases, not every lane "
            "(120 seeded + 2 tie-at-cap)"
        )

    def test_the_fold_agrees_with_the_server_on_the_nfd_pair(self) -> None:
        """The property the fold exists for, asserted on the server's side.

        The TS cannot be executed from here (no JS runtime in the test
        environment), so the oracle is the composition itself: a name and its
        NFD twin are one key under `fold_text`, which is the equality the SPA's
        fold has to reproduce.
        """
        import unicodedata

        from recoverage.server import fold_text

        nfc = unicodedata.normalize("NFC", "café")
        nfd = unicodedata.normalize("NFD", nfc)
        assert nfc != nfd, "the two spellings are one string, so this asserts nothing"
        assert fold_text(nfc) == fold_text(nfd)

    def test_the_match_set_and_the_cell_names_are_compared_in_one_form(self) -> None:
        """Folding the haystack is half the contract; the membership test is
        the other half.

        `matchedFns` is a set of index NAMES and the map's dimming, the
        section match count and Enter's jump all ask it about a cell's
        `functions[0]` — the RAW name the coverage document wrote. The search
        that filled the set folded every index row, so a set member is folded
        while the cell name is not, and the two spellings of one name are
        different strings: an NFD symbol against an NFC row, or two rows of one
        build that disagree because a tool rewrote one of them. The search
        reported the match and every one of those three missed it, so the map
        stayed undimmed under a match count above it.

        Both sides of THAT comparison go through `foldCellName`, the same fold
        the haystack gets. A set that mixes raw keys with folded lookups is the
        same defect one level down, so the members are folded at the point they
        are added rather than at each lookup.
        """
        app = _web("App.tsx")
        matched = re.search(
            r"const matchedFns = useMemo\(\(\) => \{.*?\n  \}, \[.*?\]\);",
            app,
            re.DOTALL,
        )
        assert matched is not None, "the match set is no longer a memo"
        body = matched.group(0)
        assert "foldCellName(name)" in body, "the set holds a RAW name the cell never compares"
        assert "matched.add(String(va))" in body, (
            "the VA is folded per hit instead of added as its own digits"
        )
        assert "new Set<string>(matchedNames)" not in body, (
            "the set is seeded from the raw index keys rather than folded"
        )

        # Every membership test against a cell's name folds the cell's side,
        # once per section rather than once per keystroke.
        assert "matchedFns.has(String(cell.functions" not in app, (
            "a membership test compares the raw cell name against the folded set"
        )
        assert "cells.map((cell) => foldCellName(cell.functions?.[0]))" in app, (
            "the section's cell names are not folded ahead of the keystroke"
        )
        assert "foldCellName(cell.functions?.[0])" not in app.replace(
            "cells.map((cell) => foldCellName(cell.functions?.[0]))", ""
        ), "a keystroke still folds a cell name instead of reading the column"

        # The paint loop cannot fold per cell per frame, so it folds once per
        # pack into a byte column, and the loop reads that. A Set of freshly
        # built strings there allocated one string per part per pass per slot.
        map_source = _web("components/CoverageMap.tsx")
        assert 'matchedFns.has(fns[index] ?? "")' not in map_source, (
            "the dim compares a raw packed name against the folded set"
        )
        assert "foldCellName(name)" in map_source, "the packed names are not folded for the dim"
        assert "new Uint8Array(pack.n)" in map_source, "the dim has no pre-folded column to read"
        assert "String(index)" not in map_source, "the paint builds a string key per placement"


class TestSpaLayoutAndFeedback:
    """Structural contracts of the ported map and shell.

    These pin the wiring Python cannot observe: the layout memo's key, the
    roving-focus scroll, the ResizeObserver teardown, the per-section cell
    failure, and the timed notice. Browser-observable behaviour lives in
    `tests/test_playwright.py`.
    """

    def test_layout_memo_keys_on_the_packed_cells_and_the_width(self) -> None:
        """A rebuild re-spans cells without necessarily changing how many there
        are, so a (columns, cell-count) key would match while the spans differ
        and hand a click the wrong block."""
        map_source = _web("components/CoverageMap.tsx")
        assert "state.pack === pack" in map_source
        assert "state.layWidth === width" in map_source

    def test_the_grid_state_is_rebuilt_on_the_section_alone(self) -> None:
        """The rebuilt state starts at the selected block, so it is the section's
        geometry that may rebuild it and nothing else. `paint` is a function of the
        selection, the filters and the match set, so listing it in the teardown's
        deps re-ran the rebuild on every click and every search keystroke, and
        the roving cursor went back to the first block on the render the click
        that moved it caused. `geometry` is keyed on `pack` and `declaredColumns`,
        which is the section, so the section is still the trigger."""
        map_source = _web("components/CoverageMap.tsx")
        rebuild = map_source.index("focus: kept,")
        end = map_source.index("}, [", rebuild)
        deps = map_source[end : map_source.index("]);", end)]
        assert "paint" not in deps, deps
        assert "pack" in deps and "geometry" in deps, deps

    def test_selection_scrolls_the_block_into_view(self) -> None:
        map_source = _web("components/CoverageMap.tsx")
        assert "scrollCell" in map_source
        assert "window.scrollTo" in map_source
        assert "wrap.scrollTo" in map_source
        # `scrollLeft` is physical and runs 0..-(max) under RTL, so the LTR
        # window test read every cell as off-screen right there and pinned
        # the wrapper to its start: the visible window is normalised into
        # content coordinates through the same `isRtl` the arrow walk reads.
        scroll_cell = map_source.split("scrollCell", 1)[1].split("}, []);", 1)[0]
        assert "isRtl(wrap)" in scroll_cell, "the scroll window is not RTL-normalised"
        assert "wrap.scrollWidth" in scroll_cell, "the scroll window has no content bound"
        assert "x < wrap.scrollLeft" not in scroll_cell, (
            "the scroll test still compares content x against a physical scrollLeft"
        )

    def test_resize_observer_is_disconnected(self) -> None:
        """A ResizeObserver holds every observed target strongly, so dropping a
        wrapper without disconnecting pins its canvas and typed arrays for the
        rest of the session."""
        map_source = _web("components/CoverageMap.tsx")
        assert "observer.disconnect()" in map_source
        # A burst of size events coalesces into one repaint per frame, and a
        # pending frame is cancelled on teardown rather than painting a
        # wrapper that is gone.
        assert "requestAnimationFrame" in map_source
        assert "cancelAnimationFrame(frame)" in map_source

    def test_section_cell_failure_is_reported_with_a_retry(self) -> None:
        coverage = _web("hooks/useCoverage.ts")
        assert "setCellError({" in coverage
        map_area = _web("components/MapArea.tsx")
        assert "Could not load the" in map_area
        assert "ensureCells(active.name)" in map_area

    def test_a_jump_to_an_uncovered_address_says_so(self) -> None:
        app = _web("App.tsx")
        assert "jumpToAddress" in app
        assert "MSG.JUMP_NO_BLOCK" in app
        assert 'role="status"' in app

    def test_a_deferred_jump_names_the_section_it_is_loading(self) -> None:
        """A jump into a sibling whose cells are not loaded switches the tab
        and fetches them, and the tab switch alone read as a jump that
        landed nowhere: nothing tied the loading map to the click. The
        deferral arm announces the section it is loading, through the same
        notice every other load here uses."""
        app = _web("App.tsx")
        start = app.index("if (unloaded !== null")
        block = app[start : app.index("deferredJump.current = null;", start)]
        assert "MSG.JUMP_LOADING_SECTION(unloaded)" in block
        assert "coverage.ensureCells(unloaded);" in block

    def test_the_served_shell_names_potato_mode_when_scripting_is_off(self) -> None:
        """The dashboard IS the inlined bundle, so a reader without scripting
        otherwise sits on the boot line forever. Potato Mode is the same
        coverage as server-rendered HTML, and the shell has to name it."""
        shell = (REPO_ROOT / "src" / "recoverage" / "assets" / "index.html").read_text(
            encoding="utf-8"
        )
        assert "<noscript>" in shell
        assert 'href="/potato"' in shell

    def test_the_topbar_link_names_potato_mode_the_same_way_the_docs_do(self) -> None:
        """The one place a reader is OFFERED Potato Mode called it "Plain HTML".

        The README, the noscript block above, the page title and the API table
        all spell it Potato Mode, so a reader who has met the name anywhere
        else in the product looked for it in the topbar and found a link
        labelled with something else. The label carries the product's name and
        the tooltip carries what it is, which is what a reader who reached for
        the name wants to know.
        """
        app = _web("App.tsx")
        at = app.index("href={potatoHref}")
        link = app[at : app.index("</a>", at)]
        assert "Potato Mode" in link, link
        assert "server-rendered HTML" in link, link
        assert "Plain HTML" not in link, link
        assert "aria-label=" in link, link
        assert "this tab" in link, link

    def test_a_source_file_link_names_the_new_tab_it_opens(self) -> None:
        """A link opening a new tab whose accessible name is only the file
        leaves a screen-reader user unsure focus left the page (WCAG 3.2.5).
        The wrapper names the frame while the visible text stays the file.
        """
        panel = _web("components/CoveragePanel.tsx")
        at = panel.index('className="source-link')
        link = panel[at : panel.index("</a>", at)]
        assert 'target="_blank"' in link, link
        assert "aria-label=" in link, link
        assert "new tab" in link, link

    def test_a_source_file_link_meets_the_target_minimum(self) -> None:
        """WCAG 2.5.8 (AA): the link's text is 12px, so a bare inline link is
        ~17px tall — under the 24px floor every other control carries
        (`min-h-6` on the buttons, `min-height: 24px` on `.asm-link`). The
        source link was the one interactive element in the panel without it.
        """
        panel = _web("components/CoveragePanel.tsx")
        at = panel.index('className="source-link')
        link = panel[at : panel.index("</a>", at)]
        assert "min-h-6" in link, link
        assert "inline-flex" in link, link

    def test_deep_links_carry_target_section_query_and_filter(self) -> None:
        app = _web("App.tsx")
        for marker in (
            'searchParams.set("target"',
            'searchParams.set("section"',
            'searchParams.set("q"',
            'searchParams.append("filter"',
            "history.replaceState",
        ):
            assert marker in app, f"deep-link marker missing: {marker}"

    def test_a_failed_copy_holds_its_label(self) -> None:
        """A clipboard refusal is the failure the reader needs the text for.

        The success flash is one second because the next copy replaces it;
        the failure flashing for the same second left the button reading
        "Copy" again with no trace that the copy was refused, so the
        reader had no reason to retry or to select the text by hand.
        """
        copy = _web("components/ui/copy-button.tsx")
        assert 'setFlashed("Copy failed")' in copy
        assert "scheduleReset(true)" in copy

    def test_stale_copy_outcomes_cannot_overwrite_a_newer_flash(self) -> None:
        """Every outcome claims the generation, and the reset timer checks it.

        The empty-value arm flashed synchronously without claiming the
        generation, so a clipboard write still in flight (its generation
        still current) overwrote the newer "Nothing to copy" with its stale
        "Copied" when it resolved.  And the reset timer cleared whatever
        flash stood when it fired, so the previous copy's timer blanked a
        later flash mid-flight.  Both arms now route through the one
        generation the async arms already guard on.
        """
        copy = _web("components/ui/copy-button.tsx")
        empty_arm = copy.split('if (value === "") {', 1)[1].split(
            "const generation = copyGeneration.current;", 1
        )[0]
        assert "copyGeneration.current += 1;" in empty_arm
        assert "gen === copyGeneration.current" in copy

    def test_the_portable_empty_card_names_retry_not_the_live_watcher(self) -> None:
        """Portable mode has no watcher: its empty card must name Retry.

        The card's live arm promises "Project input changes refresh the view
        automatically" and points at Regenerate, neither of which exists in
        portable mode: the SSE watcher is never started there, and the
        regenerate button is disabled. Copying the live sentence into the
        portable arm left the reader waiting for an auto-refresh that never
        comes, with no named way out; the card's own Retry button is the
        path, so the sentence names it instead.
        """
        map_area = _web("components/MapArea.tsx")
        portable_arm = map_area.split("{portable", 1)[1].split("}", 1)[0]
        assert "Use Retry to re-read them." in portable_arm, portable_arm
        assert "automatically" not in portable_arm.split(":", 1)[0], portable_arm

    def test_a_regen_failure_holds_like_a_regen_success(self) -> None:
        """The failure the reader waited minutes for must not expire unseen.

        The transient notice timer clears in seconds; a regen refusal
        delivered through it vanished before the reader looked up from
        the map, leaving the button reading "Regenerate" with no trace
        of the run it had just watched finish.
        """
        live = _web("hooks/useLiveReload.ts")
        assert "onFailure" in live
        assert "(onFailureRef.current ?? onNoticeRef.current)(reason" in live
        assert "(onFailureRef.current ?? onNoticeRef.current)(MSG.REGEN_UNAVAILABLE)" in live
        app = _web("App.tsx")
        assert "onFailure: flashPersistent" in app

    def test_a_persistent_notice_never_gains_an_expiry_on_hover(self) -> None:
        """Hovering a finished regen's notice and leaving re-armed the
        transient expiry, so the line the reader came to read vanished
        seconds after they left it. Only a notice already carrying a
        timer (a `flash`) may pause/resume one."""
        app = _web("App.tsx")
        arm = app.split("const armFlashTimer", 1)[1].split("const onNoticeLeave", 1)[0]
        assert "noticeTimer.current === null" in arm

    def test_the_potato_link_carries_the_selected_block(self) -> None:
        """The HTML-mode link dropped the open block, landing on Potato's
        default prompt instead of the detail being read; `?idx=` restores
        it there, and the SPA restores it back from the same spelling."""
        app = _web("App.tsx")
        assert 'params.get("idx")' in app
        assert "idx: selectedIndex" in app

    def test_an_empty_target_offers_regenerate_in_place(self) -> None:
        """ "Use Regenerate in the topbar" is a dead end on a narrow viewport.

        The topbar wraps into a block and the button the copy names is
        off-screen; the empty state itself now carries the same action,
        so the next step is one click from where the reader is standing.
        """
        map_area = _web("components/MapArea.tsx")
        empty = map_area.split("No coverage data for", 1)[1]
        assert "portable ? undefined : regenerate" in empty
        button = map_area.split("const regenerate = (", 1)[1].split("</Button>", 1)[0]
        assert "onClick={onRegenerate}" in button
        assert '"Regenerate"' in button

    def test_the_share_link_token_leaves_the_address_bar(self) -> None:
        """`?token=` is a credential, not page state, and the address bar is
        where a credential lives longest.

        The share link is the only way a browser hands the SPA a credential:
        `/` calls `server.set_auth_cookie`, which turns the query value into an
        HttpOnly cookie before the bundle runs, and that cookie is what every
        later fetch, EventSource and relative link authenticates with. So the
        value in `window.location` was carrying nothing — and it was carrying
        it into the history entry, the address bar a screen share or a
        screenshot shows, and any bookmark saved from the page. The same
        effect that restores the deep link drops the parameter, so the token
        survives exactly the one request that needed it.
        """
        app = _web("App.tsx")
        assert 'searchParams.delete("token")' in app

        # The server side of the claim: the cookie is set FROM `?token=`, and
        # the gate reads it back under the same name, so dropping the
        # parameter cannot lock the reader out of the page they just
        # authenticated on.  The request-level proof of that pairing is
        # `TestTokenAuthEndpoint.test_the_cookie_the_page_sets_is_the_one_the
        # _gate_reads`, which is where the token fixture lives; grepping this
        # module for a constant is satisfied by the constant's own docstring.
        server_py = (REPO_ROOT / "src" / "recoverage" / "server.py").read_text(encoding="utf-8")
        assert 'query_param("token")' in server_py

    def test_file_consumers_use_target_scoped_routes(self) -> None:
        app = _web("App.tsx")
        assert "originalDllPath(target)" in app
        assert "coverage.paths.sourceRoot" not in app
        assert "coverage.paths.originalDll" not in app
        assert "sourceFileUrl(target, file)" in _web("hooks/useSelection.ts")
        assert "sourceFileUrl(target, file)" in _web("components/CoveragePanel.tsx")

    def test_the_remembered_target_seeds_the_selection_before_the_list_lands(self) -> None:
        """`/data` and `/stats` must not wait a round trip behind `/api/targets`.

        The target id the server will pick is either in the URL or in
        `localStorage`, and both are readable before the shell mounts. Waiting
        for the list to say which target to load put a full request round trip
        between the first paint and the map on every plain reload, which is the
        visit `recoverage serve` is pointed at. The remembered id is validated
        against the list either way, and the validation below already replaced a
        remembered id the server no longer serves, so a stale entry costs the
        404 it costs today.
        """
        app = _web("App.tsx")
        seeded = re.search(
            r"const \[target, setTarget\] = useState<string>\(\s*\(\) => (.*?),\s*\)",
            app,
            re.DOTALL,
        )
        assert seeded is not None, "the target state is no longer a lazy initializer"
        assert 'params.get("target")' in seeded.group(1), "the URL no longer seeds the selection"
        assert "readStored(TARGET_KEY)" in seeded.group(1), (
            "the remembered target is not read until the target list answers"
        )

    def test_a_superseded_load_clears_the_previous_targets_error(self) -> None:
        """Seeding from a remembered id can name a target the server has dropped.

        The effect re-runs on every load, and the previous load's refusal is
        about a document nobody is asking for any more: left up, the red line
        for a target that was deleted yesterday sits over the real target's map
        while it loads.
        """
        coverage = _web("hooks/useCoverage.ts")
        end = coverage.index("void load(section, control.signal);")
        start = coverage.rindex("useEffect(", 0, end)
        assert "setLoadError(null)" in coverage[start:end], (
            "a new load keeps the error of the one it replaced"
        )

    def test_map_states_are_readouts_not_the_same_centered_card(self) -> None:
        """Nothing-here, something-broke and loading read differently.

        A state with no map to draw is `NoMap`: words, left aligned. A failure adds
        the fail lamp and the alert role, so the two are told apart by more than
        the sentence, and a read still on its way is a line of text. None draws
        a lens, which stands for a block.
        """
        map_area = _web("components/MapArea.tsx")
        assert "lens-field" not in map_area + _web("index.css")
        no_map = map_area.split("function NoMap(", 1)[1].split("\n}\n", 1)[0]
        assert "text-center" not in map_area, "a map state is centered"
        assert "py-12" not in _web("App.tsx") + map_area
        assert 'role={failed ? "alert" : undefined}' in no_map
        assert 'data-lamp="fail"' in no_map
        arms = map_area.split("export function MapArea(", 1)[1]
        failed = {
            "The coverage document could not be read",
            "<>No coverage data for <TargetName>{target}</TargetName></>} actions={retry}",
            "Coverage data unavailable",
            "<>Could not load the <TargetName>",
        }
        quiet = {"No coverage available", "<>No blocks in <TargetName>"}
        for heading in failed | quiet:
            opening = arms.split(heading, 1)[0].rsplit("<NoMap", 1)[1]
            assert ("failed" in opening) is (heading in failed), heading
        pending = map_area.split("export function pending", 1)[1].split("\n}", 1)[0]
        assert "NoMap" not in pending
        assert "rounded-" not in pending


class TestSpaTargetScopedState:
    """Nothing a target's payloads put in state outlives that target.

    A target switch replaces every document behind the dashboard, so the
    previous target's cells, paths, search index and stats are answers to a
    question about a different binary: the map paints one target's blocks
    under another's addresses and the code pane fetches from the previous
    target's `sourceRoot`. `reload` drops the same state for a rebuild, and a
    target switch reaches neither, so the target is the invalidation signal.
    Browser-observable behaviour lives in `tests/test_playwright.py`; these pin
    the wiring Python cannot otherwise see.
    """

    def test_a_target_switch_clears_the_accumulated_payloads(self) -> None:
        coverage = _web("hooks/useCoverage.ts")
        effect = coverage.index("shownTarget.current === target")
        effect = coverage.index("}, [target]);", effect)
        block = coverage[coverage.index("useEffect(", effect - 700) : effect]
        for reset in (
            "setSections({})",
            "setSearchIndex({})",
            "setPaths({})",
            "setStats(null)",
            "setStatsError(null)",
            "setCellError(null)",
            "indexed.current = null",
        ):
            assert reset in block, f"a target switch keeps {reset} out of its own clear"

    def test_the_clear_runs_before_the_request_the_switch_starts(self) -> None:
        """A fast response merged into state the clear then emptied is a
        dashboard that never fills in, so the clear is declared first."""
        coverage = _web("hooks/useCoverage.ts")
        assert coverage.index("shownTarget.current === target") < coverage.index(
            "void load(section, control.signal);"
        )

    def test_the_clear_aborts_the_previous_target_cell_fetches(self) -> None:
        """They resolve into the clear, and each abandoned section kept a
        multi-megabyte /data response downloading to a `merge` nothing reads."""
        coverage = _web("hooks/useCoverage.ts")
        start = coverage.index("shownTarget.current === target")
        end = coverage.index("}, [target]);", start)
        assert "control.abort();" in coverage[start:end]
        assert "inflight.current.clear();" in coverage[start:end]

    def test_a_deferred_jump_does_not_outlive_its_target(self) -> None:
        """The marker is a bare address, and the retry effect keys on
        `coverage.sections`, which a target switch replaces: a marker left
        behind resolved against the new target's rows."""
        app = _web("App.tsx")
        clear = app.index("deferredJump.current = null;\n  }, [target]);")
        assert clear < app.index("}, [coverage.sections, jumpToAddress]);")


class TestSpaJumpAndSearch:
    """The search set and the jump must agree on what a cell stores.

    `.text` cells hold the function's name (or a VA spelling); the search index
    is keyed by name and carries the VA. The dimming pass compares against both,
    and Enter jumps to the first matched name.
    """

    def test_matched_set_carries_names_and_va_spellings(self) -> None:
        app = _web("App.tsx")
        # The set is seeded with every matched NAME and then extended with that
        # name's VA spelling, so a `.text` cell holding either one dims. The
        # generic is the names' own: every member is a string, and a numeric arm
        # no call site can satisfy is a type wider than the set is. Both arms
        # are FOLDED, which is the form every membership test against a cell
        # compares in (`foldCellName`): the index row is one spelling of a
        # name and a cell carries the document's, and the two differ as
        # strings. A VA is digits, so its fold is itself and the arm is
        # unchanged in what it matches.
        assert "const matched = new Set<string>();" in app
        assert "matched.add(foldCellName(name))" in app
        assert "matched.add(String(va))" in app
        assert "coverage.searchIndex[name]?.va" in app

    def test_enter_jumps_to_a_matched_block_in_the_section_on_screen(self) -> None:
        app = _web("App.tsx")
        # The section wins over the target-wide set: the set's own order is
        # whatever order the index arrived in, and taking its first entry put
        # the jump in a sibling, switching tabs away from the map the reader
        # was looking at.
        assert "foldedCellNames" in app
        assert "matchedFns.has(name)" in app
        assert "setSelectedIndex(local);" in app

    def test_enter_outside_the_section_lands_on_the_lowest_matched_address(self) -> None:
        app = _web("App.tsx")
        rows = _web("components/SearchResults.tsx")
        # The dropdown rows sort in `searchResultRows` (SearchResults.tsx),
        # not inline in App: a three-way comparison, not a subtraction --
        # ``Infinity - Infinity`` and a NaN VA poison a subtraction
        # comparator (the sort reads it as "equal"), so a name with no
        # finite address is skipped there rather than sorting first.
        assert "export function searchResultRows(" in rows
        assert "left.va < right.va ? -1 : 1" in rows
        assert "!Number.isFinite(va)" in rows
        # Enter outside the section takes the lowest addressed match in
        # one linear pass: ``vaOf`` nulls a non-finite VA, so the address
        # with no finite spelling ranks after every addressed one, and
        # the jump lands through the same `jumpToAddress` as the rows.
        assert "const vaOf = (name: string): number | null => {" in app
        assert "return Number.isFinite(va) ? va : null;" in app
        assert "firstVa === null || va < firstVa" in app
        assert "jumpToAddress(toVa(entry.va))" in app

    def test_the_status_line_says_when_the_section_holds_none_of_the_matches(self) -> None:
        """A target-wide count beside a wholly dimmed map is the confusion.

        Switching section keeps the query, so a reader who lands on a section
        the hits are not in reads a match count that says nothing about the grid
        under it.
        """
        app = _web("App.tsx")
        # The section name arrives from the coverage document, so it is
        # isolated before it joins the sentence (format.isolate).
        assert "none in ${isolate(section ??" in app
        summary = "searchSummary(matchedNames.size, sectionMatches, active?.name ?? null, query)"
        assert summary in app

    def test_an_empty_search_is_one_sentence(self) -> None:
        """The field's cross clears the search, so the status says only what
        the search found."""
        app = _web("App.tsx")
        body = app.split("function searchSummary(", 1)[1].split("\n}", 1)[0]
        assert "return `No function matches ${term}.`;" in body
        assert "clear the" not in body


class TestSpaBidirectionalText:
    """A value out of a coverage document is laid out in its own direction.

    Every name the dashboard shows comes from a PE image, so a target whose
    symbols are Arabic, Hebrew or a mix of the two with ASCII is a document the
    reader can have, not a hypothetical. In a page whose base direction is
    left-to-right the bidirectional algorithm then reorders such a value
    against the punctuation and the numbers around it, so a name reads in an
    order its author never wrote and a trailing address moves to the other side
    of the cell.

    Two mechanisms, and the difference is which one fits: `dir="auto"` on an
    element whose value stands alone (a metadata cell, a panel title) reads the
    value's own first strong character, while a value interpolated into a
    sentence of the page's own English needs the Unicode isolate pair, because
    no attribute on an ancestor can carve a run out of a text node.
    """

    def test_a_standalone_document_value_takes_its_own_direction(self) -> None:
        assert 'dir="auto"' in _web("components/ui/meta.tsx")
        assert 'id="panel-title"\n              dir="auto"' in _web("components/CoveragePanel.tsx")

    def test_isolate_wraps_a_value_in_the_unicode_isolate_pair(self) -> None:
        fmt = _web("lib/format.ts")
        assert 'const FSI = "\\u2068";' in fmt
        assert 'const PDI = "\\u2069";' in fmt
        body = fmt.split("export function isolate", 1)[1].split("\n}", 1)[0]
        assert "${FSI}" in body
        assert "${PDI}" in body

    def test_a_name_inside_a_sentence_is_isolated(self) -> None:
        """The map's cursor description, the panel's modal title, the pending
        and error lines, and the search status all read a document name inside
        a sentence the page owns."""
        assert "isolate(String(name))" in _web("components/CoverageMap.tsx")
        panel = _web("components/CoveragePanel.tsx")
        assert "const title = isolate(fn?.name ?? subject);" in panel
        assert "setModal({ title: `${heading}: ${title}`" in panel
        app = _web("App.tsx")
        map_area = _web("components/MapArea.tsx")
        assert "Loading ${isolate(active.name)}" in map_area
        # `TargetName` is the `dir="auto"` element a heading sets a name in.
        assert "Could not load the <TargetName>{active.name}</TargetName> map" in map_area
        name = map_area.split("function TargetName(", 1)[1].split("\n}", 1)[0]
        assert 'dir="auto"' in name
        # The reader's own query is document-shaped text too (an RTL or
        # mixed-direction term reorders against the English around it), so
        # every sentence that quotes it isolates it the same way.
        assert "${isolate(query)}" in app
        assert "${isolate(trimmedQuery)}" in app
        assert "${isolate(first)}" in app
        # The announced filter list is prose a reader hears, so it orders by
        # locale collation; the `filter=` URL keeps the code-unit sort, as
        # that is a set the reader never reads. The collator is the
        # base-sensitivity one SearchResults ranks by, not a bare
        # `localeCompare` (variant sensitivity, collator built per compare).
        assert "BY_LABEL_COLLATOR.compare(a, b)" in map_area
        assert 'new Intl.Collator(undefined, { sensitivity: "base" })' in map_area
        # A target/section name inside a sentence the page owns takes its
        # own direction (`dir="auto"` on the inline element), like the
        # standalone `dir="auto"` values above: an Arabic target id in
        # "No coverage data for …" reorders against the English around it
        # without it.
        assert map_area.count("No coverage data for <TargetName>{target}</TargetName>") == 2
        assert "No blocks in <TargetName>{active.name}</TargetName>" in map_area
        # The verified byte delta goes through `byteCount`, like every
        # other byte amount: a bare `Δ${count(...)} B` loses the sign's
        # grouping/plural and hardcodes the suffix beside the helper.
        panel = _web("components/CoveragePanel.tsx")
        assert "isolate(`Δ${byteCount(fn.last_verify.byte_delta)}`)" in panel

    def test_the_map_announces_the_isolated_name(self) -> None:
        """The `role="status"` paragraph is where a screen reader hears the
        block, so the same isolation the canvas tooltip needs applies to the
        announced text; both read `describe`."""
        map_ts = _web("components/CoverageMap.tsx")
        assert "isolate(section.name)} coverage map" in map_ts


class TestSpaSearchIsACombobox:
    """The search field owns a listbox and says so.

    A `type="search"` input with a list of links under it announces a text
    field and nothing else: a screen-reader user who typed a term matching 400
    names had no way to know the list existed, no way to hear how many rows it
    held, and no key that reached any of them but the map's own first match.
    The editable-combobox pattern (ARIA 1.2) is the answer, and it is a
    contract between three things that can each break alone: the field's role
    and state, the listbox the field points at, and the row
    `aria-activedescendant` names. A row id the list does not render is an
    active descendant that announces nothing, so the id is derived once and
    both sides read it — and `aria-controls` names the listbox, which is
    unmounted while the field is collapsed, so that one is present only while
    it exists. Both halves of the contract are "name what is on the page".
    """

    def test_the_field_is_an_editable_combobox_with_a_live_list(self) -> None:
        app = _web("App.tsx")
        assert 'role="combobox"' in app
        assert 'aria-autocomplete="list"' in app
        assert "aria-expanded={resultsOpen && searchResults.length > 0}" in app
        # `aria-controls` only while the list is in the DOM. `SearchResults`
        # renders only when `resultsOpen`, so naming it unconditionally left
        # the reference dangling for as long as the field was collapsed — the
        # same failure the option id above is written against, on the other
        # half of the contract. `aria-expanded` is what says "closed".
        assert 'resultsOpen && searchResults.length > 0 ? "search-results-list" : undefined' in app

    def test_the_list_is_a_listbox_of_options_the_field_can_name(self) -> None:
        results = _web("components/SearchResults.tsx")
        assert 'role="listbox"' in results
        assert 'role="option"' in results
        assert "aria-selected={isActive}" in results
        assert "id={optionId(index)}" in results

    def test_the_option_ids_cannot_drift_apart(self) -> None:
        """`aria-activedescendant` naming an id nothing carries leaves the
        reader with a widget that announces no row at all, and the two sides
        are written in different files."""
        app = _web("App.tsx")
        results = _web("components/SearchResults.tsx")
        assert "const searchResultOptionId = (index: number): string =>" in app
        assert "optionId={searchResultOptionId}" in app
        assert "id={optionId(index)}" in results

    def test_the_arrows_walk_the_list_and_enter_takes_the_active_row(self) -> None:
        """Focus stays in the field, so the arrows have to move the row some
        other way: an option that is not focused is announced only through
        `aria-activedescendant`, and a listbox whose Enter answers with a
        different row than the one the reader walked to is a widget that lies
        about where it is."""
        app = _web("App.tsx")
        handler = app[app.index("const onSearchKeyDown") : app.index("const toggleFilter")]
        assert 'event.key === "ArrowDown" || event.key === "ArrowUp"' in handler
        assert "setActiveResult(" in handler
        assert "if (resultsOpen && activeRow !== null)" in handler
        assert "jumpToAddress(chosen.va);" in handler

    def test_the_map_walk_offers_a_screenful_step(self) -> None:
        """Crossing a 40k-cell section one cell at a time is the friction.

        Home/End reach the ends, but reaching a block in the middle took
        thousands of arrow presses with no middle pace. PageUp/PageDown step
        ten rows in the same `stepFor` table the arrows use, and the hint
        paragraph that names the arrows names them too, so the pace is
        discoverable rather than hidden behind a handler nobody documented."""
        grid = _web("components/CoverageMap.tsx")
        assert '"PageDown"' in grid and '"PageUp"' in grid
        assert "cols * PAGE_ROWS" in grid
        assert "Page Up and Page Down jump ten rows" in grid

    def test_rtl_reverses_the_horizontal_arrows(self) -> None:
        """WCAG 2.1.1 under a right-to-left page: the visual next cell/tab
        is to the left, so ArrowRight/ArrowLeft swap meanings (ARIA APG
        tablist/grid pattern). Both handlers read the computed
        `direction`; an LTR-only walk moved the cursor the wrong way on
        an RTL host with the status line naming the wrong block."""
        fmt = _web("lib/format.ts")
        assert "export function isRtl(element: Element | null): boolean" in fmt
        assert 'direction === "rtl"' in fmt
        assert "export function sectionTabNext(" in fmt
        assert 'effective === "ArrowRight") effective = "ArrowLeft"' in fmt
        app = _web("App.tsx")
        handler_start = app.index("const onSectionTabKeyDown")
        handler = app[handler_start : handler_start + 900]
        assert "sectionTabNext(key, at" in handler
        assert "isRtl(null)" in handler
        grid = _web("components/CoverageMap.tsx")
        assert "rtl ? index - 1 : index + 1" in grid
        assert "rtl ? index + 1 : index - 1" in grid
        assert "isRtl(wrapRef.current)" in grid

    def test_asm_link_carries_a_width_floor(self) -> None:
        """WCAG 2.5.8: the inline disassembly address buttons carried only
        `min-height: 24px`; a short address's box is its text width. The
        padding takes the shortest one, `0x5`, past 24px, and a width floor
        would move the text after it (`test_an_address_link_keeps_its_column`
        measures both)."""
        css = _web("index.css")
        at = css.index(".asm-link {")
        block = css[at : css.index("}", at)]
        assert "min-height: 24px" in block, block
        assert "padding: 0 2px" in block, block

    def test_an_option_is_not_a_tab_stop(self) -> None:
        """The list used to be buttons, so Tab walked twenty of them after the
        field and the reader could not get past them; the option rows are not
        focusable and the arrow keys replace that path."""
        results = _web("components/SearchResults.tsx")
        assert "<button" not in results
        assert "tabIndex" not in results

    def test_a_new_term_drops_the_row_the_arrows_were_on(self) -> None:
        """`aria-activedescendant` may only name an element in the DOM, and the
        list is rebuilt from the new term's matches.

        The handler is `onInput`: Preact core binds `onChange` to the native
        `change` event, which fires on Enter or blur, so a list bound to it
        stayed one term behind the field."""
        app = _web("App.tsx")
        field = app.split('id="search-input"', 1)[1].split("/>", 1)[0]
        assert "onChange={" not in field
        start = app.index(
            "onInput={(event) => {\n                    coverage.ensureSearchIndex();"
        )
        block = app[start : app.index("}}", start) + 2]
        assert "setActiveResult(null);" in block

    def test_the_active_row_is_scrolled_into_the_lists_viewport(self) -> None:
        """The active row is announced through `aria-activedescendant` and
        worn as a ring, but a row below the fold of the capped list's own
        scroll area neither shows nor is announced to the eye: Enter would
        pick a row the reader never saw. The list scrolls the row the
        arrows walked to into its own viewport, without moving focus out
        of the field or scrolling the page."""
        results = _web("components/SearchResults.tsx")
        assert 'scrollIntoView({ block: "nearest", behavior: "auto" })' in results
        start = results.index("useEffect(() => {")
        effect = results[start : start + 500]
        assert "activeIndex" in effect

    def test_the_active_row_scroll_is_not_smooth(self) -> None:
        """WCAG 2.3.3: this scroll runs on every arrow press, so the default
        (smooth, where the page's CSS asks for it) would animate on a
        keystroke loop. `behavior: "auto"` is the instant answer the map's
        own cursor scroll already gives under `prefers-reduced-motion`.
        """
        results = _web("components/SearchResults.tsx")
        assert 'behavior: "smooth"' not in results
        assert 'scrollIntoView({ block: "nearest", behavior: "auto" })' in results

    def test_a_selection_brings_the_panel_into_view_without_a_parent_function(self) -> None:
        """Below `lg` the panel sits under a lattice as tall as the page, so a
        tap on a phone selected a block whose detail was thousands of pixels
        below the fold — the tap looked like it did nothing. The scroll was
        gated on `panes.fn`, the block's parent function, so a block contained
        by no function (a data block, or a byte range the symbol inventory does
        not cover) selected and scrolled nothing. The gate is the selection."""
        app = _web("App.tsx")
        start = app.index(
            "Where a selection leaves the reader in a window too small to dock the panel."
        )
        block = app[start : app.index("onGridSelect", start)]
        assert "if (selectedIndex === null)" in block
        assert "panes.fn === null" not in block
        assert "panel.scrollIntoView({ behavior:" in block
        assert "}, [selectedIndex]);" in block

    def test_a_truncated_result_row_carries_the_full_name(self) -> None:
        """A row's name is `truncate`d, and below `sm` the symbol column is
        hidden — but a long undecorated name truncated to its first letters
        just as surely. `title` is how the panel already answers the same for
        a truncated digest, so each truncated span carries the full value."""
        results = _web("components/SearchResults.tsx")
        assert "title={result.name}" in results
        assert "title={result.symbol}" in results

    def test_a_failed_cell_read_is_an_alert_not_a_busy_region(self) -> None:
        """The failure arm above a map whose cells failed to load used to spell
        `aria-busy="true"`: the region said it was replacing itself, while the
        failure cards above and below it — same shape, same retry — carried
        `role="alert"`. The failure says so, or a screen reader hears a load
        that never lands."""
        app = _web("components/MapArea.tsx")
        start = app.index("Could not load the")
        block = app[app.rindex("<NoMap", 0, start) : app.index("</NoMap>", start)]
        assert block.split()[1] == "failed", block
        assert 'aria-busy="true' not in block
        assert 'role={failed ? "alert" : undefined}' in app

    def test_the_active_row_is_worn_not_merely_announced(self) -> None:
        """The option holds no focus, so the ring is the only cue a sighted
        reader has that the arrows moved. A fill could not be that cue:
        `surface-2` on `surface` is 1.05:1, which is a 1.05:1 selection
        indicator (WCAG 1.4.11)."""
        results = _web("components/SearchResults.tsx")
        assert "is-active" in results
        css = _web("index.css")
        # The standalone rule, not the forced-colors selector list that also
        # ends `.is-active {`; `rindex` is what tells them apart.
        start = css.rindex(".is-active {")
        rule = css[start : css.index("}", start)]
        assert "outline: 2px solid var(--color-accent);" in rule
        assert "outline-offset: -2px;" in rule
        # Forced colors replaces the token layer, and Highlight is what
        # survives it.
        forced_start = css.index("@media (forced-colors: active)")
        forced = css[forced_start : css.index("}", forced_start)]
        assert '[aria-selected="true"].is-active' in forced

    def test_the_skip_link_has_something_to_land_on(self) -> None:
        """`<main>` is not focusable, so the link moved the reading position
        and left the next Tab to land somewhere inside the page with nothing
        focused to announce as its start (WCAG 2.4.1)."""
        app = _web("App.tsx")
        start = app.index("<main\n")
        main = app[start : app.index(">", start)]
        assert 'id="main-content"' in main
        assert "tabIndex={-1}" in main

    def test_every_clear_of_the_search_is_the_same_reset(self) -> None:
        """The field's cross, Escape and the map caption run one reset. The
        open list hangs under the field, so the cross stays in view and the
        list carries no second one."""
        app = _web("App.tsx")
        results = _web("components/SearchResults.tsx")
        assert "Clear search" not in results
        assert 'aria-label="Clear search"' in app
        assert "onClearSearch={clearSearch}" in app
        start = app.index("const clearSearch")
        block = app[start : app.index("};", start)]
        assert 'setQuery("");' in block
        assert "setResultsOpen(false);" in block
        assert "setActiveResult(null);" in block

    def test_copy_va_answers_rather_than_sitting_disabled(self) -> None:
        """Before a selection the panel head still draws, with no address to
        take. A disabled Copy VA swallowed the click and its title with it,
        so the reader got no answer, while every other copy control answers
        "Nothing to copy" on the empty value (the flash CopyButton already
        carries). The control stays enabled and the empty value answers."""
        panel = _web("components/CoveragePanel.tsx")
        start = panel.index('label="Copy VA"')
        block = panel[start : start + 400]
        assert "disabled=" not in block
        assert 'value={copyVA ?? ""}' in block

    def test_a_shown_notice_reserves_space_so_it_covers_nothing(self) -> None:
        """The notice floats fixed over the foot of the viewport, out of
        flow: with no reserved space it covered the panel's last lines —
        and the page's — exactly when the reader scrolled there to read
        what the notice was about. `<main>` carries bottom padding only
        while a notice is shown, so nothing is hidden under it and no
        blank tail is left behind after it expires."""
        app = _web("App.tsx")
        main_cls = app.index('id="main-content"')
        block = app[max(0, main_cls - 600) : main_cls]
        assert 'notice !== null && "pb-24"' in block


class TestSpaNamedControls:
    """A control in the tab order and in a screen reader's link list needs a
    name that says what it does, not what it is drawn as."""

    def test_dismissing_the_notice_returns_focus_to_the_search_field(self) -> None:
        """The dismiss button unmounts with the notice it clears, so the
        keyboard reader's place fell to <body> and the next Tab restarted
        at the topbar (WCAG 2.4.3) — the panel close already returns focus
        to the map cell for the same reason. The search field is the
        control the reader was working beside.
        """
        app = _web("App.tsx")
        start = app.index("const dismissNotice")
        block = app[start : app.index("}, [", start)]
        assert "setNotice(null);" in block
        assert "searchInputRef.current?.focus()" in block

    def test_a_disassembly_address_names_its_own_action(self) -> None:
        """The address controls are real buttons, so they are in the Tab order and
        in the screen reader's button list, where a bare hex number said nothing
        about what activating it did. The visible text is unchanged, so the
        name cannot drift from the address shown (WCAG 2.4.4)."""
        hl = _web("lib/highlight.ts")
        assert 'aria-label="Jump to address $<address>"' in hl
        assert 'class="asm-link"' in hl
        assert "<button" in hl

    def test_the_map_is_not_an_application_region(self) -> None:
        """`role="application"` suspends browse-mode keys, so the canvas
        wrapper is a labelled region whose value is the live status below
        it (WCAG 2.1.2 / 4.1.2)."""
        map_source = _web("components/CoverageMap.tsx")
        assert 'role="application"' not in map_source
        assert 'role="region"' in map_source

    def test_pane_headings_sit_one_level_below_the_panel_head(self) -> None:
        """The panel head is the only `h2`; its panes are `h3`, so the
        heading outline has no h2->h4 skip (WCAG 1.3.1 / 2.4.6)."""
        panel = _web("components/CoveragePanel.tsx")
        assert "<h3" in panel
        assert "<h4" not in panel

    def test_the_code_dialog_title_is_a_heading(self) -> None:
        """The dialog's labelledby target is its `h2`, so heading navigation
        reaches the pane the reader opened (WCAG 1.3.1 / 2.4.6). A span
        labelled the dialog for a reader who landed on it but left no
        heading entry."""
        modal = _web("components/CodeModal.tsx")
        assert "<h2 id={titleId}" in modal
        assert "<span id={titleId}" not in modal

    def test_the_code_dialog_is_native_not_hand_rolled(self) -> None:
        """A native dialog owns the trap; the div spelling approximated it
        with inert sweeps and document keydown listeners (2.1.2 / 2.4.3)."""
        modal = _web("components/CodeModal.tsx")
        assert "<dialog" in modal and "showModal()" in modal
        code = modal.split("export type CodeModalProps", 1)[-1]
        assert 'role="dialog"' not in code
        assert ".inert = true" not in modal

    def test_the_search_and_target_fields_grow_past_one_line(self) -> None:
        """Neither field is fixed-height: `h-8` clips wrapped text and a
        two-line accessible name at large text sizes (WCAG 1.4.4 / 1.4.10).
        `min-h-8` floors the box the way `Button`'s sizes do."""
        app = _web("App.tsx")
        assert 'className="search-field min-h-8 w-full min-w-0 rounded-control' in app
        assert 'className="min-h-8 w-full min-w-0 max-w-full cursor-pointer appearance-none' in app
        assert 'className="h-8 w-full' not in app

    def test_the_disassembly_link_still_carries_its_own_text(self) -> None:
        """The name is added; the address it names is still on screen, so the
        control does not read as a label with nothing behind it."""
        hl = _web("lib/highlight.ts")
        assert ">$<address></button>" in hl

    def test_closing_the_panel_returns_focus_to_the_map_cell(self) -> None:
        """The close control unmounts with the panel; without a return the
        reader's place is lost to <body> (WCAG 2.4.3). The cell that opened
        the panel is remembered by the grid selection and its search jump."""
        app = _web("App.tsx")
        assert "panelReturnFocus" in app
        assert "gridFocus.current?.(back)" in app
        assert "panelReturnFocus.current = next" in app
        assert "panelReturnFocus.current = local" in app

    def test_modal_title_takes_its_own_direction(self) -> None:
        """The dialog title interpolates a document-derived pane heading,
        so it stands alone as the name: `dir="auto"` lays an RTL symbol
        out in its own direction (WCAG 1.3.2)."""
        modal = _web("components/CodeModal.tsx")
        code = modal.split("export type CodeModalProps", 1)[-1]
        assert re.search(
            r'<h2[^>]*id=\{titleId\}[^>]*dir="auto"[^>]*className="modal-title', code, re.DOTALL
        ), code[:400]

    def test_stats_loading_line_is_a_status_region(self) -> None:
        """The summary swaps in place from loading to figures (or failure):
        without a live region the swap is a pixel change only (WCAG 4.1.3)."""
        strip = _web("components/StatsStrip.tsx")
        code = strip.split("Loading the coverage summary", 1)[0][-500:]
        assert 'role="status"' in code
        assert 'aria-live="polite"' in code
        assert 'aria-busy="true"' in code

    def test_the_search_head_hides_only_its_duplicate_status_text(self) -> None:
        """The head carries a focusable Retry beside the status
        sentence the shell's live region already announces. `aria-hidden` on
        the head `<p>` hid it from assistive technology while
        it stayed in the tab order (WCAG 4.1.2); hiding only the visible
        duplicate span — the StatsStrip pattern — keeps one announcement.
        """
        results = _web("components/SearchResults.tsx")
        head = results[results.index('<p className="m-0 flex items-center') :]
        head = head[: head.index("{results.length === 0")]
        assert 'aria-hidden="true"' not in head.split('<span className="min-w-0"')[0]
        assert '<span className="min-w-0" aria-hidden="true">' in head
        assert "</span>" in head.split('aria-hidden="true"', 1)[1].split("<Button")[0]
        assert 'aria-label="Retry loading the function index"' in head


class TestClockSeam:
    """Every window in the request path reads ``recoverage.clock``.

    The regen cooldown, the idempotency-key retention window, the
    failed-token throttle, the ``db-updated`` stamp and the per-request
    duration window are the only clock reads the request path makes, and all
    five go through one module (the duration window in ``test_metrics.py``,
    which drives it the same way).  One patched clock therefore drives all of
    them: each window is minutes wide, so a test that slept through one would
    be a test nobody runs, and a test that backdated each module global by
    hand would stay green with the production read of the clock deleted.
    """

    def test_windows_expire_on_the_patched_clock(self, monkeypatch: Any) -> None:
        from conftest import wsgi_request

        import recoverage.api as api
        import recoverage.server as srv

        now = [1_000.0]
        monkeypatch.setattr(clock, "monotonic", lambda: now[0])
        monkeypatch.setattr(api, "_regen_last_attempt", None)

        # The stub stands in for the real _do_regen, which is where a
        # completed run records its key, so it does the same: this class is
        # about the WINDOWS, and a stub that recorded nothing would test a
        # ledger nothing ever writes.
        def run(remote: str, key: str = "") -> bytes:
            if key:
                api._record_completed_key(key)
            return api._json_ok({"ok": True})

        monkeypatch.setattr(api, "_do_regen", run)
        monkeypatch.setattr(srv, "_SECURITY_POLICY", security_policy(token="tok"))
        api._REGEN_COMPLETED_KEYS.clear()

        def post(**extra: str) -> tuple[str, dict[str, str], bytes]:
            headers = {"Authorization": "Bearer tok", **extra}
            return wsgi_request("POST", "/api/regen", headers=headers, remote_addr="127.0.0.1")

        try:
            status, _, _ = post(**{"Idempotency-Key": "k1"})
            assert status.startswith("200"), status
            # A fresh key at the same instant is inside the cooldown window.
            status, _, _ = post(**{"Idempotency-Key": "k2"})
            assert status.startswith("429"), status
            # The retry of k1 is answered from the ledger instead of re-run.
            status, headers, _ = post(**{"Idempotency-Key": "k1"})
            assert status.startswith("200"), status
            assert headers.get("Idempotent-Replay") == "true"

            # Past the retention window the ledger has forgotten k1 ...
            now[0] += api._REGEN_KEY_TTL_SECONDS + 1
            status, headers, _ = post(**{"Idempotency-Key": "k1"})
            assert status.startswith("200"), status
            assert "Idempotent-Replay" not in headers
            # ... and past the cooldown k2 runs again, both read off the clock.
            now[0] += api._REGEN_COOLDOWN_SECONDS + 1
            status, _, _ = post(**{"Idempotency-Key": "k2"})
            assert status.startswith("200"), status

            # The failed-token window runs off the same clock: 401 while it
            # has room, 429 once full, 401 again after it expires.
            bad = {"Authorization": "Bearer wrong"}

            def attempt() -> str:
                return wsgi_request("GET", "/api/health", headers=bad)[0]

            for _ in range(srv._AUTH_FAIL_MAX):
                assert attempt().startswith("401")
            assert attempt().startswith("429")
            now[0] += srv._AUTH_FAIL_WINDOW_SECONDS + 1
            assert attempt().startswith("401")
        finally:
            srv._clear_auth_failures(WSGI_PEER)
            api._REGEN_COMPLETED_KEYS.clear()

    def test_db_updated_stamp_reads_the_clock(self, monkeypatch: Any) -> None:
        import recoverage.api as api

        monkeypatch.setattr(clock, "wall_time", lambda: 1_234.5)
        client: queue.Queue[bytes] = queue.Queue()
        api._SSE_CLIENTS[client] = "test-peer"
        try:
            api._broadcast_db_updated(None)
            frame = client.get_nowait().decode()
        finally:
            api._SSE_CLIENTS.pop(client, None)
        payload = json.loads(frame.split("data: ", 1)[1])
        assert payload["timestamp"] == 1_234.5

    def test_heartbeat_follows_the_patched_clock(self, monkeypatch: Any) -> None:
        """A stream pings when the CLOCK says the heartbeat interval elapsed.

        The queue is never fed and the heartbeat interval is a second, while
        the patched clock jumps a hundred seconds per read: the ping arrives
        after milliseconds of real time, so it can only have come from the
        clock.  ``_SSE_QUEUE_POLL_SECONDS`` is named, so the empty-queue wait
        the ping is reached through is shortened to milliseconds too.
        """
        import recoverage.api as api

        reads = [0]

        def fake() -> float:
            reads[0] += 1
            return 100.0 * reads[0]

        monkeypatch.setattr(clock, "monotonic", fake)
        monkeypatch.setattr(api, "_SSE_HEARTBEAT_SECONDS", 1.0)
        monkeypatch.setattr(api, "_SSE_QUEUE_POLL_SECONDS", 0.01)
        client: queue.Queue[bytes] = queue.Queue()
        api._SSE_CLIENTS[client] = "test-peer"
        stream = api._SSEStream(client)
        frames = stream._frames()
        try:
            assert next(frames) == b": connected\n\n"
            assert next(frames) == b": ping\n\n"
        finally:
            frames.close()
        assert client not in api._SSE_CLIENTS

    def test_request_duration_reads_the_patched_clock(self, monkeypatch: Any) -> None:
        """The timing window is a clock read too, so a request is slow when
        the CLOCK says so and not when it happened to take that long."""
        from conftest import wsgi_request

        import recoverage.metrics as metrics

        reads = [0]

        def fake() -> float:
            # before_request opens the window; every later read is a second
            # past SLOW_REQUEST_MS, so a real request body never waits.
            reads[0] += 1
            return 0.0 if reads[0] == 1 else metrics.SLOW_REQUEST_MS / 1000.0 + 1.0

        monkeypatch.setattr(clock, "monotonic", fake)
        before = metrics.REQUESTS.snapshot()
        status, _, _ = wsgi_request("GET", "/api/health")
        assert status.startswith("200"), status
        assert metrics.REQUESTS.snapshot()["slow"] == before["slow"] + 1

    def test_wait_event_ends_on_the_patched_clock_not_real_time(self, monkeypatch: Any) -> None:
        """A bounded wait ends when the CLOCK passes its deadline.

        ``wait_event`` is the seam ``api._await_build_event`` parks on; a
        follower whose wait took real seconds would pass every patched-clock
        test above while a killed leader's claim was reclaimed only after
        real time.  A clock that jumps past the deadline on every read ends
        the wait in milliseconds with the event never set (returns False),
        and a set event wakes at once even when the clock never advances.
        """
        now = [1_000.0]

        def jumping() -> float:
            value = now[0]
            now[0] += 100.0
            return value

        monkeypatch.setattr(clock, "monotonic", jumping)
        unset = threading.Event()
        assert clock.wait_event(unset, 1_000.0 + 50.0) is False
        assert not unset.is_set()

        monkeypatch.setattr(clock, "monotonic", lambda: 1_000.0)
        preset = threading.Event()
        preset.set()
        assert clock.wait_event(preset, 1_000.0 + 50.0) is True

        # An already-expired deadline returns the event's own state at once.
        assert clock.wait_event(unset, 999.0) is False
        assert clock.wait_event(preset, 999.0) is True


class TestOriginIsThisDashboard:
    """The privileged-regen origin gate is a same-origin test, not a
    hostname-is-loopback one.

    Every other loopback port is a different origin with its own operator, and
    a page there passes the loopback membership check while the browser refuses
    to hand it the reply, so the rebuild it starts is one the operator neither
    asked for nor sees.
    """

    @pytest.mark.parametrize(
        ("origin", "host"),
        [
            ("http://localhost:8001", "localhost:8001"),
            ("http://LOCALHOST:8001", "localhost:8001"),
            ("http://box:8001", "box:8001"),
            ("https://box:8443", "box:8443"),
            ("http://box", "box:80"),
        ],
    )
    def test_same_authority_accepted(self, origin: str, host: str) -> None:
        assert origin_is_this_dashboard(origin, host)

    @pytest.mark.parametrize(
        ("origin", "host"),
        [
            ("http://box:443", "box"),
            ("http://box:443", "box:80"),
            ("https://box:80", "box"),
            ("https://box:80", "box:443"),
        ],
    )
    def test_non_default_port_is_not_collapsed(self, origin: str, host: str) -> None:
        assert not origin_is_this_dashboard(origin, host)

    @pytest.mark.parametrize(
        ("origin", "host"),
        [
            ("http://localhost:3000", "localhost:8001"),
            ("http://127.0.0.1:8001", "localhost:8001"),
            ("http://box:8001", "localhost:8001"),
            ("http://localhost:8001@evil.com", "localhost:8001"),
            ("http://127.0.0.1.evil.com:8001", "localhost:8001"),
            ("", "localhost:8001"),
        ],
    )
    def test_other_authority_rejected(self, origin: str, host: str) -> None:
        assert not origin_is_this_dashboard(origin, host)

    def test_loopback_fallback_without_a_host_header(self) -> None:
        """No Host header (HTTP/1.0, WSGI harness): fall back to loopback.

        A browser always sends Host, so the fallback only ever admits a
        non-browser client, which cannot have been driven by another page.
        """
        assert origin_is_this_dashboard("http://localhost:8001", "")
        assert not origin_is_this_dashboard("http://evil.com:8001", "")


class TestConfigDerivedMemosFollowTheConfigStat:
    """Editing rebrew-project.toml reaches no server code, so the stat of that
    file is the only invalidation signal its memos get.

    _get_targets_config has always keyed on that stat.  The resolved target
    list and the DLL byte cache did not, and both are invalidated only by the
    rebuild broadcast, which watches coverage.db — a config edit produces no DB
    change.  So a target added to the file, or a binary re-pointed in it,
    while the server ran kept the pre-edit answer until the next build-db.
    """

    @pytest.fixture
    def project(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Any:
        import recoverage.server as srv

        monkeypatch.setattr(srv, "_project_dir", lambda: tmp_path)
        monkeypatch.setattr(srv, "coverage_source", lambda: tmp_path / "db")
        monkeypatch.setattr(srv.config, "snapshot_override", lambda: None)
        clear_target_cache()
        with srv.DLL_LOCK:
            srv.DLL_DATA.clear()
            monkeypatch.setattr(srv, "_DLL_CONFIG_MTIME", None)
        yield tmp_path
        clear_target_cache()
        with srv.DLL_LOCK:
            srv.DLL_DATA.clear()

    def test_resolved_targets_pick_up_a_config_only_target(
        self, project: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import recoverage.server as srv

        # The built half of the merge is the coverage directory now, so the
        # target has to exist as a document for the memo to have two inputs.
        write_coverage(project / "db", "FROMDB", {".text": _cell_section(["exact"])})
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(project / "db"))

        assert [t["id"] for t in srv.resolve_targets()] == ["FROMDB"]

        (project / "rebrew-project.toml").write_text(
            '[targets.NEWONE]\nbinary = "bin/new.dll"\n', encoding="utf-8"
        )
        ids = [t["id"] for t in srv.resolve_targets()]
        assert "NEWONE" in ids, (
            "a target declared in rebrew-project.toml after the server "
            "started stayed out of the dropdown, /api/targets and Potato "
            "Mode until the next rebuild"
        )

    def test_resolved_targets_are_not_published_under_a_superseded_snapshot(
        self, project: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A rebuild that commits mid-read must not be answered from a stale list.

        The memo is keyed on the coverage snapshot AND filed under that key, so
        the token has to be taken before the read it describes and re-checked at
        publish.  Taken after the read, it names the build that landed during
        it while the list is built from the previous one: a target added by that
        build is then missing from /api/targets, the dropdown and Potato Mode
        for the rest of its life, because the invalidation that would have
        cleared the entry has already run.
        """
        import recoverage.server as srv

        write_coverage(project / "db", "FROMDB", {".text": _cell_section(["exact"])})
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(project / "db"))
        clear_target_cache()

        tokens = iter([(1, 1), (2, 2)])
        monkeypatch.setattr(srv, "_snapshot_db_mtime", lambda: next(tokens))

        assert [t["id"] for t in srv.resolve_targets()] == ["FROMDB"]
        assert srv._RESOLVED_TARGETS_CACHE is None, (
            "the list was filed under the fingerprint of the build that "
            "superseded the one it was read from"
        )

    def test_resolved_targets_publish_when_the_snapshot_holds_still(
        self, project: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The re-check must not cost the memo its whole point.

        A rebuild that does not land during the read is the ordinary case, and
        there the entry is published and the next call is served from it.
        """
        import recoverage.server as srv

        write_coverage(project / "db", "FROMDB", {".text": _cell_section(["exact"])})
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(project / "db"))
        clear_target_cache()

        calls: list[int] = []

        def stable() -> tuple[int, int]:
            calls.append(1)
            return (7, 7)

        monkeypatch.setattr(srv, "_snapshot_db_mtime", stable)

        assert [t["id"] for t in srv.resolve_targets()] == ["FROMDB"]
        assert srv._RESOLVED_TARGETS_CACHE is not None
        reads = len(calls)
        # Cold arm by name: the first call must have taken the token for
        # its key AND re-checked it at publish (two reads). Without this
        # the warm verdict below compares against an unproven baseline:
        # a token never read cold (``reads == 0``) makes ``reads + 1``
        # a count of nothing, and a cold path that stopped re-checking
        # at publish reads once cold and once warm, passing ``+1``
        # while merging twice -- the superseded-publish regression the
        # sibling test above pins by token sequence, here by count.
        assert reads == 2, (
            f"cold resolve read the snapshot token {reads}x, want 2 (key "
            "plus publish re-check); the warm-arm verdict below decides "
            "nothing against a baseline that never read it cold"
        )
        assert [t["id"] for t in srv.resolve_targets()] == ["FROMDB"]
        # One more read, for the key: the second call is served from the entry
        # the first published, it does not merge the list again.
        assert len(calls) == reads + 1

    def test_dll_bytes_follow_a_re_pointed_binary(self, project: Path) -> None:
        import recoverage.server as srv

        target = "REPOINT"
        # No config yet: the negative verdict is cached, and the edit below is
        # what has to undo it.
        assert srv.load_dll(target) is None

        (project / "first.bin").write_bytes(b"FIRST-BINARY")
        (project / "rebrew-project.toml").write_text(
            f'[targets.{target}]\nbinary = "first.bin"\n', encoding="utf-8"
        )
        assert srv.load_dll(target) == b"FIRST-BINARY"

        # A DIFFERENT-SIZED path, so the config's stat fingerprint moves even
        # on a filesystem whose mtime granularity is a whole second.
        (project / "second-and-longer.bin").write_bytes(b"SECOND-BINARY")
        (project / "rebrew-project.toml").write_text(
            f'[targets.{target}]\nbinary = "second-and-longer.bin"\n', encoding="utf-8"
        )
        assert srv.load_dll(target) == b"SECOND-BINARY", (
            "/asm and /bytes kept serving the binary the config edit replaced"
        )

    def test_an_unreadable_config_is_retried_not_pinned(
        self, project: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A config that fails to read must not become the cached answer.

        ``read_config`` raises for a file an editor has half written, a
        ``git checkout`` that renamed, or a filesystem that blipped, exactly as
        it does for a config that is permanently invalid.  Caching the failure
        under the config's stat pinned the project to "declares no targets"
        until the stat moved, and nothing else clears these memos: a rebuild
        and the broadcast are both driven by the coverage directory, which a
        config edit never touches.  The symptom reads as healthy -- the built
        targets are still listed, the config half is simply gone.
        """
        from rebrew.workspace import WorkspaceConfigError

        import recoverage.server as srv

        write_coverage(project / "db", "FROMDB", {".text": _cell_section(["exact"])})
        (project / "rebrew-project.toml").write_text(
            '[targets.CONFIGTARGET]\nbinary = "bin/c.dll"\n', encoding="utf-8"
        )
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(project / "db"))
        clear_target_cache()

        fingerprint = srv.config_fingerprint(project)
        real = srv.read_config
        state = {"broken": True}

        def flaky(root: Path) -> Any:
            if state["broken"]:
                raise WorkspaceConfigError("transient")
            return real(root)

        monkeypatch.setattr(srv, "read_config", flaky)

        assert "CONFIGTARGET" not in [t["id"] for t in srv.resolve_targets()]

        state["broken"] = False
        assert srv.config_fingerprint(project) == fingerprint, (
            "the file never changed; the stat cannot be what recovers this"
        )
        assert "CONFIGTARGET" in [t["id"] for t in srv.resolve_targets()], (
            "one unreadable config left every target it declares out of "
            "/api/targets, the dropdown and Potato Mode for the life of the "
            "process, because nothing but the stat ever cleared the memo"
        )

    def test_a_still_broken_config_warns_once_and_the_recovery_says_so(
        self, project: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        """Not caching the failure is what makes the warning repeatable.

        The retry costs one read per request while the config is broken, so the
        warning has to move with the state rather than repeat: a line per page
        load for as long as it stayed broken is what teaches an operator to
        skip the line, and the recovery has to be said out loud because nothing
        else reports it.
        """
        from rebrew.workspace import WorkspaceConfigError

        import recoverage.server as srv

        write_coverage(project / "db", "FROMDB", {".text": _cell_section(["exact"])})
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(project / "db"))
        clear_target_cache()

        real = srv.read_config
        state = {"broken": True}

        def flaky(root: Path) -> Any:
            if state["broken"]:
                raise WorkspaceConfigError("transient")
            return real(root)

        monkeypatch.setattr(srv, "read_config", flaky)

        with caplog.at_level(logging.WARNING, logger="recoverage"):
            for _ in range(20):
                srv.resolve_targets()
        failures = [r for r in caplog.records if "Failed to load" in r.getMessage()]
        assert len(failures) == 1, (
            f"a config broken for 20 requests logged {len(failures)} warnings; "
            "the failure is retried, so it must be reported once"
        )

        state["broken"] = False
        caplog.clear()
        with caplog.at_level(logging.INFO, logger="recoverage"):
            srv.resolve_targets()
        assert any("read again" in r.getMessage() for r in caplog.records), (
            "the config recovered and nothing said so"
        )

    def test_a_degraded_target_list_is_not_published_as_the_merged_one(
        self, project: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The merged memo must not keep serving a list built from no config.

        ``_get_targets_config`` no longer memoizes its own failure, but the
        merged list above it would have carried the degraded answer forward
        under a key nothing else invalidates, which is the same pin one layer
        down.
        """
        from rebrew.workspace import WorkspaceConfigError

        import recoverage.server as srv

        write_coverage(project / "db", "FROMDB", {".text": _cell_section(["exact"])})
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(project / "db"))
        (project / "rebrew-project.toml").write_text(
            '[targets.CONFIGTARGET]\nbinary = "bin/c.dll"\n', encoding="utf-8"
        )
        clear_target_cache()

        def refuse(root: Path) -> Any:
            raise WorkspaceConfigError("transient")

        monkeypatch.setattr(srv, "read_config", refuse)
        monkeypatch.setattr(srv, "_snapshot_db_mtime", lambda: (1, 1))

        assert [t["id"] for t in srv.resolve_targets()] == ["FROMDB"]
        assert srv._RESOLVED_TARGETS_CACHE is None, (
            "a list built with no readable config was filed under the "
            "fingerprint, so the memo keeps answering with it after the "
            "config is readable again"
        )


class TestTargetIdentityFoldsCase:
    """A target id's identity is case-insensitive, because the filesystem's is.

    A target id reaches this package twice, from two sources neither of which
    constrains its case: ``rebrew-project.toml`` spells it under
    ``[targets.<id>]``, and the last build spells it in
    ``db/coverage-<id>.toml``.  On a case-sensitive filesystem a project that
    configures ``game`` and builds ``GAME`` has two targets, and the empty
    answer for the unbuilt one is honest.

    On a case-INSENSITIVE one — macOS's default APFS and HFS+, every Windows
    volume — the coverage directory's glob returns the file ONCE.  So the
    document-derived list holds only the file's spelling and the config-derived
    list only the config's, and every join that compared them with ``==`` broke:
    the merged list carried one target twice, and whichever id the reader picked
    off it resolved to a snapshot with no sections at all.
    ``/api/targets/<id>/stats`` answered **200 with every figure zero** — a
    healthy-looking empty dashboard for a target whose coverage was on disk,
    which is the one answer an operator cannot tell from a fresh checkout.

    Every join over target identity therefore folds through
    ``server.target_key``, so the same project answers the same on every host.
    The emitted ids keep their own spelling: the picker still shows what the
    config wrote and what the file is called.
    """

    @pytest.fixture
    def project(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Any:
        import recoverage.server as srv

        monkeypatch.setattr(srv, "_project_dir", lambda: tmp_path)
        monkeypatch.setattr(srv, "coverage_source", lambda: tmp_path / "db")
        monkeypatch.setattr(srv.config, "snapshot_override", lambda: None)
        clear_target_cache()
        with srv.DLL_LOCK:
            srv.DLL_DATA.clear()
            monkeypatch.setattr(srv, "_DLL_CONFIG_MTIME", None)
        yield tmp_path
        clear_target_cache()
        with srv.DLL_LOCK:
            srv.DLL_DATA.clear()

    def test_the_merged_list_carries_one_entry_not_two(
        self, project: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import recoverage.server as srv

        write_coverage(project / "db", "GAME", {".text": _cell_section(["exact"])})
        (project / "rebrew-project.toml").write_text(
            '[targets.game]\nbinary = "bin/game.dll"\n', encoding="utf-8"
        )
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(project / "db"))

        ids = [t["id"] for t in srv.resolve_targets()]
        assert ids == ["game"], (
            f"one target was listed twice under two spellings: {ids!r} — on a "
            "case-insensitive filesystem this is one file, and coverage_for can "
            "answer only one of the two ids"
        )

    def test_the_configured_spelling_reaches_the_built_coverage(
        self, project: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import recoverage.server as srv

        write_coverage(project / "db", "GAME", {".text": _cell_section(["exact"])})
        (project / "rebrew-project.toml").write_text(
            '[targets.game]\nbinary = "bin/game.dll"\n', encoding="utf-8"
        )
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(project / "db"))

        snap = srv.coverage_for("game")
        assert snap.sections, (
            "the id the config declared found no coverage: on a case-insensitive "
            "filesystem this is the only id /api/targets lists, so the data was "
            "unreachable and /stats answered 200 with every figure zero"
        )

    def test_a_built_spelling_still_finds_its_coverage(
        self, project: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The fold runs in both directions; the document's own id is the common case."""
        import recoverage.server as srv

        write_coverage(project / "db", "GAME", {".text": _cell_section(["exact"])})
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(project / "db"))
        assert srv.coverage_for("GAME").sections

    def test_an_unknown_target_is_still_an_empty_snapshot(
        self, project: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The fold must not turn a target that was never built into a match."""
        import recoverage.server as srv

        write_coverage(project / "db", "GAME", {".text": _cell_section(["exact"])})
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(project / "db"))
        assert not srv.coverage_for("OTHER").sections

    def test_the_configured_spelling_finds_its_binary(
        self, project: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import recoverage.server as srv

        write_coverage(project / "db", "GAME", {".text": _cell_section(["exact"])})
        (project / "bin").mkdir(exist_ok=True)
        (project / "bin" / "game.dll").write_bytes(b"BINARY")
        (project / "rebrew-project.toml").write_text(
            '[targets.game]\nbinary = "bin/game.dll"\n', encoding="utf-8"
        )
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(project / "db"))

        assert srv.find_dll_path("game") == project / "bin" / "game.dll", (
            "/asm refused a target whose coverage the same id was rendering"
        )

    def test_the_api_rejects_an_id_no_spelling_of_reaches(self) -> None:
        """The 404 contract survives: a fold only joins spellings of one target."""
        from recoverage.api import _require_target

        targets = [{"id": "GAME", "name": "GAME"}]
        assert _require_target("game", targets) is None, (
            "the id a case-insensitive filesystem would list for this target "
            "was refused before the handler could read its coverage"
        )
        # Exact, not ``is not None``: a 404-something-else (405, 500 body) or
        # a truthy non-response would satisfy ``is not None`` while breaking
        # the documented 404 contract the handler below this one serves.
        rejected = _require_target("OTHER", targets)
        assert rejected is not None, "an unknown target was accepted as known"
        assert rejected.status_code == 404, (
            f"unknown target answered {rejected.status_code}, not 404"
        )

    def test_target_key_folds_rather_than_lowers(self) -> None:
        from recoverage.server import target_key

        assert target_key("Straße") == target_key("STRASSE"), (
            "the same folding search applies to every other name in the tree; "
            "lower() would make this pair two targets"
        )

    def test_the_binary_memo_gate_folds_the_request_spelling(
        self, project: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """``_is_known_target`` joins on the same fold as every other target lookup.

        The id a route carries is the spelling the client sent; ``path_param``
        does not normalize it. An NFD request spelling of an NFC config id --
        the decomposed form a macOS filesystem returns for its own filenames
        -- found its coverage through ``coverage_for``'s fold but missed this
        exact-match gate, so ``load_dll`` served the binary uncached on every
        /asm and /bytes request and the unavailable arm warned as though the
        target were unknown.
        """
        import unicodedata

        import recoverage.server as srv

        nfc = unicodedata.normalize("NFC", "café")
        nfd = unicodedata.normalize("NFD", "café")
        assert nfc != nfd, "the premise: NFC and NFD spellings differ byte-wise"
        write_coverage(project / "db", nfc.upper(), {".text": _cell_section(["exact"])})
        (project / "rebrew-project.toml").write_text(
            f'[targets."{nfc}"]\nbinary = "bin/game.dll"\n', encoding="utf-8"
        )
        assert srv._is_known_target(nfd), (
            "the NFD spelling of a configured target read as unknown to the "
            "binary memo gate while coverage_for resolves the same spelling"
        )
        assert not srv._is_known_target("other"), (
            "the fold must not admit a target no spelling of which is configured"
        )


class TestSpaDbSuppliedPathsStaySameOrigin:
    """``paths.sourceRoot`` / ``paths.originalDll`` must not steer the browser off-origin.

    Both are values the coverage documents hand the dashboard, and a document
    built from a hostile binary — or imported wholesale from elsewhere — can
    hold any string in them.  Spliced into an href or a fetch, ``//evil.example``
    is a protocol-relative URL and ``/\\evil.example`` is the same once a
    browser normalizes the backslash, so either one turns the analyst's browser
    into a beacon and the Source link into a navigation somewhere the dashboard
    does not own.

    The helper is executed rather than pattern-matched: bun runs the shipped
    TypeScript module, so this pins the behaviour a browser sees and fails if
    the guard is ever edited into something weaker.  Skipped when bun is absent;
    CI installs it (see package.json packageManager).
    """

    FALLBACK = "/fallback"

    # (document value, expected result). Accepted values come back unchanged;
    # every other entry must come back as FALLBACK.
    CASES: ClassVar[list[tuple[Any, str]]] = [
        # Accepted: same-origin, absolute or relative.
        ("/src/foo", "/src/foo"),
        ("/original/target.dll", "/original/target.dll"),
        ("src/foo", "src/foo"),
        ("/", "/"),
        # A colon AFTER the first slash is an ordinary path character.
        ("/src/a:b.c", "/src/a:b.c"),
        # Rejected: off-origin, scheme-bearing, or otherwise unparseable.
        ("//evil.example", FALLBACK),
        ("///evil.example", FALLBACK),
        ("/\\evil.example", FALLBACK),
        ("\\\\evil.example", FALLBACK),
        ("https://evil.example", FALLBACK),
        ("http:evil", FALLBACK),
        ("javascript:alert(1)", FALLBACK),
        ("data:text/html,x", FALLBACK),
        ("", FALLBACK),
        (None, FALLBACK),
        (123, FALLBACK),
        ({"a": 1}, FALLBACK),
        ("/src/ev\nil", FALLBACK),
        ("/src/ev\til", FALLBACK),
        ("/src/ev\x00il", FALLBACK),
    ]

    @staticmethod
    def _module_path() -> Path:
        return WEB_APP / "lib" / "format.ts"

    def test_guard_rejects_off_origin_and_scheme_paths(self) -> None:
        bun = shutil.which("bun")
        if bun is None:
            skip_or_fail_without_bun()

        driver = (
            "import { sameOriginPath } from "
            + json.dumps((self._module_path()).resolve().as_uri())
            + ";\n"
            + "const cases = JSON.parse(await Bun.file(process.argv[2]).text());\n"
            + "console.log(JSON.stringify(cases.map(([v, f]) => sameOriginPath(v, f))));\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "guard.ts"
            script.write_text(driver, encoding="utf-8")
            cases = Path(tmp) / "cases.json"
            cases.write_text(json.dumps(self.CASES), encoding="utf-8")
            proc = subprocess.run(
                [bun, "run", str(script), str(cases)],
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
        assert proc.returncode == 0, f"guard harness failed to run: {proc.stderr}"
        actual = json.loads(proc.stdout)
        expected = [want for _value, want in self.CASES]
        assert actual == expected, "sameOriginPath accepted an off-origin or scheme-bearing path"


class TestSpaReconnectNoticeOwnership:
    """A recovered event stream clears only its own disconnect message."""

    def test_reconnect_preserves_a_newer_notice(self, tmp_path: Path) -> None:
        hook = _web("hooks/useLiveReload.ts")
        # The effect is keyed only on `enabled` (callbacks are read through
        # refs); the bracket below is its terminator. Assert the split landed
        # so a reshaped hook fails here naming the test, not as a Bun
        # parse error from spliced source.
        assert "  }, [enabled]);" in hook, "useLiveReload effect dep array changed; update this pin"
        # Split on the EventSource effect specifically, not the first
        # `useEffect`: the mount-tracking effect added ahead of it also
        # opens with `useEffect(() => {` and ends `}, []);`, so splitting
        # on the first opener spliced that effect plus the whole rest of
        # the hook -- closers and all -- into the driver, which never
        # parsed: a pin red on every run, before and after the fix it
        # exists to hold. The opener below names the SECOND effect
        # uniquely and holds regardless of how many precede it.
        opener = "  useEffect(() => {\n    if (!enabled) {"
        assert opener in hook, "useLiveReload EventSource effect opener changed; update this pin"
        effect = hook.split(opener, 1)[1].split("  }, [enabled]);", 1)[0]
        effect = "    if (!enabled) {" + effect
        driver = (
            """
for (const replacement of [null, 'regeneration failed', 'regeneration in progress']) {
  let notice = null;
  const handlers = new Map();
  const EventSource = class {
    addEventListener(name, handler) { handlers.set(name, handler); }
    close() {}
  };
  const enabled = true;
  const onDbUpdated = () => {};
  const onNotice = update => {
    notice = typeof update === 'function' ? update(notice) : update;
  };
  // The hook reads callbacks through refs at fire time; the refs mirror the
  // callbacks above, as useRef assignments do in the real hook.
  const onDbUpdatedRef = { current: onDbUpdated };
  const onNoticeRef = { current: onNotice };
  const MSG = { LIVE_RELOAD_OFF: 'live reload unavailable' };
  const EVENTS_DEBOUNCE_MS = 300;
  const effect = () => {
"""
            + effect
            + """
  };
  const cleanup = effect();
  handlers.get('error')();
  if (replacement !== null) notice = replacement;
  handlers.get('open')();
  cleanup();
  console.log(JSON.stringify(notice));
}
// The error side of the same ownership: a stream drop must not overwrite a
// notice another surface owns either. The first lane starts empty, so the
// drop claims the line; the second starts carrying a regen line, so the
// drop leaves it -- and a repeat error after that surface clears its line
// claims it then, rather than staying silent about the dead stream.
for (const [initial, afterError, afterSecond] of [
  [null, 'live reload unavailable', 'live reload unavailable'],
  ['regeneration in progress', 'regeneration in progress', 'live reload unavailable'],
]) {
  let notice = initial;
  const handlers = new Map();
  const EventSource = class {
    addEventListener(name, handler) { handlers.set(name, handler); }
    close() {}
  };
  const enabled = true;
  const onDbUpdated = () => {};
  const onNotice = update => {
    notice = typeof update === 'function' ? update(notice) : update;
  };
  const onDbUpdatedRef = { current: onDbUpdated };
  const onNoticeRef = { current: onNotice };
  const MSG = { LIVE_RELOAD_OFF: 'live reload unavailable' };
  const EVENTS_DEBOUNCE_MS = 300;
  const effect = () => {
"""
            + effect
            + """
  };
  const cleanup = effect();
  handlers.get('error')();
  const first = notice;
  if (initial !== null) notice = null;
  handlers.get('error')();
  const second = notice;
  // A reconnect after the claim clears it again (the open side above).
  handlers.get('open')();
  console.log(JSON.stringify([first, second, notice]));
  cleanup();
}
"""
        )
        script = tmp_path / "reconnect-notice.ts"
        script.write_text(driver, encoding="utf-8")
        proc = subprocess.run(
            ["bun", "run", str(script)], capture_output=True, text=True, timeout=60, check=False
        )
        assert proc.returncode == 0, proc.stderr
        assert [json.loads(line) for line in proc.stdout.splitlines()] == [
            None,
            "regeneration failed",
            "regeneration in progress",
            ["live reload unavailable", "live reload unavailable", None],
            ["regeneration in progress", "live reload unavailable", None],
        ]


class TestSpaSupersededCoverageReads:
    """Already-decoded replies cannot republish retired coverage cells."""

    def test_reload_retires_both_cell_readers_before_the_next_render(self, tmp_path: Path) -> None:
        hook = _web("hooks/useCoverage.ts")
        load = hook.split("async (name: string, signal: AbortSignal): Promise<void> => {", 1)[
            1
        ].split("\n    },\n    [merge, target],", 1)[0]
        ensure = hook.split("    (name: string): void => {", 1)[1].split(
            "\n    },\n    [merge, sections, target],", 1
        )[0]
        reload = hook.split("  const reload = useCallback(() => {", 1)[1].split("\n  }, []);", 1)[0]
        driver = (
            """
for (const retired of [false, true])
for (const lazy of [false, true])
for (const failed of [false, true]) {
  const target = 'A', sections = {};
  const sectionsRef = { current: sections };
  const reloadTokenRef = { current: 0 };
  const inflight = { current: new Map() };
  const publications = [];
  let finish;
  const fetchData = () => new Promise((resolve, reject) => {
    finish = () => failed ? reject(new Error('old reply')) : resolve({ sections: {} });
  });
  const merge = () => { publications.push('merge'); };
  const indexIsCurrent = () => false;
  const requestKey = () => '';
  const errorMessage = error => String(error);
  const setLoadError = () => { publications.push('loadError'); };
  const setSettledKey = () => { publications.push('settled'); };
  const setCellError = () => { publications.push('cellError'); };
  const setStats = () => {};
  const setSearchIndexState = () => {};
  const setSearchIndexError = () => {};
  const searchIndexFlight = { current: null };
  const setSections = () => {};
  // A state setter schedules a render; it does not update the render's ref here.
  const setReloadToken = () => {};
  const load = async (name, signal) => {
"""
            + load
            + """
  };
  const ensure = (name) => {
"""
            + ensure
            + """
  };
  const reload = () => {
"""
            + reload
            + """
  };
  const active = lazy ? ensure('.text') : load('.text', new AbortController().signal);
  if (retired) reload();
  finish();
  await active;
  await Promise.resolve();
  console.log(JSON.stringify({ retired, lazy, failed, publications }));
}
"""
        )
        script = tmp_path / "retired-cells.ts"
        script.write_text(driver, encoding="utf-8")
        proc = subprocess.run(
            ["bun", "run", str(script)], capture_output=True, text=True, timeout=60, check=False
        )
        assert proc.returncode == 0, proc.stderr
        assert [json.loads(line) for line in proc.stdout.splitlines()] == [
            {
                "retired": False,
                "lazy": False,
                "failed": False,
                "publications": ["merge", "settled"],
            },
            {
                "retired": False,
                "lazy": False,
                "failed": True,
                "publications": ["loadError", "settled"],
            },
            {"retired": False, "lazy": True, "failed": False, "publications": ["merge"]},
            {"retired": False, "lazy": True, "failed": True, "publications": ["cellError"]},
        ] + [
            {"retired": True, "lazy": lazy, "failed": failed, "publications": []}
            for lazy in (False, True)
            for failed in (False, True)
        ]

    def test_reload_retires_stats_before_the_next_render(self, tmp_path: Path) -> None:
        """A decoded stats reply cannot refill the strip after reload cleared it."""
        hook = _web("hooks/useCoverage.ts")
        effect = (
            hook.split("// The stats are target-wide,", 1)[1]
            .split("  useEffect(() => {", 1)[1]
            .split("  }, [reloadToken, statsRetry, target]);", 1)[0]
        )
        reload = hook.split("  const reload = useCallback(() => {", 1)[1].split("\n  }, []);", 1)[0]
        driver = (
            """
for (const retired of [false, true])
for (const failed of [false, true]) {
  const target = 'A';
  const statsRetry = 0;
  const statsRetryRef = { current: statsRetry };
  const reloadTokenRef = { current: 0 };
  const inflight = { current: new Map() };
  const publications = [];
  let finish;
  const fetchStats = () => new Promise((resolve, reject) => {
    finish = () => failed ? reject(new Error('old stats')) : resolve({ target });
  });
  const errorMessage = error => String(error);
  const setStats = value => { publications.push(value === null ? 'clearStats' : 'stats'); };
  const setStatsError = value => { publications.push(value === null ? 'clearError' : 'error'); };
  const setSearchIndexState = () => {};
  const setSearchIndexError = () => {};
  const searchIndexFlight = { current: null };
  const setSections = () => {};
  const setReloadToken = () => {};
  const effect = () => {
"""
            + effect
            + """
  };
  const reload = () => {
"""
            + reload
            + """
  };
  const cleanup = effect();
  if (retired) reload();
  publications.length = 0;
  finish();
  await Promise.resolve();
  await Promise.resolve();
  cleanup();
  console.log(JSON.stringify({ retired, failed, publications }));
}
"""
        )
        script = tmp_path / "retired-stats.ts"
        script.write_text(driver, encoding="utf-8")
        proc = subprocess.run(
            ["bun", "run", str(script)], capture_output=True, text=True, timeout=60, check=False
        )
        assert proc.returncode == 0, proc.stderr
        assert [json.loads(line) for line in proc.stdout.splitlines()] == [
            {"retired": False, "failed": False, "publications": ["stats", "clearError"]},
            {"retired": False, "failed": True, "publications": ["clearStats", "error"]},
            {"retired": True, "failed": False, "publications": []},
            {"retired": True, "failed": True, "publications": []},
        ]


class TestSpaOriginalBinaryReturn:
    """A discarded buffer must not keep its old cache hit marker."""

    def test_returning_to_a_target_after_an_interrupted_download(self, tmp_path: Path) -> None:
        hook = _web("hooks/useOriginalBinary.ts")
        effect = hook.split("  useEffect(() => {", 1)[1].split(
            "  }, [enabled, path, reloadToken]);", 1
        )[0]
        driver = (
            """
for (const pending of [false, true]) {
  const loaded = { current: null };
  let buffer = null;
  let failed = false;
  let loading = false;
  const requests = [];
  const setBuffer = value => { buffer = value; };
  const setFailed = value => { failed = value; };
  const setLoading = value => { loading = value; };
  const fetchArrayBufferSafe = path => {
    requests.push(path);
    if (path === '/b') return pending ? new Promise(() => {}) : Promise.resolve(null);
    return Promise.resolve(new Uint8Array([1, 2, 3]).buffer);
  };
  const effect = (path, enabled, reloadToken) => {
"""
            + effect
            + """
  };
  const a = effect('/a', true, 0);
  await Promise.resolve();
  a?.();
  const b = effect('/b', true, 0);
  await Promise.resolve();
  b?.();
  effect('/a', true, 0);
  await Promise.resolve();
  console.log(JSON.stringify({ pending, requests, failed, loading,
    bytes: buffer === null ? null : Array.from(new Uint8Array(buffer)) }));
}
"""
        )
        script = tmp_path / "binary-return.ts"
        script.write_text(driver, encoding="utf-8")
        proc = subprocess.run(
            ["bun", "run", str(script)], capture_output=True, text=True, timeout=60, check=False
        )
        assert proc.returncode == 0, proc.stderr
        rows = [json.loads(line) for line in proc.stdout.splitlines()]
        assert rows == [
            {
                "pending": pending,
                "requests": ["/a", "/b", "/a"],
                "failed": False,
                "loading": False,
                "bytes": [1, 2, 3],
            }
            for pending in (False, True)
        ]

    def test_render_never_labels_old_bytes_with_a_new_path_or_build(self, tmp_path: Path) -> None:
        """Before effects run, the hook must expose only the requested binary."""
        hook = (
            "function useOriginalBinary("
            + _web("hooks/useOriginalBinary.ts").split("export function useOriginalBinary(", 1)[1]
        )
        driver = (
            """
const loaded = { current: { path: '/a', token: 0 } };
const bytes = new Uint8Array([1, 2, 3]).buffer;
let states;
const useState = () => [states.shift(), () => {}];
const useRef = () => loaded;
const useMemo = factory => factory();
// Passive effects have not run for the newly rendered props.
const useEffect = () => {};
"""
            + hook
            + """
for (const enabled of [false, true]) {
  const answers = [];
  for (const [path, token] of [['/a', 0], ['/b', 0], ['/a', 1], ['', 0]]) {
    states = [bytes, false, false];
    const result = useOriginalBinary(path, enabled, token);
    answers.push({ path: result.path,
      bytes: result.buffer === null ? null : Array.from(new Uint8Array(result.buffer)) });
  }
  console.log(JSON.stringify(answers));
}
"""
        )
        script = tmp_path / "binary-render.ts"
        script.write_text(driver, encoding="utf-8")
        proc = subprocess.run(
            ["bun", "run", str(script)], capture_output=True, text=True, timeout=60, check=False
        )
        assert proc.returncode == 0, proc.stderr
        assert [json.loads(line) for line in proc.stdout.splitlines()] == [
            [
                {"path": "/a", "bytes": [1, 2, 3]},
                {"path": "/b", "bytes": None},
                {"path": "/a", "bytes": None},
                {"path": "", "bytes": None},
            ]
        ] * 2


class TestSpaRangedBytesSlice:
    """The bytes pane's window is fetched by range, never by whole PE.

    `fetchBytesSlice` runs the shipped `api.ts` under bun against a
    stubbed `fetch`: only an exact `206` is accepted, so a Range-blind
    stack (a `200` whole file) can never be sliced at its head and
    labelled with a selection's address, and `useSelection`'s
    undocumented arm must route through it with no buffer held.
    """

    def test_only_an_exact_206_window_is_accepted(self, tmp_path: Path) -> None:
        bun = shutil.which("bun")
        if bun is None:
            skip_or_fail_without_bun()
        api = _web("api.ts")
        body = api.split("export async function fetchBytesSlice(", 1)[1].split(
            "\nexport async function fetchArrayBufferSafe(", 1
        )[0]
        driver = (
            """
const seen = [];
let answer;
globalThis.fetch = async (url, opts) => {
  seen.push(opts.headers.Range);
  return answer;
};
const reply = (status, range, bytes) => ({
  status,
  headers: { get: name => (name === "Content-Range" ? range : null) },
  arrayBuffer: async () => bytes,
});
const slice = (start, size) => fetchBytesSlice("/files/T/binary", start, size);
const out = [];
answer = reply(206, "bytes 4096-4111/1048576", new Uint8Array(16).buffer);
out.push(["exact", (await slice(4096, 16))?.byteLength ?? null]);
answer = reply(200, null, new Uint8Array(1048576).buffer);
out.push(["whole-file-200", (await slice(4096, 16))?.byteLength ?? null]);
answer = reply(206, "bytes 0-15/1048576", new Uint8Array(16).buffer);
out.push(["wrong-window", (await slice(4096, 16))?.byteLength ?? null]);
answer = reply(206, "bytes 4096-4100/1048576", new Uint8Array(5).buffer);
out.push(["clipped", (await slice(4096, 16))?.byteLength ?? null]);
answer = reply(206, "bytes 4096-4111/1048576", new Uint8Array(16).buffer);
out.push(["negative", (await slice(-1, 16))?.byteLength ?? null]);
out.push(["zero-size", (await slice(0, 0))?.byteLength ?? null]);
answer = reply(206, "bytes 9007199254740991-9007199254745086/9e19", new Uint8Array(4096).buffer);
out.push(["end-past-safe-bound", (await slice(9007199254740991, 4096))?.byteLength ?? null]);
answer = reply(206, "bytes 9007199254736896-9007199254740990/9e19", new Uint8Array(4096).buffer);
out.push(["wrong-from-rounds-to-start", (await slice(9007199254736895, 4096))?.byteLength ?? null]);
console.log(JSON.stringify({ out, seen }));
"""
            "async function fetchBytesSlice("
            + body
            + """
void init;
"""
        )
        # `init` (the abort-signal/timeout wrapper fetchBytesSlice spreads)
        # is module-private in api.ts; the driver supplies the same shape.
        script = tmp_path / "bytes-slice.ts"
        script.write_text("const init = signal => ({ signal });\n" + driver, encoding="utf-8")
        proc = subprocess.run(
            ["bun", "run", str(script)], capture_output=True, text=True, timeout=60, check=False
        )
        assert proc.returncode == 0, proc.stderr
        [row] = [json.loads(line) for line in proc.stdout.splitlines()]
        assert row["out"] == [
            ["exact", 16],
            ["whole-file-200", None],
            ["wrong-window", None],
            ["clipped", None],
            ["negative", None],
            ["zero-size", None],
            ["end-past-safe-bound", None],
            ["wrong-from-rounds-to-start", None],
        ]
        assert row["seen"][0] == "bytes=4096-4111"
        assert len(row["seen"]) == 5

    def test_the_undocumented_arm_fetches_by_range_before_the_whole_pe(self) -> None:
        hook = _web("hooks/useSelection.ts")
        assert "fetchBytesSlice(dll.path, start, size, signal)" in hook
        assert "await rangedBytesPane(" in hook
        assert "dll.buffer === null" in hook


class TestSpaTargetFileUrlsArePercentEncoded:
    """Target and source names reach same-origin routes as encoded components."""

    #: (target, file, expected pathname + search after resolution).
    CASES: ClassVar[list[tuple[str, str, str]]] = [
        ("FAKEDLL", "main.c", "/files/FAKEDLL/source/main.c"),
        ("a/b", "main.c", "/files/a%2Fb/source/main.c"),
        ("a#b", "a#b/c d.c", "/files/a%23b/source/a%23b/c%20d.c"),
        ("a?b", "main.c", "/files/a%3Fb/source/main.c"),
        ("100%", "100%.c", "/files/100%25/source/100%25.c"),
        ("café", "main.c", "/files/caf%C3%A9/source/main.c"),
        ("my target", "main.c", "/files/my%20target/source/main.c"),
        ("//evil.example", "main.c", "/files/%2F%2Fevil.example/source/main.c"),
    ]

    DLL_CASES: ClassVar[list[tuple[str, str]]] = [
        ("FAKEDLL", "/files/FAKEDLL/binary"),
        ("a/b", "/files/a%2Fb/binary"),
        ("a#b", "/files/a%23b/binary"),
        ("a?b", "/files/a%3Fb/binary"),
        ("100%", "/files/100%25/binary"),
        ("café", "/files/caf%C3%A9/binary"),
        ("my target", "/files/my%20target/binary"),
    ]

    def test_names_are_encoded_into_the_url(self) -> None:
        bun = shutil.which("bun")
        if bun is None:
            skip_or_fail_without_bun()
        driver = (
            "import { sourceFileUrl } from "
            + json.dumps((WEB_APP / "lib" / "format.ts").resolve().as_uri())
            + ";\n"
            "import { originalDllPath } from "
            + json.dumps((WEB_APP / "hooks" / "useOriginalBinary.ts").resolve().as_uri())
            + ";\n"
            "const payload = JSON.parse(await Bun.file(process.argv[2]).text());\n"
            "const BASE = 'http://dashboard.invalid/';\n"
            "const resolve = (u) => { const p = new URL(u, BASE); "
            "if (p.origin !== new URL(BASE).origin) throw Error('off-origin'); "
            "return p.pathname + p.search; };\n"
            "console.log(JSON.stringify([\n"
            "  ...payload.source.map(([target, file]) => resolve(sourceFileUrl(target, file))),\n"
            "  ...payload.dll.map(([target]) => resolve(originalDllPath(target))),\n"
            "]));\n"
        )
        payload = {"source": self.CASES, "dll": self.DLL_CASES}
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "paths.ts"
            script.write_text(driver, encoding="utf-8")
            cases = Path(tmp) / "cases.json"
            cases.write_text(json.dumps(payload), encoding="utf-8")
            proc = subprocess.run(
                [bun, "run", str(script), str(cases)],
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
        assert proc.returncode == 0, f"path harness failed to run: {proc.stderr}"
        expected = [want for _target, _file, want in self.CASES] + [
            want for _target, want in self.DLL_CASES
        ]
        assert json.loads(proc.stdout) == expected

    def test_consumers_pass_raw_target_names_once(self) -> None:
        app = _web("App.tsx")
        assert "originalDllPath(target)" in app
        assert "encodeURIComponent(target)" not in app
        assert "target={target}" in app


class TestHljsThemeFollowsAppTokens:
    """The dashboard stylesheet reads the token layer and restates nothing.

    `web/app/index.css` holds the highlight.js rules and the base rules; every
    colour in it is a `var(--color-*)` the relumea token file declares. A hex
    typed here would survive a palette change as an orphan: the code pane keeps
    the old hue and nothing fails.
    """

    def test_every_referenced_token_is_declared(self) -> None:
        tokens = _web("system/tokens.css")
        referenced = sorted(set(re.findall(r"var\((--color-[a-z0-9-]+)\)", _web("index.css"))))
        # A regex spelling change must not empty the loop: an undeclared
        # token then passes by never being checked.
        assert referenced, "index.css references no --color token; this check is vacuous"
        for name in referenced:
            assert f"{name}:" in tokens, f"index.css reads {name}, which no token declares"

    def test_no_colour_is_spelled_as_a_literal(self) -> None:
        css = _web("index.css")
        literals = re.findall(r"#[0-9a-fA-F]{3,8}\b|\brgba?\(|\bhsla?\(", css)
        assert literals == [], f"index.css spells colours by hand: {literals}"


class TestMtimeNsToUtc:
    """The one mtime -> instant conversion, at the calendar and sign edges.

    ``/api/health``'s ``mtime_utc`` and Potato Mode's footer both render
    through it, from a value that came off the filesystem, so the arms worth
    pinning are the ones a normal rebuild never reaches: a stamp before the
    epoch, a stamp inside a leap day, a stamp on the 32-bit boundary, and the
    nanosecond remainder that decides whether the minute is the one the file
    landed in or the one it has not reached.
    """

    NS = 1_000_000_000

    @staticmethod
    def _ns(whole: str) -> int:
        """The epoch-second value of an ISO instant, as nanoseconds."""
        return int(datetime.fromisoformat(whole).timestamp()) * TestMtimeNsToUtc.NS

    def test_a_pre_epoch_stamp_names_the_second_before_it(self) -> None:
        """A document restored from an archive with a pre-1970 stamp.

        ``divmod`` floors, so a negative nanosecond count splits into a second
        and a POSITIVE remainder.  Truncating toward zero instead would put
        the remainder on the wrong side of the second and report an instant a
        whole second late.
        """
        assert mtime_ns_to_utc(-1) == datetime(1969, 12, 31, 23, 59, 59, 999999, tzinfo=UTC)
        assert mtime_ns_to_utc(-1_500_000_000) == datetime(
            1969, 12, 31, 23, 59, 58, 500000, tzinfo=UTC
        )
        # The exact instant, which is what the epoch float beside the ISO
        # stamp in /api/health is derived from.
        assert mtime_ns_to_utc(-1_500_000_000).timestamp() == -1.5

    @pytest.mark.parametrize(
        "instant",
        ["2024-02-29T00:00:00+00:00", "2024-02-29T23:59:59+00:00", "2000-02-29T12:00:00+00:00"],
    )
    def test_a_leap_day_stamp_names_that_day(self, instant: str) -> None:
        assert mtime_ns_to_utc(self._ns(instant)) == datetime.fromisoformat(instant)

    @pytest.mark.parametrize(
        "instant",
        ["2023-02-28T23:59:59+00:00", "2027-03-01T00:00:00+00:00", "2100-03-01T00:00:00+00:00"],
    )
    def test_a_non_leap_year_does_not_gain_a_february_29(self, instant: str) -> None:
        """1900 and 2100 are divisible by 4 and are not leap years, so a
        conversion that assumed four-year periods would land a day out on
        every March 1 in those years."""
        assert mtime_ns_to_utc(self._ns(instant)) == datetime.fromisoformat(instant)

    def test_a_stamp_past_the_32_bit_epoch_is_not_wrapped(self) -> None:
        """The 2038 boundary is where a 32-bit ``time_t`` reader rolls over to
        1906; nothing here is 32-bit, and the stamp past it must keep going."""
        assert mtime_ns_to_utc(2_147_483_648 * self.NS) == datetime(
            2038, 1, 19, 3, 14, 8, tzinfo=UTC
        )
        assert mtime_ns_to_utc(4_102_444_800 * self.NS) == datetime(2100, 1, 1, 0, 0, 0, tzinfo=UTC)

    def test_the_nanosecond_remainder_truncates(self) -> None:
        """999_999_999 ns is under a microsecond, so it renders as the same
        instant, while a remainder past a microsecond keeps it: the stamp
        never runs ahead of the data it describes."""
        assert mtime_ns_to_utc(1_700_000_000 * self.NS + 999).microsecond == 0
        assert mtime_ns_to_utc(1_700_000_000 * self.NS + 999_999_999).microsecond == 999999
        # The last nanosecond before a minute boundary stays in its own minute,
        # which is the arm Potato's footer renders to the minute.
        assert (
            mtime_ns_to_utc(self._ns("2023-11-14T22:14:50+00:00") - 1).strftime("%Y-%m-%d %H:%M")
            == "2023-11-14 22:14"
        )

    def test_a_stamp_the_clock_cannot_name_renders_the_extreme(self) -> None:
        """The clamp, both ends, and that it never raises: an mtime is
        filesystem input, and a freshness stamp is never worth a 500."""
        assert mtime_ns_to_utc(253_402_300_800 * self.NS) == datetime(
            9999, 12, 31, 23, 59, 59, tzinfo=UTC
        )
        assert mtime_ns_to_utc(-62_135_596_801 * self.NS) == datetime(1, 1, 1, 0, 0, 0, tzinfo=UTC)

    def test_the_result_is_aware_in_utc(self) -> None:
        """Aware, so it cannot be compared with a naive datetime built from a
        local wall clock, and in UTC, so a host's TZ cannot move the stamp."""
        stamp = mtime_ns_to_utc(1_700_000_000 * self.NS)
        assert stamp.tzinfo is not None
        assert stamp.utcoffset() == timedelta(0)


class TestSpaWellHelpersRun:
    """The well's own arithmetic, run rather than read."""

    @staticmethod
    def _run(tmp_path: Path, driver: str) -> None:
        bun = shutil.which("bun")
        if bun is None:
            skip_or_fail_without_bun()
        script = tmp_path / "well.ts"
        script.write_text(driver, encoding="utf-8")
        proc = subprocess.run(
            [bun, "run", str(script)], capture_output=True, text=True, timeout=60, check=False
        )
        assert proc.returncode == 0, f"{proc.stdout} {proc.stderr}"
        assert proc.stdout.strip() == "ok"

    def test_a_section_opens_whole_and_can_be_drawn_larger(self, tmp_path: Path) -> None:
        """The fitted lattice stays inside its room until its pitch is 3px, and the
        single-lens view holds a readable size and grows instead. Each row's
        address is the offset of the byte its first lens stands for."""
        pack = (WEB_APP / "grid" / "pack.ts").resolve().as_uri()
        self._run(
            tmp_path,
            "import { layoutSection, lensPitch, packSection, rowOffset } from "
            f"{json.dumps(pack)};\n"
            "const fail = (why: string): never => { console.error(why); process.exit(1); };\n"
            "const cells = (n: number) => Array.from({ length: n }, (_, i) =>"
            " ({ start: i * 32, end: i * 32 + 32, span: 2, state: 'exact', functions: [] }));\n"
            "for (const n of [1, 500, 5000, 40000]) {\n"
            "  const packed = packSection({ cells: cells(n) });\n"
            "  const draw = (view: 'whole' | 'lens') =>"
            " layoutSection(packed, 1292, 64, 1440, { height: 520, view });\n"
            "  const whole = draw('whole'), single = draw('lens');\n"
            "  const pitch = whole.cell + whole.gap;\n"
            "  if (pitch < 3) fail(`${n} blocks drawn under the smallest pitch`);\n"
            "  if (pitch > 3 && whole.rows * pitch > 520) fail(`${n} blocks overflow`);\n"
            "  if (!Number.isInteger(whole.cell)) fail(`${n} blocks have blurred edges`);\n"
            "  if (single.cell + single.gap < lensPitch(1440)) fail(`${n} lenses too small`);\n"
            "  for (const geo of [whole, single]) for (let row = 0; row < geo.rows; row += 1) {\n"
            "    const want = row * geo.cols * 16, got = rowOffset(geo, packed, row, 16);\n"
            "    if (got !== want) fail(`row ${row} of ${n} reads ${got}, not ${want}`);\n"
            "  }\n"
            "  if (rowOffset(whole, packed, whole.rows, 16) !== -1) fail('a row past the end');\n"
            "}\n"
            "console.log('ok');\n",
        )

    def test_the_source_pane_opens_at_the_definition(self, tmp_path: Path) -> None:
        """A call, a prototype, a comment and a longer name are not the function."""
        module = (WEB_APP / "lib" / "format.ts").resolve().as_uri()
        source = (
            "/* unpack(x) */\nint unpack(int x);\nint my_unpack(int x)\n{\n"
            "    return unpack(x);\n}\n\nint unpack(int x)\n{\n    return x;\n}\n"
        )
        self._run(
            tmp_path,
            f"import {{ definitionLine }} from {json.dumps(module)};\n"
            f"const source = {json.dumps(source)};\n"
            "const got = [definitionLine(source, 'unpack'), definitionLine(source, 'gone'),"
            " definitionLine(source, '')];\n"
            "if (String(got) !== '7,0,0') { console.error(got); process.exit(1); }\n"
            "console.log('ok');\n",
        )

    def test_paper_gets_the_lines_of_one_function(self, tmp_path: Path) -> None:
        """Through the brace at the margin, or nothing when the file has none."""
        module = (WEB_APP / "lib" / "format.ts").resolve().as_uri()
        source = "int a;\nint f(void)\n{\n    if (a) {\n    }\n}\nint g(void) { return 1; }\n"
        self._run(
            tmp_path,
            f"import {{ functionLines }} from {json.dumps(module)};\n"
            f"const source = {json.dumps(source)};\n"
            "const got = [functionLines(source, 1), functionLines(source, 6)];\n"
            "const want = [source.split('\\n').slice(1, 6).join('\\n'), null];\n"
            "if (JSON.stringify(got) !== JSON.stringify(want)) {\n"
            "  console.error(got); process.exit(1);\n"
            "}\n"
            "console.log('ok');\n",
        )


class TestSpaCornerLadderIsPinned:
    """A corner says what kind of thing it is on, so each size has one job.

    The well has the largest (12px), a card or a floating box the panel's 8px, a
    field or a button the control's 6px and a small part inside one of those the
    chip's 4px. A box that takes the wrong one nests two corners that do not
    share a center, or makes a card look like a button. Every use is counted, so
    a new one is a decision made here.
    """

    LADDER: ClassVar[dict[str, dict[str, int]]] = {
        "App.tsx": {"rounded-control": 4, "rounded-panel": 2},
        "components/CodeModal.tsx": {"rounded-none": 1, "rounded-panel": 1},
        "components/CoverageMap.tsx": {"rounded-well": 1, "rounded-b-well": 1},
        "components/CoveragePanel.tsx": {"rounded-panel": 1},
        "components/MapArea.tsx": {"rounded-panel": 1},
        "components/SearchResults.tsx": {"rounded-chip": 1, "rounded-panel": 1},
        "components/ui/button.tsx": {"rounded-chip": 3, "rounded-control": 2},
    }

    def test_every_corner_is_on_the_ladder(self) -> None:
        drawn = {}
        for path in sorted(WEB_APP.rglob("*.tsx")):
            rel = path.relative_to(WEB_APP)
            if rel.parts[0] == "system":
                continue
            found = re.findall(r"\brounded-[a-z-]+", path.read_text(encoding="utf-8"))
            if found:
                drawn[rel.as_posix()] = {name: found.count(name) for name in sorted(set(found))}
        assert drawn == self.LADDER


class TestSpaFirstPaint:
    """The shell's own frame: the theme it paints in, and the marks the map is
    read through.

    Each of these reached a running dashboard and was visible in a screenshot of
    it, and each is invisible to the compiler: a swatch with no box, a `text-*`
    name the merger reads as a colour, and a theme applied one frame after the
    document has already been painted.
    """

    @staticmethod
    def _shell() -> str:
        return (REPO_ROOT / "src" / "recoverage" / "assets" / "index.html").read_text(
            encoding="utf-8"
        )

    def test_the_shell_sets_the_theme_before_the_bundle_runs(self) -> None:
        """A pinned theme is applied before the first paint, not a frame later.

        The tokens resolve through `color-scheme`, which `data-theme` on <html>
        pins. The bundle sets the same attribute, but after the shell has
        painted in the OS theme, so a reader who pinned the other one saw the
        page flip. With nothing stored the attribute stays off and the OS
        decides, so the shell never asks the media query itself.
        """
        shell = self._shell()
        applied = shell.index("document.documentElement.dataset.theme = stored")
        assert applied < shell.index('id="root"'), (
            "the shell paints its first frame before the theme is applied"
        )
        assert shell.count('localStorage.getItem("recoverage_theme")') == 1
        assert "prefers-color-scheme" not in shell.split("<script>", 1)[1].split("</script>", 1)[0]
        assert '<meta name="color-scheme" content="light dark">' in shell
        assert 'const THEME_KEY = "recoverage_theme";' in _web("App.tsx"), (
            "the pre-paint attribute and the app no longer read the same setting"
        )

    def test_every_key_lamp_is_the_brands_sized_lens(self) -> None:
        """A fill on an unsized span is a color nobody can see.

        The key prints a state's word beside the lens the map paints it in. The
        lens is the brand's `lamp` utility, which carries its own size, so a key
        cannot print the words and leave out the colors."""
        strip = _web("components/StatsStrip.tsx")
        assert 'KEY_LAMP = "lamp lamp-housed"' in strip
        # The states that filter wear their lamp; UNDOCUMENTED beside them is the
        # unlit lens, which is what `lamp` draws with no name.
        assert "cn(KEY_LAMP, entry.mark)} data-lamp={entry.lamp}" in strip
        assert "className={KEY_LAMP} aria-hidden" in strip
        lamp = _web("system/tokens.css").split("@utility lamp {", 1)[1].split("\n}", 1)[0]
        assert "width: var(--lamp-size" in lamp
        assert "height: var(--lamp-size" in lamp

    def test_no_live_call_carries_two_utilities_from_one_group(self) -> None:
        """`cn` is `clsx` alone; conflicting utilities are resolved where written.

        The merger that used to arbitrate ("last utility wins") cost ~9.4 KB
        brotli of the shell to keep two classes from coexisting. With it
        gone, the failure it papered over is a live one: an unknown
        `rounded-*` kept both classes and the stylesheet order picked the
        winner — the section tabs drew at the Button recipe's 9px radius
        instead of `rounded-chip` — and a later `text-*` colour could bury
        a recipe's size. The Button recipe now spells its overridable
        groups as variant axes (`rounded`, `font`), so a tab picks
        `rounded="chip"` rather than appending `rounded-chip` beside the
        recipe's `rounded-control`. This pin holds that structurally: no
        `Button` call site appends a `rounded-*` or `font-*` utility, and
        `lib/cn.ts` carries no merger to quietly arbitrate one if it did.
        """
        merger = _web("lib/cn.ts")
        assert "extendTailwindMerge" not in merger, "the merger is back in cn.ts"
        assert 'from "tailwind-merge"' not in merger
        button = _web("components/ui/button.tsx")
        assert "rounded: {" in button and 'chip: "rounded-chip"' in button, (
            "the Button recipe lost its rounded axis"
        )
        app = (
            _web("App.tsx") + _web("components/MapArea.tsx") + _web("components/CoveragePanel.tsx")
        )
        assert "font-" not in app.split("const VA_JUMP_CLASS =", 1)[1].split(";", 1)[0]
        for site in re.findall(r"<Button\b[^>]*>", app, re.DOTALL):
            assert "rounded-" not in site.split("className=", 1)[-1], (
                f"a Button call site overrides the radius beside the recipe: {site[:120]}"
            )
            # The recipe's font face is an axis too; a `font-mono` override
            # beside the recipe's `font-sans` is the same conflict.
            assert '"font-' not in site.split("className=", 1)[-1], (
                f"a Button call site overrides the font beside the recipe: {site[:120]}"
            )

    def test_every_empty_stack_reads_the_palette_measure(self) -> None:
        """A sentence of an empty state stops at the wide prose measure, which
        holds a file name and its parse error on one line; without one it runs the
        full width of the page on a wide screen."""
        arms = _web("components/MapArea.tsx").split("export function MapArea(", 1)[1]
        arms = arms.split("\n}\n", 1)[0]
        assert arms.count("<NoMap") == 7
        assert arms.count('<p className="m-0 max-w-prose-wide">') == arms.count("<NoMap")
        assert '<p className="m-0">' not in arms

    def test_max_w_prose_reads_the_palette_measure_not_the_framework_default(self) -> None:
        """`max-w-prose` measures at the token's 46ch, not Tailwind's 65ch.

        `tokens.css` clears `--container-*` but not the deprecated
        `--max-width-prose` namespace, which outranked `--container-prose`
        and shipped every `max-w-prose` at the framework default this
        surface never chose. `index.css` clears that namespace (the token
        file is a verbatim copy), so the class resolves through the
        palette alone; a stock 65ch in the emitted bundle is the drift
        coming back.
        """
        tokens = _web("system/tokens.css")
        assert "--container-prose: 46ch;" in tokens
        assert "--max-width-*: initial;" in _web("index.css")
        app = _web("App.tsx") + _web("components/MapArea.tsx")
        assert app.count("max-w-prose") == 9, "a max-w-prose surface lost its palette measure"
        emitted = (REPO_ROOT / "src" / "recoverage" / "assets" / "style.css").read_text(
            encoding="utf-8"
        )
        assert ".max-w-prose{max-width:var(--container-prose)}" in emitted
        assert "--max-width-prose" not in emitted
        assert "max-width:65ch" not in emitted


class TestSpaUrlEncodingSurvivesAFilenameOutsideUtf8:
    """A target id is a FILENAME, and the SPA builds every request for one.

    The server reads the name with ``os.fsdecode``, which is
    ``surrogateescape``, so ``coverage-GAME\\xff.toml`` — legal on ext4, and
    what a checkout, an archive or a copy off a Windows tool produces — is
    served as the JS string ``GAME\\uDCFF``.  ``encodeURIComponent`` throws
    ``URIError: URI malformed`` on a lone surrogate, so every request for that
    target threw on the way out and one undecodable byte in the coverage
    directory took the dashboard down rather than the one row of the picker.

    ``format.encodeUrlValue`` spells the byte the filesystem holds instead, and
    that is the exact inverse of the server's ``server.fs_url_quote``.  Both
    halves are executed here — bun runs the shipped TypeScript, Python does the
    server's — and the round trip is asserted across both, because two encoders
    that each look right in isolation are how this breaks twice.

    Skipped when bun is absent; CI installs it (see package.json
    packageManager).
    """

    #: The whole ``surrogateescape`` alphabet: U+DC80..U+DCFF is the image of
    #: the bytes 0x80..0xFF, and nothing outside it can arrive from a
    #: filesystem.  Driven in full so a range test that drifts by one boundary
    #: is a failure rather than a case nobody ran.
    RECOVERABLE = "".join(chr(point) for point in range(0xDC80, 0xDCFF + 1))

    @staticmethod
    def _module_path() -> Path:
        return WEB_APP / "lib" / "format.ts"

    def _encode_in_bun(self, values: list[str]) -> list[str]:
        bun = shutil.which("bun")
        if bun is None:
            skip_or_fail_without_bun()

        driver = (
            "import { encodeUrlValue } from "
            + json.dumps((self._module_path()).resolve().as_uri())
            + ";\n"
            + "const cases = JSON.parse(await Bun.file(process.argv[2]).text());\n"
            + "console.log(JSON.stringify(cases.map((v) => encodeUrlValue(v))));\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "encode.ts"
            script.write_text(driver, encoding="utf-8")
            values_path = Path(tmp) / "values.json"
            values_path.write_text(json.dumps(values), encoding="utf-8")
            proc = subprocess.run(
                [bun, "run", str(script), str(values_path)],
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
        assert proc.returncode == 0, f"encode harness failed to run: {proc.stderr}"
        encoded: list[str] = json.loads(proc.stdout)
        return encoded

    def test_the_whole_recoverable_range_becomes_the_byte_it_stands_for(self) -> None:
        import recoverage.server as srv

        values = list(self.RECOVERABLE)
        assert self._encode_in_bun(values) == [srv.fs_url_quote(value) for value in values]

    def test_every_value_that_decodes_is_unchanged(self) -> None:
        """The regression guard for every URL this package already builds.

        ``encodeURIComponent`` is still what encodes everything else, so this
        asserts the property rather than a copy of the alphabet: a value the old
        helper spelled, the new one spells identically.  Without it the fix is a
        silent rewrite of every request the SPA makes.

        The expected spelling is ``encodeURIComponent``'s, not
        ``urllib.parse.quote``'s, and the two differ: ``quote`` leaves ``/``
        unescaped in a query value where JavaScript escapes it.  The client is
        what builds these URLs, so its spelling is the one the browser sends.
        """
        expected = [
            "GAME",
            "caf%C3%A9",
            "%E6%97%A5",
            "%F0%9F%98%80",
            ".text",
            "a%20b%2Fc%23d",
            "%2541",
            "",
            "a%2Fb",
        ]
        decodes = ["GAME", "café", "日", "😀", ".text", "a b/c#d", "%41", "", "a/b"]
        assert self._encode_in_bun(decodes) == expected

    def test_a_target_name_from_the_filesystem_round_trips_through_both_ends(self) -> None:
        """One ``coverage-GAME\\xff.toml``, link followed.

        The write half is the SPA's ``encodeUrlValue``; the read half is the
        server's own decoding.  The URL the client builds must name the value
        the server already holds, or the fix traded a crash for a dashboard that
        silently requests nothing.
        """
        import recoverage.server as srv

        target = "GAME\udcff"
        encoded = self._encode_in_bun([target])[0]
        assert encoded == "GAME%FF"
        assert srv.path_param(encoded) == target
        assert parse_qs(
            f"target={encoded}",
            keep_blank_values=True,
            encoding="utf-8",
            errors="surrogateescape",
        )["target"] == [target]

    def test_no_call_site_still_builds_a_url_with_encodeuricomponent(self) -> None:
        """Wiring: the guard is a helper, and a helper nobody calls is not one.

        ``encodeURIComponent`` raises on exactly the value every one of these
        call sites receives, so a new URL built with it reintroduces the crash
        for the one target the rest of the dashboard now handles.  The helper
        itself is the only place it may be called, and only in two places:
        the whole-string fast path, which a refused (lone-surrogate) input
        falls out of into the per-character loop, and that loop's own per-
        character call. A third call would be a second spelling of the
        encoding the surrogate cases never reach, so the count is the guard.
        The behavioural arm above drives the shipped helper over every
        surrogate code unit, so the fast path cannot change what it spells.
        """
        for relative in ("api.ts", "hooks/useOriginalBinary.ts"):
            body = (WEB_APP / relative).read_text(encoding="utf-8")
            offenders = [line for line in body.splitlines() if "encodeURIComponent(" in line]
            assert not offenders, f"{relative} builds a URL with encodeURIComponent: {offenders}"
        helper = self._module_path().read_text(encoding="utf-8")
        calls = [line for line in helper.splitlines() if "encodeURIComponent(" in line]
        assert len(calls) == 2, f"encodeUrlValue delegates {len(calls)} times: {calls}"


class TestSpaStoredDocumentationPresentation:
    """Run the real metadata formatter and private panel deduplicator under Bun."""

    def test_blocker_row_deduplicates_only_the_generated_trailing_entry(
        self, tmp_path: Path
    ) -> None:
        bun = shutil.which("bun")
        if bun is None:
            skip_or_fail_without_bun()
        panel = _web("components/CoveragePanel.tsx")
        assert "withoutRepeatedBlocker(docs, blocker)" in panel
        # Keep the component helper private while exercising its shipped implementation.
        helper = (
            "const BLOCKER_PREFIX"
            + panel.split("const BLOCKER_PREFIX", 1)[1].split(
                "/** The metadata under the title:", 1
            )[0]
        )
        formatter = Path(__file__).resolve().parent.parent / "web/app/lib/format.ts"
        cases = [
            (
                {"note": "metadata note", "blocker": "loop differs"},
                "loop differs",
                "Note: metadata note",
            ),
            ({"blocker": "loop differs"}, "loop differs", None),
            ({"blocker": "loop differs"}, None, "Blocker: loop differs"),
            ({"blocker": "loop differs"}, "another blocker", "Blocker: loop differs"),
            (
                {"note": "keep this\nBlocker: loop differs\nand this", "blocker": "loop differs"},
                "loop differs",
                "Note: keep this\nBlocker: loop differs\nand this",
            ),
            (
                {"note": "keep note", "blocker": "first line\nsecond line"},
                "first line\nsecond line",
                "Note: keep note",
            ),
            ({"blocker": "first line\nsecond line"}, "first line\nsecond line", None),
            # A note/blocker made only of non-ASCII spaces is document
            # text: `.trim()` erased it to "" and answered no-docs here
            # (and ate its dedup spelling in the panel). `trimSearch`
            # rounds off ASCII edges only, so it survives whole.
            ({"note": "\u00a0"}, None, "Note: \u00a0"),
            ({"note": "\u3000x\u3000"}, None, "Note: \u3000x\u3000"),
            ({"blocker": "\u00a0loop\u00a0"}, "\u00a0loop\u00a0", None),
        ]
        script = tmp_path / "documentation.ts"
        script.write_text(
            "import { extractDocs, trimSearch } from "
            + json.dumps(formatter.as_uri())
            + ";\n"
            + helper
            + "\nconst cases = "
            + json.dumps(cases)
            + ";\nconsole.log(JSON.stringify(cases.map(([stored, blocker]) => "
            + "withoutRepeatedBlocker(extractDocs(stored), blocker))));\n",
            encoding="utf-8",
        )
        proc = subprocess.run(
            [bun, "run", str(script)], capture_output=True, text=True, timeout=60, check=False
        )
        assert proc.returncode == 0, proc.stderr
        assert json.loads(proc.stdout) == [expected for _, _, expected in cases]


class TestSpaUnparsableJsonNamesTheOperation:
    """A successful status whose body is not JSON must say which request failed.

    A proxy can answer 200 with an HTML error page, and a build can truncate
    a payload: `res.json()` then rejects with a bare `SyntaxError` while the
    server still holds a 200, so the pane rendered "Unexpected identifier"
    against a request nobody could name. `decodeJson` in `web/app/api.ts` is
    the one reader every successful answer goes through, and it names the
    operation, the status and the request id -- the same correlation `refusal`
    carries for a refused answer. Each pair below is (helper, operation), and
    the helper must be a `decodeJson` call site: a new `res.json()` on a
    success arm reopens the same bare SyntaxError.
    """

    HELPERS: ClassVar[list[tuple[str, str]]] = [
        ("fetchTargets", "GET /api/targets"),
        ("fetchData", "GET /api/targets/<target>/data"),
        ("fetchStats", "GET /api/targets/<target>/stats"),
        ("fetchFunction", "GET /api/targets/<target>/functions/<va>"),
        ("fetchAsm", "GET /api/targets/<target>/asm"),
    ]

    def test_every_success_arm_reads_through_decode_json(self) -> None:
        api = _web("api.ts")
        for helper, operation in self.HELPERS:
            assert "decodeJson<" in api, "decodeJson is gone"
            assert f'"{operation}"' in api, f"{helper} does not name {operation}"
        # No raw `res.json()` left on a success arm: the refusal and regen
        # readers keep theirs, because both must fall back to NO_ENVELOPE
        # rather than name a failure the reader cannot act on.
        body = api.split("async function decodeJson", 1)[1]
        assert body.count("res.json()") == 4, (
            "a success arm reads res.json() directly again; "
            "count is decodeJson itself, refusal, regen and updateCoverage"
        )

    def test_a_non_json_body_names_the_operation_and_the_request(self, tmp_path: Path) -> None:
        bun = shutil.which("bun")
        if bun is None:
            skip_or_fail_without_bun()
        api = (REPO_ROOT / "web" / "app" / "api.ts").resolve().as_uri()
        script = tmp_path / "decode.ts"
        script.write_text(
            "import { fetchAsm, fetchData, fetchFunction, fetchStats, fetchTargets } from "
            + json.dumps(api)
            + ";\n"
            + "const calls = [\n"
            + '  ["fetchTargets", () => fetchTargets()],\n'
            + '  ["fetchData", () => fetchData("T", null)],\n'
            + '  ["fetchStats", () => fetchStats("T")],\n'
            + '  ["fetchFunction", () => fetchFunction("T", 1)],\n'
            + '  ["fetchAsm", () => fetchAsm("T", 1, 16, ".text")],\n'
            + "];\n"
            + "const out = [];\n"
            + "for (const [name, call] of calls) {\n"
            + '  globalThis.fetch = async () => new Response("proxied html", {\n'
            + "    status: 200,\n"
            + '    headers: { "Content-Type": "text/html", "X-Request-ID": "rid-1" },\n'
            + "  });\n"
            + "  try { await call(); out.push([name, null, null]); }\n"
            + "  catch (error) {\n"
            + "    out.push([name, error.message, error.cause?.constructor?.name ?? null]);\n"
            + "  }\n"
            + "}\n"
            + "globalThis.fetch = async () => new Response(\n"
            + "  JSON.stringify({ targets: [], unreadable: [] }), { status: 200 });\n"
            + 'out.push(["valid", await fetchTargets(), null]);\n'
            + "console.log(JSON.stringify(out));\n",
            encoding="utf-8",
        )
        proc = subprocess.run(
            [bun, "run", str(script)], capture_output=True, text=True, timeout=60, check=False
        )
        assert proc.returncode == 0, proc.stderr
        rows = json.loads(proc.stdout)
        for (helper, operation), row in zip(self.HELPERS, rows[: len(self.HELPERS)], strict=True):
            assert row[0] == helper
            assert row[1] is not None and operation in row[1], row
            assert "HTTP 200" in row[1] and "[request rid-1]" in row[1], row
            assert row[2] == "SyntaxError", row
        assert rows[-1] == ["valid", {"targets": [], "unreadable": []}, None]

    def test_non_object_json_names_the_operation_and_request(self, tmp_path: Path) -> None:
        bun = shutil.which("bun")
        if bun is None:
            skip_or_fail_without_bun()
        api = (WEB_APP / "api.ts").resolve().as_uri()
        script = tmp_path / "object-response.ts"
        script.write_text(
            "import * as api from "
            + json.dumps(api)
            + ";\n"
            + """const calls = [
  ["fetchTargets", () => api.fetchTargets()],
  ["fetchData", () => api.fetchData("T", null)],
  ["fetchStats", () => api.fetchStats("T")],
  ["fetchFunction", () => api.fetchFunction("T", 1)],
  ["fetchAsm", () => api.fetchAsm("T", 1, 16, ".text")],
];
const out = [];
for (const value of [null, [], 7, "wrong", true]) {
  for (const [name, call] of calls) {
    globalThis.fetch = async () => new Response(JSON.stringify(value), {
      status: 200, headers: {"X-Request-ID": "bad-object"},
    });
    try { await call(); out.push([name, "accepted"]); }
    catch (error) { out.push([name, error.message]); }
  }
}
console.log(JSON.stringify(out));
""",
            encoding="utf-8",
        )
        proc = subprocess.run(
            [bun, "run", str(script)], capture_output=True, text=True, timeout=60, check=False
        )
        assert proc.returncode == 0, proc.stderr
        rows = json.loads(proc.stdout)
        assert len(rows) == len(self.HELPERS) * 5
        for i, row in enumerate(rows):
            name, operation = self.HELPERS[i % len(self.HELPERS)]
            assert row[0] == name
            assert operation in row[1] and "HTTP 200" in row[1], row
            assert "[request bad-object]" in row[1], row

    def test_null_refusal_keeps_status_and_request(self, tmp_path: Path) -> None:
        bun = shutil.which("bun")
        if bun is None:
            skip_or_fail_without_bun()
        script = tmp_path / "null-refusal.ts"
        api = (WEB_APP / "api.ts").resolve().as_uri()
        script.write_text(
            "import { fetchTargets, postRegen } from "
            + json.dumps(api)
            + ";\n"
            + """globalThis.fetch = async () => new Response("null", {
  status: 401, statusText: "Unauthorized", headers: {"X-Request-ID": "null-refusal"},
});
const out = [];
try { await fetchTargets(); } catch (error) { out.push(error.message); }
try { out.push((await postRegen("key")).reason); } catch (error) { out.push(error.message); }
console.log(JSON.stringify(out));
""",
            encoding="utf-8",
        )
        proc = subprocess.run(
            [bun, "run", str(script)], capture_output=True, text=True, timeout=60, check=False
        )
        assert proc.returncode == 0, proc.stderr
        assert json.loads(proc.stdout) == ["401 Unauthorized [request null-refusal]"] * 2

    def test_regen_resend_shares_one_deadline_with_the_first_send(self, tmp_path: Path) -> None:
        """One click, one deadline: the resend must not extend the wait.

        `postRegen` re-sends once on a transport failure with the same
        idempotency key. Each send used to arm its own
        `AbortSignal.timeout(10 min)` and the `.catch` resend discarded
        the first send's signal without aborting it, so a lost response
        left two live handler threads for one logical operation and the
        reader waited up to 20 minutes for a minutes-long pipeline. Both
        sends now take the one operation controller, so the deadline
        that fires aborts whichever send is in flight and no second
        clock starts. The fake fetch records the signal each send
        received and whether the first was still live when the resend
        started; identical signal objects and a non-aborted first send
        are the property, checked without waiting out a real deadline.
        """
        bun = shutil.which("bun")
        if bun is None:
            skip_or_fail_without_bun()
        api = (WEB_APP / "api.ts").resolve().as_uri()
        script = tmp_path / "regen-deadline.ts"
        script.write_text(
            "import { postRegen } from "
            + json.dumps(str(api))
            + ";\n"
            + """const seen = [];
let calls = 0;
globalThis.fetch = async (_url, init) => {
  calls += 1;
  seen.push(init.signal);
  if (calls === 1) { throw new TypeError("response lost"); }
  return new Response(JSON.stringify({ ok: true }), {
    status: 200, headers: {"Content-Type": "application/json"},
  });
};
const result = await postRegen("key");
console.log(JSON.stringify({
  calls,
  sameSignal: seen.length === 2 && seen[0] === seen[1],
  firstAbortedAtResend: seen.length === 2 ? seen[0].aborted : null,
  ok: result.ok,
}));
""",
            encoding="utf-8",
        )
        proc = subprocess.run(
            [bun, "run", str(script)], capture_output=True, text=True, timeout=60, check=False
        )
        assert proc.returncode == 0, proc.stderr
        rows = json.loads(proc.stdout)
        assert rows["calls"] == 2, rows
        assert rows["sameSignal"] is True, rows
        assert rows["ok"] is True, rows


class TestSpaPaneFetchPriority:
    """The pane fetches are the ones a selection waits on, so they ask high.

    The one exception is the original binary: megabytes fetched on
    selection only so byte slices are ready if the reader opens the
    bytes pane, so it asks low and cannot outrank the `/data` fetch the
    first frame waits on."""

    def test_both_pane_fetches_ask_high_priority(self) -> None:
        # Three high: the two pane fetches plus `fetchTargets`, which joins
        # the shell's high-priority `/api/targets` preload (see its test).
        assert _web("api.ts").count('{ ...init(signal), priority: "high" }') == 3
        assert '{ ...init(signal), priority: "low" }' in _web("api.ts")

    def test_the_targets_fetch_asks_high_and_stats_low_priority(self) -> None:
        """`/api/targets` gates every later request; stats gates nothing.

        The shell preloads the target list at high priority, but the fetch
        that joins it ran at the default priority behind the low-priority
        font preloads. `fetchStats` ran at the default too, beside the
        high-priority cells fetch the first frame waits on, so it takes low:
        the strip still fills on the same round trip's tail.
        """
        api = _web("api.ts")
        targets = api.split("export async function fetchTargets(", 1)[1].split(
            "export async function fetchData(", 1
        )[0]
        assert 'priority: "high"' in targets
        stats = api.split("export async function fetchStats(", 1)[1].split(
            "/** A function or global", 1
        )[0]
        assert 'priority: "low"' in stats

    def test_the_function_and_asm_fetches_ask_high_priority(self) -> None:
        """`fetchFunction` gates the source and disassembly panes.

        The C source already asked high priority, but the
        function detail they depend on and the disassembly fetched beside
        them ran at the default priority, so the browser scheduled the
        gating fetch behind work nothing was waiting on. (The binary
        fetch is the deliberate exception: low, see the class docstring.)
        """
        api = _web("api.ts")
        for name in ("fetchFunction", "fetchAsm"):
            body = api.split(f"export async function {name}(", 1)[1].split(
                "export async function ", 1
            )[0]
            assert 'priority: "high"' in body, name

    def test_the_data_fetch_asks_high_priority(self) -> None:
        """`/data` is the fetch the first usable frame waits on.

        The shell preloads `/api/targets` at high priority, but the cells
        were fetched at the default priority, so the browser scheduled the
        largest wait on the path behind the low-priority font preloads. The
        pane fetches already asked high for the same reason; `/data` now
        follows them.
        """
        api = _web("api.ts")
        fetch_data = api.split("export async function fetchData(", 1)[1].split(
            "export async function fetchStats(", 1
        )[0]
        # The default is high; the idle search-index prefetch passes "low"
        # explicitly (see TestSpaPaneFetchPriority's index test).
        assert 'priority: RequestPriority = "high"' in fetch_data
        assert "priority," in fetch_data
        # The index request opts out of the cells it already holds: without
        # `cells=0` it re-downloaded every section's cells (the
        # multi-megabyte part of `/data`) to fetch the index alone.
        assert "withCells = true" in fetch_data
        assert 'query.set("cells", "0")' in fetch_data

    def test_section_cells_are_fetched_on_hover_and_focus(self) -> None:
        """/data for a sibling section starts on intent, not on the click.

        A section switch discovered its cells only after the tab was
        activated: the request started at the click, so the map waited a
        full round trip plus transfer for a section the reader had already
        pointed at. Hover and focus are the intent signals the tab already
        gets, and `ensureCells` is idempotent, so starting there hides the
        latency without fetching a section nobody selects beyond the one
        hovered. Keyboard focus is the same intent for a reader who never
        hovers, so both carry it.
        """
        app = _web("App.tsx")
        assert "onMouseEnter={() => coverage.ensureCells(name)}" in app
        # Focus carries BOTH intents now: automatic activation (APG tabs:
        # focusing a tab selects its section, so the arrow-key walk and a
        # click land on the same state) and the prefetch below.
        assert "onFocus={() => {" in app
        assert "coverage.ensureCells(name)" in app

    def test_no_cell_fetch_carries_the_search_index(self) -> None:
        """The index grows with the function count; the paint never reads it.

        On the server's 40k-function measurement the index is 260 KB
        compressed against 62 KB for the same payload without it, and it was
        served on the first load whether or not the reader ever opened the
        search box. Every cell reader now passes `index=0`; the index rides
        its own request (`ensureSearchIndex`, on search focus/change and on
        idle), and a failure is a named, retryable state rather than an
        empty result set.
        """
        hook = _web("hooks/useCoverage.ts")
        assert "!indexIsCurrent(target)" not in hook
        assert hook.count("fetchData(target, name, control.signal, false)") == 1
        assert hook.count('fetchData(target, name, fetchSignal, false, "high", true, true)') == 1
        ensure = hook.split("const ensureSearchIndex = useCallback(", 1)[1].split(
            "\n  }, [indexIsCurrent, merge, target]);", 1
        )[0]
        assert "fetchData(target, null, control.signal, true, priority, false)" in ensure
        # The idle prefetch asks low priority; focus/keystroke (App.tsx) ask
        # the default high, so the prefetch cannot outrank a section switch.
        assert 'ensureSearchIndex("low")' in hook
        assert 'setSearchIndexState("failed")' in ensure
        assert "requestIdleCallback" in hook
        app = _web("App.tsx")
        assert "coverage.ensureSearchIndex();" in app
        assert "the function index could not be loaded." in app
        assert "use Retry above" not in app
        assert "coverage.searchIndexState" in app
        # The failure also joins the shell's failure line, whose Retry
        # re-reads the index, so a typed query can retry in place instead
        # of dead-ending at retyping. The open list carries the same retry
        # in its head, because the shell line sits below the topbar under
        # the list itself: naming a control the reader cannot reach while
        # the list is open left the typed query with no way onward except
        # closing the list and hunting below the bar for it.
        assert "coverage.searchIndexError" in app
        results = _web("components/SearchResults.tsx")
        assert 'aria-label="Retry loading the function index"' in results
        assert "onRetry" in results
        assert 'coverage.searchIndexState === "failed"' in app
        assert "() => coverage.ensureSearchIndex()" in app
        assert "setSearchIndexError(errorMessage(error))" in hook
        assert "(the function index could not be loaded)" in app


class TestSpaFetchDeadline:
    """Cancellation supplied by a component must keep the API deadline."""

    def test_deadline_and_component_cancellation_both_reach_fetch(self, tmp_path: Path) -> None:
        bun = shutil.which("bun")
        if bun is None:
            skip_or_fail_without_bun()
        script = tmp_path / "deadline.ts"
        api = (WEB_APP / "api.ts").resolve().as_uri()
        script.write_text(
            "import { fetchTargets } from "
            + json.dumps(api)
            + ";\n"
            + """const out = [];
for (const cause of ["deadline", "component"]) {
  const deadline = new AbortController();
  const component = new AbortController();
  const reason = new Error(cause);
  AbortSignal.timeout = (ms) => {
    if (ms !== 30000) throw new Error(`unexpected deadline ${ms}`);
    return deadline.signal;
  };
  globalThis.fetch = async (_url, options) => {
    const controller = cause === "deadline" ? deadline : component;
    controller.abort(reason);
    out.push([cause, options.signal.aborted, options.signal.reason === reason]);
    return new Response(JSON.stringify({ targets: [], unreadable: [] }));
  };
  await fetchTargets(component.signal);
}
console.log(JSON.stringify(out));
""",
            encoding="utf-8",
        )
        proc = subprocess.run(
            [bun, "run", str(script)], capture_output=True, text=True, timeout=60, check=False
        )
        assert proc.returncode == 0, proc.stderr
        assert json.loads(proc.stdout) == [
            ["deadline", True, True],
            ["component", True, True],
        ]


class TestSpaSectionDictionaryKeys:
    """Section names from a binary must survive both state-update callbacks."""

    def test_proto_name_survives_merge_and_reload(self, tmp_path: Path) -> None:
        bun = shutil.which("bun")
        if bun is None:
            skip_or_fail_without_bun()
        coverage = _web("hooks/useCoverage.ts")
        callbacks = re.findall(
            r"setSections\(\(current\) => \{(.*?)\n    \}\);", coverage, re.DOTALL
        )
        assert len(callbacks) == 2
        row = {
            "target": "T",
            "name": "__proto__",
            "va": 0,
            "size": 1,
            "fileOffset": 0,
            "unitBytes": 1,
            "columns": 1,
            "cells": [{"start": 0, "end": 1, "span": 1, "state": "none"}],
        }
        payload = json.dumps({"sections": {"__proto__": row}})
        script = tmp_path / "section-keys.ts"
        script.write_text(
            "function merge(current, payload) {"
            + callbacks[0]
            + "}\n"
            + "function reload(current) {"
            + callbacks[1]
            + "}\n"
            + "const payload = JSON.parse("
            + json.dumps(payload)
            + ");\n"
            + "const merged = merge({}, payload);\n"
            + "const reloaded = reload(payload.sections);\n"
            + "const noCells = JSON.parse(JSON.stringify(payload));\n"
            + 'delete noCells.sections["__proto__"].cells;\n'
            + "const kept = merge(merged, noCells);\n"
            + "console.log(JSON.stringify([Object.keys(merged), Object.keys(reloaded), "
            + 'kept["__proto__"]?.cells ?? null, reloaded["__proto__"]?.cells ?? null]));\n',
            encoding="utf-8",
        )
        proc = subprocess.run(
            [bun, "run", str(script)], capture_output=True, text=True, timeout=60, check=False
        )
        assert proc.returncode == 0, proc.stderr
        assert json.loads(proc.stdout) == [["__proto__"], ["__proto__"], row["cells"], None]


class TestBatchHugeIntegerVa:
    """A VA spelled past the interpreter's int digit limit is a 400, not a 500."""

    @pytest.mark.skipif(not HAS_DB, reason="no coverage documents")
    def test_a_5000_digit_va_is_rejected_not_crashed(self) -> None:
        """`json.loads` raises a plain ValueError past 4300 digits, not a
        JSONDecodeError, so the batch body's decode guard must catch it too:
        `{"vas":[999...]}` (5000 nines, well under the 64 KiB body cap) used to
        escape as a 500 where every other unparseable body answers 400.
        """
        from conftest import require_target, wsgi_post

        target = require_target()
        status, _headers, body = wsgi_post(
            f"/api/targets/{target}/functions",
            headers={"Content-Type": "application/json"},
            body=b'{"vas":[' + b"9" * 5000 + b"]}",
        )
        assert status.startswith("400"), status
        assert b"Body must be a JSON object" in body


class TestPackNonFiniteOffsets:
    """A NaN/Infinity cell offset must not announce address 0x0."""

    def test_non_finite_offsets_store_as_zero(self) -> None:
        """Run the shipped `packSection`: Float64Array holds NaN/Infinity,
        `base + NaN` is NaN and `hex(NaN)` renders `0x00000000`, so a cell
        whose document offset was unreadable announced address 0 beside every
        real address on the map. Finite offsets store exactly.
        """
        bun = shutil.which("bun")
        if bun is None:
            skip_or_fail_without_bun()
        pack_uri = (WEB_APP / "grid" / "pack.ts").resolve().as_uri()
        driver = (
            f"import {{ packSection }} from {json.dumps(pack_uri)};\n"
            "const p = packSection({cells: [\n"
            "  {start: NaN, end: NaN, span: 1, state: 'none', functions: []},\n"
            "  {start: Infinity, end: -Infinity, span: 1, state: 'none', functions: []},\n"
            "  {start: 16, end: 32, span: 1, state: 'none', functions: []}]});\n"
            "const flat = [...p.starts, ...p.ends];\n"
            "const bad = flat.some((v) => !Number.isFinite(v));\n"
            "if (bad || p.starts[2] !== 16 || p.ends[2] !== 32) {\n"
            "  console.error('FAIL', flat);\n"
            "  process.exit(1);\n"
            "}\n"
            "console.log('ok');\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "offsets.ts"
            script.write_text(driver, encoding="utf-8")
            proc = subprocess.run(
                [bun, "run", str(script)],
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
        assert proc.returncode == 0, f"packSection harness failed: {proc.stdout} {proc.stderr}"
        assert proc.stdout.strip() == "ok"


class TestPausedGcGateReachesTheWork:
    """The collector pause's perf claim must fail when the pause is removed.

    documents._current pauses the cyclic collector for the rebuild on the
    claim that allocation-triggered collections were once half the warm
    load. The pre-existing collector test only checked that a load
    restores the enabled state afterwards, which passes identically with
    the pause deleted. This class observes the collector inside the
    rebuild, with a work count rather than a wall-clock figure.

    The entry-state spy alone is a vacuous verdict for the claim it
    guards: it proves the collector was disabled when ``_rebuild`` was
    ENTERED, not that no collection ran while the rebuild allocated.
    A pause removed from the rebuild body after entry, or a nested
    ``gc.enable()`` inside it, re-enables collections for the rest of
    the load while this spy still reads ``[False]`` and passes the
    regression the pause exists to refuse. The cold arm below therefore
    also counts collections over the whole rebuild (``gc.get_stats``
    deltas): the pause's own claim is zero collections during the load,
    so the count — not the entry instant — is the verdict. The count
    is load-bearing only when the same allocations, run with the
    collector enabled, would have collected: the control arm disables
    the pause (nested case already disabled, so the control allocates
    under an explicit ``gc.enable()`` inside the spy) and must observe
    collections, or the fixture load is too small to decide anything
    and the gate fails by name rather than passing a pause that costs
    nothing to drop (section 3: no A/A, no planted slowdown seen).
    """

    def test_collector_is_paused_inside_a_cold_rebuild(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import gc

        from recoverage import documents

        directory = coverage_dir(tmp_path)
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(directory))
        monkeypatch.setattr(documents, "_STATE", None)
        # A load large enough that the enabled control below MUST collect:
        # the original two-cell fixture collected 0x even enabled (a handful
        # of frozen objects never crosses a generation-0 threshold), so the
        # paused zero proved nothing and deleting the pause passed. 60k
        # cells is the scale the pause was introduced for (``_current``'s
        # 116k-cell note) without paying a full large-load parse per run;
        # the control arm asserts the count actually moved, so a fixture
        # that stops collecting fails by name instead of passing silently.
        cells = [cell(i * 16, 16, "exact") for i in range(60_000)]
        write_coverage(
            directory,
            "GAME",
            {
                ".text": {
                    "va": 0x1000,
                    "size": 16 * 60_000,
                    "fileOffset": 0x200,
                    "unitBytes": 16,
                    "columns": 8,
                    "cells": cells,
                }
            },
        )
        seen_enabled: list[bool] = []
        real_rebuild = documents._rebuild

        def spy(db_dir: Path, key: object) -> object:
            seen_enabled.append(gc.isenabled())
            return real_rebuild(db_dir, key)  # type: ignore[arg-type]

        monkeypatch.setattr(documents, "_rebuild", spy)
        # The verdict is the collection count over the WHOLE rebuild, not
        # the entry instant the spy reads: a pause dropped after entry (or
        # a nested enable inside the body) still reads [False] at entry
        # while collections run for the rest of the load. ``gc.get_stats``
        # deltas are a work count, readable on every machine. The load is
        # the cold fixture above; whether it allocates enough to collect
        # when enabled is proven by the control arm below, not assumed.
        # Snapshot the counters immediately before the load (no spy setup
        # between the snapshot and the call), so the delta is the load's
        # own and a wrapping test's allocations cannot be folded into
        # either arm's verdict.
        gc.collect()
        before = [row["collections"] for row in gc.get_stats()]
        # The timed region is the parse inside ``_load``, not the rebuild's
        # entry: observing only at ``_rebuild``'s door passes a pause that
        # wraps the rebuild call but stops before the work -- e.g. a pause
        # moved inside ``_rebuild`` after its ``_load`` calls, or a second
        # load path outside the pause.  Observe inside ``_load`` itself, the
        # allocation-heavy parse the pause exists for, and require the
        # observation to have happened: a cold rebuild that never reached
        # ``_load`` judged nothing.
        seen_in_load: list[bool] = []
        real_read_cached = documents._read_cached

        def spy_read_cached(path: Path, digest: str) -> object:
            seen_in_load.append(gc.isenabled())
            return real_read_cached(path, digest)

        monkeypatch.setattr(documents, "_read_cached", spy_read_cached)
        documents.load_all(directory)
        during = [row["collections"] for row in gc.get_stats()]
        collected = sum(end - start for start, end in zip(before, during, strict=True))
        assert seen_enabled == [False], (
            f"rebuild ran with collector enabled={seen_enabled}; "
            "the pause was removed or never reached the work"
        )
        assert collected == 0, (
            f"rebuild collected {collected}x while supposedly paused; "
            "the pause does not cover the work it claims to skip"
        )
        assert seen_in_load and all(enabled is False for enabled in seen_in_load), (
            f"parse ran with collector enabled={seen_in_load}; "
            "the pause does not cover the load it exists for"
        )
        assert gc.isenabled() is True
        # Planted-control arm (the A/A the entry spy lacks): the same cold
        # load, forced to run with the collector enabled inside the spy,
        # must collect — otherwise the zero above proves only that this
        # fixture is too small to collect either way, and the gate would
        # pass with the pause deleted. Refuse that verdict by name; a
        # fixture that cannot collect needs a larger load, not a pass.
        monkeypatch.setattr(documents, "_STATE", None)
        del seen_enabled[:]
        del seen_in_load[:]

        def enabled_spy(db_dir: Path, key: object) -> object:
            seen_enabled.append(gc.isenabled())
            gc.enable()
            try:
                return real_rebuild(db_dir, key)  # type: ignore[arg-type]
            finally:
                gc.disable()

        monkeypatch.setattr(documents, "_rebuild", enabled_spy)
        # Zero the generation counters so the control load's allocations
        # cross a threshold on their own: without this the distance to the
        # next gen-0 collection is wherever the previous test left it, and
        # the same load collects or not by history. ``gc.freeze`` is not
        # used (it would exempt the load's own objects differently); a
        # plain collect moves every counter to a known start.
        gc.collect()
        before = [row["collections"] for row in gc.get_stats()]
        documents.load_all(directory)
        # Read the count while still inside the pause the control's
        # ``finally`` restored: ``load_all`` returns after ``_paused_gc``
        # exits (collector back on), and the list comprehension allocating
        # the ``during`` snapshot must not itself be the collection the
        # control counts. Capturing inside the spy (below) would be
        # cleaner still, but the enabled window is exactly the rebuild,
        # so reading immediately on return — before any further large
        # allocation — keeps the measurement on the load. The gate's own
        # allocations here are two 3-element lists: they cannot cross a
        # gen-0 threshold the 60k-cell load just reset repeatedly.
        during = [row["collections"] for row in gc.get_stats()]
        control = sum(end - start for start, end in zip(before, during, strict=True))
        assert seen_enabled == [False], (
            f"control rebuild entered with collector enabled={seen_enabled}; "
            "the pause never reached the work, so the control decides nothing"
        )
        assert seen_in_load and all(enabled is True for enabled in seen_in_load), (
            f"control parse ran with collector enabled={seen_in_load}; "
            "the parse spy never saw the enabled control, so it decides nothing"
        )
        assert control > 0, (
            "control load collected 0x with the collector enabled, so the "
            "paused zero above decides nothing: the fixture load is too "
            "small to collect either way and this gate needs a larger load"
        )
        assert gc.isenabled() is True

    def test_collector_is_paused_inside_the_context_manager(self) -> None:
        import gc

        from recoverage import documents

        was = gc.isenabled()
        try:
            with documents._paused_gc():
                assert gc.isenabled() is False
            assert gc.isenabled() is was
        finally:
            if was and not gc.isenabled():
                gc.enable()


class TestPruneDoesNotDeleteARefreshedSlot:
    """A prune verdict taken from a scan stat must not delete a refreshed slot.

    The parse cache directory is shared across processes (``serve``, the
    CLI, the ops worker under one account). A sibling process can rewrite
    a slot -- ``Path.replace`` of a fresh temp over the same deterministic
    slot name -- between this process's prune scan stat and the unlink the
    stale verdict calls for. Unconditional unlink deleted the fresh slot.
    The unlink now re-stats against the identity the scan judged (inode,
    mtime, size) and leaves a changed file for the next sweep.
    """

    def test_a_slot_refreshed_after_the_scan_survives_the_sweep(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import time

        from recoverage import documents

        root = tmp_path / "cache"
        root.mkdir()
        slot_a = root / ("a" * 64 + ".json")
        slot_b = root / ("b" * 64 + ".json")
        slot_a.write_text("{}")
        slot_b.write_text("{}")
        now = time.time()
        os.utime(slot_a, (now - 100, now - 100))
        os.utime(slot_b, (now, now))
        monkeypatch.setattr(documents, "_CACHE_MAX_SLOTS", 1)

        real_unlink = documents._unlink_if_unchanged

        def refreshing_unlink(path, what, *, ino, mtime_ns, size):  # type: ignore[no-untyped-def]
            if Path(path) == slot_a:
                fresh = root / "refresh.tmp"
                fresh.write_text('{"fresh":1,"pad":"xxxxxxxxxx"}')
                fresh.replace(slot_a)
            return real_unlink(path, what, ino=ino, mtime_ns=mtime_ns, size=size)

        monkeypatch.setattr(documents, "_unlink_if_unchanged", refreshing_unlink)
        documents._prune(root)

        assert slot_a.exists(), "prune deleted the slot a sibling had just refreshed"
        assert "fresh" in slot_a.read_text()
        assert slot_b.exists()

    def test_a_document_rewritten_between_stat_and_read_is_not_filed_under_the_old_stat(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A rebuild committing mid-load must not strand the new bytes under the old key.

        ``_current`` stats the directory, then ``_load`` reads it.  A writer
        landing between the two left ``_STATE`` keyed by the pre-read stat
        while ``version_rows`` paired that stat's size with the new digest;
        the next request's key matched the stale filing, so ``_load``'s stat
        arm handed back the mis-filed snapshot forever -- the new build
        never served until a restart, and the version row lied about its
        size in between.  The post-read re-stat rebuilds once, re-filing
        the same snapshot (digest arm, no re-parse) under the live key.
        """
        from recoverage import documents

        def sections(size: int) -> dict[str, dict[str, Any]]:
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

        directory = _coverage_dir(tmp_path, monkeypatch)
        write_coverage(directory, "GAME", sections(64))
        first = documents.load_all(directory)["GAME"]
        assert first.sections[".text"].size == 64

        real_load = documents._load
        rewritten = False

        def rewriting_load(path: Path, target: str, stat: Any, old: Any) -> Any:
            nonlocal rewritten
            if target == "GAME" and not rewritten:
                rewritten = True
                write_coverage(directory, "GAME", sections(128))
            return real_load(path, target, stat, old)

        monkeypatch.setattr(documents, "_load", rewriting_load)
        monkeypatch.setattr(documents, "_STATE", None)
        snapshots = documents.load_all(directory)
        assert rewritten
        assert snapshots["GAME"].sections[".text"].size == 128
        digest, size = next(
            (row[1], row[2])
            for row in documents.versions(directory)
            if row[0] == "coverage-GAME.toml"
        )
        assert (size, digest) == ((directory / "coverage-GAME.toml").stat().st_size, digest)
        # The digest arm re-filed the snapshot rather than re-parsing, and
        # the next load is the unchanged-directory fast path.
        assert documents.load_all(directory)["GAME"] is snapshots["GAME"]

    def test_a_write_at_the_cap_without_junk_runs_no_sweep(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The sweep stats every slot per write: 64 full scans per cold load.

        A rewrite of an existing slot at exactly the cap can neither evict
        nor leave junk, so its write pays one name listing instead.  Junk
        (a stale temp) or an over-cap count re-arms the sweep, so a steady
        state never strands either.
        """
        import time

        from recoverage import documents

        monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
        root = documents.cache_dir()
        assert root is not None
        root.mkdir(parents=True)
        monkeypatch.setattr(documents, "_CACHE_MAX_SLOTS", 2)
        document = tmp_path / "coverage-GAME.toml"
        documents._write_cached(document, "d" * 64, {"version": 1})
        documents._write_cached(tmp_path / "coverage-ZGAME.toml", "d" * 64, {"version": 1})
        suffix = "." + "json"
        assert len(list(root.glob("*" + suffix))) == 2

        sweeps = 0
        real_prune = documents._prune

        def counting_prune(prune_root: Path) -> None:
            nonlocal sweeps
            sweeps += 1
            real_prune(prune_root)

        monkeypatch.setattr(documents, "_prune", counting_prune)
        documents._write_cached(document, "d" * 64, {"version": 1})
        assert sweeps == 0, (
            "a rewrite at the cap swept the whole directory; the counter is "
            "wired (the junk and over-cap arms below must move it to 1 and 2)"
        )
        # A non-finite float has no JSON spelling either: TOML `inf`/`nan`
        # must parse (uncached), never write an `Infinity` token into the
        # slot or raise out of the write that triggered the parse.
        documents._write_cached(document, "e" * 64, {"reading": float("inf")})
        documents._write_cached(document, "f" * 64, {"reading": float("nan")})
        for slot in root.glob("*.json"):
            body = slot.read_text(encoding="utf-8")
            assert "Infinity" not in body and "NaN" not in body, body

        stale = root / "killed-write.tmp"
        stale.write_bytes(b"{")
        old = time.time() - documents._STALE_TMP_SECONDS - 60
        os.utime(stale, (old, old))
        documents._write_cached(document, "d" * 64, {"version": 1})
        assert sweeps == 1, "junk in the cache directory did not re-arm the sweep"
        assert not stale.exists(), "the sweep armed by junk left the stale temp"

        documents._write_cached(tmp_path / "coverage-NEW.toml", "d" * 64, {"version": 1})
        assert sweeps == 2, "an over-cap count did not re-arm the sweep"
        assert len(list(root.glob("*" + suffix))) == 2


class TestPruneKeepsExactlyTheFullSortSurvivors:
    """The bounded heap in ``documents._prune`` keeps the newest slots.

    ``_prune`` states its contract as an exact set: the newest
    ``_CACHE_MAX_SLOTS`` slots by ``(mtime_ns, name)``, name breaking an
    mtime tie so the survivor set does not depend on directory listing
    order (``documents._prune``). A full sort is the scalar reference for
    that set; the heap must agree with it on every lane -- including the
    tie lane, where a candidate that merely equals the weakest kept slot
    must not displace it, and the fewer-rows-than-cap lane, where nothing
    is evicted. The two neighbouring classes pin the refreshed-slot race
    and a bad clock; neither pins which slots survive. Planted fault:
    comparing on mtime alone (``candidate[0] > kept[0][0]``) keeps the
    first-seen name of a tied tick and drops the stronger name the
    reference keeps, failing the tie cases here.

    The seeded trials above judge survivors against the stamps on disk,
    but ``scandir`` order is the filesystem's, not the stream's: an
    mtime-only comparison drops a stronger tied name only when the
    weaker name is scanned first, so on a listing that happens to scan
    strongest-first every seeded trial can agree with the reference
    while the fault stands (11 of 80 orderings catch it in simulation).
    The decisive lane below removes that coin flip by construction:
    it observes the actual ``scandir`` order first and requires the
    first-scanned tied name to differ from the strongest, so the
    candidate the contract keeps arrives AFTER the cap is already
    filled by a weaker tied name -- the exact arrival the mtime-only
    fault refuses. A filesystem scanning strongest-first for every
    candidate name set refuses the lane by name rather than passing
    it, so the verdict never rests on an unchecked listing order.
    """

    def test_prune_keeps_the_newest_slots_by_mtime_then_name(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Seeded by a fixed stream so the cases are the same on every run;
        # the reference is recomputed from the stamps actually written,
        # not from the stream, so a filesystem that rounds a stamp is
        # still judged against the stamps on disk.
        import random

        from recoverage import documents

        rnd = random.Random(20261211)
        base_ns = 1_700_000_000_000_000_000
        suffix = documents._SLOT_SUFFIX
        slot_len = documents._SLOT_HEX_CHARS + len(suffix)
        for trial in range(40):
            cap = rnd.choice([1, 2, 3, 5])
            count = rnd.randint(0, 2 * cap + 3)
            root = tmp_path / f"prune-{trial}"
            root.mkdir()
            for _ in range(count):
                name = f"{rnd.getrandbits(256):0{documents._SLOT_HEX_CHARS}x}{suffix}"
                if len(name) != slot_len or (root / name).exists():
                    continue
                slot = root / name
                slot.write_text("{}")
                # Ties are the point: most stamps share one of a handful
                # of ticks, so the name tie-break decides the survivors.
                stamp_ns = base_ns + rnd.choice([0, 0, 1, 2, 10]) * 1_000_000
                os.utime(slot, ns=(stamp_ns, stamp_ns))
            ranked = sorted((slot.stat().st_mtime_ns, slot.name) for slot in root.iterdir())
            want = {name for _, name in ranked[-cap:]} if cap else set()
            monkeypatch.setattr(documents, "_CACHE_MAX_SLOTS", cap)
            documents._prune(root)
            got = {slot.name for slot in root.iterdir()}
            assert got == want, (
                f"trial {trial} (cap={cap}): prune survivors differ from the "
                f"full-sort reference: kept={sorted(got)}, want={sorted(want)}"
            )

    def test_prune_displaces_a_weaker_tied_name_seen_first(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Decisive tie lane: cap 1, one tick, strongest arrives late.

        Every slot shares one mtime tick, so the survivor under the
        ``(mtime_ns, name)`` contract is the strongest name alone.
        ``scandir`` order is the filesystem's (hash order on ext4,
        creation order elsewhere), so creation order cannot be assumed:
        the lane observes the real scan order and searches name sets
        until the first-scanned name is NOT the strongest. Then the
        cap is already filled by a weaker tied name when the strongest
        arrives, and an mtime-only comparison
        (``candidate[0] > kept[0][0]``) never displaces it -- it keeps
        the first-scanned name and fails here. No decisive name set in
        bounded tries refuses by name instead of passing, so the
        verdict never rests on an unchecked listing order.
        """
        from recoverage import documents

        suffix = documents._SLOT_SUFFIX
        hexchars = documents._SLOT_HEX_CHARS
        stamp_ns = 1_700_000_000_000_000_000
        decisive: tuple[Path, list[str], str] | None = None
        for attempt in range(50):
            root = tmp_path / f"prune-tie-decisive-{attempt}"
            root.mkdir()
            names = [f"{attempt * 10 + i:0{hexchars}x}{suffix}" for i in range(6)]
            for name in names:
                slot = root / name
                slot.write_text("{}")
                os.utime(slot, ns=(stamp_ns, stamp_ns))
            scanned = [entry.name for entry in os.scandir(root)]
            if scanned and scanned[0] != max(names):
                decisive = (root, names, scanned[0])
                break
        assert decisive is not None, (
            "no candidate name set scanned weakest-first in 50 tries, so "
            "the decisive tie arrival was never presented to the heap; "
            "refusing the verdict rather than passing it"
        )
        root, names, first_seen = decisive
        strongest = max(names)
        # The names really are tied on disk, or the name tie-break
        # decides nothing and the lane is vacuous.
        stamps = {slot.stat().st_mtime_ns for slot in root.iterdir()}
        assert len(stamps) == 1, f"the tied lane was not tied on disk: {stamps}"
        monkeypatch.setattr(documents, "_CACHE_MAX_SLOTS", 1)
        documents._prune(root)
        got = {slot.name for slot in root.iterdir()}
        assert got == {strongest}, (
            f"cap-1 prune on one tick kept {sorted(got)}, want the strongest "
            f"name {strongest} (first scanned was the weaker {first_seen}): "
            "a weaker tied name seen first was never displaced, which is "
            "the mtime-only comparison failing its lane"
        )


class TestPruneToleratesAClockNoFloatCanHold:
    """``math.isfinite`` raises before it can answer on a huge clock.

    ``10**400`` overflows a float (OverflowError) and a string clock is a
    TypeError; guarding only the ``divmod`` left both escaping the sweep
    whose contract is best-effort deletion.  A non-finite or unrepresentable
    wall clock must skip the prune, not abort the write that triggered it.
    """

    def test_a_clock_past_float_range_skips_the_sweep(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import os
        import time

        from recoverage import documents

        root = tmp_path / "cache"
        root.mkdir()
        # A stale orphaned tmp file a working sweep deletes (see the
        # contrast at the end). Seeding it makes "skips the sweep"
        # observable: without it, a prune that deleted everything, or
        # nothing, against an empty/short-lived directory passes the
        # must-not-raise loop below either way.
        stale_tmp = root / "orphan.tmp"
        stale_tmp.write_text("x", encoding="utf-8")
        stale = time.time() - 10_000_000
        os.utime(stale_tmp, (stale, stale))
        from decimal import Decimal

        for bad in (10**400, "now", None, float("nan"), float("inf"), Decimal("1700000000.5")):
            monkeypatch.setattr(documents.clock, "wall_time", lambda bad=bad: bad)
            documents._prune(root)  # must not raise
            assert stale_tmp.exists(), f"prune with clock {bad!r} deleted past its guard"
        # Contrast: with a real clock the same sweep does delete it, so
        # the survival above is the guard skipping, not a dead sweep.
        monkeypatch.setattr(documents.clock, "wall_time", time.time)
        documents._prune(root)
        assert not stale_tmp.exists(), "a working prune left the stale tmp behind"


class TestPruneFutureStampedSlotsRankOldest:
    """A future mtime is untrusted, never the newest evidence.

    One slot stamped ten years ahead (a restored tree, a skewed
    filesystem clock, a ``touch``) keyed the prune heap on its raw
    stamp, outranked every real slot on every sweep, and was therefore
    immortal: the cap evicted the oldest REAL slot in its place, sweep
    after sweep.  The heap keys it at the epoch instead -- the same
    future-stamp refusal the health probe makes -- while the raw stamp
    still rides the tuple for the unlink identity check.
    """

    def test_a_future_stamped_oldest_slot_is_evicted_first(self, tmp_path: Path) -> None:
        import os
        import time

        from recoverage import documents

        root = tmp_path / "cache"
        root.mkdir()
        cap = documents._CACHE_MAX_SLOTS
        now = time.time()
        names: list[str] = []
        for i in range(cap + 1):
            slot = root / f"{i:064x}.json"
            slot.write_bytes(b"x")
            names.append(slot.name)
            stamped = now - (cap - i) * 10
            os.utime(slot, (stamped, stamped))
        # The OLDEST real slot, carrying a future stamp instead.
        os.utime(root / names[0], (now + 10 * 365 * 86400,) * 2)
        documents._prune(root)
        survivors = {p.name for p in root.glob("*.json")}
        assert names[0] not in survivors, "future-stamped slot outranked real slots"
        assert names[cap] in survivors, "the newest real slot was evicted instead"
        assert len(survivors) == cap

    def test_a_future_stamped_temp_is_not_reaped_by_age(self, tmp_path: Path) -> None:
        """The temp arm names a future stamp instead of age-judging it.

        A writer paused across a forward clock step must not have its
        temp reaped on a negative age misread; the sweep skips and logs
        it.  Contrast at the end: the same temp stamped stale IS reaped.
        """
        import os
        import time

        from recoverage import documents

        root = tmp_path / "cache"
        root.mkdir()
        future_tmp = root / "live.tmp"
        future_tmp.write_bytes(b"x")
        future = time.time() + 86_400
        os.utime(future_tmp, (future, future))
        documents._prune(root)
        assert future_tmp.exists(), "future-stamped temp was reaped by age"
        stale = time.time() - documents._STALE_TMP_SECONDS - 60
        os.utime(future_tmp, (stale, stale))
        documents._prune(root)
        assert not future_tmp.exists(), "the same temp stamped stale was not reaped"


class TestRelativePatternsMemoSkipsTheResolve:
    """The per-root memo must spare the repeat ``Path.resolve`` walk.

    ``_relative_patterns`` exists because ``snapshot_set`` runs it per
    failure per request over one root, and a resolve is a symlink walk
    per call while a stat is not. No gate held that claim: deleting the
    memo (resolving on every call) passed every test, because the
    OUTPUT is identical -- only the work differs. The gate is a work
    count, in the shape ``TestPausedGcGateReachesTheWork`` uses for the
    collector pause: a counted ``Path.resolve`` over a warmed root,
    with the cold arm as its own A/A control (the counter must see the
    resolve the warm arm then spares, so a counter that never fires
    reads inconclusive rather than green).
    """

    def test_a_warmed_root_resolves_no_more(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from recoverage import documents

        root = tmp_path.resolve()
        # A fresh root the memo cannot already hold, so the cold arm
        # below is a genuine first resolve and not a hit on a root an
        # earlier test warmed.
        monkeypatch.setattr(documents, "_RELATIVE_CACHE", None)

        resolves = 0
        real_resolve = Path.resolve

        def counting_resolve(self: Path, *args: Any, **kwargs: Any) -> Path:
            nonlocal resolves
            if self == root:
                resolves += 1
            return real_resolve(self, *args, **kwargs)

        monkeypatch.setattr(Path, "resolve", counting_resolve)

        # Cold arm (the A/A control): a first call for this root must
        # resolve it -- the counter has to move, or the warm arm below
        # passes on a counter that never fires.
        cold = documents._relative_patterns(root)
        assert resolves == 1, (
            "the cold arm resolved zero times, so the counter decides nothing: "
            "the memo may already hold this root or the count is not wired"
        )
        assert cold, "an empty pattern set decides nothing"

        # Warm arm: the repeat call for the same root (same stat) must
        # not resolve again, and must return the very patterns the cold
        # arm built -- a fresh compile would spell the same strings, so
        # identity is what separates a memo hit from a rebuild.
        resolves = 0
        warm = documents._relative_patterns(root)
        assert warm is cold, "the repeat call rebuilt the patterns instead of reusing the memo"
        assert resolves == 0, (
            "the warm arm resolved the root again, so the memo no longer "
            "spares the walk it exists to spare"
        )

        # The memo's whole point is the output, so pin it too: a root
        # repeated through ``relative_text`` rewrites under a spelling
        # the cold arm compiled.
        assert documents.relative_text(f"{root}/src/f.c:2", root) == "src/f.c:2"
        assert resolves == 0, "relative_text resolved the root outside the memo"


class TestRelativePatternsReStatsUnderTheLock:
    """A waiter must not file patterns rebuilt for a replaced root under
    the fingerprint it statted before waiting for the memo lock.

    ``_relative_patterns`` stats the root, then waits for
    ``_RELATIVE_CACHE_LOCK`` to build. If the root directory is
    replaced (new inode) while a caller waits, and another caller
    builds and publishes the new fingerprint first, the waiter's
    recheck sees its old fingerprint miss and rebuilds -- but
    ``resolve()`` in the build reads the NEW directory, so filing
    under the old fingerprint pairs new spellings with a fingerprint
    no stat of the current root returns: the entry can never hit and
    every later call rebuilds. This drives that interleaving
    deterministically: the victim is parked just after its stat, the
    root is replaced and built by the main thread, and the released
    victim must publish (or hit) the current fingerprint, never its
    stale one. Planted fault: dropping the re-stat under the lock
    files the victim's fingerprint and the hit recheck below misses.
    """

    def test_a_waiter_whose_root_was_replaced_files_the_current_fingerprint(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import threading

        from recoverage import documents

        root = tmp_path / "proj"
        root.mkdir()
        monkeypatch.setattr(documents, "_RELATIVE_CACHE", None)
        parked = threading.Event()
        release = threading.Event()
        victim: dict[str, threading.Thread] = {}
        real_stat = Path.stat

        def parking_stat(self: Path, *args: Any, **kwargs: Any) -> Any:
            result = real_stat(self, *args, **kwargs)
            if (
                self == root
                and threading.current_thread() is victim.get("thread")
                and not parked.is_set()
            ):
                parked.set()
                assert release.wait(timeout=10)
            return result

        def run_victim() -> None:
            victim["thread"] = threading.current_thread()
            documents._relative_patterns(root)

        monkeypatch.setattr(Path, "stat", parking_stat)
        thread = threading.Thread(target=run_victim)
        victim["thread"] = thread
        # Read the memo inside the try, before ``undo()`` restores the
        # ``None`` this test replaced it with: the verdict is on the
        # entry the victim left, judged against a stat taken after.
        cached: Any = None
        current: Any = None
        hit_current = False
        try:
            thread.start()
            assert parked.wait(timeout=10), "the victim never parked after its stat"
            # Replace the directory under the parked victim: new inode,
            # new fingerprint, then build and publish it first.
            root.rename(tmp_path / "proj-old")
            root.mkdir()
            current = documents._relative_patterns(root)
            release.set()
            thread.join(timeout=10)
            assert not thread.is_alive(), "the victim never finished"
            cached = documents._RELATIVE_CACHE
            hit_current = documents._relative_patterns(root) is current
        finally:
            release.set()
            monkeypatch.undo()
        # The victim either hit the main thread's entry or filed its
        # own under the current stat -- either way the memo's
        # fingerprint is the one a stat of the root now returns, and
        # the next call is a hit (same patterns object), not a rebuild
        # of an entry that could never match.
        assert cached is not None and cached[0] == root
        st = root.stat()
        assert cached[1] == (
            documents.stat_identity(st, str(root)),
            st.st_mtime_ns,
            st.st_ctime_ns,
        ), (
            "the memo files a fingerprint no stat of the current root "
            "returns, so the entry can never hit"
        )
        assert hit_current, "the next call rebuilt an entry that should have hit"


def _load_license_inventory() -> Any:
    """`tools/license_inventory.py` as a module, loaded the way the supply-chain
    gate loads it (``_license_inventory_module``), so this file can hold the
    record-reading arms to the equivalence the gate's verdict depends on."""
    import importlib.util

    path = Path(__file__).resolve().parents[1] / "tools" / "license_inventory.py"
    spec = importlib.util.spec_from_file_location("license_inventory", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestRecordRowReadsAsDistFilesReadsIt:
    """``_declared_license``'s RECORD arm must answer as ``dist.files`` does.

    The arm reads the shipped RECORD text instead of ``dist.files`` (which
    re-reads and re-parses it per access). That is a speed claim only if the
    two readings agree: RECORD is CSV and ``importlib.metadata`` parses it
    as CSV, so a first-field ``split(",")`` reads a quoted path back as
    ``"capstone-.../LICENSE..."`` (or ``"weird`` for a comma in the name) --
    never ending in the license suffix -- and the gate answered "" (no
    license declared) for a distribution whose license file the
    ``dist.files`` arm and the stale-entry gate both find present. No real
    distribution in the resolved tree quotes a RECORD row today, so the
    planted rows below are the only witnesses; the unquoted arm is checked
    against the same suffix, never as a bare non-empty.
    """

    def test_quoted_and_comma_paths_answer_as_the_files_arm_does(self) -> None:
        module = _load_license_inventory()
        license_id, path = module._UNDECLARED_METADATA["capstone"]
        tail = module._after_dist_info(path)
        shipped = f"capstone-5.0.9.dist-info/{tail}"

        class _File:
            def __str__(self) -> str:
                return shipped

        class _Dist:
            """A capstone stand-in: RECORD text in, ``files`` out, nothing else."""

            def __init__(self, record: str | None) -> None:
                self._record = record
                self.metadata = {"Name": "capstone"}

            def read_text(self, name: str) -> str | None:
                return self._record if name == "RECORD" else None

            @property
            def files(self) -> list[_File]:
                return [_File()]

        quoted = f'"{shipped}",sha256=abc,120\n'
        comma = f'"weird,{shipped}",sha256=abc,120\n'
        plain = f"{shipped},sha256=abc,120\n"
        absent = "other.txt,sha256=abc,1\n"
        for record, want in (
            (quoted, license_id),
            (comma, license_id),
            (plain, license_id),
            (absent, ""),
            ("", ""),
        ):
            got = module._declared_license(_Dist(record))
            assert got == want, f"RECORD {record!r} answered {got!r}, want {want!r}"
        # The no-RECORD arm is the reference the rows above must match:
        # the same shipped path through ``files`` answers the license.
        assert module._declared_license(_Dist(None)) == license_id


class TestLicenseWalkReadsMetadataOnce:
    """The inventory walk pays one metadata parse and one RECORD read per dist.

    ``inventory()`` reads ``dist.metadata`` once and hands that parse to
    ``_license_of``/``_declared_license``; the RECORD arm reads the raw
    RECORD text once instead of ``dist.files`` (which re-reads and
    re-parses RECORD on every access). Both are speed claims with no
    gate: dropping the pass-down (re-reading ``dist.metadata`` per
    lookup) or falling back to ``dist.files`` keeps every license
    answer identical, so the correctness gates above pass while the
    re-parses return. This class counts the reads through the real
    ``inventory()`` path over counting stand-ins, with the exact-count
    assertions as the control that the counters fire. Planted faults:
    ``inventory()`` calling ``_license_of(dist)`` without its parse
    (metadata reads double) or the RECORD arm reading ``dist.files``
    while RECORD is present (files reads appear) both fail here.
    """

    def test_one_metadata_parse_and_one_record_read_per_distribution(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        module = _load_license_inventory()
        license_id, path = module._UNDECLARED_METADATA["capstone"]
        shipped = f"capstone-5.0.9.dist-info/{module._after_dist_info(path)}"

        class _CountingDist:
            """A stand-in whose every metadata/RECORD/files read is counted."""

            def __init__(self, metadata: dict[str, str], record: str | None) -> None:
                self._metadata = metadata
                self._record = record
                self.version = "1.0"
                self.metadata_reads = 0
                self.record_reads = 0
                self.files_reads = 0

            @property
            def metadata(self) -> dict[str, str]:
                self.metadata_reads += 1
                return self._metadata

            def read_text(self, name: str) -> str | None:
                self.record_reads += 1
                return self._record if name == "RECORD" else None

            @property
            def files(self) -> list[str]:
                self.files_reads += 1
                return [shipped]

        capstone = _CountingDist({"Name": "capstone"}, f"{shipped},sha256=abc,120\n")
        plain = _CountingDist({"Name": "plainpkg", "License-Expression": "MIT"}, None)
        monkeypatch.setattr(module, "declared_roots", list)
        monkeypatch.setattr(module, "_walk", lambda _roots: [capstone, plain])

        entries = module.inventory()

        assert [(entry.name, entry.license) for entry in entries] == [
            ("capstone", license_id),
            ("plainpkg", "MIT"),
        ]
        for dist in (capstone, plain):
            assert dist.metadata_reads == 1, (
                f"{dist._metadata['Name']} paid {dist.metadata_reads} metadata "
                "parses: the one parse inventory() read was not handed down"
            )
            assert dist.files_reads == 0, (
                f"{dist._metadata['Name']} read dist.files, which re-parses "
                "RECORD per access, while the RECORD arm answers"
            )
        assert capstone.record_reads == 1, (
            f"capstone paid {capstone.record_reads} RECORD reads for its "
            "declared-license check, want the single raw read"
        )
        assert plain.record_reads == 0, (
            "a distribution with a declared license paid a RECORD read its lookup never needs"
        )


class TestMethodProbeTracksLateRoutes:
    """The 405 probe must see routes registered after webapp imported.

    The probe was a snapshot built once at import, so a route registered
    later -- a WSGI host mounting on the shared app, a test fixture
    route -- was invisible to it: ``_allowed_methods`` answered from a
    stale table and a miss on the late route read as 404 where the real
    router serves it. The probe now rebuilds when the route tuple moves,
    swapping the whole router atomically.
    """

    def test_a_route_registered_after_import_joins_the_probe(self) -> None:

        import recoverage.webapp as webapp
        from recoverage.server import app

        before = webapp._method_probe()
        before_routes = webapp._METHOD_PROBE_ROUTES

        @app.route("/late-probe-fixture", method="GET")
        def _late():
            return "ok"

        try:
            after = webapp._method_probe()
            assert after is not before, "probe did not rebuild after a late registration"
            assert tuple(app.routes) == webapp._METHOD_PROBE_ROUTES
            # The late route is in the rebuilt probe: its GET matches the
            # fixture handler itself. (A POST matches the catch-all that
            # _allowed_methods then interrogates for the verb list, so the
            # 405 verdict is _allowed_methods' output, not the matcher's.)
            target, _args = after.match(
                {"REQUEST_METHOD": "GET", "PATH_INFO": "/late-probe-fixture"}
            )
            assert target is _late
        finally:
            app.routes.remove(app.routes[-1])
            # Rebuild the probe back to the pre-fixture table so later
            # tests in this process see the production route set.
            webapp._method_probe()
            assert before_routes == webapp._METHOD_PROBE_ROUTES

    def test_a_route_swapped_at_the_same_count_rebuilds_the_probe(self) -> None:
        """Remove-then-add keeps the length; the tuple compare notices.

        Keyed on count alone, the swapped-in route stayed invisible to
        the probe (404 where the real router serves it) and the route it
        replaced kept answering: the same wrong answers the late-route
        case above exists to prevent, one mutation later.
        """
        import recoverage.webapp as webapp
        from recoverage.server import app

        webapp._method_probe()
        baseline = tuple(app.routes)

        @app.route("/swap-probe-fixture-a", method="GET")
        def _first():
            return "a"

        try:
            webapp._method_probe()
            app.routes.remove(app.routes[-1])

            @app.route("/swap-probe-fixture-b", method="POST")
            def _second():
                return "b"

            try:
                probe = webapp._method_probe()
                target, _args = probe.match(
                    {"REQUEST_METHOD": "POST", "PATH_INFO": "/swap-probe-fixture-b"}
                )
                assert target is _second, "probe kept serving the swapped-out route"
            finally:
                app.routes.remove(app.routes[-1])
        finally:
            webapp._method_probe()
            assert tuple(app.routes) == baseline
            assert baseline == webapp._METHOD_PROBE_ROUTES


class TestMethodProbeSnapshotIsTakenBeforeTheBuild:
    """A registration during the probe build must not be filed under it."""

    def test_a_route_registered_during_the_build_joins_the_next_probe(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import recoverage.webapp as webapp
        from recoverage.server import app

        real_build = webapp._build_method_probe

        def registering_build(routes: object) -> object:
            built = real_build(routes)  # ty: ignore[invalid-argument-type]
            app.route("/probe-race-fixture", method="GET")(lambda: "ok")
            return built

        webapp._METHOD_PROBE = None
        webapp._METHOD_PROBE_ROUTES = ()
        monkeypatch.setattr(webapp, "_build_method_probe", registering_build)
        try:
            webapp._method_probe()
            assert len(webapp._METHOD_PROBE_ROUTES) != len(app.routes)
            monkeypatch.undo()
            target, _args = webapp._method_probe().match(
                {"REQUEST_METHOD": "GET", "PATH_INFO": "/probe-race-fixture"}
            )
            assert target is not None
        finally:
            monkeypatch.undo()
            app.routes.remove(app.routes[-1])
            webapp._METHOD_PROBE = None
            webapp._METHOD_PROBE_ROUTES = ()
            webapp._method_probe()

    def test_concurrent_cold_readers_build_the_probe_once(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A herd of first readers must not each rebuild the probe.

        The fast path takes no lock, so N threads arriving on a cold probe
        each saw the miss and each rebuilt it: the build walks every route,
        and the two globals were published unlocked, so a slower stale
        build could publish last over a fresher one.  The rebuild is
        serialized (double-checked under ``_METHOD_PROBE_LOCK``): one build
        serves the herd, and every reader leaves holding the probe the
        route tuple names.
        """
        import threading
        import time

        import recoverage.webapp as webapp

        real_build = webapp._build_method_probe
        builds: list[int] = []
        builds_lock = threading.Lock()

        def counting_build(routes: object) -> object:
            with builds_lock:
                builds.append(1)
            time.sleep(0.05)
            return real_build(routes)  # ty: ignore[invalid-argument-type]

        webapp._METHOD_PROBE = None
        webapp._METHOD_PROBE_ROUTES = ()
        monkeypatch.setattr(webapp, "_build_method_probe", counting_build)
        barrier = threading.Barrier(8)

        def worker() -> None:
            barrier.wait(timeout=10)
            webapp._method_probe()

        threads = [threading.Thread(target=worker) for _ in range(8)]
        try:
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=10)
            assert [t for t in threads if t.is_alive()] == [], "worker thread wedged"
            assert len(builds) == 1, f"cold readers built the probe {len(builds)} times"
        finally:
            monkeypatch.undo()
            webapp._METHOD_PROBE = None
            webapp._METHOD_PROBE_ROUTES = ()
            webapp._method_probe()


class TestMethodProbePublicationIsAtomic:
    """The probe pair is published and read as one critical section.

    ``_METHOD_PROBE`` / ``_METHOD_PROBE_ROUTES``
    are two globals a reader must see consistently. Unlocked, a reader
    could read the probe before a concurrent rebuild and the route tuple
    after it, pass the freshness comparison on the NEW tuple and return
    the OLD probe -- answering 404/405 for a route the real router serves.
    This drives that interleaving deterministically from inside the build
    the reader takes: the rebuild registers a route and swaps the globals
    while a second thread is parked in ``_method_probe``; the parked
    reader must never be served the pre-registration probe for the new
    route. Planted fault: dropping the lock (or reading the globals
    outside it) lets the parked reader return the stale probe and the
    ``match`` below raises ``HTTPError`` 404.
    """

    def test_a_reader_parked_during_a_rebuild_is_never_served_the_stale_probe(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import threading

        import recoverage.webapp as webapp
        from recoverage.server import app

        webapp._method_probe()  # warm the memo
        parked = threading.Event()
        release = threading.Event()
        real_build = webapp._build_method_probe
        builds = 0

        def parking_build(routes: object) -> object:
            nonlocal builds
            builds += 1
            built = real_build(routes)  # ty: ignore[invalid-argument-type]
            if builds == 1:
                # Hold the builder inside the build (lock held) while the
                # reader thread enters _method_probe; the reader must
                # block on the lock, not observe a half-published pair.
                parked.set()
                assert release.wait(timeout=10)
                app.route("/atomic-fixture", method="GET")(lambda: "ok")
            return built

        monkeypatch.setattr(webapp, "_build_method_probe", parking_build)
        webapp._METHOD_PROBE = None
        webapp._METHOD_PROBE_ROUTES = ()
        result: dict[str, object] = {}

        def reader() -> None:
            try:
                result["probe"] = webapp._method_probe()
            except BaseException as exc:
                result["error"] = exc

        try:
            builder = threading.Thread(target=webapp._method_probe)
            builder.start()
            assert parked.wait(timeout=10)
            reader_thread = threading.Thread(target=reader)
            reader_thread.start()
            # Give the reader its chance to race the lock; bounded, and the
            # assertion is on the probe it is served, not on timing.
            release.set()
            builder.join(timeout=10)
            reader_thread.join(timeout=10)
            assert not builder.is_alive() and not reader_thread.is_alive()
            assert "error" not in result, f"reader raised: {result.get('error')!r}"
            probe = result["probe"]
            assert probe is webapp._method_probe()
            target, _args = probe.match(  # ty: ignore[attr-defined]
                {"REQUEST_METHOD": "GET", "PATH_INFO": "/atomic-fixture"}
            )
            assert target is not None
        finally:
            release.set()
            monkeypatch.undo()
            if app.routes and getattr(app.routes[-1], "rule", None) == "/atomic-fixture":
                app.routes.remove(app.routes[-1])
            webapp._METHOD_PROBE = None
            webapp._METHOD_PROBE_ROUTES = ()
            webapp._method_probe()


class TestLiveCheckedMemoIsSerialized:
    """Concurrent live reads must not sweep the verdict memo under each other."""

    def test_concurrent_snapshot_set_never_raises_from_the_sweep(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import threading

        from rebrew.coverage.toml import CoverageSnapshot

        import recoverage.documents as documents

        def make_snap(target: str) -> CoverageSnapshot:
            return CoverageSnapshot(
                target=target,
                version=3,
                sections={},
                functions=(),
                globals=(),
                verify_results=(),
                history=(),
                function_stats={},
                paths={},
            )

        def fake_view(snaps: dict[str, CoverageSnapshot]) -> object:
            return type(
                "V",
                (),
                {"snapshots": snaps, "failures": {}, "versions": (), "refused": frozenset()},
            )()

        pool = [
            fake_view({f"V{v}T{i}": make_snap(f"V{v}T{i}") for i in range(70)}) for v in range(4)
        ]
        counter = [0]
        counter_lock = threading.Lock()

        def fake_project_view(source: object) -> object:
            with counter_lock:
                counter[0] += 1
                n = counter[0]
            return pool[n % 4]

        monkeypatch.setattr(documents, "_project_view", fake_project_view)
        monkeypatch.setattr(documents, "_LIVE_CHECKED", {})
        errors: list[BaseException] = []

        def worker() -> None:
            for _ in range(100):
                try:
                    documents.snapshot_set(documents.Path("/x"))
                except BaseException as exc:
                    errors.append(exc)

        old_interval = __import__("sys").getswitchinterval()
        __import__("sys").setswitchinterval(1e-7)
        try:
            threads = [threading.Thread(target=worker) for _ in range(8)]
            for thread in threads:
                thread.start()
            # Bounded join, as in the concurrency classes above: a wedged
            # worker must fail this test, never hang the suite forever.
            for thread in threads:
                thread.join(timeout=30)
            assert [t for t in threads if t.is_alive()] == [], "worker thread wedged"
        finally:
            __import__("sys").setswitchinterval(old_interval)
        assert errors == [], f"concurrent live reads raised: {errors[:3]!r}"


class TestLiveCheckedMemoHoldsOneView:
    """The live-check memo's perf verdict, counted in validations.

    ``_LIVE_CHECKED_MAX`` is 4096 so the sweep never evicts entries the
    current view still holds; past that every request re-paid the cell
    walk for the evicted tail.  The concurrent class above pins only that
    the sweep never raises -- it counts no validations, so a cap at or
    below one view's size, or a memo key that missed every time, passes it
    while re-paying the walk per request.  This class counts
    ``documents._check_cells`` calls (the work the memo exists to skip):
    a view larger than the old 64 cap validates each snapshot exactly
    once across calls, and a refused verdict is never inherited by a
    different snapshot object.  Planted faults: keying on ``id()`` (a
    freed predecessor's recycled address inherits its verdict) and
    capping below one view (the tail revalidates on every call) both fail
    here; the old code passed the concurrent class on both.
    """

    def _bad_and_good(self, directory: Path) -> tuple[CoverageSnapshot, CoverageSnapshot]:
        from coverage_fixture import cell

        write_coverage(
            directory,
            "BAD",
            {
                ".text": {
                    "va": 0x1000,
                    "size": 64,
                    "cells": [cell(0, 16, "none"), cell(8, 24, "exact")],
                }
            },
        )
        write_coverage(directory, "GOOD", {".text": _cell_section(["exact"])})
        return (
            load_coverage_from(directory, "BAD"),
            load_coverage_from(directory, "GOOD"),
        )

    def test_a_view_larger_than_the_old_cap_validates_once_per_snapshot(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from recoverage import documents

        # Seventy clean targets: above the 64 cap that evicted the tail of
        # every view on every call, below the cap that holds one view whole.
        # Each snapshot validates exactly once across repeated calls.
        snaps = {
            f"C{i}": load_coverage_from(
                write_coverage(
                    tmp_path / "db", f"C{i}", {".text": _cell_section(["exact"])}
                ).parent,
                f"C{i}",
            )
            for i in range(70)
        }
        view = type(
            "V",
            (),
            {"snapshots": snaps, "failures": {}, "versions": (), "refused": frozenset()},
        )()

        validations = 0
        real_check = documents._check_cells

        def counting_check(path: Path, snap: CoverageSnapshot) -> CoverageSnapshot:
            nonlocal validations
            validations += 1
            return real_check(path, snap)

        monkeypatch.setattr(documents, "_project_view", lambda _source: view)
        monkeypatch.setattr(documents, "_LIVE_CHECKED", {})
        monkeypatch.setattr(documents, "_check_cells", counting_check)

        first, _, _ = documents.snapshot_set(tmp_path)
        assert validations == 70, "first read of a view must validate it whole"
        assert len(first) == 70
        second, _, _ = documents.snapshot_set(tmp_path)
        assert validations == 70, (
            "a second read of the same view re-paid the cell walk: the memo "
            "evicted entries the view still holds (cap at or below one view)"
        )
        assert len(second) == 70

    def test_a_refused_verdict_is_not_inherited_by_a_new_snapshot(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import gc

        from recoverage import documents

        directory = tmp_path / "db"
        bad, _good = self._bad_and_good(directory)
        bad_view = type(
            "V",
            (),
            {"snapshots": {"BAD": bad}, "failures": {}, "versions": (), "refused": frozenset()},
        )()
        monkeypatch.setattr(documents, "_project_view", lambda _source, view=bad_view: view)
        monkeypatch.setattr(documents, "_LIVE_CHECKED", {})

        _served, unreadable, _versions = documents.snapshot_set(tmp_path)
        assert [target for _name, target, _why in unreadable] == ["BAD"]

        # Free the refused snapshot and serve a clean one under the same
        # target.  The memo must hold no verdict for the new object: the
        # weakref key died with its snapshot, where an ``id()`` key could
        # be recycled onto the successor and re-serve the refusal (or,
        # read the other way, a clean predecessor's verdict could pass a
        # corrupt successor without a walk).
        del bad, bad_view
        gc.collect()
        good_view = type(
            "V",
            (),
            {
                "snapshots": {"BAD": load_coverage_from(directory, "GOOD")},
                "failures": {},
                "versions": (),
                "refused": frozenset(),
            },
        )()
        monkeypatch.setattr(documents, "_project_view", lambda _source: good_view)
        served, unreadable2, _versions2 = documents.snapshot_set(tmp_path)
        assert unreadable2 == (), "the clean successor inherited a refusal"
        assert sorted(served) == ["BAD"]

    def test_the_live_checked_memo_never_exceeds_its_cap(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The verdict memo's bound must hold, not just fit one view.

        ``_LIVE_CHECKED_MAX`` is the ceiling that stops a long-lived
        process accumulating one verdict per snapshot object ever seen.
        The 70-target test above proves the memo holds a view whole; it
        cannot see a bound deleted or raised, because 70 never reaches
        either.  Drive the memo past a patched-down cap with live
        snapshots kept alive (so the liveness sweep cannot be what
        shrinks it) and require the count to stay at the cap while every
        snapshot still serves: a bound that does not hold is a memory
        verdict no other gate reads.
        """
        from recoverage import documents

        directory = tmp_path / "db"
        snaps = {
            f"C{i}": load_coverage_from(
                write_coverage(directory, f"C{i}", {".text": _cell_section(["exact"])}).parent,
                f"C{i}",
            )
            for i in range(12)
        }
        view = type(
            "V",
            (),
            {"snapshots": snaps, "failures": {}, "versions": (), "refused": frozenset()},
        )()
        monkeypatch.setattr(documents, "_project_view", lambda _source: view)
        monkeypatch.setattr(documents, "_LIVE_CHECKED", {})
        monkeypatch.setattr(documents, "_LIVE_CHECKED_MAX", 4)

        served, _unreadable, _versions = documents.snapshot_set(tmp_path)
        assert len(served) == 12
        assert len(documents._LIVE_CHECKED) == 4, (
            f"the memo held {len(documents._LIVE_CHECKED)} verdicts under a cap "
            "of 4 with every snapshot still live: the bound does not hold"
        )
        # The evicted verdicts are re-earned on the next read, not lost:
        # the view still serves whole, and only the cap's worth is held.
        served2, _unreadable2, _versions2 = documents.snapshot_set(tmp_path)
        assert len(served2) == 12
        assert len(documents._LIVE_CHECKED) == 4


class TestLicenseWalkPromotionAfterAsk:
    """A missing dep first skipped behind a marker must be refused once promoted.

    The walk asks each name once at enqueue. A name asked behind a marker,
    found missing, and skipped without refusal could never be refused
    later: the unmarked edge that promoted it to always-required arrived
    after the ask, ``seen`` barred a second enqueue, and the inventory
    went green with a declared distribution absent -- order deciding the
    verdict. Both root orders must refuse.
    """

    def test_promotion_after_a_marker_only_ask_still_refuses(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from importlib.metadata import PackageNotFoundError

        module = _load_license_inventory()

        class _Dist:
            def __init__(self, requires: list[str]) -> None:
                self.requires = requires

        graph = {
            "appa": ["missingdep; sys_platform=='win32'"],
            "appb": ["missingdep"],
        }

        def fake_distribution(name: str) -> _Dist:
            if name not in graph:
                raise PackageNotFoundError(name)
            return _Dist(graph[name])

        monkeypatch.setattr(module, "distribution", fake_distribution)
        for roots in (["appa", "appb"], ["appb", "appa"]):
            with pytest.raises(SystemExit, match="missingdep"):
                module._walk(list(roots))


class TestIdnHostFold:
    """IDN hosts fold to the punycode spelling a browser sends.

    A browser serializes ``münchen.de`` as ``xn--mnchen-3ya.de`` in
    ``Origin`` and ``Host``; an operator allowlisting the Unicode
    spelling installed an entry no browser origin ever matched, with no
    refusal at startup.  ``normalize_origin`` is the reduction both
    sides pass through, so the fold belongs there: the stored entry,
    the request-path match and ``origin_is_this_dashboard`` then agree,
    NFC and NFD operator spellings alike, and the fold is idempotent
    over the punycode a browser already sent (the fuzz campaign's
    invariant).  A host the idna codec refuses (empty label) keeps its
    spelling, matching nothing — as before.
    """

    def test_spellings_converge(self) -> None:
        from recoverage.server import (
            _hostname_of,
            _normalize_origin,
            origin_is_this_dashboard,
        )

        puny = "xn--mnchen-3ya.de"
        for spelling in ("münchen.de", "MÜNCHEN.DE", "mu\u0308nchen.de", puny):
            assert _normalize_origin(f"https://{spelling}:8443") == f"https://{puny}:8443"
            assert _normalize_origin(f"https://{puny}") == f"https://{puny}"
            assert _hostname_of(f"https://{spelling}") == puny
            assert origin_is_this_dashboard(f"https://{spelling}:8443", f"{puny}:8443")
        assert _normalize_origin("http://example..com") == "http://example..com"
