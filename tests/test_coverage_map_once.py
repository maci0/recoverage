"""A block selection reuses the coverage map of the opened file."""

from __future__ import annotations

import math
import signal
import struct
import threading
import unicodedata
from typing import Any

import pytest
from conftest import HAS_DB, decode_body, wsgi_get

from recoverage import potato as _potato

# No module-level HAS_DB gate: HAS_DB is false inside a real project
# (cwd holds rebrew-project.toml), so a module-wide skip there retired
# every pure gate in this file -- the hex-dump and quantile references,
# the pack-lane defaults, the min-coverage spelling and the serve
# timer-cancel -- behind one green "needs the synthetic coverage
# documents" line, though none of them reads a coverage document. A
# verdict that never reached its work must not read as passed: the
# tests that read the synthetic documents (and the one serve test that
# resolves the live project from cwd) carry their own @_needs_db, and
# the rest run in every working directory.
_needs_db = pytest.mark.skipif(not HAS_DB, reason="needs the synthetic coverage documents")


@_needs_db
def test_two_selections_of_one_file_build_the_coverage_map_once() -> None:
    """Two block selections in one file build the coverage map once.

    The click names a byte range or a span. The outline is the only part of
    the map that changes. A second selection must not walk the cells again,
    and the page bytes for a selection must match a render that built the
    map for that selection alone.
    """
    _potato.clear_cells_cache()
    calls = 0
    orig = _potato._coverage_map

    def counting(
        merged_cells: list[dict[str, Any]],
        sec_data: dict[str, Any],
        grid_columns: int,
        active_filters: set[str],
        search_query: str,
        search_matched_fns: set[str],
        target: str,
        section: str,
        page_offset: int,
    ) -> _potato._CoverageMap:
        nonlocal calls
        calls += 1
        return orig(
            merged_cells,
            sec_data,
            grid_columns,
            active_filters,
            search_query,
            search_matched_fns,
            target,
            section,
            page_offset,
        )

    _potato._coverage_map = counting  # ty: ignore[invalid-assignment]
    second = b""
    try:
        status, headers, body = wsgi_get("/potato?target=FAKEDLL&section=.text&idx=0")
        assert status.startswith("200"), status
        assert calls == 1, f"the probe never saw a cold build ({calls} calls)"
        first = decode_body(body, headers)

        status, headers, body = wsgi_get("/potato?target=FAKEDLL&section=.text&idx=1")
        assert status.startswith("200"), status
        second = decode_body(body, headers)
        assert calls == 1, f"a second selection rebuilt the map ({calls} builds)"
        assert first != second, "the two selections rendered one page"

        status, headers, body = wsgi_get("/potato?target=FAKEDLL&section=.text&idx=0")
        assert status.startswith("200"), status
        assert decode_body(body, headers) == first
        assert calls == 1, f"revisiting a selection rebuilt the map ({calls} builds)"
    finally:
        _potato._coverage_map = orig
        _potato.clear_cells_cache()

    status, headers, body = wsgi_get("/potato?target=FAKEDLL&section=.text&idx=1")
    assert status.startswith("200"), status
    assert decode_body(body, headers) == second


@_needs_db
def test_a_changed_coverage_document_rebuilds_the_map_once(
    tmp_path: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A rebuild that changes the document rebuilds the map, unprompted.

    The counting test above proves the map is built once for one
    unchanged document.  Read alone it also passes a memo keyed without
    the snapshot token: every repeated unit reuses the first build, the
    count stays 1, and the bytes stay the first build's -- a verdict
    judging reuse on stale work.  This leg rewrites the document under
    the same target/section/selection and requires exactly one rebuild
    with new bytes, with no manual cache clear in between: the content
    digest in the snapshot token is the invalidation, so dropping it
    from the map key fails here while the counting test stays green.
    """
    from pathlib import Path

    from coverage_fixture import cell, coverage_dir, write_coverage

    directory = coverage_dir(Path(tmp_path))
    directory.mkdir(parents=True)
    write_coverage(
        directory,
        "FAKEDLL",
        {
            ".text": {
                "size": 100,
                "unitBytes": 16,
                "columns": 8,
                "cells": [cell(0, 50, "exact"), cell(50, 100, "none")],
            }
        },
    )
    monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(directory))

    _potato.clear_cells_cache()
    calls = 0
    orig = _potato._coverage_map

    def counting(
        merged_cells: list[dict[str, Any]],
        sec_data: dict[str, Any],
        grid_columns: int,
        active_filters: set[str],
        search_query: str,
        search_matched_fns: set[str],
        target: str,
        section: str,
        page_offset: int,
    ) -> _potato._CoverageMap:
        nonlocal calls
        calls += 1
        return orig(
            merged_cells,
            sec_data,
            grid_columns,
            active_filters,
            search_query,
            search_matched_fns,
            target,
            section,
            page_offset,
        )

    _potato._coverage_map = counting  # ty: ignore[invalid-assignment]
    try:
        status, headers, body = wsgi_get("/potato?target=FAKEDLL&section=.text&idx=0")
        assert status.startswith("200"), status
        assert calls == 1, f"the probe never saw a cold build ({calls} calls)"
        first = decode_body(body, headers)

        # Same target, section and selection; only the document moved.
        write_coverage(
            directory,
            "FAKEDLL",
            {
                ".text": {
                    "size": 100,
                    "unitBytes": 16,
                    "columns": 8,
                    "cells": [cell(0, 100, "exact")],
                }
            },
        )
        status, headers, body = wsgi_get("/potato?target=FAKEDLL&section=.text&idx=0")
        assert status.startswith("200"), status
        assert calls == 2, f"a changed document reused the stale map ({calls} builds)"
        rebuilt = decode_body(body, headers)
        assert rebuilt != first, "a changed document rendered the previous build's page"

        # The rebuilt map is itself memoized: one more selection on the
        # unchanged new document must not build a third time.
        status, headers, body = wsgi_get("/potato?target=FAKEDLL&section=.text&idx=1")
        assert status.startswith("200"), status
        assert calls == 2, f"the rebuilt map was not reused ({calls} builds)"
    finally:
        _potato._coverage_map = orig
        _potato.clear_cells_cache()


def test_warmup_job_runs_exactly_once_and_matches_cold_build() -> None:
    """The ``serve`` warmup helper runs its job once per cold start.

    It is the one kept helper thread in the scoped CLI surface: ``serve``
    forks ``warm_index_cache`` to a daemon thread before the listener
    binds, so its result must equal the inline (cold, first-request)
    result, and a herd of callers must not build the shell twice. That
    is the every-job-once / threaded-vs-inline contract, pinned here
    where the warmup is launched.
    """
    import recoverage.ui as ui

    builds: list[int] = []
    builds_lock = threading.Lock()

    def counting_build() -> bytes:
        with builds_lock:
            builds.append(1)
        return b"<html>shell</html>"

    original_build = ui._build_index_payload
    original_payload = ui.CACHED_INDEX_PAYLOAD
    original_compressed = ui.CACHED_INDEX_COMPRESSED
    ui._build_index_payload = counting_build  # ty: ignore[invalid-assignment]
    try:
        ui.CACHED_INDEX_PAYLOAD = None
        ui.CACHED_INDEX_COMPRESSED = {}
        workers = 8
        barrier = threading.Barrier(workers)
        errors: list[BaseException] = []

        def run() -> None:
            try:
                barrier.wait(timeout=30)
                ui.warm_index_cache()
            except BaseException as exc:
                errors.append(exc)

        threads = [threading.Thread(target=run) for _ in range(workers)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=60)
            assert not thread.is_alive(), "a warmup caller never finished"
        assert not errors, errors
        assert len(builds) == 1, f"the warmup job ran {len(builds)} times for one cold start"
        # A second warmup on the warm cache is a no-op (job already done).
        ui.warm_index_cache()
        assert len(builds) == 1, "a warm warmup rebuilt the shell"
        payload = ui.CACHED_INDEX_PAYLOAD
        assert payload == b"<html>shell</html>"
    finally:
        ui._build_index_payload = original_build
        ui.CACHED_INDEX_PAYLOAD = original_payload
        ui.CACHED_INDEX_COMPRESSED = original_compressed


def _python_hex_dump(data: bytes, base_offset: int) -> str:
    """The scalar reference ``server._format_hex_dump`` for ``formatBytes``.

    Re-spelled here, not imported, so a drift in either spelling fails
    this test rather than moving both sides together, and pinned against
    the canonical server renderer in
    ``test_python_hex_dump_reference_reproduces_itself`` below: a reference
    never checked to reproduce itself proves nothing about the TS lane
    code, however many cases the comparison runs. The contract is exact
    bytes: the SPA dump and the Potato/``/bytes`` dump must agree on every
    lane -- offset, hex pair, blank spare lane, and ASCII gutter --
    including short last batches (15, 17 bytes) where spare lanes must
    render blank, never as stale or wrapped bytes.
    """
    lines: list[str] = []
    for i in range(0, len(data), 16):
        chunk = data[i : i + 16]
        # The canonical width is a floor (``server.hex_addr``): a positive
        # past eight digits keeps every digit, a negative reads at eight.
        offset = (
            f"{base_offset + i:08x}"
            if base_offset + i >= 0
            else f"{(base_offset + i) & 0xFFFFFFFF:08x}"
        )
        pairs = [f"{b:02x}" for b in chunk]
        pairs += ["  "] * (16 - len(pairs))
        ascii_part = "".join(chr(b) if 0x20 <= b <= 0x7E else "." for b in chunk)
        lines.append(f"{offset}  {' '.join(pairs[:8])}  {' '.join(pairs[8:])}  |{ascii_part}|")
    return "\n".join(lines)


def test_format_bytes_matches_python_hex_dump_on_every_lane() -> None:
    """``formatBytes`` equals the Python hex dump byte for byte.

    The TS lane code lives in ``web/app/lib/bytes.ts`` (scanner-checked
    for the shared ``hex`` helper, but never executed against the
    scalar reference). This drives the shipped function under ``bun``;
    without bun it fails rather than passing on source invariants, so a
    green run always means the executed comparison ran. Empty, exact-row,
    short-last-batch, all-bytes, and negative-base cases are included so a
    spare-lane or offset fault cannot hide behind a final trim.
    """
    import json
    import shutil
    import subprocess
    from pathlib import Path

    cases: list[tuple[bytes, int]] = [
        (b"", 0),
        (bytes(range(256)), 0),
        (b"hello\x00world", 0x1000),
        (bytes([255]) * 17, 0x1000),
        (b"a" * 16, 0),
        (b"a" * 15, 0),
        (b"a" * 32, -16),
        (bytes(range(31)), 0x7FFF_FFF0),
        (b"a" * 17, 0x1_0000_0000),
        # A 64-bit VA (``2**33``, ``2**61``) needs more than eight digits:
        # at width 8 ``hex`` masks an unsafe positive to its low 32 bits,
        # so the gutter printed ``00000000`` for a slice at
        # ``0x2000000000000000``. ``formatBytes`` widens the width to the
        # digits the offset needs. The 17-byte cases are single-row at the
        # widened width where the double absorbs ``+16`` (ULP 512 at
        # ``2**61``): the expected spelling is the double's own value,
        # ``int(float(base))`` below, which is also what the SPA holds.
        (b"a" * 16, 0x2000_0000_0000_0000),
        (b"a" * 16, 0x1_0000_0000),
        (b"a" * 17, -0x1_0000_0000),
        # Exact powers of sixteen past the safe bound (``2^56``, ``2^60``):
        # ``ceil(log2(address) / 4)`` undercounts the digits by one there
        # (14 for ``2^56``, which needs 15; 15 for ``2^60``, which needs
        # 16), and ``hex`` reads an unsafe positive at the width supplied,
        # so the gutter printed all zeros for the address the bytes sit
        # at while the Python dump spelled it in full.
        (b"a" * 16, 0x100_0000_0000_0000),
        (b"a" * 16, 0x1000_0000_0000_0000),
        (b"a" * 16, 0xFFF_FFFF_FFFF_FFF0),
        # Just below a power of sixteen: ``Math.log2`` rounds up to the
        # exact power (``log2(2^56 - 16)`` is 56 in the double), so the
        # width formula counted one digit too many and padded a spurious
        # leading zero (``0fffffffffffff0``) where the Python dump spells
        # the 14 digits the address holds. A dump crossing the boundary
        # (``2^32``, ``2^56``) exercises the per-row width change too:
        # every row below the power keeps its own digit count.
        (b"a" * 16, (1 << 56) - 32),
        (b"a" * 16, (1 << 56) - 16),
        (b"a" * 32, 0xFFFF_FFF0),
        (b"a" * 32, 0x1_0000_0000 - 16),
    ]
    # The JS side holds ``base`` as a double, so a base past 2**53 arrives
    # rounded (``2**53 + 1`` -> ``2**53``): the reference must spell the
    # value the double holds, ``int(float(base))`` -- the same widening
    # ``json.dumps`` would do to the integer on its way to bun. Within the
    # safe bound the conversion is exact, so the earlier cases are
    # unchanged by it.
    expected = [_python_hex_dump(data, int(float(base))) for data, base in cases]
    bun = shutil.which("bun")
    if bun is None:
        # No JS runtime: the executed comparison this gate owes cannot run,
        # so it must fail loudly, never pass on source invariants. A pass
        # here merged as proof the TS and Python dumps agree byte for byte
        # on a machine where that proof never ran (section 3: a harness
        # skipping for a missing tool on the gating machine). The bun pin
        # is in package.json and CI's test job installs it, so a missing
        # bun is a broken environment, not a case to skip over.
        pytest.fail(
            "bun is required to execute formatBytes against the Python reference; "
            "install it (package.json packageManager pin) instead of passing on invariants"
        )
    bytes_ts = str(Path(__file__).parent.parent / "web" / "app" / "lib" / "bytes.ts")
    # ``base`` as a decimal string, read back with ``Number(...)``: the
    # double the SPA actually holds. ``json.dumps`` of the Python int
    # would spell ``2**53 + 1`` exactly and bun's JSON parser would round
    # it identically -- spelling the string makes the rounding legible
    # (and identical either way).
    cases_js = json.dumps([[list(data), str(base)] for data, base in cases])
    script = (
        f"import {{ formatBytes }} from {bytes_ts!r};\n"
        f"const cases = {cases_js};\n"
        "for (const [data, base] of cases) {\n"
        "  console.log(JSON.stringify(formatBytes(new Uint8Array(data).buffer, Number(base))));\n"
        "}\n"
    )
    # ``bun -e`` is the eval form in this bun; ``bun run -e`` is not.
    proc = subprocess.run(
        [bun, "-e", script],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    got = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
    # Refuse a short run whole: fewer result lines than cases means a case
    # never reached the comparison (a crashed lane, a dropped line), and
    # zipping what did print against the cases would compare the wrong
    # lanes and could still pass on the survivors. The count check is the
    # same one a benchmark owes when it splits records into cases by order.
    assert len(got) == len(expected), (
        f"formatBytes printed {len(got)} of {len(expected)} cases; "
        "refusing to judge a partial run whole"
    )
    assert got == expected, (
        "formatBytes diverged from the Python hex dump (a lane, spare lane, "
        f"offset or gutter differs):\ngot={got!r}\nexpected={expected!r}"
    )


@_needs_db
def test_serve_launches_the_warmup_helper_thread_and_joins_it(
    tmp_path: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``serve`` itself forks the warmup to its named helper and joins it.

    The sibling tests call ``warm_index_cache`` directly on a fresh
    thread, so a ``serve`` that dropped the launch (ran the job inline,
    or never ran it) or dropped the join (left the daemon compressing
    under ``INDEX_LOCK`` past its own exit) passed them. This drives the
    real ``serve`` command with the listener stubbed, as the lifecycle
    tests stub it, and proves the three halves of the one-helper-thread
    contract: the job runs on the thread ``serve`` named
    (``recoverage-index-warmup``), not the main thread; it runs exactly
    once for the cold start; and it is not alive after ``serve``
    returns, because the ``finally`` joins it. The inline switch is
    the direct call the sibling test below compares it byte for byte
    against, so threaded and inline are the same job either way.
    """
    import sys

    import recoverage.cli as cli
    import recoverage.ui as ui

    builds: list[tuple[str, bool]] = []
    builds_lock = threading.Lock()
    main_ident = threading.get_ident()
    # Event-gated, not timed: the builder parks until the releaser opens
    # the gate once the warmup has started. A serve() that dropped its
    # join returns while the builder is still parked, so the liveness
    # assertion below sees the helper alive -- on any runner, however
    # loaded. A sleep would grade the join on the wall clock: a slow
    # runner lets a join-less serve pass once the sleep lapses
    # mid-flight, and a fast one pays a second for nothing.
    build_started = threading.Event()
    build_release = threading.Event()
    listener_recorded = threading.Event()
    listener_returned: dict[str, bool] = {}

    def counting_build() -> bytes:
        with builds_lock:
            builds.append((threading.current_thread().name, threading.get_ident() != main_ident))
        build_started.set()
        build_release.wait(timeout=30)
        return b"<html>shell</html>"

    class _StubApp:
        @staticmethod
        def run(**kwargs: Any) -> None:
            # Bind the class serve passed on a free port, close, stop:
            # the shape the lifecycle tests use, so no real listener.
            # Record the gate state here: the listener returning while
            # the build is still parked is the state a dropped join
            # would leak past serve()'s return.
            listener_returned["build_still_gated"] = build_started.is_set() and (
                not build_release.is_set()
            )
            listener_recorded.set()
            server = kwargs["server_class"]((kwargs["host"], 0), kwargs["handler_class"])
            server.server_close()
            raise KeyboardInterrupt

    def _release_after_listener() -> None:
        # Anchor the release to the listener's recorded return, not to a
        # timer started before invoke, so a stall before the fork cannot
        # open the gate before the state was recorded (the sibling join
        # test's rule): the stub records, serve()'s finally joins, and
        # only the recorded observation opens the gate the join waits on.
        listener_recorded.wait(timeout=30)
        build_release.set()

    original_build = ui._build_index_payload
    original_payload = ui.CACHED_INDEX_PAYLOAD
    original_compressed = ui.CACHED_INDEX_COMPRESSED
    ui._build_index_payload = counting_build  # ty: ignore[invalid-assignment]
    try:
        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr("recoverage.webapp.app", _StubApp)
        monkeypatch.setattr(cli, "open_browser", lambda _url: None)
        monkeypatch.setattr(sys, "argv", ["recoverage", "serve", "--no-open"])
        ui.CACHED_INDEX_PAYLOAD = None
        ui.CACHED_INDEX_COMPRESSED = {}
        releaser = threading.Thread(
            target=_release_after_listener, name="recoverage-build-releaser"
        )
        releaser.start()
        try:
            with pytest.raises(SystemExit) as exc:
                cli.main()
        finally:
            listener_recorded.set()
            build_release.set()
            releaser.join(timeout=30)
        assert not releaser.is_alive(), "the build releaser never finished"
        assert exc.value.code == 0
        assert listener_returned.get("build_still_gated") is True, (
            "the listener returned before the warmup build started or after "
            "the gate opened; the join verdict would judge the wrong state"
        )
        assert len(builds) == 1, f"serve ran the warmup job {len(builds)} times"
        name, off_main = builds[0]
        assert name == "recoverage-index-warmup", f"serve ran the job on {name!r}"
        assert off_main, "serve ran the warmup inline on the main thread"
        assert ui.CACHED_INDEX_PAYLOAD == b"<html>shell</html>"
        assert [t for t in threading.enumerate() if t.name == "recoverage-index-warmup"] == [], (
            "serve returned with its warmup helper still alive; the join was dropped"
        )
    finally:
        ui._build_index_payload = original_build
        ui.CACHED_INDEX_PAYLOAD = original_payload
        ui.CACHED_INDEX_COMPRESSED = original_compressed


def test_warmup_thread_matches_inline_cold_build_byte_for_byte() -> None:
    """The threaded warmup result equals the inline cold build, variant for variant.

    ``serve`` forks ``warm_index_cache`` to a daemon thread before the
    listener binds (``cli.py``); the request path's inline cold build is
    the same function, so the two must agree on every byte: the payload
    and every ``CACHED_INDEX_COMPRESSED`` variant (body, encoding, etag).
    The every-job-once test above stubs the payload builder, which proves
    the lock but cannot prove this equality -- a threaded build that
    published a half-built or differently-selected variant set would pass
    it and serve different bytes than a cold first request. This runs the
    real build on a worker thread and inline, from the same cold state,
    and refuses to judge a run where the threaded path fell back to the
    inline one (the thread must have built).
    """
    import recoverage.ui as ui

    original_payload = ui.CACHED_INDEX_PAYLOAD
    original_compressed = ui.CACHED_INDEX_COMPRESSED
    try:
        # Threaded: the exact shape ``serve`` launches -- a daemon thread
        # started before any request, joined here as the listener would
        # have raced it. Start from a cold cache (None/{}) like a fresh
        # process; the threaded build must publish the full variant set.
        ui.CACHED_INDEX_PAYLOAD = None
        ui.CACHED_INDEX_COMPRESSED = {}
        errors: list[BaseException] = []

        def run_threaded() -> None:
            try:
                ui.warm_index_cache()
            except BaseException as exc:
                errors.append(exc)

        thread = threading.Thread(target=run_threaded, name="recoverage-index-warmup-test")
        thread.start()
        thread.join(timeout=60)
        assert not thread.is_alive(), "the threaded warmup never finished"
        assert not errors, errors
        threaded_payload = ui.CACHED_INDEX_PAYLOAD
        threaded_variants = dict(ui.CACHED_INDEX_COMPRESSED)
        assert threaded_payload is not None and b"<html" in threaded_payload.lower(), (
            "the threaded warmup published no shell; the comparison would "
            "judge the inline build against itself"
        )
        assert len(threaded_variants) == (1 << len(ui.SUPPORTED_ENCODINGS)), (
            "the threaded warmup published an incomplete variant set"
        )

        # Inline cold build from the same cold state.
        ui.CACHED_INDEX_PAYLOAD = None
        ui.CACHED_INDEX_COMPRESSED = {}
        ui.warm_index_cache()

        assert threaded_payload == ui.CACHED_INDEX_PAYLOAD, (
            "threaded and inline warmups built different payloads"
        )
        assert dict(ui.CACHED_INDEX_COMPRESSED) == threaded_variants, (
            "threaded and inline warmups published different variants "
            "(body, encoding or etag differs)"
        )
    finally:
        ui.CACHED_INDEX_PAYLOAD = original_payload
        ui.CACHED_INDEX_COMPRESSED = original_compressed


def test_serve_joins_the_warmup_before_it_returns(
    tmp_path: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``serve`` joins its warmup helper before returning, exactly once.

    The job-vs-inline byte test above drives ``warm_index_cache`` on a
    thread it launches itself; it cannot see ``cli.serve`` dropping the
    join (the daemon left compressing under the next serve's first
    request) or starting the job twice. Here ``serve`` itself forks the
    job: a gated warmup holds the helper thread open while the stubbed
    listener returns at once, so a join-less ``serve`` would return
    with the job still gated -- the started-but-unfinished state is
    observable without timing. The job also runs inline as the control:
    a stub that never ran is a run-loop that fell back to inline before
    the fork, and the comparison would judge nothing.
    """
    import recoverage.cli as cli
    import recoverage.ui as ui

    started = threading.Event()
    release = threading.Event()
    observed_recorded = threading.Event()
    calls: list[int] = []
    calls_lock = threading.Lock()

    def gated_warmup() -> None:
        with calls_lock:
            calls.append(1)
        started.set()
        # Bounded so a broken join path cannot wedge the suite.
        release.wait(timeout=30)

    observed: dict[str, Any] = {}

    class _StubApp:
        @staticmethod
        def run(**kwargs: Any) -> None:
            # The real bottle_app.run binds and blocks; serve() must run on
            # the MAIN thread (``signal.signal`` in _stop_on_sigterm refuses
            # any other), so the stub -- called in serve's own try, after
            # the warmup fork -- is where the join is observed: the helper
            # must be started, exactly one, and still gated when serve's
            # finally is about to join it. A fork-less or inline serve
            # reaches here with no such thread.
            observed["started"] = started.is_set()
            observed["threads"] = [
                t.name for t in threading.enumerate() if t.name == "recoverage-index-warmup"
            ]
            observed["gated_done"] = not release.is_set()
            observed_recorded.set()

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("recoverage.webapp.app", _StubApp)
    monkeypatch.setattr(ui, "warm_index_cache", gated_warmup)
    monkeypatch.setattr(cli, "open_browser", lambda _url: None)
    # serve() resolves the coverage source before it forks anything; a
    # bare tmp_path has no project, so the banner's source check is stubbed
    # (the same stub the TestServeServerWiring tests use for the watcher).
    monkeypatch.setattr(cli, "coverage_source", lambda: tmp_path)
    monkeypatch.setattr("recoverage.api._ensure_db_watcher", lambda: None)
    monkeypatch.setattr("recoverage.api._stop_db_watcher", lambda: None)
    # serve() is a Typer command: its OptionInfo defaults only resolve
    # through the CLI runner, never by calling the function directly.
    from typer.testing import CliRunner

    # Release the gate only after the stub has recorded its observation, so
    # serve()'s finally join is what unblocks: the stubbed run returns at
    # once, serve parks in its join until the gate opens, and only then may
    # serve return. A join-less serve returns while the job is still gated;
    # the stub records that state, and the post-return assertions below catch
    # it (the job's single call and the helper's disappearance both depend on
    # the join). Anchoring the release to the observation, not to a timer
    # started before invoke, keeps a stall before the stub (a loaded CI
    # runner) from opening the gate before the state was recorded.
    def _release_after_observed() -> None:
        if observed_recorded.wait(timeout=30):
            release.set()

    releaser = threading.Thread(
        target=_release_after_observed, name="recoverage-test-releaser", daemon=True
    )
    # The signal arm refuses non-main threads, and CliRunner.invoke runs
    # serve on the calling (test) thread in any case.
    try:
        releaser.start()
        result = CliRunner().invoke(cli.app, ["serve", "--no-open", "--port", "0"])
    finally:
        observed_recorded.set()
        release.set()
        releaser.join(timeout=30)
    assert not releaser.is_alive(), "the gate releaser never finished"
    assert result.exit_code == 0, result.output
    assert observed.get("started") is True, "serve never started the warmup helper"
    assert observed.get("threads") == ["recoverage-index-warmup"], observed
    assert observed.get("gated_done") is True, observed
    with calls_lock:
        assert len(calls) == 1, f"the warmup job ran {len(calls)} times for one serve"
    assert not [t for t in threading.enumerate() if t.name == "recoverage-index-warmup"], (
        "the warmup helper outlived serve()"
    )

    # Inline control: the same job run directly must reach the same
    # started/finished state, so the gated shape above is the job's own
    # behaviour and not a serve-side fallback to inline execution.
    started.clear()
    release.clear()
    inline_done = threading.Event()

    def run_inline() -> None:
        gated_warmup()
        inline_done.set()

    inline_thread = threading.Thread(target=run_inline, name="recoverage-inline-control")
    inline_thread.start()
    try:
        assert started.wait(timeout=30), "the inline control never started the job"
        assert not inline_done.is_set(), "the inline control finished while its job was gated"
    finally:
        release.set()
        inline_thread.join(timeout=60)
    assert not inline_thread.is_alive(), "the inline control never finished after release"
    assert inline_done.is_set(), "the inline control never finished after release"
    with calls_lock:
        assert len(calls) == 2, "the inline control did not run the job exactly once"


def test_shared_counters_balance_under_a_concurrent_herd() -> None:
    """Every shared counter lands exactly once under a barrier herd.

    ``RequestStats`` is the one registry a barrier herd already pins
    (``test_concurrency.py``); the sibling registries in scoped
    ``metrics.py`` -- caches, auth, regen, connection admission -- are
    mutated from request threads under per-registry locks and had no
    herd test at all, so a dropped lock on any one of them reads as a
    healthy-looking undercount. Each registry is driven from its own
    herd, released at one barrier, and asserted against the exact
    counts its workers issued: a lost update shows up as a total that
    disagrees with what was sent, and a gauge that never returns to
    zero shows a finish/reject/admit/release path that skipped its lock.
    """
    import sys

    workers = 8
    per_worker = 5000
    # A dropped lock is only observable if threads actually interleave
    # inside the increment; the default switch interval (5 ms) hands each
    # worker a whole herd before another runs. Tighten it for the herd
    # and restore it after, so a lockless counter reads short.
    old_interval = sys.getswitchinterval()
    sys.setswitchinterval(1e-6)
    try:
        _herd_counts(workers, per_worker)
    finally:
        sys.setswitchinterval(old_interval)


def _herd_counts(workers: int, per_worker: int) -> None:
    from recoverage import metrics

    def herd(fn: Any) -> None:
        barrier = threading.Barrier(workers)
        errors: list[BaseException] = []

        def run() -> None:
            try:
                barrier.wait(timeout=30)
                for _ in range(per_worker):
                    fn()
            except BaseException as exc:
                errors.append(exc)

        threads = [threading.Thread(target=run) for _ in range(workers)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=60)
            assert not thread.is_alive(), "a counter worker never finished"
        assert not errors, errors

    total = workers * per_worker

    # Cache hit/miss: one closed-vocabulary row, exact per outcome.
    caches = metrics.CacheStats()
    herd(lambda: caches.hit(metrics.DATA_PAYLOAD_CACHE))
    assert caches.snapshot() == {metrics.DATA_PAYLOAD_CACHE: {"hits": total, "misses": 0}}, (
        "concurrent cache hits were lost or double-counted"
    )
    caches = metrics.CacheStats()
    herd(lambda: caches.miss(metrics.DATA_PAYLOAD_CACHE))
    assert caches.snapshot() == {metrics.DATA_PAYLOAD_CACHE: {"hits": 0, "misses": total}}, (
        "concurrent cache misses were lost or double-counted"
    )

    # Auth failures/throttleds.
    auth = metrics.AuthStats()
    herd(auth.note_failure)
    assert auth.snapshot() == {"failures": total, "throttled": 0}
    herd(auth.note_throttled)
    assert auth.snapshot() == {"failures": total, "throttled": total}

    # Regen: each worker opens and closes its own run, so in_flight must
    # return to zero and runs/failures/rejected must match what was sent.
    regen = metrics.RegenStats()

    def one_run() -> None:
        regen.start()
        regen.finish(True, 1.0)

    herd(one_run)
    snap = regen.snapshot()
    assert snap["runs"] == total and snap["failures"] == 0, snap
    assert snap["in_flight"] == 0, f"regen in_flight stranded at {snap['in_flight']}"
    herd(regen.reject)
    snap = regen.snapshot()
    assert snap["rejected"] == total, snap
    assert snap["in_flight"] == 0, snap

    # Connection admission: exactly ``limit`` of the herd's attempts are
    # admitted, the rest refused, and releasing every slot returns the
    # gauge to zero. One attempt per worker (not per_worker) so the cap
    # decision is the herd's, not a loop's.
    connections = metrics.ConnectionStats()
    limit = 3
    barrier = threading.Barrier(workers)
    admitted: list[bool] = []
    attempt_errors: list[BaseException] = []
    admitted_lock = threading.Lock()

    def attempt() -> None:
        try:
            barrier.wait(timeout=30)
            ok = connections.admit(limit)
        except BaseException as exc:  # recorded here, refused as a short herd below
            with admitted_lock:
                attempt_errors.append(exc)
            return
        with admitted_lock:
            admitted.append(ok)

    threads = [threading.Thread(target=attempt) for _ in range(workers)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=60)
        assert not thread.is_alive(), "an admission worker never finished"
    # Refuse a short herd whole: a worker that timed out at the barrier
    # (or raised anywhere before admitting) appends no outcome, and the
    # exact-count assertions below would grade the survivors -- admitted
    # counts over fewer results than cases, judged as the herd's verdict.
    assert not attempt_errors, attempt_errors
    assert len(admitted) == workers, (
        f"the admission herd recorded {len(admitted)} of {workers} outcomes; "
        "refusing to judge a partial herd whole"
    )
    assert admitted.count(True) == limit, admitted
    assert admitted.count(False) == workers - limit, admitted
    snap = connections.snapshot()
    assert snap == {"open": limit, "max": limit, "refused": workers - limit}, snap
    for _ in range(limit):
        connections.release()
    assert connections.snapshot()["open"] == 0


def _plain_number(text: str) -> str:
    """Locale-free spelling of an inspector number for comparison.

    ``count``/``reading`` group digits and use the reader's separators, so
    the raw string cannot be compared against a Python spelling: a
    de-DE reader gets ``65.535`` and an ar-EG reader Arabic-Indic digits.
    Normalise both to a plain ``-``/digits/``.`` spelling: Nd digits become
    their value, the Arabic decimal/grouping separators become ``.``/empty,
    and commas (the grouping separator ``count`` writes in the default
    locale) are dropped. A value the format renders as ``0`` for a tiny
    magnitude (``maximumFractionDigits: 20`` cannot spell ``5e-324``) is
    handled by the caller, which knows the lane's exact bits.
    """
    out: list[str] = []
    for ch in text:
        if unicodedata.category(ch) == "Nd":
            out.append(str(unicodedata.digit(ch)))
        elif ch == "\u066b":  # Arabic decimal separator
            out.append(".")
        elif ch in {",", "\u066c", " ", "\u00a0"}:  # grouping separators
            continue
        else:
            out.append(ch)
    return "".join(out)


def _inspector_cases() -> list[tuple[str, bytes]]:
    """Buffers whose every inspector lane must match a scalar reference."""

    def f32(value: float) -> bytes:
        return struct.pack("<f", value)

    def f64(value: float) -> bytes:
        return struct.pack("<d", value)

    return [
        ("empty", b""),
        ("one", b"\x7f"),
        ("two", b"\x00\x80"),
        ("neg_all_ff", b"\xff" * 8),
        ("pi32", f32(3.141592653589793)),
        ("pi64", f64(3.141592653589793)),
        ("tenth32", f32(0.1)),
        ("tenth64", f64(0.1)),
        ("big64", f64(1234567.5)),
        ("negzero64", f64(-0.0)),
        ("negzero32", f32(-0.0)),
        ("small64", f64(1.5e-10)),
        ("inf32", f32(math.inf)),
        ("nan32", f32(math.nan)),
        ("inf64", f64(math.inf)),
        ("neginf64", f64(-math.inf)),
        ("nan64", f64(math.nan)),
        ("sub64", f64(5e-324)),
        ("max64", f64(1.7976931348623157e308)),
        ("text64", b"A" * 64),
        ("text65", b"B" * 65),
        ("high", bytes([0x80, 0xFF, 0x20, 0x7E, 0x7F, 0x00, 0x7A, 0x7A])),
        ("textnul", b"hello\x00world" + b"x" * 60),
        ("rand8", bytes([13, 202, 77, 240, 9, 161, 88, 3])),
        ("rand3", bytes([250, 1, 99])),
        ("rand16", bytes(range(1, 17))),
    ]


def _inspector_reference(buf: bytes) -> dict[str, object]:
    """The scalar lane reference for ``inspectBytes``.

    Re-spelled from ``web/app/lib/bytes.ts`` + ``format.ts`` (not imported),
    so a drift on either side fails. Integers must match exactly (value and,
    for uint32, the ``(0x...)`` hex suffix); floats must match bit for bit
    after parsing the rendered digits back -- except that a magnitude below
    the 20-fraction-digit floor renders as ``0``/``-0``, which is an exact
    spelling of every such value and is accepted only with that sign; NaN
    matches any NaN spelling, infinity is signed. The string lane stops at
    the first NUL, caps at 64 bytes, and shows ``.`` outside printable
    ASCII -- spare lanes past the end render nothing, never stale bytes.
    """

    def le(fmt: str) -> object:
        size = struct.calcsize("<" + fmt)
        return struct.unpack_from("<" + fmt, buf, 0)[0] if len(buf) >= size else None

    chars: list[str] = []
    for byte in buf[:64]:
        if byte == 0:
            break
        chars.append(chr(byte) if 0x20 <= byte < 0x7F else ".")
    return {
        "int8": le("b"),
        "uint8": le("B"),
        "int16": le("h"),
        "uint16": le("H"),
        "int32": le("i"),
        "uint32": le("I"),
        "float32": le("f"),
        "float64": le("d"),
        "string": '"' + "".join(chars) + '"',
    }


def test_inspect_bytes_matches_scalar_reference_on_every_lane() -> None:
    """``inspectBytes`` equals a scalar reference on every lane.

    The sibling ``formatBytes`` lane is executed against the Python hex
    dump above; ``inspectBytes`` (the Data Inspector readings beside it)
    was only source-checked, never executed -- so a lane fault (a wrong
    endianness, a wide read past the end, a stale spare lane, a string
    that runs past its NUL) could hide behind the neighbouring dump.
    This drives the shipped function under ``bun`` and judges every
    lane: integers exactly, floats by bit pattern (sign of zero
    included), the uint32 hex suffix, and the ASCII string lane,
    on empty/short/exact (1/2/4/8-byte) buffers, non-finite and
    subnormal floats, and text at the 64-byte cap. Without bun it
    fails rather than passing on source invariants, for the same
    reason the ``formatBytes`` gate does.
    """
    import json
    import shutil
    import subprocess
    from pathlib import Path

    cases = _inspector_cases()
    expected = [_inspector_reference(buf) for _name, buf in cases]
    bun = shutil.which("bun")
    if bun is None:
        pytest.fail(
            "bun is required to execute inspectBytes against the Python reference; "
            "install it (package.json packageManager pin) instead of passing on invariants"
        )
    bytes_ts = str(Path(__file__).parent.parent / "web" / "app" / "lib" / "bytes.ts")
    cases_js = json.dumps([[list(buf)] for _name, buf in cases])
    script = (
        f"import {{ inspectBytes }} from {bytes_ts!r};\n"
        f"const cases = {cases_js};\n"
        "for (const [data] of cases) {\n"
        "  console.log(JSON.stringify(inspectBytes(new Uint8Array(data).buffer)));\n"
        "}\n"
    )
    proc = subprocess.run(
        [bun, "-e", script],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    got_rows = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
    assert len(got_rows) == len(expected), (
        f"inspectBytes printed {len(got_rows)} of {len(expected)} cases; "
        "refusing to judge a partial run whole"
    )
    labels = [
        "int8",
        "uint8",
        "int16",
        "uint16",
        "int32",
        "uint32",
        "float32",
        "float64",
        "string (ascii)",
    ]
    for (name, _buf), ref, items in zip(cases, expected, got_rows, strict=True):
        assert [item["label"] for item in items] == labels, f"{name}: lane labels drifted"
        by_label = {item["label"]: item["value"] for item in items}
        string_item = next(i for i in items if i["label"] == "string (ascii)")
        assert string_item.get("fullWidth") is True, f"{name}: string lane lost fullWidth"
        for label in ("int8", "uint8", "int16", "uint16", "int32"):
            want = ref[label]
            if want is None:
                assert by_label[label] == "N/A", f"{name} {label}: want N/A got {by_label[label]!r}"
            else:
                assert int(_plain_number(by_label[label])) == want, (
                    f"{name} {label}: want {want} got {by_label[label]!r}"
                )
        want32 = ref["uint32"]
        if want32 is None:
            assert by_label["uint32"] == "N/A", f"{name} uint32: want N/A"
        else:
            assert int(_plain_number(by_label["uint32"].split(" (0x")[0])) == want32, (
                f"{name} uint32: want {want32} got {by_label['uint32']!r}"
            )
            assert f"(0x{want32:08x})" in by_label["uint32"], (
                f"{name} uint32 hex: want 0x{want32:08x} got {by_label['uint32']!r}"
            )
        for label, fmt in (("float32", "f"), ("float64", "d")):
            want_f = ref[label]
            got_text = by_label[label]
            if want_f is None:
                assert got_text == "N/A", f"{name} {label}: want N/A got {got_text!r}"
                continue
            assert isinstance(want_f, float)
            if math.isnan(want_f):
                # `reading` spells NaN through the locale formatter, so the
                # spelling is the locale's word for it, not the Latin String
                # spelling. Under the default locale bun resolves, NaN is
                # still "NaN"; the pin that matters is that a NaN reading is
                # not a number, a signed infinity, or "N/A".
                assert got_text not in ("N/A", "∞", "-∞", "Infinity", "-Infinity"), (
                    f"{name} {label}: want a NaN spelling got {got_text!r}"
                )
                continue
            if math.isinf(want_f):
                # `reading` routes non-finite values through `Intl` (format.ts:
                # "`0` and non-finite values still take the formatter"), whose
                # infinity glyph is locale spelling, not `String()`'s ASCII
                # word: en spells `∞`, some locales spell `Infinity`. The pair
                # this pins is sign + glyph, the sibling `NaN` arm above
                # (`NaN` is every locale's spelling). The glyph is the unsigned
                # magnitude and the sign a minus before it, but the minus is
                # locale spelling too: U+2212 in Swedish, and in Arabic or
                # Persian a bidi mark (U+061C, U+200E) prefixing the minus, so
                # an ASCII-only sign check reads a negative there as unsigned
                # and lets a positive carrying the prefixed minus pass.
                # Strip the marks and unify the minus, then judge the pair.
                _bidi_marks = (
                    "\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069\ufeff"
                )
                _normalized = "".join(ch for ch in got_text if ch not in _bidi_marks)
                _normalized = _normalized.replace("\u2212", "-")
                _negative = _normalized.startswith("-")
                _glyph = _normalized[1:] if _negative else _normalized
                assert _glyph in ("∞", "Infinity"), (
                    f"{name} {label}: want signed infinity glyph got {got_text!r}"
                )
                assert _negative == (want_f < 0), (
                    f"{name} {label}: infinity lost its sign: want {want_f!r} got {got_text!r}"
                )
                continue
            parsed = float(_plain_number(got_text))
            # ``maximumFractionDigits: 20`` floors a tiny magnitude to a
            # signed zero; that spelling is exact only with the right sign.
            if parsed == 0.0 and want_f != 0.0:
                assert math.copysign(1.0, parsed) == math.copysign(1.0, want_f), (
                    f"{name} {label}: tiny magnitude lost its sign: "
                    f"want {want_f!r} got {got_text!r}"
                )
                continue
            assert struct.pack("<" + fmt, parsed) == struct.pack("<" + fmt, want_f), (
                f"{name} {label}: want bits of {want_f!r} got {got_text!r} ({parsed!r})"
            )
        assert by_label["string (ascii)"] == ref["string"], (
            f"{name} string: want {ref['string']!r} got {by_label['string (ascii)']!r}"
        )


def test_python_hex_dump_reference_reproduces_itself() -> None:
    """The scalar reference above equals the canonical server renderer.

    ``test_format_bytes_matches_python_hex_dump_on_every_lane`` judges the
    TS implementation against ``_python_hex_dump``; that verdict is only
    as good as the reference, so this pins the reference itself against
    ``server._format_hex_dump`` -- the dump ``/bytes`` and Potato Mode
    actually serve -- on the same lanes. A drift in either spelling fails
    here, where the reference is the thing under test.
    """
    from recoverage.server import _format_hex_dump

    cases: list[tuple[bytes, int]] = [
        (b"", 0),
        (bytes(range(256)), 0),
        (b"hello\x00world", 0x1000),
        (bytes([255]) * 17, 0x1000),
        (b"a" * 16, 0),
        (b"a" * 15, 0),
        (b"a" * 32, -16),
        (bytes(range(31)), 0x7FFF_FFF0),
        (b"a" * 17, 0x1_0000_0000),
        # Every wide-VA lane of the formatBytes comparison above, spelled at
        # the exact int the double holds (``int(float(base))`` there), plus
        # the exact powers and the mid-run crossings the TS width logic
        # earns its keep on: a reference drift on a lane nothing here
        # reproduces is a verdict against a fiction (section 6).
        (b"a" * 16, 0x2000_0000_0000_0000),
        (b"a" * 16, 0x1_0000_0000),
        (b"a" * 17, -0x1_0000_0000),
        (b"a" * 16, 0x100_0000_0000_0000),
        (b"a" * 16, 0x1000_0000_0000_0000),
        (b"a" * 16, 0xFFF_FFFF_FFFF_FFF0),
        (b"a" * 16, (1 << 56) - 32),
        (b"a" * 16, (1 << 56) - 16),
        (b"a" * 32, 0xFFFF_FFF0),
        (b"a" * 32, 0x1_0000_0000 - 16),
        (b"a" * 16, 1 << 53),
        (b"a" * 16, (1 << 53) + 1),
        (b"a" * 16, 1 << 60),
        (b"a" * 16, 1 << 63),
        (b"a" * 16, (1 << 63) - 16),
        (b"a" * 32, 0xFFFF_FFFF - 16),
        (b"a" * 32, (1 << 56) - 16),
        (b"a" * 32, -(1 << 53)),
    ]
    got = [_python_hex_dump(data, base) for data, base in cases]
    expected = [_format_hex_dump(data, base, max_bytes=None) for data, base in cases]
    assert len(got) == len(expected) == len(cases)
    assert got == expected, (
        "_python_hex_dump drifted from server._format_hex_dump; the "
        f"formatBytes comparison above would judge against a stale reference:\n"
        f"got={got!r}\nexpected={expected!r}"
    )


def test_quantiles_paired_form_matches_scalar_on_every_lane() -> None:
    """``_quantiles`` (one sort) equals ``_quantile`` (scalar) at P50/P95.

    ``snapshot`` serves ``_quantiles``; the scalar ``_quantile`` is the
    definition its docstring claims it matches index for index. The
    existing metrics tests pin that index on two tiny windows only, so a
    drift in either spelling (a clamped-index or floor change in one)
    would move the served p50/p95 while the tiny cases still passed.
    This is the exact-output contract for latency figures: every window
    below, including duplicate-heavy and unsorted orders, must agree
    exactly, and the scalar form is checked against an independent
    sorted-order restatement so neither side can drift together.
    """
    import math as _math
    import random
    from collections import deque

    from recoverage import metrics

    def scalar_reference(samples: deque[float], fraction: float) -> float:
        if not samples:
            return 0.0
        share = min(max(fraction, 0.0), 1.0)
        ordered = sorted(samples)
        index = min(len(ordered) - 1, _math.floor(share * (len(ordered) - 1) + 0.5))
        return float(ordered[index])

    rng = random.Random(0)
    windows: list[deque[float]] = [deque(), deque([1.0]), deque([2.0, 1.0])]
    for size in range(40):
        windows.extend(
            deque(
                rng.choice([0.0, 1.0, 1.0, 2.0, 5.0, 10.0, 100.0, rng.random() * 1000.0])
                for _ in range(size)
            )
            for _trial in range(25)
        )
    windows.append(deque([float(v) for v in range(512)]))
    windows.append(deque([float(v) for v in reversed(range(512))]))
    # Every assertion below is inside this loop, so an emptied ``windows``
    # (a shrunk size range) would pass having compared nothing. Count the
    # cases the construction above was written to produce.
    assert len(windows) == 3 + 40 * 25 + 2, f"only {len(windows)} quantile windows built"
    for samples in windows:
        assert metrics._quantile(samples, metrics.P50) == scalar_reference(samples, metrics.P50), (
            list(samples)
        )
        assert metrics._quantile(samples, metrics.P95) == scalar_reference(samples, metrics.P95), (
            list(samples)
        )
        paired = metrics._quantiles(samples)
        expected = (
            scalar_reference(samples, metrics.P50),
            scalar_reference(samples, metrics.P95),
        )
        assert paired == expected, (list(samples), paired, expected)


def test_export_md_separates_targets_with_a_blank_line(tmp_path: Any, monkeypatch: Any) -> None:
    """Two targets' Markdown tables are separated by one blank line.

    The CLI fed each target to ``markdown_lines`` as a one-item list, whose
    separator only fires between items, so a multi-target export ran the
    tables together.  The one-pass spelling emits the blank line the
    reporting module defines; a blank-filtering check reads the joined
    tables as fine, so this pins the raw lines.
    """
    from pathlib import Path

    from coverage_fixture import cell, coverage_dir, write_coverage
    from typer.testing import CliRunner

    from recoverage.cli import app

    directory = coverage_dir(Path(tmp_path))
    directory.mkdir(parents=True)
    for target in ("AAA", "BBB"):
        write_coverage(
            directory,
            target,
            {
                ".text": {
                    "size": 100,
                    "unitBytes": 16,
                    "columns": 8,
                    "cells": [cell(0, 50, "exact")],
                }
            },
        )
    monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(directory))
    result = CliRunner().invoke(app, ["export", "--format", "md"])
    assert result.exit_code == 0, result.output
    lines = result.output.splitlines()
    assert lines[0].startswith("## AAA"), lines
    separator = next(i for i, line in enumerate(lines) if line.startswith("## BBB"))
    assert lines[separator - 1] == "", f"no blank line before the second table: {lines!r}"


def test_serve_cancels_the_browser_timer_when_the_signal_arm_refuses(
    tmp_path: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A serve failing before its try must not leave the opener armed.

    The browser timer starts before ``_stop_on_sigterm``; that arm refuses
    off the main thread (and on any other startup failure between the two).
    Before the guard, the exception escaped with the timer live: 0.5s later
    it probed the port and opened a tab for the NEXT serve in this process
    that bound it, its listener probe unable to tell the two apart. The
    timer is replaced with a recorder so the cancel is observable without
    waiting out the delay, and the failure is a stubbed signal arm.
    """
    import recoverage.cli as cli

    cancelled: list[bool] = []

    class _RecordingTimer:
        def __init__(self, *_args: Any, **_kwargs: Any) -> None:
            pass

        def start(self) -> None:
            pass

        def cancel(self) -> None:
            cancelled.append(True)

    def refuse() -> Any:
        raise ValueError("signal only works in main thread")

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli.clock, "Timer", _RecordingTimer)
    monkeypatch.setattr(cli, "_stop_on_sigterm", refuse)
    monkeypatch.setattr(cli, "coverage_source_or_exit", lambda **_kwargs: tmp_path)
    from typer.testing import CliRunner

    result = CliRunner().invoke(cli.app, ["serve", "--port", "0"])
    assert result.exit_code != 0, result.output
    assert cancelled == [True], "the armed browser timer was left live on a failed start"


@pytest.mark.skipif(
    not hasattr(signal, "pthread_sigmask"),
    reason="signal deferral needs pthread_sigmask",
)
def test_serve_survives_a_second_stop_signal_during_cleanup(
    tmp_path: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A second stop landing in serve's finally must not abort the cleanup.

    The stop handler is still installed while its restore runs, so a second
    SIGTERM there raised KeyboardInterrupt out of the restore and skipped
    everything after it in the finally: the watcher kept polling, the
    browser timer stayed armed for a dead port, and the warmup thread was
    never joined. Serve's own restore is wrapped so the second signal is
    delivered from inside it -- the deterministic stand-in for landing
    mid-loop -- and the steps after the restore are recorded. The exit
    stays the clean stop-signal exit.
    """
    import os
    import signal

    from typer.testing import CliRunner

    import recoverage.cli as cli
    from recoverage.server import app as server_app

    watcher_stopped: list[bool] = []
    cancelled: list[bool] = []

    class _RecordingTimer:
        def __init__(self, *_args: Any, **_kwargs: Any) -> None:
            pass

        def start(self) -> None:
            pass

        def cancel(self) -> None:
            cancelled.append(True)

    real_stop = cli._stop_on_sigterm

    def stop_then_restore_with_signal() -> Any:
        real_restore = real_stop()

        def wrapped_restore() -> None:
            # Delivered while the arm is still installed (real_restore has
            # not run yet): pre-fix this raised KeyboardInterrupt out of
            # the restore and aborted serve's finally.
            os.kill(os.getpid(), signal.SIGTERM)
            real_restore()

        return wrapped_restore

    def stop(self: Any, **_kwargs: Any) -> None:
        raise KeyboardInterrupt

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli.clock, "Timer", _RecordingTimer)
    monkeypatch.setattr(cli, "_stop_on_sigterm", stop_then_restore_with_signal)
    monkeypatch.setattr(cli, "coverage_source_or_exit", lambda **_kwargs: tmp_path)
    monkeypatch.setattr(cli, "open_browser", lambda _url: True)
    monkeypatch.setattr("recoverage.api._ensure_db_watcher", lambda: None)
    monkeypatch.setattr("recoverage.api._stop_db_watcher", lambda: watcher_stopped.append(True))
    monkeypatch.setattr(type(server_app), "run", stop)
    previous = signal.getsignal(signal.SIGTERM)
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    try:
        result = CliRunner().invoke(cli.app, ["serve", "--port", "0"])
    finally:
        # The second signal is still pending (blocked across serve's
        # cleanup tail, delivered at _resume_signals to the then-current
        # SIG_IGN disposition and discarded there). Restore the previous
        # handler only once no signal is pending into it.
        signal.signal(signal.SIGTERM, previous)
    assert result.exit_code == 0, result.output
    assert watcher_stopped == [True], "watcher stop skipped by a signal during restore"
    assert cancelled == [True], "browser timer cancel skipped by a signal during restore"


def test_stop_arm_stands_down_while_signals_are_deferred() -> None:
    """A stop tripped during serve's cleanup tail must not raise.

    ``_defer_signals`` blocks the stop signals on the main thread only:
    a process-directed SIGTERM may deliver to an unblocked sibling thread
    (the warmup thread, a request handler), and CPython then runs the
    tripped Python handler on the main thread at the next bytecode
    whatever the main thread's mask says. The block alone therefore does
    not hold the tail atomic -- the arm itself must stand down while the
    deferral is set, or that delivery raises KeyboardInterrupt out of
    the tail (watcher stopped, opener cancelled, warmup joined all
    skipped). Outside the deferral the arm keeps its contract: it raises.
    """
    import threading

    import recoverage.cli as cli

    restore = cli._stop_on_sigterm()
    # Parked on an event the test sets, not a timed wait: nothing here
    # needs the sibling to still be alive (or dead) after 0.2s, and a
    # timed wait races a loaded runner into the wrong interleaving.
    parked = threading.Event()
    sibling = threading.Thread(target=parked.wait, daemon=True)
    try:
        handler = signal.getsignal(signal.SIGTERM)
        assert handler is not None and callable(handler)
        with pytest.raises(KeyboardInterrupt):
            handler(signal.SIGTERM, None)  # type: ignore[operator]
        cli._defer_signals()
        try:
            # A sibling thread standing ready is the delivery alternative
            # the deferral exists for; the arm must consume the trip
            # without raising however it arrived.
            sibling.start()
            handler(signal.SIGTERM, None)  # type: ignore[operator]
        finally:
            cli._resume_signals()
    finally:
        restore()
        parked.set()
        sibling.join(timeout=2)


def test_min_coverage_trailing_zeros_are_not_significant() -> None:
    """``50.000...0`` is exactly 50, however long the zero run is typed.

    The 40-digit refusal counts significant digits; trailing fractional
    zeros change neither the value nor its float spelling, so a
    fixed-point writer emitting a long fraction keeps its gate.  A
    ``1`` after the zeros is significant and still refused past the
    limit, because deciding on its rounded float would pass a section
    the typed bound fails.
    """
    import typer

    from recoverage.cli import _exact_min_coverage

    assert _exact_min_coverage("50." + "0" * 100, False) == 50
    assert _exact_min_coverage("100." + "0" * 5000, False) == 100
    assert _exact_min_coverage("57.5" + "0" * 50, False) == _exact_min_coverage("57.5", False)
    with pytest.raises(typer.Exit):
        _exact_min_coverage("57.5" + "0" * 40 + "1", False)


def test_pack_lanes_hold_defaults_on_null_and_hole_cells() -> None:
    """``packSection`` lanes for ``null`` and sparse holes equal ``undefined`` holes, lane for lane.

    A served document spells a missing cell ``null`` (JSON has no sparse
    holes); ``cell === undefined`` alone throws reading ``cell.start`` on
    that lane and takes the whole map down, while the ``undefined`` hole
    the existing sparse packs pin leaves its lanes at the constructed
    defaults (starts/ends/spans/states/ground 0, fns ""). This drives the
    shipped ``packSection``/``layoutSection``/``hitTest`` under ``bun``
    (no bun: fail, as the sibling lane tests do) and requires the ``null``
    pack to equal the ``undefined`` pack on every lane -- including the
    geometry lanes, where each hole floors to one dot through both walks
    -- on a lone, middle, mixed and short batch. Prefilled destination:
    the packs are built fresh here, so a stale lane would read as a
    written one; the middle-hole case pins the hole's index in every lane
    so a shifted write cannot pass as a default.
    """
    import json
    import shutil
    import subprocess
    from pathlib import Path

    bun = shutil.which("bun")
    if bun is None:
        pytest.fail(
            "bun is required to execute packSection against the scalar reference; "
            "install it (package.json packageManager pin) instead of passing on invariants"
        )
    pack_uri = (
        (Path(__file__).parent.parent / "web" / "app" / "grid" / "pack.ts").resolve().as_uri()
    )
    driver = (
        f"import {{ packSection, layoutSection, hitTest }} from {json.dumps(pack_uri)};\n"
        "function lanes(cells) {\n"
        "  const p = packSection({cells});\n"
        "  const g = layoutSection(p, 500, 64, 1024);\n"
        "  return {n: p.n, starts: [...p.starts], ends: [...p.ends],"
        " spans: [...p.spans], states: [...p.states], ground: [...p.ground],"
        " fns: p.fns, parts: g.parts, rows: g.rows, cols: g.cols,"
        " map: [...g.map], cellFirst: [...g.cellFirst], cellRow: [...g.cellRow],"
        " cellX: [...g.cellX], cellW: [...g.cellW], pCell: [...g.pCell],"
        " pX: [...g.pX], pY: [...g.pY], pW: [...g.pW],"
        " hit0: hitTest(g, 9, 9)};\n"
        "}\n"
        "function same(a, b, what) {\n"
        "  if (JSON.stringify(a) !== JSON.stringify(b))"
        " throw new Error(what + ' null-hole drift: ' + JSON.stringify(a)"
        " + ' vs ' + JSON.stringify(b));\n"
        "}\n"
        "const A = {start:5,end:9,span:3,state:'exact',functions:[{name:'A'}]};\n"
        "const B = {start:7,end:8,span:1,state:'none',functions:[]};\n"
        "// Lone hole: null must not throw and must leave every lane default.\n"
        "const loneNull = lanes([null]);\n"
        "same(loneNull, lanes([undefined]), 'lone');\n"
        "if (loneNull.n !== 1 || loneNull.spans[0] !== 0 || loneNull.fns[0] !== '')"
        " throw new Error('lone-hole defaults: ' + JSON.stringify(loneNull));\n"
        "// Middle hole: the hole's lane index stays default in every lane,\n"
        "// its neighbours keep their own values (no shifted write).\n"
        "const midNull = lanes([A, null, B]);\n"
        "same(midNull, lanes([A, undefined, B]), 'middle');\n"
        "if (midNull.starts[1] !== 0 || midNull.ends[1] !== 0 || midNull.spans[1] !== 0"
        " || midNull.states[1] !== 0 || midNull.ground[1] !== 0 || midNull.fns[1] !== '')"
        " throw new Error('middle-hole defaults: ' + JSON.stringify(midNull));\n"
        "if (midNull.starts[0] !== 5 || midNull.starts[2] !== 7"
        " || midNull.pCell.join(',') !== '0,1,2')"
        " throw new Error('middle-hole neighbours: ' + JSON.stringify(midNull));\n"
        "// Mixed and trailing holes: every null lane equals its undefined twin.\n"
        "same(lanes([null, undefined]), lanes([undefined, null]), 'mixed');\n"
        "same(lanes([A, null]), lanes([A, undefined]), 'trailing');\n"
        "same(lanes([null, A]), lanes([undefined, A]), 'leading');\n"
        "// Self-consistency alone cannot judge the two walks: latticeCount\n"
        "// and the filling walk are separate passes over the same spans, and\n"
        "// a drift between them (counted dots the filler never writes, or\n"
        "// placements past parts) leaves null and undefined packs equally\n"
        "// wrong. Pin the geometry to an independent scalar walk here:\n"
        "// dots placed, placements emitted, and every map dot's owner must\n"
        "// agree with a from-scratch placement of the same cells.\n"
        "function oracle(cells) {\n"
        "  const p = packSection({cells});\n"
        "  const g = layoutSection(p, 500, 64, 1024);\n"
        "  let col = 0; let row = 0; let placed = 0; let dots = 0;\n"
        "  const wantMap = [];\n"
        "  const wantP = []; const wantFirst = []; const wantRow = [];\n"
        "  const wantX = []; const wantW = [];\n"
        "  for (let i = 0; i < p.n; i += 1) {\n"
        "    let left = p.spans[i] ?? 1; if (left < 1) left = 1;\n"
        "    dots += left;\n"
        "    let first = true;\n"
        "    while (left > 0) {\n"
        "      const span = Math.min(left, g.cols - col);\n"
        "      for (let k = 0; k < span; k += 1) wantMap[row * g.cols + col + k] = i;\n"
        "      const x = g.pad + col * (g.cell + g.gap);\n"
        "      const w = span * g.cell + (span - 1) * g.gap;\n"
        "      const y = g.pad + row * (g.cell + g.gap);\n"
        "      if (first) { wantFirst[i] = placed; wantRow[i] = row;\n"
        "        wantX[i] = x; wantW[i] = w; first = false; }\n"
        "      wantP.push([i, x, y, w]);\n"
        "      placed += 1; left -= span; col += span;\n"
        "      if (col >= g.cols) { col = 0; row += 1; }\n"
        "    }\n"
        "  }\n"
        "  if (placed !== g.parts) throw new Error('oracle parts: ' + placed + ' vs ' + g.parts);\n"
        "  const wantRows = g.parts === 0 ? 0 : Math.ceil(dots / g.cols);\n"
        "  if (wantRows !== g.rows)\n"
        "    throw new Error('oracle rows: ' + wantRows + ' vs ' + g.rows);\n"
        "  for (let d = 0; d < dots; d += 1)\n"
        "    if (g.map[d] !== wantMap[d])\n"
        "      throw new Error('oracle map dot ' + d + ': ' + g.map[d] + ' vs ' + wantMap[d]);\n"
        "  for (let d = dots; d < g.map.length; d += 1)\n"
        "    if (g.map[d] !== -1) throw new Error('oracle unwritten dot ' + d + ' not -1');\n"
        "  if (g.pCell.length !== g.parts) throw new Error('oracle pCell length');\n"
        "  // Exact geometry, not only ownership: CoverageMap draws pX/pY/pW\n"
        "  // and reads cellRow/cellFirst, so a count/fill drift that keeps\n"
        "  // map and parts agreeing but writes y from a stale row (or x/w\n"
        "  // from a stale column) paints placements on the wrong row while\n"
        "  // this oracle would still pass. Compare every placement lane and\n"
        "  // every per-cell lane against the scalar walk's values; a -999\n"
        "  // sentinel prefill would be needed only once the walk could leave\n"
        "  // a lane unwritten, which the length checks above already refuse.\n"
        "  for (let k = 0; k < g.parts; k += 1) {\n"
        "    if (g.pCell[k] !== wantP[k][0])\n"
        "      throw new Error('oracle pCell ' + k + ': ' + g.pCell[k] + ' vs ' + wantP[k][0]);\n"
        "    if (g.pX[k] !== wantP[k][1] || g.pY[k] !== wantP[k][2] || g.pW[k] !== wantP[k][3])\n"
        "      throw new Error('oracle placement geometry ' + k + ': ['\n"
        "        + g.pX[k] + ',' + g.pY[k] + ',' + g.pW[k] + '] vs ['\n"
        "        + wantP[k][1] + ',' + wantP[k][2] + ',' + wantP[k][3] + ']');\n"
        "  }\n"
        "  for (let i = 0; i < p.n; i += 1) {\n"
        "    if (g.cellFirst[i] !== wantFirst[i] || g.cellRow[i] !== wantRow[i]\n"
        "      || g.cellX[i] !== wantX[i] || g.cellW[i] !== wantW[i])\n"
        "      throw new Error('oracle cell geometry ' + i + ': first='\n"
        "        + g.cellFirst[i] + '/' + wantFirst[i] + ' row='\n"
        "        + g.cellRow[i] + '/' + wantRow[i] + ' x='\n"
        "        + g.cellX[i] + '/' + wantX[i] + ' w='\n"
        "        + g.cellW[i] + '/' + wantW[i]);\n"
        "  }\n"
        "}\n"
        "oracle([A, B]); oracle([A, null, B]); oracle([null]); oracle([]);\n"
        "oracle([{start:0,end:1,span:200,state:'exact',functions:[]} ]);\n"
        "oracle([{start:0,end:1,span:0,state:'exact',functions:[]}, A]);\n"
        "console.log('ok');\n"
    )
    proc = subprocess.run(
        [bun, "-e", driver],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == "ok", proc.stdout
