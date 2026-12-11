"""A block selection reuses the coverage map of the opened file."""

from __future__ import annotations

import threading
from typing import Any

import pytest
from conftest import HAS_DB, decode_body, wsgi_get

from recoverage import potato as _potato

pytestmark = pytest.mark.skipif(not HAS_DB, reason="needs the synthetic coverage documents")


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


@pytest.mark.skipif(not HAS_DB, reason="needs the synthetic coverage documents")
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


@pytest.mark.skipif(not HAS_DB, reason="needs the synthetic coverage documents")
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
    ]
    expected = [_python_hex_dump(data, base) for data, base in cases]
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
    cases_js = json.dumps([[list(data), base] for data, base in cases])
    script = (
        f"import {{ formatBytes }} from {bytes_ts!r};\n"
        f"const cases = {cases_js};\n"
        "for (const [data, base] of cases) {\n"
        "  console.log(JSON.stringify(formatBytes(new Uint8Array(data).buffer, base)));\n"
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


@pytest.mark.skipif(not HAS_DB, reason="needs the synthetic coverage documents")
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
    ]
    got = [_python_hex_dump(data, base) for data, base in cases]
    expected = [_format_hex_dump(data, base, max_bytes=None) for data, base in cases]
    assert len(got) == len(expected) == len(cases)
    assert got == expected, (
        "_python_hex_dump drifted from server._format_hex_dump; the "
        f"formatBytes comparison above would judge against a stale reference:\n"
        f"got={got!r}\nexpected={expected!r}"
    )
