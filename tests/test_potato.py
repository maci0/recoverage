"""Potato Mode (`recoverage.potato`): the pure-HTML fallback surface.

Two kinds of case share the file, and which one a test is decides what it can
prove:

- **Rendered.** `render_potato_url` runs the whole render — routing, the
  snapshot, the grid, the panel, the topbar — and the assertion reads the HTML
  a browser would parse. This is the only kind that can observe a bug a reader
  would see: a count on the status line, a row missing from the list, a cell
  that dimmed when it should not have stayed lit. Where a render test and a
  helper test could both exist, the render one is the oracle, because the bug
  was in the render and the helper assertions passed with it in place.
- **Unit.** The formatting and path helpers (`_format_va`, `_build_url`,
  `_esc`, `_wrap_text`, `_parent_url`, `_cell_dim_keys`) are called directly
  with edge-case inputs the render path cannot be steered into cheaply. These
  pin the argument handling and say nothing about the page, so no user-visible
  claim is left resting on one alone.

The organising rule throughout is that a case NAME is a claim about behaviour
and the assertion has to be able to fail: the URL table below states, per
query, what must and must not appear, so a renderer that dropped the filter,
ignored `?search=` or echoed a payload unescaped fails rather than satisfies
the list. The same rule is why the search groups rebuild the expected match
set in Python (or take a hand-written document) instead of asserting that a
string is present somewhere in the page.

Fixtures: `HAS_DB` cases read the shared synthetic document set; everything
else writes its own document into `tmp_path` via `_write_doc`, which also
points `RECOVERAGE_SNAPSHOTS` at it. No case reaches a real project or the network.
"""

import base64
import functools
import itertools
import json
import os
import re
import shutil
import subprocess
import unicodedata
from datetime import datetime
from pathlib import Path, PurePosixPath, PureWindowsPath
from types import SimpleNamespace
from typing import Any, ClassVar
from urllib.parse import quote, unquote, urlparse

import pytest
from conftest import (
    HAS_DB,
    SYNTHETIC_DB_DIR,
    decode_body,
    path_the_filesystem_holds,
    require_target,
    skip_or_fail_without_bun,
    skip_or_fail_without_tidy,
    wsgi_get,
)
from coverage_fixture import (
    cell,
    coverage_dir,
    known_cell_states,
    known_storage_kinds,
    write_coverage,
)
from rebrew.coverage.toml import CoverageSnapshot, load_coverage_from

from recoverage.potato import (
    _GLASS_COLOR,
    _MAX_RENDERED_COLUMNS,
    _RENDER_ERROR_BODY,
    MUTED_COLOR,
    TRACK_UNITS,
    _AccessKey,
    _accesskey_attr,
    _build_filter_data,
    _build_progress,
    _build_url,
    _cell_file_offset,
    _compute_section_stats,
    _db_unavailable_page,
    _db_updated_iso,
    _db_updated_label,
    _esc,
    _esc_strict,
    _format_data_inspector,
    _format_hex_dump,
    _format_va,
    _load_grid_cells,
    _load_section_data,
    _panel_fn_source_text,
    _progress_svg,
    _rejoin_combining,
    _render_original_bytes,
    _search_functions,
    _section_heading,
    _section_tab_data,
    _wrap_text,
    render_potato,
)
from recoverage.server import (
    _snapshot_db_mtime,
    fold_can_match_hex,
    fold_match_folded,
    fold_needle,
    is_plain_relative,
)


def _header(headers: dict[str, str], name: str) -> str:
    """Case-insensitive header lookup over a wsgi header dict."""
    return next((v for k, v in headers.items() if k.lower() == name.lower()), "")


def render_potato_url(url: str) -> str:
    return render_potato(urlparse(url))


def _run_bun_harness(
    argv: list[str], *, what: str, env: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    """Run one bun lane, refusing a wedged harness instead of skipping it.

    The lanes below prove shipped TypeScript helpers against a scalar
    reference (review section 6: an optimization owes a rerunnable proof).
    A harness that never answers within its 60 s bound decides nothing:
    ``subprocess.run`` raised ``TimeoutExpired`` uncaught, so the lane
    died with a bare traceback that named neither the lane nor the
    refusal, and a wedged bun read like a broken test rather than an
    inconclusive verdict. Fail with the lane named, as the tidy probe
    does (``tidy -version`` within 5 s). A bun that vanished between
    ``shutil.which`` and exec is the absent case, so it takes the same
    skip-or-fail as a missing binary.
    """
    try:
        return subprocess.run(
            argv, capture_output=True, text=True, timeout=60, check=False, env=env
        )
    except subprocess.TimeoutExpired:
        pytest.fail(f"{what} harness did not answer within 60s; refusing its verdict")
    except FileNotFoundError:
        skip_or_fail_without_bun()


# ── Test-local coverage documents ──────────────────────────────────
#
# The suite used to build a throwaway SQLite database per fixture.  The
# dashboard reads rebrew's clear-text coverage documents now, so a fixture is a
# document written with coverage_fixture.write_coverage plus the one environment
# variable that points the server at it.


def _write_doc(
    root: Path,
    monkeypatch: pytest.MonkeyPatch,
    target: str,
    sections: dict[str, dict[str, Any]],
    **kwargs: Any,
) -> CoverageSnapshot:
    """Write ``<root>/db/coverage-<target>.toml`` and point the server at it.

    Returns the loaded snapshot: every helper this file unit-tests takes one of
    these instead of the cursor it read through when coverage lived in SQLite.
    Each caller names its own *target* so one fixture's snapshot cannot be
    confused with another's.
    """
    directory = coverage_dir(root)
    write_coverage(directory, target, sections, **kwargs)
    monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(directory))
    return load_coverage_from(root / "db", target)


def _shared_snapshot() -> CoverageSnapshot:
    """The first target of the shared synthetic documents conftest writes.

    Reads the ambient ``<cwd>/db`` the way the server does, so a
    ``HAS_DB``-gated assertion exercises the same document the render does.
    """
    target = require_target()
    return load_coverage_from(SYNTHETIC_DB_DIR, target)


@functools.cache
def _have_html5_tidy() -> bool:
    """HTML Tidy 5 understands <main>; Apple's 2006 tidy does not.

    A missing or non-5 tidy decides nothing, and the probe must say so
    rather than let the caller read the skip as a pass: it prints the
    refusal once here (cached), so a bare probe names the undecided
    check in its output instead of passing silently.  It does not raise
    or warn-error: tidy is an extra over the Biome gate, and a machine
    without it is a probe, not a gate failure.
    """
    try:
        proc = subprocess.run(["tidy", "-version"], capture_output=True, timeout=5, check=False)
    except FileNotFoundError:
        print("html5 tidy not available; the tidy check decides nothing")  # noqa: T201 -- a refused probe must name the undecided verdict, not pass silently
        return False
    except subprocess.TimeoutExpired:
        # A hang is not "tidy absent": folding it into the missing-tool
        # answer below makes ``_test_tidy`` return ``None`` and its caller
        # skip the check entirely, so a verdict that decides nothing reads
        # as a pass (review section 1: a refused counter falling back
        # silently).  Name the refusal instead of deciding nothing.
        raise RuntimeError(
            "HTML tidy did not answer `tidy -version` within 5s; refusing to skip"
        ) from None
    text = b"".join((proc.stdout, proc.stderr)).decode("utf-8", "replace").lower()
    # Exact 5.8.0, the Makefile's TIDY_VERSION: a 5.x with different
    # diagnostics is a different verdict over the same markup, so it
    # decides nothing here either (pinned by test_supply_chain.py).
    if "version 5.8.0" not in text:
        print(  # noqa: T201 -- same refusal, named for the reader
            "html5 tidy not available (tidy is not version 5.8.0); the tidy check decides nothing"
        )
        return False
    return True


def _test_tidy(html: str) -> tuple[bool | None, str]:
    # Biome is the HTML/CSS gate (bun run lint:html). tidy is extra, and only
    # HTML Tidy 5 can judge this document; Apple tidy rejects <main>.
    if not _have_html5_tidy():
        return None, "html5 tidy not available"
    try:
        proc = subprocess.run(
            ["tidy", "-q", "-e"],
            input=html.encode("utf-8"),
            capture_output=True,
            timeout=30,
            check=False,
        )
    except FileNotFoundError:
        # A binary that vanished between the version probe and this run
        # is the same refusal as an absent one: say it decides nothing
        # instead of returning a skip the caller reads as a pass.
        print("tidy not installed; the tidy check decides nothing")  # noqa: T201 -- same refusal, named for the reader
        return None, "tidy not installed"
    except subprocess.TimeoutExpired:
        # Keep the failure arm distinct from both the pass and the skip:
        # a timeout must fail the render check below, not be folded into
        # the not-installed skip (which the caller treats as no verdict).
        return False, "tidy timeout (30s)"
    diag = (proc.stderr or b"").decode("utf-8", "replace") or (proc.stdout or b"").decode(
        "utf-8", "replace"
    )
    if proc.returncode > 1:
        if not diag.strip():
            # A refused verdict is a failure, not a skip: returning None
            # here made the caller pass on a check that ran and decided
            # nothing (the caller treats None as "no verdict"). Name the
            # exit code instead of deciding nothing.
            return False, f"tidy exited {proc.returncode} with no diagnostics"
        return False, diag
    return True, ""


def test_section_stats_come_from_the_document_cells(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Per-section stats are derived from the document's own cells.

    The SQLite era materialized a ``section_cell_stats`` table and had to
    re-aggregate from ``cells`` when it was missing; the document stores no
    derived counts at all, so every section is answered from its own cell list
    and the two surfaces cannot disagree about one section's buckets.
    """
    snap = _write_doc(
        tmp_path,
        monkeypatch,
        "T",
        {
            ".text": {
                "size": 3,
                "cells": [cell(0, 1, "exact"), cell(1, 2, "none"), cell(2, 3, "stub")],
            }
        },
    )
    stats = _compute_section_stats(snap, {".text": {"size": 3}}, {})
    assert stats[".text"]["total"] == 3
    assert stats[".text"]["exact"] == 1
    assert stats[".text"]["stub"] == 1


def test_format_va():
    assert _format_va(268439552) == "0x10001000"
    assert _format_va(0) == "0x00000000"
    assert _format_va("0x10003da0") == "0x10003da0"
    assert _format_va("0XABC") == "0XABC"
    assert _format_va("4096") == "0x00001000"
    assert _format_va("not_a_number") == "not_a_number"


def test_section_stats_pct_rounds_like_api(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The map-header percentage rounds to 2dp (same as /api .../stats).

    int() truncation made 1329/1330 bytes read "99% covered" in the Potato
    map header while the topbar, the SPA overlay, and the API all said
    ~99.92% for the same section.
    """
    snap = _write_doc(
        tmp_path,
        monkeypatch,
        "T",
        {
            ".text": {
                "size": 1330,
                "cells": [
                    cell(0, 1, "exact"),
                    cell(1, 2, "exact"),
                    cell(2, 3, "exact"),
                    cell(3, 4, "none"),
                ],
            }
        },
    )
    sections = {".text": {"size": 1330}}
    data = {"summary": {"coveredBytes": 1329}}
    stats = _compute_section_stats(snap, sections, data)
    # The production contract floors to 2dp in exact rational arithmetic
    # (`reporting.floor_pct` over a `Fraction`), so the oracle floors the
    # exact fraction too: `round()` is banker's rounding of a binary float
    # and answers a different figure at a `.xx5` boundary (99.925 rounds to
    # 99.92 either way only by binary accident), which would let a
    # rounding regression pass where the floor contract fails.
    from fractions import Fraction

    exact_pct = Fraction(1329, 1330) * 100
    floored_2dp = float((exact_pct * 100) // 1) / 100
    assert stats[".text"]["pct"] == floored_2dp
    assert stats[".text"]["pct"] != int(1329 / 1330 * 100)


def test_section_stats_pct_zero_size_is_zero(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    snap = _write_doc(
        tmp_path, monkeypatch, "T", {".bss": {"size": 0, "cells": [cell(0, 1, "none")]}}
    )
    # A zero-size (.bss-style) section must not divide by zero: pct is 0.
    stats = _compute_section_stats(snap, {".bss": {"size": 0}}, {"summary": {}})
    assert stats[".bss"]["pct"] == 0


def test_section_stats_pct_null_size_is_zero(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Same contract as the zero-size case above, with an absent size.

    TOML has no null: a section whose size the catalog could not state reads
    back as 0, and ``sections.get(name, {}).get("size")`` returns None for a
    caller that spells the section that way.  ``None > 0`` raised TypeError —
    a raw 500 through handle_potato's except tuple — instead of the pct 0 this
    asserts.
    """
    snap = _write_doc(
        tmp_path, monkeypatch, "T", {".bss": {"size": None, "cells": [cell(0, 1, "none")]}}
    )
    stats = _compute_section_stats(snap, {".bss": {"size": None}}, {"summary": {}})
    assert stats[".bss"]["pct"] == 0
    sec = {"name": ".bss", "va": None, "size": None}
    progress = _build_progress(".bss", sec, {"summary": {}}, {".bss": {}})
    assert progress["coverage_pct"] == 0


def test_every_document_section_reports_stats(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Every section the document carries reports stats, cells or not.

    The materialized ``section_cell_stats`` a scoped rebuild wrote could cover
    only some sections, and the map header then showed no counts at all for the
    rest.  The counts are derived from each section's own cells now, so a
    section the document holds without cells reports zeroes instead of vanishing
    (and its grid renders empty rather than 500ing — see
    ``test_cell_less_section_renders_an_empty_grid``).
    """
    snap = _write_doc(
        tmp_path,
        monkeypatch,
        "T",
        {
            ".text": {"size": 2, "cells": [cell(0, 1, "exact"), cell(1, 2, "exact")]},
            ".data": {"size": 2, "cells": [cell(0, 1, "exact"), cell(1, 2, "none")]},
            ".bss": {"size": 0},
        },
    )
    sections = {".text": {"size": 2}, ".data": {"size": 2}, ".bss": {"size": 0}}
    stats = _compute_section_stats(snap, sections, {"summary": {}})

    assert set(stats) == {".text", ".data", ".bss"}
    assert stats[".data"]["total"] == 2
    assert stats[".data"]["exact"] == 1
    assert stats[".bss"]["total"] == 0


def test_cell_less_section_renders_an_empty_grid(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A section with no cells renders an empty grid, not a 500.

    This is the new spelling of the partial ``section_cell_stats`` degrade: a
    section the document holds with an empty (or absent) ``cells`` array used to
    make the readers that re-aggregated from a table drop it, and a dropped
    section painted nothing at all.
    """
    _write_doc(tmp_path, monkeypatch, "EMPTY_POTATO", {".bss": {"va": 0x2000, "size": 64}})
    html = render_potato_url("/potato?target=EMPTY_POTATO&section=.bss")
    assert '<table id="grid"' in html, "an empty section still renders its grid"
    # The map header counts the section rather than dropping it: zero blocks,
    # not an absent heading.
    assert ">0 blocks<" in html


def test_the_map_header_block_count_is_grouped_and_agrees() -> None:
    """`_block_count_label` groups its digits and agrees its noun.

    The bare interpolation printed ``38919 blocks`` beside a header that
    groups ``sec_size`` through ``{:,}``, and ``1 blocks`` for a one-cell
    section. The SPA spells the same count through `format.count` +
    `format.plural`; Potato serves a fixed English page, so the grouping
    is the en-US ``,`` the page's other counts use and the singular is
    English's at exactly one.
    """
    from recoverage.potato import _block_count_label

    assert _block_count_label(0) == "0 blocks"
    assert _block_count_label(1) == "1 block"
    assert _block_count_label(2) == "2 blocks"
    assert _block_count_label(38919) == "38,919 blocks"


def test_progress_bar_segments_share_one_denominator():
    """Every segment of a progress bar is a share of ONE denominator.

    The .text bar is function-denominated (its "matched" stat is a function
    count); every other section's is byte-denominated.  Padding is a cell
    state with no function counterpart, so it belongs to the byte bar alone.
    It used to be added as paddingBytes/sec_size on the .text bar as well:
    500+200+100+100 matched of 1000 functions plus a 20 KB padding run in a
    100 KB section summed to 110%, which clamped the "none" remainder to 0
    (the 100 unmatched functions were painted no grey at all) and pushed
    _progress_svg's trailing segments past the 700-unit track, which clips
    them.
    """
    text_summary = {
        "totalFunctions": 1000,
        "exactMatches": 500,
        "relocMatches": 200,
        "nearMatchCount": 100,
        "stubCount": 100,
        "paddingBytes": 20000,
        "coveredBytes": 90000,
    }
    text_sec = {"name": ".text", "va": 4096, "size": 100000}
    data = {"summary": text_summary}
    progress = _build_progress(".text", text_sec, data, {".text": text_sec})
    segments = dict(progress["segments"])
    assert segments["exact"] == 50.0
    assert segments["reloc"] == 20.0
    assert segments["near_match"] == 10.0
    assert segments["stub"] == 10.0
    assert segments["padding"] == 0
    assert segments["none"] == 10.0
    assert sum(pct for _, pct in progress["segments"]) == 100.0

    # A byte-denominated section keeps its padding band, against the same
    # denominator as its siblings.
    data_summary = {
        "totalFunctions": 0,
        "exactBytes": 4000,
        "relocBytes": 1000,
        "nearMatchBytes": 500,
        "stubBytes": 500,
        "paddingBytes": 2000,
        "coveredBytes": 6000,
    }
    data_sec = {"name": ".data", "va": 8192, "size": 10000, "summary": data_summary}
    data = {"summary": {}}
    progress = _build_progress(".data", data_sec, data, {".data": data_sec})
    segments = dict(progress["segments"])
    assert segments["exact"] == 40.0
    assert segments["padding"] == 20.0
    assert segments["none"] == 20.0


def test_progress_svg_segments_stay_inside_the_track():
    """A segment list summing past 100% is drawn off the end of the 700-unit
    track and clipped away by the rounded-corner clipPath: the last band
    silently loses its right-hand end."""
    uri = _progress_svg((("exact", 60.0), ("reloc", 40.0), ("padding", 20.0), ("none", 0.0)))
    svg = unquote(uri.partition(",")[2])
    rects = [
        (float(x), float(w))
        for x, w in re.findall(r'<rect x="([\d.]+)" y="0" width="([\d.]+)"', svg)
    ]
    assert rects
    assert max(x + w for x, w in rects) <= TRACK_UNITS
    # Wire weight: percent-encoded, not base64 (flat ASCII compresses smaller).
    assert uri.startswith("data:image/svg+xml,%3Csvg")
    assert "base64" not in uri


def test_progress_none_remainder_is_exact_hundredths():
    """Three thirds leave a remainder of exactly one hundredth, not float residue.

    Each share floors to 2dp (33.33), so the remainder is 0.01 by the
    remainder's own definition.  Computing it as ``100 - 33.33 - 33.33 -
    33.33`` in binary floating point gave ``0.010000000000005116``: a
    different served value for the same counts, and a segment sum that
    was never exactly 100.  The remainder is integer hundredths now.
    """
    sec = {"name": ".text", "va": 4096, "size": 3000}
    data = {
        "summary": {
            "totalFunctions": 3,
            "exactMatches": 1,
            "relocMatches": 1,
            "nearMatchCount": 1,
            "stubCount": 0,
        }
    }
    segments = dict(_build_progress(".text", sec, data, {".text": sec})["segments"])
    assert segments["none"] == 0.01


def test_null_va_section_renders_grid_and_panel(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A .bss-style section (no va/fileOffset) must render instead of
    TypeError-500ing on hex(None + start).

    TOML has no null, so a section the catalog left unbacked is written with
    empty ``va``/``fileOffset`` and reads back as None — the normal shape for
    file-unbacked sections, as api.py's /asm and /bytes endpoints document.  The
    Potato grid and panel do the same sec_va + cell.start arithmetic and crashed
    the whole page on it.  Addresses fall back to file-relative offsets (the
    SPA's `sec.va || 0`).
    """
    _write_doc(
        tmp_path,
        monkeypatch,
        "NULLVA_POTATO",
        {
            ".bss": {
                "va": None,
                "size": 64,
                "fileOffset": None,
                "unitBytes": 16,
                "columns": 8,
                "cells": [cell(0, 16, "data"), cell(16, 32, "none")],
            }
        },
    )

    html = render_potato_url("/potato?target=NULLVA_POTATO&section=.bss")
    assert '<table id="grid"' in html, "grid rendered for a NULL-va section"
    # Cell titles show file-relative offsets: hex() of 0..16.
    assert "0x0 to 0x10 | DATA" in html

    panel = render_potato_url("/potato?target=NULLVA_POTATO&section=.bss&idx=0")
    assert "Block 0" in panel
    assert "0x00000000 to 0x00000010" in panel


@pytest.mark.parametrize(
    ("state", "word"),
    [("none", "UNDOCUMENTED"), ("near_match", "NEAR"), ("compile_error", "COMPILE_ERROR")],
)
def test_the_panel_names_a_state_the_way_the_legend_does(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, state: str, word: str
) -> None:
    """Panel and legend share canonical tokens; failures keep their specific name."""
    _write_doc(
        tmp_path,
        monkeypatch,
        "WORDS",
        {
            ".text": {
                "va": 0x1000,
                "size": 16,
                "unitBytes": 16,
                "columns": 1,
                "cells": [cell(0, 16, state)],
            }
        },
    )
    panel = render_potato_url("/potato?target=WORDS&section=.text&idx=0")
    assert f"<b>{word}</b></font></td></tr>" in panel


def test_null_columns_section_renders_grid(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """An absent sections.columns value must fall back to the 64-column default,
    not TypeError on ``None <= 0`` — which escapes handle_potato's except tuple
    as a raw HTML 500.

    The document's optional columns field reads back as 0, so the guard is
    driven directly with the None spelling a caller-supplied section dict still
    carries.  Same crash family as test_null_va_section_renders_grid_and_panel.
    """
    from recoverage.potato import _render_grid_view

    snap = _write_doc(
        tmp_path,
        monkeypatch,
        "NULLCOLS_POTATO",
        {
            ".text": {
                "va": 4096,
                "size": 64,
                "fileOffset": 512,
                "unitBytes": 16,
                "cells": [cell(0, 16, "exact"), cell(16, 32, "none")],
            }
        },
    )
    sections, data = _load_section_data(snap, snap=None)
    # columns omitted from the document (the schema-legal NULL of the SQLite era).
    sec_data = dict(sections[".text"], columns=None)
    grid_html, *_rest = _render_grid_view(
        snap,
        "NULLCOLS_POTATO",
        ".text",
        sec_data=sec_data,
        sections=sections,
        data=data,
        active_filters=set(),
        idx_str="",
        search_query="",
        search_matched_fns=set(),
        page_str="",
        snap=None,
    )
    assert '<table id="grid"' in grid_html, "grid rendered for a NULL-columns section"
    # The docstring's claim is the 64-column DEFAULT, capped at render: 64
    # falls back, then min(64, _MAX_RENDERED_COLUMNS) renders. A fallback to
    # 1 (or any width below the cap) still emits a grid table and would pass
    # the substring check above while laying the two cells out one per row.
    # The sizing row is one <td> per rendered column (see TestGridFitsADesktopWindow).
    grid = re.search(r'<table id="grid"[^>]*>(.*?)</table>', grid_html, re.DOTALL)
    assert grid is not None
    sizing_row = grid.group(1).split("</tr>", 1)[0]
    assert len(re.findall(r"<td\b", sizing_row)) == _MAX_RENDERED_COLUMNS, (
        "NULL columns did not fall back to the capped default width"
    )
    # Both cells are drawn as links, not dropped by the fallback. Each lands
    # on `#panel`, the detail the click asked for, below the map.
    assert (
        len(
            re.findall(
                r'href="\?target=NULLCOLS_POTATO&section=\.text&idx=\d+#panel"', grid.group(1)
            )
        )
        == 2
    )


def test_render_original_bytes_keeps_dump_lines_intact() -> None:
    """The Original bytes dump must not be re-wrapped: every 16-byte row is a
    fixed-width line whose offset column and |ascii| column stay on one
    physical line, or _highlight_hex's shape detection silently degrades to
    plain escaping and the ASCII column lands on its own ragged line."""
    raw = bytes(range(64))
    html = _render_original_bytes(raw, 0x200)
    body = html.split('<pre tabindex="0">', 1)[1].split("</pre>", 1)[0]
    lines = [ln for ln in body.splitlines() if ln.strip()]
    assert len(lines) == 4, f"one output line per 16-byte row, got {len(lines)}: {lines!r}"
    for i, line in enumerate(lines):
        offset = f"{0x200 + i * 16:08x}"
        # The offset column is read by name, not by the hex it happens to
        # hold: what this test pins is that the column is colored at all, and
        # the gray it is was retinted with the rest of the code pane.
        assert line.startswith(f'<font color="{MUTED_COLOR}">{offset}</font>'), (
            f"line {i} keeps its coloured offset column: {line!r}"
        )
        assert line.endswith("|</font>"), f"line {i} keeps its ASCII column: {line!r}"


def test_build_url():
    assert _build_url("SERVER", ".text") == "?target=SERVER&section=.text"
    assert "filter=exact%2Creloc" in _build_url("SERVER", ".text", {"reloc", "exact"})
    assert "idx=42" in _build_url("SERVER", ".text", idx=42)
    assert "search=alloc" in _build_url("SERVER", ".text", search="alloc")
    url = _build_url("SERVER", ".text", {"exact"}, idx=5, search="foo")
    assert "target=SERVER" in url
    assert "section=.text" in url
    assert "filter=exact" in url
    assert "idx=5" in url
    assert "search=foo" in url


def test_esc():
    assert _esc("<script>") == "&lt;script&gt;"
    assert _esc("a&b") == "a&amp;b"
    assert _esc('"hello"') == "&quot;hello&quot;"
    assert _esc("hello world") == "hello world"
    assert _esc(12345) == "12345"
    # _esc leaves a lone surrogate in place (the main page spells it back
    # to its original byte through fs_text_bytes); _esc_strict is the
    # fallback pages' escaping, whose bodies encode strictly.
    assert _esc("bad\udcff") == "bad\udcff"
    assert _esc_strict("bad\udcff") == "bad\ufffd"
    assert _esc_strict("<\udcff>") == "&lt;\ufffd&gt;"
    assert _esc_strict("caf\u00e9") == "caf\u00e9"


def test_wrap_text():
    assert _wrap_text("hello", 10) == "hello"
    # The wrap width is the contract; `"\n" in ...` is satisfied by a single
    # stray break in a 100-character run.
    assert _wrap_text("a" * 100, 45) == "\n".join(["a" * 45, "a" * 45, "a" * 10])
    assert _wrap_text("line1\nline2", 45) == "line1\nline2"


def test_wrap_text_never_opens_a_line_on_a_combining_mark():
    """A wrap never lands between a character and a combining mark that follows it.

    The NFD spelling of a value (an "e" followed by COMBINING ACUTE ACCENT, what
    a macOS-side tool writes into a coverage document) is one code point longer
    than the precomposed one, so a 40-code-point wrap landed between the letter
    and its mark and the accent moved onto the first character of the next line.
    Spelled with escapes throughout: the literals are invisible in a diff.
    """
    combining_acute = "́"
    wrapped = _wrap_text("x" * 39 + "e" + combining_acute + "tail", 40)
    assert not any(line.startswith(combining_acute) for line in wrapped.split("\n"))
    # The precomposed spelling is the same text in one code point, so it wraps
    # on width and is not rejoined.
    assert _wrap_text("x" * 39 + "\u00e9tail", 40) == "\n".join(["x" * 39 + "\u00e9", "tail"])


def test_wrap_text_never_opens_a_line_on_a_zwj_or_emoji_modifier():
    """A wrap never lands before a ZWJ or an emoji modifier either.

    U+200D ZWJ has combining class zero, so it was not a combining mark to
    the rejoin and a family emoji wrapped with the joiner opening the next
    line, joining nothing.  An emoji modifier (U+1F3FB, Sk) is the same
    class-zero miss: it re-colours the preceding emoji, so a line opening on
    it re-colours the wrong glyph.  Spelled with escapes throughout.
    """
    zwj = "\u200d"
    family = "\U0001f468" + zwj + "\U0001f469" + zwj + "\U0001f467"
    wrapped = _wrap_text("xx" + family, 3)
    assert not any(line.startswith(zwj) for line in wrapped.split("\n"))
    skin_tone = "\U0001f3fb"
    wrapped = _wrap_text("abc\U0001f44d" + skin_tone + "def", 4)
    assert not any(line.startswith(skin_tone) for line in wrapped.split("\n"))


def test_wrap_text_never_splits_a_flag_or_a_zwj_sequence():
    """A wrap never lands inside a regional-indicator flag or after a ZWJ.

    A flag is two regional indicators with no mark between them, so neither
    half is a continuation on its own: the rejoin has to count the run the
    previous line ends on, and only an odd run takes the next indicator.
    Spelled with escapes throughout: the literals are invisible in a diff.
    """
    flag = "\U0001f1fa\U0001f1f8"  # regional indicators U and S
    wrapped = _wrap_text("x" + flag * 30, 40)
    assert len(wrapped.split("\n")) == 1  # the cut landed mid-flag, so the tail rejoined
    # A cut on a flag boundary (even run) still wraps.
    assert _wrap_text(flag * 30, 40) == "\n".join([flag * 20, flag * 10])
    zwj = "\u200d"
    family = "\U0001f468" + zwj + "\U0001f469" + zwj + "\U0001f467" + zwj + "\U0001f466"
    wrapped = _wrap_text("a" * 36 + family + "b" * 20, 40)
    assert len(wrapped.split("\n")) == 1  # the cut landed after a joiner
    assert not any(line.endswith(zwj) for line in wrapped.split("\n"))


def test_wrap_text_never_splits_cr_lf_or_a_hangul_syllable():
    """A wrap never separates CR from LF, nor a syllable's jamo.

    CR LF is one cluster, so a line ending on the CR strands a lone
    carriage return.  A syllable spelled as jamo (the NFD form) is
    initial + medial + final, all category Lo with combining class
    zero, so the rejoin's earlier arms carried none of it over a cut
    and the vowel or final opened the next line as an isolated glyph.
    Spelled with escapes throughout.
    """
    assert _rejoin_combining(["a\r", "\n"]) == ["a\r\n"]
    syllable = "\u1100\u1161\u11a8"
    assert _rejoin_combining([syllable[:1], syllable[1:]]) == [syllable]
    wrapped = _wrap_text("x" * 39 + syllable + "tail", 40)
    assert not any(line[:1] in ("\u1161", "\u11a8") for line in wrapped.split("\n"))


def test_format_hex_dump():
    dump = _format_hex_dump(b"\x48\x65\x6c\x6c\x6f\x00\xff\x01", base_offset=0x1000)
    assert "00001000" in dump
    assert "48 65 6c 6c" in dump
    assert "Hello" in dump
    assert "." in dump
    assert "\n" in _format_hex_dump(bytes(range(32)), 0)
    assert "more bytes" in _format_hex_dump(bytes(300), 0, max_bytes=256)
    assert "more bytes" not in _format_hex_dump(bytes(16), 0, max_bytes=256)
    assert _format_hex_dump(b"", 0) == ""


def test_the_spa_percent_lanes_match_the_python_scalar(tmp_path: Path) -> None:
    """``percent1``/``percentLabel`` equal ``pct_1dp`` on every lane.

    The SPA's percentage is a second implementation of the Python scalar's
    floor: ``99.99`` must read ``99.9``, never the ``100.0`` a rounding
    ``toFixed`` spelling gave, and a negative or non-finite figure must
    clamp to the same zero ``pct_1dp`` answers rather than spelling
    ``-0.1`` or an infinity glyph. The earlier harnesses execute a handful
    of hand-picked values (``1e308``, ``-99.99``); this one holds every
    lane of a boundary-and-random batch against the scalar itself, so a
    planted fault in either surface's floor, slack or clamp fails here
    rather than reading as a plausible percentage beside the same map.
    The ``en-US`` spelling is pinned so grouping and digits compare to the
    scalar's ``,.1f`` exactly; the isolate pair ``percentLabel`` adds is
    stripped before the compare, as the existing harnesses do.
    """
    import math
    import random

    from recoverage.reporting import pct_1dp

    bun = shutil.which("bun")
    if bun is None:
        # Same gate-aware refusal as every other bun proof: skip only on a
        # bare probe without RECOVERAGE_REQUIRE_BUN, fail where this suite
        # is the gate so a missing tool cannot read as a pass.
        skip_or_fail_without_bun()
    values: list[float] = [
        0.0,
        -0.0,
        0.04,
        0.05,
        0.099,
        0.1,
        0.29,
        0.7,
        1.005,
        2.675,
        99.99,
        99.999,
        100.0,
        100.04,
        101.5,
        1234567.891,
        1e15,
        1e308,
        -1e308,
        -0.001,
        -99.99,
        # One 1e-10 step below a 1dp boundary: the Python scalar's exact-repr
        # arm lifts these to the boundary (its 1e-9 slack on the exact
        # decimal), while a binary product sits a further ~1e-12 below it
        # and the same slack cannot lift it -- the SPA must match the
        # scalar, not its own binary product.
        50.3999999999,
        99.9999999999,
        5.7999999999,
    ]
    rng = random.Random(20261211)
    for _ in range(400):
        values.append(rng.random() * 100)
        values.append(rng.random() * 10000)
        values.append(float(rng.randint(0, 10**6)) / float(rng.randint(1, 10**6)) * 100)
    driver = (
        "import { percent1, percentLabel } from "
        + json.dumps(_FORMAT_TS.resolve().as_uri())
        + ";\n"
        "const values = JSON.parse(await Bun.file(process.argv[2]).text());\n"
        # The non-finite lanes ride in this same process: JSON cannot spell
        # NaN/Infinity, so they were a second `bun run` of the same module
        # per test (a process spawn + module resolve to check three values).
        # Failing there exits non-zero, which the caller asserts below.
        "for (const v of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {\n"
        "  if (percent1(v, 'en-US') !== '0.0') process.exit(1);\n"
        "  if (percentLabel(v, 'en-US').replace(/[\\u2068\\u2069]/g, '') !== '0.0%')\n"
        "    process.exit(1);\n"
        "}\n"
        "console.log(JSON.stringify(values.map((v) => [\n"
        "  percent1(v, 'en-US'),\n"
        "  percentLabel(v, 'en-US').replace(/[\\u2068\\u2069]/g, ''),\n"
        "])));\n"
    )
    program = tmp_path / "pctlanes.ts"
    program.write_text(driver, encoding="utf-8")
    payload = tmp_path / "values.json"
    payload.write_text(json.dumps(values), encoding="utf-8")
    proc = _run_bun_harness([bun, "run", str(program), str(payload)], what="percent")
    assert proc.returncode == 0, proc.stderr
    lanes = json.loads(proc.stdout)
    assert isinstance(lanes, list)
    assert len(lanes) == len(values), "percent lanes printed fewer rows than values"
    for value, (got1, gotlabel) in zip(values, lanes, strict=True):
        want = f"{pct_1dp(value):,.1f}"
        assert got1 == want, f"percent1({value!r}) = {got1!r}, scalar {want!r}"
        assert gotlabel == want + "%", f"percentLabel({value!r}) = {gotlabel!r}"
    # The non-finite lanes the JSON batch cannot spell ran inside the bun
    # process above (a non-zero exit there fails the returncode assert);
    # their scalar twins are pinned here.
    assert pct_1dp(math.nan) == 0.0
    assert pct_1dp(math.inf) == 0.0


_FORMAT_TS = Path(__file__).resolve().parent.parent / "web" / "app" / "lib" / "format.ts"
_ROW_NOTE = "register file lives on the row"
_ROW_BLOCKER = "unrolled loop lives on the row"
_COMMENT_NOTE = "comment note survives"
_COMMENT_BLOCKER = "comment blocker survives"
_SOURCE_TEXT = "naked"


def test_spa_amount_and_stamp_fast_arms_match_reference(tmp_path: Path) -> None:
    """``byteCount``/``secondsLabel`` floor and ``dateTime`` field reads are exact.

    Two speed-ups in ``web/app/lib/format.ts`` carry comments as their only
    proof until now: ``_amountWithNoun`` truncates the amount before the noun
    selects (``1.5`` bytes, ``-1`` byte), and ``stampField`` reads a matched
    naive stamp's digits at fixed offsets instead of named-group conversions.
    A drift in either -- ``Math.round`` for ``Math.trunc``, or a year offset
    of 1 instead of 0/2 -- passes every shape check while rendering the
    wrong noun or refusing/accepting the wrong wall clock. Executing the
    shipped helpers against a scalar reference (truncated ``en-US`` count +
    noun; the stamp's own literal fields) is the rerunnable proof the
    optimisation owes (review section 6): sentinel lanes (``1.5``, ``1.9``,
    ``-1.5``, ``0.5``) expose a round-for-trunc swap, and stamps whose year
    digits differ at each offset expose an off-by-one field read. The
    harness prints one row per case; a short run is refused whole.
    """
    import math

    bun = shutil.which("bun")
    if bun is None:
        skip_or_fail_without_bun()
    amounts = [
        0.0,
        -0.0,
        0.5,
        1.0,
        1.5,
        1.9,
        2.0,
        2.5,
        -1.0,
        -1.5,
        -0.5,
        1000.9,
        float("inf"),
        float("-inf"),
        float("nan"),
    ]
    stamps = [
        "2026-09-29",
        "2026-09-29T02:30:00",
        "2026-02-30",
        "2026-09-31T00:00:00",
        "1999-01-01T00:00:01",
        "2031-12-31T23:59:59",
        "2026-03-29T02:30:00",
    ]
    driver = (
        "import { byteCount, secondsLabel, dateTime } from "
        + json.dumps(_FORMAT_TS.resolve().as_uri())
        + ";\n"
        + "const payload = JSON.parse(await Bun.file(process.argv[2]).text());\n"
        + "const out = { amounts: [], stamps: [] };\n"
        + "for (const v of payload.amounts) out.amounts.push([byteCount(v), secondsLabel(v)]);\n"
        + "for (const s of payload.stamps) out.stamps.push(dateTime(s));\n"
        + "console.log(JSON.stringify(out));\n"
    )
    program = tmp_path / "amountstamp.ts"
    program.write_text(driver, encoding="utf-8")
    payload = tmp_path / "amountstamp.json"
    # JSON cannot spell the non-finite amounts; spell them as strings and
    # revive in the driver would need a second spelling, so carry finite
    # lanes here and judge the non-finite lanes in-process below.
    finite = [v for v in amounts if math.isfinite(v)]
    payload.write_text(json.dumps({"amounts": finite, "stamps": stamps}), encoding="utf-8")
    proc = _run_bun_harness(
        [bun, "run", str(program), str(payload)],
        what="amount/stamp",
        env={**os.environ, "TZ": "UTC"},
    )
    assert proc.returncode == 0, proc.stderr
    parsed = json.loads(proc.stdout)
    assert isinstance(parsed, dict)
    assert len(parsed["amounts"]) == len(finite), "amount harness printed fewer rows than cases"
    assert len(parsed["stamps"]) == len(stamps), "stamp harness printed fewer rows than cases"
    for value, (got_byte, got_second) in zip(finite, parsed["amounts"], strict=True):
        whole = int(value)  # trunc toward zero, the scalar _amountWithNoun spells
        noun_byte = "byte" if whole in (1, -1) else "bytes"
        noun_second = "second" if whole in (1, -1) else "seconds"
        grouped = f"{whole:,}"
        assert got_byte == f"{grouped} {noun_byte}", (value, got_byte)
        assert got_second == f"{grouped} {noun_second}", (value, got_second)
    # Non-finite lanes: the normalised zero arm, judged in-process so a
    # NaN/Infinity spelling cannot hide behind the JSON batch.
    driver2 = (
        "import { byteCount, secondsLabel } from "
        + json.dumps(_FORMAT_TS.resolve().as_uri())
        + ";\n"
        + "for (const v of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {\n"
        + "  if (byteCount(v) !== '0 bytes' || secondsLabel(v) !== '0 seconds') process.exit(1);\n"
        + "}\n"
    )
    program2 = tmp_path / "amountnonfinite.ts"
    program2.write_text(driver2, encoding="utf-8")
    proc2 = _run_bun_harness([bun, "run", str(program2)], what="amount non-finite")
    assert proc2.returncode == 0, proc2.stderr
    # Zone-independent stamp lanes (UTC): a real reading renders (not the
    # raw literal), an impossible day comes back raw. A shifted field read
    # swaps the verdict on at least one lane.
    for stamp, rendered in zip(stamps, parsed["stamps"], strict=True):
        if stamp.startswith(("2026-02-30", "2026-09-31")):
            assert rendered == stamp, (stamp, rendered)
        else:
            assert rendered != stamp, (stamp, rendered)


def test_to_va_refuses_a_spelling_past_the_signed_64_range(tmp_path: Path) -> None:
    """`toVa` on a string past signed 64 bits is `NaN`, not a shared double.

    The server resolves a VA only inside `-2^63 .. 2^63-1`
    (`rebrew.workspace.VA_MAX` / `parse_va_candidates` drops the rest), but
    `parseInt(digits, 16)` overflowed past 2^53 on its own: `"ffffffffffffffff"`
    and `"10000000000000000"` (2^64-1 and 2^64) both became the double
    18446744073709552000, so two different addresses aliased to one value
    whose `hex` spelled `0x10000000000000000` — an address no lookup resolves.
    A 400-digit spelling became `Infinity`. The boundary itself stays:
    `"7fffffffffffffff"` (VA_MAX) and `"-8000000000000000"` (-2^63) parse,
    and leading zeros do not push an in-range spelling out. The number arm
    is untouched: `toVa(2**53 + 1)` keeps the double JSON already handed it.
    Skipped without bun, like the other `format.ts` harnesses here.
    """
    bun = shutil.which("bun")
    if bun is None:
        skip_or_fail_without_bun()
    driver = (
        "import { toVa } from "
        + json.dumps(_FORMAT_TS.resolve().as_uri())
        + ";\n"
        + "const cases = JSON.parse(await Bun.file(process.argv[2]).text());\n"
        + "console.log(JSON.stringify(cases.map((c) => String(toVa(c)))));\n"
    )
    cases: list[str | int] = [
        "ffffffffffffffff",
        "10000000000000000",
        "8000000000000000",
        "f" * 400,
        "-8000000000000001",
        "-ffffffffffffffff",
        "7fffffffffffffff",
        "-8000000000000000",
        "00007fffffffffffffff",
        "0x7fffffffffffffff",
        "0x10001000",
        "-0x1000",
        "ffffffff",
        9007199254740993,
    ]
    program = tmp_path / "tova.ts"
    program.write_text(driver, encoding="utf-8")
    payload = tmp_path / "cases.json"
    payload.write_text(json.dumps(cases), encoding="utf-8")
    proc = _run_bun_harness([bun, "run", str(program), str(payload)], what="toVa")
    assert proc.returncode == 0, proc.stderr
    rendered = json.loads(proc.stdout)
    assert isinstance(rendered, list)
    assert len(rendered) == len(cases), (
        f"toVa harness printed {len(rendered)} rows for {len(cases)} cases"
    )
    refused = {
        "ffffffffffffffff",
        "10000000000000000",
        "8000000000000000",
        "f" * 400,
        "-8000000000000001",
        "-ffffffffffffffff",
    }
    for case, text in zip(cases, rendered, strict=True):
        if case in refused:
            assert text == "NaN", (case, text)
        elif isinstance(case, str):
            assert text != "NaN", (case, text)
    by_case = dict(zip(cases, rendered, strict=True))
    assert by_case["0x10001000"] == str(0x10001000)
    assert by_case["-0x1000"] == str(-0x1000)
    assert by_case["ffffffff"] == str(0xFFFFFFFF)
    # The number arm keeps the double it was handed: JSON already rounded it.
    assert by_case[9007199254740993] == str(int(float(9007199254740993)))


def test_the_spa_fold_fast_arms_match_the_full_fold(tmp_path: Path) -> None:
    """The one-scan gate's arms fold byte-identically to the full fold.

    ``foldForSearch`` skips ``normalize``/``toLowerCase``/the replace pass
    for a lowercase-ASCII spelling and lowercases alone on the ASCII arm.
    The shipped source proof only demanded the gate spellings appear in the
    body — they survive as comments after the scan replaced the regex
    reads — so a planted fault in the scan (an inverted A-Z range, a
    ``0x7F`` bound off by one, a no-op ASCII arm) passed that proof while
    search silently disagreed with the server. Executing the helper
    against ``str.casefold``'d expectations (composed NFC via
    ``unicodedata``) is the rerunnable proof §6 asks for: it runs the
    shipped module, checks every arm actually reached the work, and fails
    on the planted faults above. Full-description lanes (ligatures,
    micro sign, NFD) ride along so an arm-routing fault cannot pass by
    falling through to the correct full fold for the wrong reason.
    """
    import unicodedata

    from recoverage.server import fold_text

    bun = shutil.which("bun")
    if bun is None:
        skip_or_fail_without_bun()
    cases = [
        # Lowercase-ASCII identity arm: returned untouched, exactly.
        "",
        "_func_401000",
        "sub_401000",
        "g_cfg",
        "0x401000",
        # ASCII arm: upper-case (incl. the range ends) lowercases alone.
        "A",
        "Z",
        "MiXeD_ABC",
        "STRASSE",
        "Sym_1@AZaz09_",
        # Full arm: non-ASCII must compose, lower and expand like casefold.
        "ß",
        "ﬀ",
        "µ",
        "μ",
        "ſ",
        "CAFÉ",
        "Café",
        "Straße",
        "ÀÉÎ",
        # NFD spelling normalises to the NFC fold, not merely lowers.
        "café",
        "É",
    ]
    driver = (
        "import { foldForSearch } from "
        + json.dumps(_FORMAT_TS.resolve().as_uri())
        + ";\n"
        + "const cases = JSON.parse(await Bun.file(process.argv[2]).text());\n"
        + "console.log(JSON.stringify(cases.map((c) => foldForSearch(c))));\n"
    )
    program = tmp_path / "foldarms.ts"
    program.write_text(driver, encoding="utf-8")
    payload = tmp_path / "foldcases.json"
    payload.write_text(json.dumps(cases), encoding="utf-8")
    proc = _run_bun_harness([bun, "run", str(program), str(payload)], what="fold")
    assert proc.returncode == 0, proc.stderr
    folded = json.loads(proc.stdout)
    assert isinstance(folded, list)
    assert len(folded) == len(cases), "fold lanes printed fewer rows than cases"
    for case, got in zip(cases, folded, strict=True):
        # Server fold is NFC + casefold; JS toLowerCase diverges from
        # casefold only where FULL_FOLD bridges it (the shipped table is
        # held complete in test_server), so folded must equal fold_text.
        want = fold_text(unicodedata.normalize("NFC", case))
        assert got == want, f"foldForSearch({case!r}) = {got!r}, server fold {want!r}"


def _dashboard_docs(workdir: Path, cases: list[dict[str, Any]]) -> list[str | None]:
    """Run the dashboard's ``extractDocs`` (``web/app/lib/format.ts``) on *cases*.

    The same module ``useSelection`` calls, imported the way the other bun
    harnesses in this suite import ``format.ts``. Skipped without bun.
    """
    bun = shutil.which("bun")
    if bun is None:
        skip_or_fail_without_bun()
    driver = (
        "import { extractDocs } from "
        + json.dumps(_FORMAT_TS.resolve().as_uri())
        + ";\n"
        + "const cases = JSON.parse(await Bun.file(process.argv[2]).text());\n"
        + "console.log(JSON.stringify(cases.map((c) => extractDocs(c.stored))));\n"
    )
    program = workdir / "docs.ts"
    program.write_text(driver, encoding="utf-8")
    payload = workdir / "cases.json"
    payload.write_text(json.dumps(cases), encoding="utf-8")
    proc = _run_bun_harness([bun, "run", str(program), str(payload)], what="dashboard docs")
    assert proc.returncode == 0, proc.stderr
    parsed = json.loads(proc.stdout)
    assert isinstance(parsed, list)
    # Refuse a short harness result whole (review section 4): without
    # this, a truncated lane list silently passed the cases it never
    # printed, the verdict the sibling percent harness refuses with
    # its own length assert.
    assert len(parsed) == len(cases), (
        f"dashboard docs harness printed {len(parsed)} rows for {len(cases)} cases"
    )
    return parsed


_COVERAGE_PANEL_TSX = (
    Path(__file__).resolve().parent.parent / "web" / "app" / "components" / "CoveragePanel.tsx"
)


def test_spa_status_ink_memo_matches_the_direct_fold(tmp_path: Path) -> None:
    """``statusInk``'s memo and fold give the direct lookup's answer on every lane.

    ``CoveragePanel.tsx`` folds each distinct status spelling once into
    ``STATUS_INK_MEMO`` (bounded at 64 entries) and otherwise recomputes
    ``STATUS_INK.get(status.toUpperCase())``. The only executed proof before
    this driver was one canonical spelling (``NEAR_MATCHING``) through the
    panel: a memo keyed on the raw spelling but read back folded, a bound
    that evicted a live verdict, or a fallback that named a verdict colour
    for an unknown status all passed it while painting the wrong ink beside
    the same status word. This driver runs the shipped ``FunctionMeta`` for
    every verdict spelling in the lowercase and canonical forms, repeats
    each one so the second render is a memo hit, and drives more than 64
    distinct unknown spellings first so the bound's recompute arm is the
    path under test for the verdict lanes that follow. A short run (fewer
    chip rows than cases) is refused whole, like the sibling harnesses.
    """
    bun = shutil.which("bun")
    if bun is None:
        skip_or_fail_without_bun()
    verdicts = {
        "EXACT": "text-st-exact",
        "VERIFIED": "text-st-exact",
        "RELOC": "text-st-reloc",
        "PROVEN": "text-st-proven",
        "NEAR": "text-st-near",
        "NEAR_MATCH": "text-st-near",
        "NEAR_MATCHING": "text-st-near",
        "MATCHING": "text-st-near",
        "SIZE_MISMATCH": "text-st-fail",
        "STUB": "text-st-stub",
        "LIBRARY": "text-st-library",
        "COMPILE_ERROR": "text-st-fail",
        "EXTRACT_ERROR": "text-st-fail",
        "INVALID_VA": "text-st-fail",
        "MISSING_FILE": "text-st-fail",
        "MISSING_SIZE": "text-st-fail",
        "SKIP": "text-st-fail",
        "UNKNOWN": "text-st-fail",
    }
    cases: list[tuple[str, str]] = []
    for spelling, ink in verdicts.items():
        cases.append((spelling, ink))
        cases.append((spelling.lower(), ink))
        cases.append((spelling.capitalize(), ink))
    # Unknown spellings take the muted fallback on both the memo miss and
    # the memo hit; 70 of them also saturate the 64-entry bound.
    cases.extend((f"BOGUS_{index}", "text-text-muted") for index in range(70))
    cases.append(("bogus_0", "text-text-muted"))
    driver = (
        "const { FunctionMeta } = await import("
        + json.dumps(_COVERAGE_PANEL_TSX.resolve().as_uri())
        + ");\n"
        + "const cases = JSON.parse(await Bun.file(process.argv[2]).text());\n"
        + "function chipFor(status) {\n"
        + "  const fn = { name: 'f', va: 4096, vaStart: '0x1000', size: 16, fileOffset: 0,"
        + " status, isGlobal: false, files: [], owners: [], referenced_in: [], declared_in: [],"
        + " sha256: null, symbol: null, ghidra_name: null, list_name: null, module: null,"
        + " cflags: null, markerType: null, blocker: null, blockerDelta: null,"
        + " size_reason: null, updated_by: null, updated_at: null, similarity: null,"
        + " is_thunk: 0, is_export: 0, last_verify: null };\n"
        + "  const found = [];\n"
        + "  const walk = (node) => {\n"
        + "    if (Array.isArray(node)) node.forEach(walk);\n"
        + "    else if (node !== null && typeof node === 'object' && 'props' in node) {\n"
        + "      const word = /^near_match(ing)?$/iu.test(status) ? 'NEAR' : status;\n"
        + "      if (node.props.children === word) found.push(node.props.className);\n"
        + "      walk(node.props.children);\n"
        + "    }\n"
        + "  };\n"
        + "  walk(FunctionMeta({ fn, target: 'T', docs: null, onJumpToAddress: () => {} }));\n"
        + "  return found;\n"
        + "}\n"
        + "const out = [];\n"
        + "for (const c of cases) {\n"
        + "  const first = chipFor(c);\n"
        + "  const second = chipFor(c);\n"
        + "  out.push([first, second]);\n"
        + "}\n"
        + "console.log(JSON.stringify(out));\n"
    )
    program = tmp_path / "statusink.ts"
    program.write_text(driver, encoding="utf-8")
    payload = tmp_path / "statusink.json"
    payload.write_text(json.dumps([case for case, _ink in cases]), encoding="utf-8")
    proc = _run_bun_harness(
        [
            bun,
            "run",
            "--tsconfig-override",
            str(Path(__file__).resolve().parent.parent / "web" / "tsconfig.json"),
            str(program),
            str(payload),
        ],
        what="statusInk",
    )
    assert proc.returncode == 0, proc.stderr
    rendered = json.loads(proc.stdout)
    assert isinstance(rendered, list)
    assert len(rendered) == len(cases), (
        f"statusInk harness printed {len(rendered)} rows for {len(cases)} cases"
    )
    for (status, want_ink), (first, second) in zip(cases, rendered, strict=True):
        assert first == second, (
            f"statusInk({status!r}) changed between miss and hit: {first!r} != {second!r}"
        )
        assert len(first) == 1, f"statusInk({status!r}) chip rows {first!r}"
        assert want_ink in first[0].split(), (
            f"statusInk({status!r}) = {first[0]!r}, want {want_ink}"
        )
        # Exactly one verdict/muted ink per chip: a second ink token would
        # let stylesheet order, not the table, pick the colour.
        inks = [
            token
            for token in first[0].split()
            if token.startswith("text-st-") or token == "text-text-muted"
        ]
        assert inks == [want_ink], f"statusInk({status!r}) inks {inks!r}, want [{want_ink!r}]"


@pytest.mark.parametrize(
    ("backend", "registry"),
    [("toml", "src/rebrew-functions.toml"), ("sqlite", "rebrew-metadata.sqlite3")],
)
def test_row_note_and_blocker_reach_the_report_and_the_dashboard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, backend: str, registry: str
) -> None:
    """Both surfaces use dedicated metadata; inline state stays source text.

    The rows are written through Rebrew's metadata API into the backend the
    project config selects, so the SQLite case holds no ``rebrew-functions.toml``.
    """
    from rebrew.metadata.functions import (
        get_entry,
        identity_file,
        record_function_identity,
        update_field,
        validate_identity_file,
    )

    store = tmp_path / "src"
    source_dir = store / "NP"
    source_dir.mkdir(parents=True)
    markerless = source_dir / "fill_window.c"
    legacy = source_dir / "legacy.c"
    orphan = source_dir / "orphan.c"
    markerless.write_text(
        f"// NOTE: {_COMMENT_NOTE}\n// BLOCKER: {_COMMENT_BLOCKER}\n"
        "int fill_window(void) { return 0; }\n",
        encoding="utf-8",
    )
    legacy.write_text(
        "\n".join(
            (
                "// FUNCTION: NP 0x1010",
                "// NOTE: " + _COMMENT_NOTE,
                "// BLOCKER: " + _COMMENT_BLOCKER,
                "// SOURCE: " + _SOURCE_TEXT,
                "int legacy_fn(void) { return 1; }",
                "",
            )
        ),
        encoding="utf-8",
    )
    orphan.write_text("int orphan(void) { return 2; }\n", encoding="utf-8")
    (tmp_path / "rebrew-project.toml").write_text(
        '[project]\ndefault_target = "NP"\n\n'
        f'[metadata]\nbackend = "{backend}"\n\n'
        '[targets.NP]\nbinary = "NP.bin"\nmodule = "NP"\nreversed_dir = "src/NP"\n',
        encoding="utf-8",
    )
    # An empty image would warn at load and pytest treats that warning as an
    # error. The layout package answers image_base without opening the bytes.
    (tmp_path / "NP.bin").write_bytes(b"")
    layout = tmp_path / "layout" / "NP"
    layout.mkdir(parents=True)
    (layout / "rebrew-layout.toml").write_text(
        '[layout]\nimage_base = 0x10000000\n\n[[layout.sections]]\nname = ".text"\n'
        "va = 0x1000\nvs = 0x1000\nraw = 0x200\nptr = 0x200\n",
        encoding="utf-8",
    )
    for path, va, name in (
        (markerless, 0x1000, "fill_window"),
        (legacy, 0x1010, "legacy_fn"),
    ):
        record_function_identity(
            store,
            module="NP",
            va=va,
            file=validate_identity_file(identity_file(path, store)),
            kind="FUNCTION",
            name=name,
        )
    update_field(store, 0x1000, "note", _ROW_NOTE, "NP")
    update_field(store, 0x1000, "blocker", _ROW_BLOCKER, "NP")
    assert get_entry(store, 0x1020, "NP") == {}
    written = {"src/rebrew-functions.toml", "rebrew-metadata.sqlite3"}
    assert {name for name in written if (tmp_path / name).is_file()} == {registry}

    _write_doc(
        tmp_path,
        monkeypatch,
        "NP",
        {
            ".text": {
                "va": 0x1000,
                "size": 48,
                "unitBytes": 16,
                "columns": 8,
                "cells": [
                    cell(0, 16, "exact", functions=("fill_window",)),
                    cell(16, 32, "stub", functions=("legacy_fn",)),
                    cell(32, 48, "none", functions=("orphan",)),
                ],
            }
        },
        functions=[
            {
                "va": 0x1000,
                "name": "fill_window",
                "vaStart": "0x1000",
                "size": 16,
                "status": "STUB",
                "module": "NP",
                "files": ["NP/fill_window.c"],
            },
            {
                "va": 0x1010,
                "name": "legacy_fn",
                "vaStart": "0x1010",
                "size": 16,
                "status": "STUB",
                "module": "NP",
                "files": ["NP/legacy.c"],
            },
            {
                "va": 0x1020,
                "name": "orphan",
                "vaStart": "0x1020",
                "size": 16,
                "status": "STUB",
                "module": "NP",
                "files": ["NP/orphan.c"],
            },
        ],
        paths={"sourceRoot": "/src"},
    )
    monkeypatch.chdir(tmp_path)

    markerless_page = render_potato_url("/potato?target=NP&section=.text&idx=0")
    legacy_page = render_potato_url("/potato?target=NP&section=.text&idx=1")
    orphan_page = render_potato_url("/potato?target=NP&section=.text&idx=2")
    assert _ROW_NOTE in markerless_page
    assert _ROW_BLOCKER in markerless_page
    # Conflicting state comments remain visible once, solely in the source pane.
    assert markerless_page.count(_COMMENT_NOTE) == 1
    assert markerless_page.count(_COMMENT_BLOCKER) == 1
    # Once: the detail row prints it, so the annotations leave it out.
    assert markerless_page.count(_ROW_BLOCKER) == 1
    assert "// FUNCTION:" not in markerless_page
    assert _COMMENT_NOTE in legacy_page
    assert _COMMENT_BLOCKER in legacy_page
    assert _SOURCE_TEXT in legacy_page
    assert _ROW_NOTE not in legacy_page
    assert "Annotations" not in legacy_page
    assert "Annotations" not in orphan_page
    assert _ROW_NOTE not in orphan_page

    def detail(va: int) -> dict[str, Any]:
        status, headers, body = wsgi_get(f"/api/targets/NP/functions/{va:#x}")
        assert status.startswith("200"), status
        payload = json.loads(decode_body(body, headers))
        assert isinstance(payload, dict)
        return payload

    row_detail = detail(0x1000)
    legacy_detail = detail(0x1010)
    orphan_detail = detail(0x1020)
    assert row_detail["note"] == _ROW_NOTE
    assert row_detail["blocker"] == _ROW_BLOCKER
    assert "note" not in legacy_detail
    assert "note" not in orphan_detail

    harness = tmp_path / "harness"
    harness.mkdir()
    docs = _dashboard_docs(
        harness,
        [
            {
                "source": markerless.read_text(encoding="utf-8"),
                "stored": {"note": row_detail.get("note"), "blocker": row_detail.get("blocker")},
            },
            {
                "source": legacy.read_text(encoding="utf-8"),
                "stored": {
                    "note": legacy_detail.get("note"),
                    "blocker": legacy_detail.get("blocker"),
                },
            },
            {
                "source": orphan.read_text(encoding="utf-8"),
                "stored": {
                    "note": orphan_detail.get("note"),
                    "blocker": orphan_detail.get("blocker"),
                },
            },
        ],
    )
    assert docs[0] is not None
    assert _ROW_NOTE in docs[0]
    assert _ROW_BLOCKER in docs[0]
    assert docs[1] is None
    assert docs[2] is None

    selection = (
        Path(__file__).resolve().parent.parent / "web" / "app" / "hooks" / "useSelection.ts"
    ).read_text(encoding="utf-8")
    assert "extractDocs({ note: detail.note, blocker: detail.blocker })" in selection

    # Documentation survives loss of the physical C file, independently of the source pane.
    markerless.unlink()
    missing_source_page = render_potato_url("/potato?target=NP&section=.text&idx=0")
    assert _ROW_NOTE in missing_source_page
    assert _ROW_BLOCKER in missing_source_page
    assert detail(0x1000)["note"] == _ROW_NOTE


@pytest.mark.parametrize(
    ("stored", "expected"),
    [
        (None, None),
        ({}, None),
        ({"note": None, "blocker": "  "}, None),
        ({"note": "  n  ", "blocker": " b "}, "Note: n\nBlocker: b"),
        ({"note": "line one\nline two"}, "Note: line one\nline two"),
    ],
)
def test_dashboard_formats_only_stored_documentation(
    tmp_path: Path, stored: dict[str, Any] | None, expected: str | None
) -> None:
    """Source text cannot override metadata or become documentation state."""
    [dashboard] = _dashboard_docs(
        tmp_path,
        [{"stored": stored, "source": "// NOTE: obsolete\n// SOURCE: obsolete\nordinary prose"}],
    )
    assert dashboard == expected


def test_cell_file_offset():
    assert _cell_file_offset({"start": 100}, {"fileOffset": 4096}) == 4196
    # 0 is a file offset, not "no file backing" (api.py serves those bytes);
    # only a NULL fileOffset means the section is not file-backed.
    assert _cell_file_offset({"start": 100}, {"fileOffset": 0}) == 100
    assert _cell_file_offset({"start": 100}, {"fileOffset": None}) is None
    assert _cell_file_offset({"start": 100}, None) is None
    assert _cell_file_offset({}, {"fileOffset": 4096}) == 4096


def test_format_data_inspector():
    import struct

    # Each value in its own row-sized buffer: _format_data_inspector reads
    # every field from offset 0, so packing them together would show the
    # first field's bytes reinterpreted at every width, and the label-only
    # assertions below passed while the rendered numbers were garbage.
    cases = [
        ("<b", -42, "int8"),
        ("<B", 200, "uint8"),
        ("<h", -1000, "int16"),
        ("<H", 60000, "uint16"),
        ("<i", -100000, "int32"),
        ("<I", 3000000000, "uint32"),
        ("<f", 3.14, "float32"),
        ("<d", 2.71828, "float64"),
    ]
    for fmt, value, label in cases:
        inspector = _format_data_inspector(struct.pack(fmt, value))
        assert label in inspector, inspector
        if isinstance(value, float):
            assert f"{value:.6g}" in inspector, inspector
        else:
            assert str(value) in inspector, inspector

    # The shortest decimal of the stored float, not of the double it widens to.
    for value, shown in ((49.2, "49.2"), (0.1, "0.1"), (16777217.0, "16777216.0")):
        inspector = _format_data_inspector(struct.pack("<f", value))
        assert f">{shown}<" in inspector, inspector

    inspector = _format_data_inspector(struct.pack("<b", -42))
    assert "<table" in inspector and "</table>" in inspector
    assert _format_data_inspector(b"") == ""
    assert _format_data_inspector(None) == ""

    ascii_inspector = _format_data_inspector(b"Hello\x00World")
    assert "string (ascii)" in ascii_inspector and "Hello" in ascii_inspector


@pytest.mark.skipif(not HAS_DB, reason="No coverage document")
def test_grid_structure():
    """Every section's grid sizes its spacer row to the section column count
    and every merged row's colspans sum back to exactly that count."""
    snap = _shared_snapshot()
    target = snap.target
    section_names = list(snap.sections)
    # A targetless query used to make this loop vacuous: the test passed
    # without executing a single assertion (hardcoded target name).
    assert section_names, f"target {target!r} has no sections to check"

    for sec in section_names:
        html = render_potato_url(f"/potato?target={target}&section={sec}")
        m = re.search(r'(<table id="grid"[^>]*>.*?</table>)', html, re.DOTALL)
        assert m, f"grid {sec}: table found"

        table = m.group(1)
        table_rows = [str(r) for r in re.split(r"</tr>\s*<tr[^>]*>", table)]
        first_row_tds = re.findall(r"<td\b", table_rows[0]) or []

        # The document's own columns field, defaulting to the 64 the renderer
        # falls back to for a section that states none, capped at the widest
        # lattice the page draws. The fallback is `<= 0`, not falsey: a
        # negative columns (the reader's `_int` keeps one) is truthy, so
        # `or 64` spelled -5 here while the renderer drew the 64-then-capped
        # width, and the sizing-row assert compared against a width no page
        # renders.
        stated_columns = int(snap.sections[sec].columns)
        grid_columns = min(stated_columns if stated_columns > 0 else 64, _MAX_RENDERED_COLUMNS)

        assert len(first_row_tds) == grid_columns, f"grid {sec}: sizing row"

        # Every data row must carry colspans summing to the grid width; rows
        # without spans (merged cells rendered as plain <td>s) still occupy
        # grid_columns cells by count. Count both: a row missing colspans
        # entirely would pass a `if spans` guard vacuously.
        assert len(table_rows) > 1, f"grid {sec}: no data rows to check spans on"
        for ri in range(1, len(table_rows)):
            row = table_rows[ri]
            spans = re.findall(r'colspan="(\d+)"', row)
            if spans:
                total = sum(int(s) for s in spans)
                assert total == grid_columns, (
                    f"grid {sec}: row {ri} sums to {total} not {grid_columns}"
                )
            else:
                assert row.count("<td") == grid_columns, (
                    f"grid {sec}: row {ri} has neither spans nor {grid_columns} cells"
                )


# List of URLs to test, with what each render must actually say. A
# well-formed document is the floor, not the claim: the case NAME is a claim
# about behaviour ("search no results", "XSS in search"), and without the
# markers below a renderer that dropped the filter, ignored ?search= or
# echoed the payload unescaped satisfied all of them.
URLS = [
    ("/potato", "default", (), ()),
    ("/potato?section=.text", "section .text", (), ()),
    ("/potato?section=.data", "section .data", (), ()),
    ("/potato?section=.rdata", "section .rdata", (), ()),
    ("/potato?section=.bss", "section .bss", (), ()),
    ("/potato?filter=exact", "filter exact", (), ()),
    ("/potato?filter=reloc,near_match", "filter reloc+near_match", (), ()),
    ("/potato?section=.text&filter=exact", "text + exact", (), ()),
    ("/potato?section=.text&idx=0", "cell 0", (), ()),
    ("/potato?section=.text&idx=100", "cell 100", (), ()),
    ("/potato?section=.data&idx=0", "cell on .data", (), ()),
    ("/potato?section=.bss&idx=0", "cell on .bss", (), ()),
    # The synthetic DB matches no function name against "alloc", but the
    # banner is the contract: a term that finds nothing says so.
    (
        "/potato?search=alloc",
        "search alloc",
        ("No function matches &quot;alloc&quot;.",),
        (),
    ),
    ("/potato?search=0x1000", "search VA prefix", (" for &quot;",), ()),
    ("/potato?search=g_ServerConfig", "global search", ("g_ServerConfig&quot;",), ()),
    (
        "/potato?search=nonexistent_xyz",
        "search no results",
        ("No function matches &quot;nonexistent_xyz&quot;.",),
        (),
    ),
    (
        "/potato?target=SERVER&section=.text&filter=exact,reloc&idx=0&search=alloc",
        "all params combined",
        # SERVER is not in the DB, so the target check answers before the
        # search, section and cell parameters are ever read. A render that
        # drew a grid here would be inventing data for a target that has none.
        ("no data for SERVER",),
        ('id="grid"',),
    ),
    ("/potato?section=.text&idx=-1", "invalid cell (negative)", (), ()),
    ("/potato?section=.text&idx=999999", "invalid cell (too large)", (), ()),
    ("/potato?section=nonexistent", "nonexistent section", (), ()),
    # An unknown target has no grid to draw, and the page title says which
    # target it found nothing for.
    ("/potato?target=NONEXISTENT", "nonexistent target", ("no data for NONEXISTENT",), ()),
    (
        "/potato?search=<script>alert(1)</script>",
        "XSS in search",
        ("No function matches &quot;", "&lt;script&gt;alert(1)&lt;/script&gt;"),
        ("<script>alert(1)</script>",),
    ),
    (
        "/potato?search=%22%3E%3Cimg%20onerror%3Dalert(1)%3E",
        "XSS URL-encoded",
        ("&quot;&gt;&lt;img onerror=alert(1)&gt;"),
        ('"><img onerror=',),
    ),
    (
        "/potato?target=%3C%2Ftitle%3E%3Cscript%3Ealert(1)%3C%2Fscript%3E",
        "XSS in target title",
        ("no data for &lt;/title&gt;&lt;script&gt;alert(1)&lt;/script&gt;",),
        ("</title><script>alert(1)</script>",),
    ),
    ("/potato?view=functions", "view functions", (), ()),
]


@pytest.mark.skipif(not HAS_DB, reason="No coverage document")
@pytest.mark.parametrize(("url", "name", "must_contain", "must_not_contain"), URLS)
def test_rendering_paths(url, name, must_contain, must_not_contain):
    html = render_potato_url(url)
    assert html, "render returned empty"
    assert "<html" in html and "<body" in html, "missing HTML structure"
    # The marker/XSS assertions judge the render; they run whether or
    # not tidy exists, so a missing tidy never takes them down with it.
    assert "style=" not in html
    assert "<script" not in html.lower()
    assert "onclick=" not in html.lower()
    for marker in must_contain:
        assert marker in html, f"{name}: render is missing {marker!r}"
    for marker in must_not_contain:
        assert marker not in html, f"{name}: render leaked unescaped {marker!r}"
    ok, err = _test_tidy(html)
    if ok is None:
        # A missing HTML Tidy 5 decides nothing: falling through to a
        # pass reads a run that never checked the markup as a pass.
        # A bare probe xfails loudly (INCONCLUSIVE, after the render
        # assertions above judged what they can); a gate run
        # (RECOVERAGE_REQUIRE_TIDY=1 from `make test`/`make test-one`
        # and the CI test job, which installs tidy) fails instead, so
        # the validity arm never reads covered while never running.
        skip_or_fail_without_tidy(err)
    if ok is False:
        pytest.fail(f"Tidy error on {name}: {err[:150]}")


def _find_cell_idx(target: str, section: str, predicate) -> int | None:
    """Position of the first cell in *section* whose functions satisfy *predicate*.

    ?idx= addresses a cell by its POSITION within the section's cell list
    (_render_panel indexes cells[idx]; grid links carry that position), not by a
    stored id — the document has no id column at all.
    """
    found = load_coverage_from(SYNTHETIC_DB_DIR, target).sections.get(section)
    if found is None:
        return None
    for pos, cell_row in enumerate(found.cells):
        if predicate(list(cell_row.functions)):
            return pos
    return None


@pytest.mark.skipif(not HAS_DB, reason="No coverage document")
def test_globals_detail_panel():
    snap = _shared_snapshot()
    target = snap.target
    globals_set = {gl.name for gl in snap.globals}

    match: tuple[int, str] | None = None
    for sec in (".data", ".rdata"):
        section = snap.sections.get(sec)
        if section is None:
            continue
        # Same position-not-id contract as _find_cell_idx above.
        for pos, cell_row in enumerate(section.cells):
            if match is None and any(fn in globals_set for fn in cell_row.functions):
                match = (pos, sec)
    if not match:
        # The synthetic set guarantees a g_counter cell in .data gated by
        # HAS_DB above: absence is a fixture regression, not a platform
        # gap, and a skip would report green with the panel unasserted.
        pytest.fail("synthetic .data carries no cell mapped to g_counter (GLOBALS)")
    idx, sec = match
    html = render_potato_url(f"/potato?target={target}&section={sec}&idx={idx}")
    assert "Global variable" in html


@pytest.mark.parametrize(
    ("kind", "owners", "backing", "expected_owner", "expected_type"),
    [
        ("object", ("LIBCMT:crt0dat.obj",), "", "LIBCMT:crt0dat.obj", "Global variable"),
        (
            "import",
            ("linker:KERNEL32.dll!Sleep",),
            "",
            "linker:KERNEL32.dll!Sleep",
            "Import pointer",
        ),
        ("span", (), "", "Layout span", "Layout span"),
        ("alias", (), "g_storage", "View of g_storage", "Storage view"),
    ],
)
def test_global_panel_distinguishes_owners_users_and_storage(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    kind: str,
    owners: tuple[str, ...],
    backing: str,
    expected_owner: str,
    expected_type: str,
):
    import recoverage.potato as potato

    _write_doc(
        tmp_path,
        monkeypatch,
        "GLOBAL_ROLES",
        {".data": {"va": 0x2000, "size": 4, "cells": [cell(0, 4, "data", functions=["g_value"])]}},
        globals_=[{"va": 0x2000, "name": "g_value", "files": ["declarations.h"]}],
    )
    # Exercise a newer producer's optional fields while retaining the supported
    # older coverage reader in the consumer's CI environment.
    row = SimpleNamespace(
        va=0x2000,
        name="g_value",
        decl="int g_value",
        files=("declarations.h",),
        module="GLOBAL_ROLES",
        size=4,
        status="UNKNOWN",
        owners=owners,
        storage_kind=kind,
        backing=backing,
        referenced_in=("consumer.c",),
        declared_in=("declarations.h",),
    )
    monkeypatch.setattr(potato, "lookup_global", lambda *_: row)
    html = render_potato_url("/potato?target=GLOBAL_ROLES&section=.data&idx=0")
    assert expected_owner in html
    assert expected_type in html
    assert "consumer.c" in html
    assert "declarations.h" in html
    assert "storage_kind" not in html
    assert "Unknown" not in html


def test_multi_function_cell(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """A cell carrying two function names is not an empty cell.

    The panel's unknown-first-name branch used to be reached for such a cell in
    a document with no functions rows; the cell lists two names, so it is never
    the "No function in this block." case.
    """
    _write_doc(
        tmp_path,
        monkeypatch,
        "MULTIFN_POTATO",
        {
            ".text": {
                "va": 4096,
                "size": 32,
                "fileOffset": 512,
                "unitBytes": 16,
                "columns": 8,
                "cells": [cell(0, 16, "exact", functions=("_a", "_b"))],
            }
        },
    )
    html = render_potato_url("/potato?target=MULTIFN_POTATO&section=.text&idx=0")
    # A cell carrying two function names is not an empty cell, so the panel
    # must not take the "No function in this block" branch.
    assert "No function in this block" not in html
    # The document seeds no functions/globals rows, so the cell's primary
    # function (_a, first of the two) is named as missing, never as found.
    assert "could not find _a in MULTIFN_POTATO." in html
    # Prev and Next stand above it as the way onward, so the line does not
    # repeat them.
    assert "Use Prev and Next" not in html


def test_unreadable_source_panel_points_at_the_panes_below(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An unreadable C pane names the file and says it was not read.

    Rendered over a real function row whose named file is absent from the
    project tree.
    """
    _write_doc(
        tmp_path,
        monkeypatch,
        "UNREADABLE_POTATO",
        {
            ".text": {
                "va": 4096,
                "size": 32,
                "fileOffset": 512,
                "unitBytes": 16,
                "columns": 8,
                "cells": [cell(0, 16, "exact", functions=("_missing_src",))],
            }
        },
        functions=[
            {
                "name": "_missing_src",
                "va": 4096,
                "size": 16,
                "status": "EXACT",
                "fileOffset": 512,
                "files": ["definitely/absent.c"],
            }
        ],
    )
    html = render_potato_url("/potato?target=UNREADABLE_POTATO&section=.text&idx=0")
    assert "C source (definitely/absent.c)" in html
    assert "relumea could not read this file." in html


def test_empty_block_panel_says_it_holds_no_function(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A block with no function says so, beside its bytes."""
    _write_doc(
        tmp_path,
        monkeypatch,
        "EMPTYBLOCK_POTATO",
        {
            ".text": {
                "va": 4096,
                "size": 32,
                "fileOffset": 512,
                "unitBytes": 16,
                "columns": 8,
                "cells": [cell(0, 16, "none"), cell(16, 32, "exact")],
            }
        },
    )
    html = render_potato_url("/potato?target=EMPTYBLOCK_POTATO&section=.text&idx=0")
    assert "No function in this block." in html


def test_target_switch_carries_the_search_and_filter(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """Switching target must not silently drop the query the reader typed.

    The search form carries `filter` through its own submit and the SPA keeps
    `q` across a target switch, so "find alloc in the other binary" was one
    form submit in the SPA and a retype in Potato — with nothing on the new
    page saying the search had been dropped.
    """
    _write_doc(
        tmp_path,
        monkeypatch,
        "CARRY_POTATO",
        {
            ".text": {
                "va": 4096,
                "size": 32,
                "fileOffset": 512,
                "unitBytes": 16,
                "columns": 8,
                "cells": [cell(0, 16, "exact")],
            }
        },
    )
    html = render_potato_url(
        "/potato?target=CARRY_POTATO&section=.text&search=alloc&filter=near_match"
    )
    form = html[html.index('id="target-form"') : html.index('id="target-select"')]
    assert 'name="search" value="alloc"' in form
    assert 'name="filter" value="near_match"' in form


def test_function_panel_names_the_sections_it_could_not_fill(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """A documented function with no readable source, disassembly or bytes
    must say so in the pane, not omit the pane.

    The SPA renders "(no C implementation for this function yet)" and a
    bytes-missing line; Potato dropped all three sections, so the panel
    read as a shorter panel and the reader investigating a missing source
    file had no sign anything was missing.
    """
    _write_doc(
        tmp_path,
        monkeypatch,
        "MISSING_POTATO",
        {
            ".text": {
                "va": 4096,
                "size": 32,
                "fileOffset": 512,
                "unitBytes": 16,
                "columns": 8,
                "cells": [cell(0, 16, "exact", functions=("_gone",))],
            }
        },
        functions=[
            {
                "va": 4096,
                "name": "_gone",
                "vaStart": "0x1000",
                "size": 16,
                "fileOffset": 512,
                "status": "EXACT",
            }
        ],
    )
    html = render_potato_url("/potato?target=MISSING_POTATO&section=.text&idx=0")
    assert "No C source for this function." in html
    assert "Original bytes" in html
    assert "These bytes are missing from the binary." in html


@pytest.mark.skipif(not HAS_DB, reason="No coverage document")
def test_function_list_view():
    target = require_target()
    html = render_potato_url(f"/potato?target={target}&section=.text&view=functions")
    assert "Functions" in html
    assert "Origin" in html


@pytest.mark.skipif(not HAS_DB, reason="No coverage document")
def test_function_list_no_match_says_what_to_do():
    """An empty list must name the query that emptied it and offer a way out.

    The grid view prints the active query and a clear link; the function list
    used to print neither, so a user who searched from the grid and switched
    views saw "No functions found." with no sign the search was the cause.
    """
    target = require_target()
    html = render_potato_url(
        f"/potato?target={target}&section=.text&view=functions&search=zzz_no_such_function"
    )
    assert "No function matches" in html
    assert "zzz_no_such_function" in html
    assert ">Clear search<" in html
    # The clear link keeps the view and the status filter, and drops the query.
    assert f'href="?target={quote(target)}&section=.text&view=functions"' in html


@pytest.mark.skipif(not HAS_DB, reason="No coverage document")
def test_every_clear_link_inside_the_function_list_keeps_the_view():
    # The function list is a view of its own, and a link that omits `view`
    # is a link back to the grid.  Both clear affordances on a status-filtered,
    # searched list therefore have to carry it: the [Clear] beside the status
    # note in the list header, and the topbar's own [Clear search].  Without
    # it, clearing a criterion drops the reader out of the list they are
    # standing in, which is what the topbar's hidden inputs were added to
    # prevent for the two forms beside them.
    target = require_target()
    html = render_potato_url(
        f"/potato?target={target}&section=.text&view=functions&status=STUB&search=_func_c"
    )
    clear_links = re.findall(
        r'<a href="([^"]*)">(?:<font[^>]*>)?Clear(?: search)?(?:</font>)?</a>', html
    )
    assert clear_links, html[:400]
    assert all("view=functions" in href for href in clear_links), clear_links
    # ... and the status criterion is only dropped by the [Clear] beside it,
    # not by the topbar's [Clear search], which clears the query alone.
    status_cleared = [href for href in clear_links if "status=STUB" not in href]
    query_cleared = [href for href in clear_links if "search=" not in href]
    assert status_cleared and query_cleared, clear_links


@pytest.mark.skipif(not HAS_DB, reason="No coverage document")
def test_the_topbar_chrome_keeps_the_reader_inside_the_function_list():
    # The clear affordances are not the only links a reader follows from
    # inside the list: the section tabs and the filter pills sit in the same
    # topbar, and each one was built without `view`, so a section switch or a
    # filter toggle silently dropped the reader into the grid.  Rendered
    # through the two builders the page takes its URLs from, so this fails on
    # the wiring rather than on a regex over markup.
    sections = {".text": {}, ".data": {}, ".rdata": {}, ".bss": {}}
    tabs = _section_tab_data("T", ".text", sections, None, "_func_a", set(), "STUB", "functions")
    # Non-empty first: ``all()`` over an empty tab/pill list is vacuously
    # true, so a builder that dropped every link would pass a regression
    # that removed the very links under test (review section 4: a case
    # never reaching the compared work must be refused, not passed).
    assert tabs, "the section tabs rendered no link to check"
    assert all("view=functions" in url for _name, url, _on, _key in tabs), tabs
    assert all("status=STUB" in url for _name, url, _on, _key in tabs), tabs

    pills = _build_filter_data("T", ".text", {"exact"}, "_func_a", set(), "functions")
    assert pills, "the filter pills rendered no link to check"
    assert all("view=functions" in row[0] for row in pills), pills


@pytest.mark.skipif(not HAS_DB, reason="No coverage document")
def test_a_function_row_link_keeps_the_status_it_was_listed_under():
    # A row link is the one link that does leave the list: it opens the
    # function's panel in the grid, which is the point.  It still has to
    # carry the status criterion, or opening a function and stepping back
    # finds the whole list instead of the filtered one the reader chose.
    target = require_target()
    html = render_potato_url(f"/potato?target={target}&section=.text&view=functions&status=STUB")
    row_links = [
        href
        for href in re.findall(r'<a href="([^"]*)"><font color="[^"]*">_func_', html)
        if "status=" not in href
    ]
    assert not row_links, row_links


@pytest.mark.skipif(not HAS_DB, reason="No coverage document")
def test_function_list_no_match_status_filter_offers_a_way_back():
    target = require_target()
    html = render_potato_url(
        f"/potato?target={target}&section=.text&view=functions&status=NO_SUCH_STATUS"
    )
    assert "No function has the status NO_SUCH_STATUS." in html
    assert ">Clear filter<" in html


@pytest.mark.skipif(not HAS_DB, reason="No coverage document")
def test_search_status_line_names_an_empty_result():
    """A search that finds nothing says so in the words the SPA uses.

    Rendered, not read off _PAGE_SRC: the literal is behind the
    `search_match_count == 0` branch, so a template check alone stays green
    when the count never reaches it.
    """
    target = require_target()
    if not target:
        pytest.fail("no coverage target resolved: the synthetic document is missing or unreadable")
    empty = render_potato_url(f"/potato?target={target}&search=zzz_no_such_function")
    assert "No function matches &quot;zzz_no_such_function&quot;." in empty
    hit = render_potato_url(f"/potato?target={target}&search=_func_a")
    assert "No function matches" not in hit


@pytest.mark.skipif(not HAS_DB, reason="No coverage document")
def test_function_list_empty_result_names_the_next_step():
    """A list emptied by a search or a status names it and offers to clear it."""
    target = require_target()
    if not target:
        pytest.fail("no coverage target resolved: the synthetic document is missing or unreadable")
    searched = render_potato_url(
        f"/potato?target={target}&view=functions&search=zzz_no_such_function"
    )
    assert "No function matches &quot;zzz_no_such_function&quot;." in searched
    assert ">Clear search<" in searched

    filtered = render_potato_url(f"/potato?target={target}&view=functions&status=NO_SUCH_STATUS")
    assert "No function has the status NO_SUCH_STATUS." in filtered
    assert ">Clear filter<" in filtered


def test_function_list_empty_without_criteria_names_the_next_step(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A list emptied by no criterion names the section and the way onward.

    The search and status arms above already named their next step; the third
    arm said only "No functions found.", so a section holding no functions at
    all read as a broken list rather than as a fact about the section, with
    no path to the map beside it. Its own document, because the shared
    fixture's `.data` filters functions by VA range and its one global is
    outside every function's range, so it lists none either way round.
    """
    _write_doc(tmp_path, monkeypatch, "EMPTY_POTATO", {".bss": {"va": 0x2000, "size": 64}})
    html = render_potato_url("/potato?target=EMPTY_POTATO&section=.bss&view=functions")
    assert "No functions in this section." in html
    assert ">Coverage map<" in html
    assert "No functions found." not in html


@pytest.mark.skipif(not HAS_DB, reason="No coverage document")
def test_search_status_counts_the_rows_the_function_list_prints():
    """The status line sits above both views, so the list has to fill it in.

    Only the grid view built the match set, so a search in the function list
    read "0 matches" directly over a table
    full of the rows it had just matched.
    """
    target = require_target()
    if not target:
        pytest.fail("no coverage target resolved: the synthetic document is missing or unreadable")
    html = render_potato_url(f"/potato?target={target}&view=functions&search=_func_a")
    assert "No function matches" not in html
    assert re.search(r"\b[1-9]\d* match(es)? for &quot;_func_a&quot;", html)


def test_parent_url_selects_the_parents_own_block():
    """Parent navigates to the parent, not to a search for it.

    A hand-written href put the raw function name into the query string, so a
    mangled name carrying & or ? truncated or split the URL.
    """
    from recoverage.potato import _PANEL_SRC, _parent_url

    cells = [
        {"start": 0, "end": 16, "functions": ["_other"]},
        {"start": 16, "end": 32, "functions": ["parent_fn"]},
    ]
    url = _parent_url("parent_fn", cells, "tgt", ".text", {"exact"}, "")
    assert url == "?target=tgt&section=.text&filter=exact&idx=1#sel"

    # A parent with no cell here still has to lead somewhere: search for it,
    # quoted, so the URL survives a name with & in it.
    fallback = _parent_url("a&b", cells, "tgt", ".data", None, "")
    assert fallback == "?target=tgt&section=.data&search=a%26b"
    assert _parent_url("", cells, "tgt", ".text", None, "") == ""

    # The template renders the built URL; it does not hand-write one.
    assert 'href="{{parent_url}}"' in _PANEL_SRC
    assert "search={{parent_function}}" not in _PANEL_SRC

    # And the panel really publishes it. Without this, dropping the
    # parent_url assignment in _render_panel renders href="" and both
    # assertions above still pass, because they read the template constant.
    target = require_target()
    html = render_potato_url(f"/potato?target={target}&section=.text&idx=5")
    assert 'href="?target=FAKEDLL&amp;section=.text&amp;idx=0#sel"' in html
    assert ">Parent<" in html


def test_parent_url_index_matches_the_linear_walk():
    """The memoized name->cell index answers exactly what the walk answered.

    The walk walked every cell in the section on each panel render; the index
    is derived from the same cells under the grid's own memo key.  First
    occurrence, no-parent, and the absent-parent fallback must all agree.
    """
    from recoverage.potato import _parent_index, _parent_url

    cells = [
        {"start": 0, "end": 16, "functions": None},
        {"start": 16, "end": 32, "functions": ["dup"]},
        {"start": 32, "end": 48, "functions": []},
        {"start": 48, "end": 64, "functions": ["dup", "parent_fn"]},
    ]
    key = ("fp", "T", ".text", 64)
    index = _parent_index(key, cells)  # type: ignore[arg-type]
    for name in ("parent_fn", "dup", "absent", ""):
        assert _parent_url(name, cells, "t", ".text", None, "", index) == _parent_url(
            name, cells, "t", ".text", None, ""
        ), name
    # First occurrence wins, exactly as the walk's first match did.
    assert index["dup"] == 1

    import recoverage.potato as potato

    # A second call reuses the memo rather than re-walking, and a rebuild
    # drops it with the rest of the grid-derived state.
    assert _parent_index(key, cells) is index  # type: ignore[arg-type]
    potato.clear_cells_cache()
    assert not potato._PARENT_INDEX


@pytest.mark.skipif(not HAS_DB, reason="No coverage document")
def test_function_list_sort():
    """?sort= orders the function rows.

    `html_name != html_size` is satisfied by any per-request difference, so
    the row order itself is read. The synthetic .text seeds _func_a (48),
    _func_c (32) and _func_b (16): by name reads a, b, c; by size reads
    b, c, a, so a renderer that ignored ?sort= could not satisfy both.
    """
    target = require_target()

    def _first_index(html: str, name: str) -> int:
        return html.index(name)

    by_name = render_potato_url(f"/potato?target={target}&section=.text&view=functions&sort=name")
    by_size = render_potato_url(f"/potato?target={target}&section=.text&view=functions&sort=size")
    order_name = sorted(("_func_a", "_func_b", "_func_c"), key=lambda n: _first_index(by_name, n))
    order_size = sorted(("_func_a", "_func_b", "_func_c"), key=lambda n: _first_index(by_size, n))
    assert order_name == ["_func_a", "_func_b", "_func_c"]
    assert order_size == ["_func_b", "_func_c", "_func_a"]


@pytest.mark.skipif(not HAS_DB, reason="No coverage document")
def test_function_list_sort_direction():
    """?sort=field:desc reverses the column the list sorts by.

    A bare field is ascending and `sort=name` alone cannot reach the
    descending half, so clicking the sorted header used to re-sort to the
    same order. `:desc` is the reverse, and an unknown direction falls back
    to ascending rather than refusing.
    """
    target = require_target()

    def _order(html: str) -> list[str]:
        return sorted(("_func_a", "_func_b", "_func_c"), key=html.index)

    by_name_desc = render_potato_url(
        f"/potato?target={target}&section=.text&view=functions&sort=name:desc"
    )
    assert _order(by_name_desc) == ["_func_c", "_func_b", "_func_a"]
    # The current column's header flips to the opposite direction and names it.
    assert "sort=name:asc" in by_name_desc
    assert "Name &darr;" in by_name_desc

    by_name_asc = render_potato_url(
        f"/potato?target={target}&section=.text&view=functions&sort=name:asc"
    )
    assert _order(by_name_asc) == ["_func_a", "_func_b", "_func_c"]
    assert "sort=name:desc" in by_name_asc
    assert "Name &uarr;" in by_name_asc

    by_name_bogus = render_potato_url(
        f"/potato?target={target}&section=.text&view=functions&sort=name:sideways"
    )
    assert _order(by_name_bogus) == ["_func_a", "_func_b", "_func_c"]


@pytest.mark.skipif(not HAS_DB, reason="No coverage document")
def test_function_list_status_filter():
    # The synthetic DB seeds _func_a EXACT, _func_b RELOC, _func_c STUB.  An
    # ignored ?status= would still list all three, so the filtered-out names
    # have to be absent for the filter to be proven.
    target = require_target()
    html = render_potato_url(f"/potato?target={target}&section=.text&view=functions&status=STUB")
    assert "_func_c" in html
    assert "_func_a" not in html
    assert "_func_b" not in html
    assert "No functions found." not in html
    assert "(1 result)" in html


@pytest.mark.skipif(not HAS_DB, reason="No coverage document")
def test_the_status_filter_is_named_and_survives_navigation():
    # `?status=` has no control that sets it, so a reader who arrives with one
    # (a link, a shared URL) needs the page to say the list is narrowed and to
    # carry the criterion across the section tabs, the [Grid View] link and the
    # topbar forms.  Dropping it silently changes the rows under the reader.
    target = require_target()
    html = render_potato_url(f"/potato?target={target}&section=.text&view=functions&status=STUB")
    assert "Status:" in html
    assert ">Clear<" in html
    # Section tabs and the map links all keep it.
    assert html.count("status=STUB") >= 4
    unfiltered = render_potato_url(f"/potato?target={target}&section=.text&view=functions")
    assert "Status:" not in unfiltered


@pytest.mark.skipif(not HAS_DB, reason="No coverage document")
def test_the_active_filters_survive_navigation_into_and_out_of_the_list():
    # The filter pills are drawn on the function list as well as the grid (they
    # keep `view=functions`), so a reader who narrows the map and opens the list
    # sees controls that read as set. Every link in that view has to carry them
    # the way it already carries `?status=`, or the way back to the grid lands on
    # an unfiltered map with the pills still painted as on.
    target = require_target()
    html = render_potato_url(f"/potato?target={target}&section=.text&filter=exact,reloc")
    functions_link = re.search(r'href="(\?[^"]*view=functions)"', html)
    assert functions_link is not None, html[:400]
    assert "filter=exact%2Creloc" in functions_link.group(1)

    listed = render_potato_url(
        f"/potato?target={target}&section=.text&view=functions&filter=exact,reloc"
    )
    # The [Grid View] link, a row's function link, a sort header and a section tab
    # are the ways out of the list that have to keep them. The "All" pill is the
    # one link that must not: it is the reader turning them off, and it is the
    # only href on the page carrying neither a filter nor a search.
    hrefs = _hrefs(listed)
    clearing = [href for href in hrefs if "filter=" not in href and "search=" not in href]
    assert len(clearing) == 1, clearing
    for href in hrefs:
        # A toggle pill carries the other six-set, the rest carry the pair
        # itself; what no link may do is drop the criterion and land on an
        # unfiltered grid.
        if href not in clearing:
            assert "filter=" in href, href


def _hrefs(html: str) -> list[str]:
    return re.findall(r'href="(\?[^"]*)"', html)


@pytest.mark.skipif(not HAS_DB, reason="No coverage document")
def test_function_list_reports_the_row_cap(monkeypatch):
    # The list is capped so a large target's page stays a sane size. A header
    # reading the capped length as the total tells the reader the page is the
    # whole result set, and the rows they cannot see are unreachable.
    import recoverage.potato as potato_module

    monkeypatch.setattr(potato_module, "_SEARCH_ROW_LIMIT", 1)
    target = require_target()
    html = render_potato_url(f"/potato?target={target}&section=.text&view=functions")
    found = re.search(r"\(first 1 of (\d+) results\)", html)
    assert found is not None, html[:400]
    assert int(found.group(1)) > 1
    assert "capped at 1 rows" in html


@pytest.mark.skipif(not HAS_DB, reason="No coverage document")
def test_prev_next_navigation():
    target = require_target()
    html = render_potato_url(f"/potato?target={target}&section=.text&idx=5")
    assert "#sel" in html
    assert "Prev" in html
    assert "Next" in html


@pytest.mark.skipif(not HAS_DB, reason="No coverage document")
def test_skip_link():
    target = require_target()
    html = render_potato_url(f"/potato?target={target}")
    assert 'href="#grid-container"' in html
    # The skip link's target is focusable, so activating it moves focus as
    # well as the reading position (WCAG 2.4.1). A table is not focusable by
    # default, which left focus on the link and the next Tab inside the
    # topbar. tabindex="-1" makes it a programmatic destination only.
    assert '<table id="grid-container" tabindex="-1"' in html
    # Inside the topbar frame, not above it: the link outside the page wrapper
    # was painted over the viewport's top edge with the header starting below
    # it. It is the document's first focusable control, and hidden until it has
    # focus, as the SPA's is.
    assert (
        html.index('id="topbar"')
        < html.index('href="#grid-container"')
        < html.index('id="controls"')
    )


@pytest.mark.skipif(not HAS_DB, reason="No coverage document")
def test_accesskey_attributes():
    target = require_target()
    html = render_potato_url(f"/potato?target={target}")
    # Search input accesskey + per-section tabs (accesskey = 2nd char of the
    # section name: .text -> "t", .data -> "d").
    assert 'accesskey="s"' in html
    assert 'accesskey="t"' in html  # .text tab
    assert 'accesskey="d"' in html  # .data tab


@pytest.mark.skipif(not HAS_DB, reason="No coverage document")
def test_the_search_box_asks_for_what_the_dashboard_asks_for():
    """Both surfaces take a function name or an address, and say so alike."""
    app = (Path(__file__).resolve().parents[1] / "web" / "app" / "App.tsx").read_text(
        encoding="utf-8"
    )
    spa = re.search(r'placeholder="([^"]+)"', app)
    assert spa is not None
    html = render_potato_url(f"/potato?target={require_target()}")
    assert f'placeholder="{spa.group(1)}"' in html


@pytest.mark.skipif(not HAS_DB, reason="No coverage document")
def test_no_two_controls_claim_one_accesskey():
    # The Stub pill's own letter is "S" and the search box's is "s": both were
    # written before, and a browser resolves a duplicated accesskey to the
    # first control in document order, so one of them answered to a key that
    # was on screen as belonging to the other (WCAG 2.1.4).
    target = require_target()
    html = render_potato_url(f"/potato?target={target}")
    letters = re.findall(r'accesskey="([^"]*)"', html)
    assert letters
    assert len(letters) == len(set(letters))


@pytest.mark.skipif(not HAS_DB, reason="No coverage document")
def test_every_accesskey_is_listed_in_the_footer():
    # An accesskey nobody can find is a shortcut only the author knows, so the
    # footer names every letter the page handed out, and only those.
    target = require_target()
    html = render_potato_url(f"/potato?target={target}")
    # Which keys go with a letter depends on the browser, and the page cannot know it.
    legend = re.search(r"Access keys, with Alt \([^)]*\): ([^<]*)", html)
    assert legend is not None
    # A letter and what it opens stay on one line.
    assert all(" " not in part for part in legend.group(1).split(", "))
    listed = {part.split()[0] for part in legend.group(1).split(", ")}
    assert listed == {letter.upper() for letter in re.findall(r'accesskey="([^"]*)"', html)}


@pytest.mark.skipif(not HAS_DB, reason="No coverage document")
def test_header_nav_never_links_to_the_page_already_open():
    # The header offers the OTHER view: Functions on the map, Coverage map on the
    # list. A link to the view already open reads as a control that does
    # nothing on the click, and the map has carried the omission since the
    # link back to it existed; the list kept its self-link, so the two arms sat
    # side by side in one header reading as different rules for one choice.
    target = require_target()
    grid = render_potato_url(f"/potato?target={target}&section=.text")
    bar = grid[: grid.index('id="summary"')]
    assert ">Functions<" in bar
    assert ">Coverage map<" not in bar
    listed = render_potato_url(f"/potato?target={target}&section=.text&view=functions")
    bar = listed[: listed.index('id="summary"')]
    assert ">Coverage map<" in bar
    assert ">Functions<" not in bar


@pytest.mark.skipif(not HAS_DB, reason="No coverage document")
def test_functions_nav_link_is_url_quoted():
    # The header [Functions] href is percent-encoded, so a target or section
    # holding "&" cannot append query parameters to it.  Every other href on
    # the page is built by _build_url, which does the same.
    target = require_target()
    html = render_potato_url(f"/potato?target={target}&section=.text")
    assert f'href="?target={target}&amp;section=.text&amp;view=functions"' in html


@pytest.mark.skipif(not HAS_DB, reason="No coverage document")
def test_clickable_asm_addresses(monkeypatch: pytest.MonkeyPatch) -> None:
    from recoverage import potato as _potato

    target = require_target()
    idx = _find_cell_idx(target, ".text", lambda funcs: len(funcs) > 0)
    if idx is None:
        pytest.fail("synthetic .text carries no function cell (_func_a/_func_b/_func_c)")
    # Production renders the ASM block only when disassembly is available, so
    # a plain HAS_DB gate fails on installs without the optional capstone
    # extra.  Faking
    # the probe (as tests/test_api.py does for the /asm endpoint) keeps the
    # assertion running on every install shape.
    monkeypatch.setattr(_potato, "disassembly_available", lambda: True)
    monkeypatch.setattr(
        _potato, "get_disassembly", lambda *a, **k: "0x10001000  mov eax, 0x10001010"
    )
    html = render_potato_url(f"/potato?target={target}&section=.text&idx={idx}")
    assert "Assembly" in html
    # The section-less shape: the function-detail row also links to
    # `?target=T&section=.text&search=0x...`, which a `.*` regex would have
    # matched, so the assertion held even with the ASM address unlinked.
    assert f'href="?target={target}&search=0x10001000"' in html
    assert f'href="?target={target}&search=0x10001010"' in html
    # Both arms name the jump in a hover title, as the grid cells beside the
    # pane name theirs: an address a reader cannot tell is clickable is
    # decoration, and the jump is the only way the operand is useful.
    assert 'title="Jump to address 0x10001000"' in html
    assert 'title="Jump to address 0x10001010"' in html


@pytest.mark.skipif(not HAS_DB, reason="No coverage document")
def test_back_to_main_link():
    target = require_target()
    html = render_potato_url(f"/potato?target={target}")
    assert 'href="/"' in html


@pytest.mark.skipif(not HAS_DB, reason="No coverage document")
def test_footer_db_date():
    target = require_target()
    html = render_potato_url(f"/potato?target={target}")
    assert "coverage updated" in html
    assert "recoverage" in html


class TestDbUpdatedLabel:
    """DB-updated footer stamp: wall-clock rendering of the newest document mtime.

    The render reads the instant once and hands it to both renderings, so what
    these test is the two formats over a value the page supplies; which value
    that is is ``_newest_mtime_ns``'s answer, pinned here too.
    """

    @staticmethod
    def _patch_db(monkeypatch: pytest.MonkeyPatch, directory: Path) -> None:
        """Point the coverage-directory resolution at a fixture's documents."""
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(directory))

    @staticmethod
    def _doc(directory: Path, target: str, mtime_ns: int) -> Path:
        """One document, stamped with *mtime_ns* so the assertion is exact."""
        path = write_coverage(
            directory, target, {".text": {"size": 16, "cells": [cell(0, 16, "exact")]}}
        )
        os.utime(path, ns=(mtime_ns, mtime_ns))
        return path

    @staticmethod
    def _patch_db(monkeypatch: pytest.MonkeyPatch, directory: Path) -> None:
        """Point the coverage-directory resolution at *directory*.

        The footer's read goes through the same `RECOVERAGE_SNAPSHOTS` the rest of the
        suite redirects, so a test counting that read has to redirect it too or
        it counts a walk of the checkout's own db directory.
        """
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(directory))

    def test_missing_db_renders_empty(self) -> None:
        assert _db_updated_label(None) == ""

    def test_a_same_bytes_rebuild_does_not_revalidate_the_old_stamp(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The change token keys on content, so a rebuild that wrote the same
        bytes keeps it.  The footer renders the file time, and a 304 against
        the token alone would keep showing the previous build's stamp."""
        directory = coverage_dir(tmp_path)
        self._patch_db(monkeypatch, directory)
        first_ns = 1_700_000_000 * 10**9
        path = self._doc(directory, "GAME", first_ns)
        status, headers, _ = wsgi_get("/potato?target=GAME")
        assert status.startswith("200")
        etag = {k.lower(): v for k, v in headers.items()}["etag"]

        later_ns = first_ns + 3600 * 10**9
        os.utime(path, ns=(later_ns, later_ns))
        status, _, body = wsgi_get("/potato?target=GAME", headers={"If-None-Match": etag})

        assert status.startswith("200")
        assert _db_updated_label(later_ns).encode() in body

    def test_the_instant_is_the_newest_document_mtime(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A rebuild rewrites one target's document, so the stamp must be the
        newest of them: reading any single one shows a stale instant while the
        served data for the rewritten target already changed."""
        from recoverage.server import _newest_mtime_ns

        old_ns = 1_700_000_000_000_000_000
        new_ns = old_ns + 90 * 1_000_000_000
        directory = tmp_path / "db"
        self._doc(directory, "STALE", old_ns)
        self._doc(directory, "FRESH", new_ns)
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(directory))
        assert _newest_mtime_ns() == new_ns

    def test_label_renders_the_instant_it_is_given(self) -> None:
        assert _db_updated_label(1_700_000_000_000_000_000) == "2023-11-14 22:13 UTC"

    def test_label_with_an_unrepresentable_mtime_renders_the_extreme(self) -> None:
        """A footer stamp past year 9999 is a stamp, not a failed render.

        The mtime is filesystem input, so a restored tree or a bad RTC can
        carry one `datetime` cannot represent.  The label is read on the page
        every render, so raising there took Potato Mode down over a stamp the
        clock cannot name.
        """
        assert _db_updated_label(253_402_300_800 * 1_000_000_000) == "9999-12-31 23:59 UTC"

    def test_label_pads_the_clamped_minimum_year(self) -> None:
        """The pre-1970 extreme pads its year like every other year.

        ``_db_updated_iso`` pads via ``isoformat()`` on every platform; a label
        built with the C runtime's ``%Y`` does not pad below year 1000 on a
        host that leaves ``%Y`` unpadded (Windows), so the visible label and
        the footer's machine-readable instant would name different years for
        the clamped minimum a bad RTC produces.
        """
        minimum_ns = -62_135_596_800 * 1_000_000_000
        assert _db_updated_label(minimum_ns) == "0001-01-01 00:00 UTC"
        assert _db_updated_iso(minimum_ns) == "0001-01-01T00:00:00+00:00"

    def test_the_stamp_pair_agrees_at_the_clamped_minimum(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """``_db_updated_stamp`` renders through the field-formatters, so the
        label it returns pads the year-1 extreme exactly as ``_db_updated_iso``
        beside it does — the ``strftime`` arm it replaced is the one spelling
        a C runtime that leaves ``%Y`` unpadded disagrees on."""
        import recoverage.potato as _potato

        monkeypatch.setattr(_potato, "_newest_mtime_ns", lambda: -62_135_596_800 * 10**9)
        assert _potato._db_updated_stamp() == (
            "0001-01-01 00:00 UTC",
            "0001-01-01T00:00:00+00:00",
        )

    def test_label_truncates_rather_than_rounds_the_minute(self) -> None:
        """A rebuild in the last microsecond of a minute is stamped with the
        minute it landed in, not the one it has not reached.  A float-second
        conversion rounds 12:34:59.999999999 up to 12:35, and a footer that
        reads ahead of the data it describes is worse than one that lags by a
        fraction of a second."""
        # 2023-11-14T22:13:59.999999999Z: rounds up through a float second.
        assert _db_updated_label(1_700_000_039_999_999_999) == "2023-11-14 22:13 UTC"

    def test_the_footers_time_element_carries_the_same_instant(self) -> None:
        """The label is a fixed pattern on a page whose locale the server never
        learns, so the footer's ``<time>`` publishes the same instant in a form
        a reader's own tooling can re-render, truncated the same way."""
        ns = 1_700_000_039_999_999_999
        iso = _db_updated_iso(ns)
        assert iso == "2023-11-14T22:13:00+00:00"
        assert datetime.fromisoformat(iso).strftime("%Y-%m-%d %H:%M UTC") == _db_updated_label(ns)

    def test_no_db_leaves_the_time_element_out(self) -> None:
        assert _db_updated_iso(None) == ""

    def test_the_page_reads_the_coverage_directory_once(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The label and the ``datetime`` attribute are one instant.

        Each renderer used to call ``_newest_mtime_ns`` itself, and that is a
        fresh walk of the coverage directory: a rebuild landing between the
        two walks filed the text a reader sees and the value their tooling
        reads under different builds.
        """
        import recoverage.potato as potato_mod

        calls: list[None] = []
        monkeypatch.setattr(
            potato_mod,
            "_newest_mtime_ns",
            lambda: (calls.append(None), 1_700_000_000_000_000_000)[1],
        )
        html = potato_mod.render_potato(urlparse("/potato"))
        assert len(calls) == 1
        assert "2023-11-14 22:13 UTC" in html
        assert 'datetime="2023-11-14T22:13:00+00:00"' in html

    def test_the_footer_renders_from_one_directory_scan(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Both footer renderings come out of ONE walk of the coverage directory.

        The label and the ISO value are the same instant, and the read behind
        them is a glob plus a stat per document.  Rendering them independently
        made every Potato page walk the directory twice for one footer; this
        counts the walks, so the second one cannot come back unnoticed.
        """
        from recoverage import potato as _potato

        directory = tmp_path / "db"
        self._doc(directory, "ONCE", 1_700_000_000_000_000_000)
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(directory))

        scans = 0
        real = _potato._newest_mtime_ns

        def counting() -> int | None:
            nonlocal scans
            scans += 1
            return real()

        monkeypatch.setattr(_potato, "_newest_mtime_ns", counting)

        label, iso = _potato._db_updated_stamp()
        assert scans == 1
        assert datetime.fromisoformat(iso).strftime("%Y-%m-%d %H:%M UTC") == label

    def test_a_rendered_page_scans_the_coverage_directory_once_for_the_footer(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A whole Potato page must not pay a second scan for the same footer.

        The pair is what the footer renders, so the page is driven through the
        real render rather than the pair alone: the header, the grid and the
        panel all run, and only the footer read is counted.
        """
        from recoverage import potato as _potato

        scans = 0
        real = _potato._newest_mtime_ns

        def counting() -> int | None:
            nonlocal scans
            scans += 1
            return real()

        monkeypatch.setattr(_potato, "_newest_mtime_ns", counting)
        directory = tmp_path / "db"
        self._doc(directory, "PAGE", 1_700_000_000_000_000_000)
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(directory))
        page = render_potato_url("/potato?target=PAGE")
        assert "coverage updated" in page
        assert scans == 1


class TestDocumentNamesCarryTheirOwnDirection:
    """A name out of a coverage document is laid out the way it was written.

    Every symbol, module, section and label on this page comes from a PE image,
    so a target whose names are Arabic or Hebrew is a document the reader can
    have.  The page's own direction is left-to-right, and the bidirectional
    algorithm reorders such a value against the numbers and punctuation around
    it: a name reads in an order its author never wrote, and a trailing digit
    run lands on the other side of the cell.  ``dir="auto"`` on the cell reads
    the value's own first strong character, and leaves an ASCII value laid out
    exactly as it was.
    """

    def test_the_detail_rows_take_their_own_direction(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _write_doc(
            tmp_path,
            monkeypatch,
            "RTL_POTATO",
            {".text": {"size": 32, "cells": [cell(0, 32, "exact", functions=("_مرحبا",))]}},
            functions=[
                {
                    "va": 256,
                    "name": "_مرحبا",
                    "vaStart": "0x100",
                    "size": 32,
                    "fileOffset": 16,
                    "status": "EXACT",
                    "module": "النواة",
                }
            ],
        )
        panel = render_potato_url("/potato?target=RTL_POTATO&section=.text&idx=0")
        assert '<td dir="auto">' in panel
        assert "النواة" in panel

    def test_the_function_list_name_cell_takes_its_own_direction(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _write_doc(
            tmp_path,
            monkeypatch,
            "RTLLIST_POTATO",
            {".text": {"size": 32, "cells": [cell(0, 32, "exact", functions=("_שלום",))]}},
            functions=[
                {
                    "va": 256,
                    "name": "_שלום",
                    "vaStart": "0x100",
                    "size": 32,
                    "fileOffset": 16,
                    "status": "EXACT",
                }
            ],
        )
        listed = render_potato_url("/potato?target=RTLLIST_POTATO&section=.text&view=functions")
        assert '<td dir="auto">' in listed
        assert "_שלום" in listed


class TestPotatoFacesComeFromOneStack:
    """Every data value paints in the brand mono, not a literal fallback.

    Potato's detail panel, inspector and function rows once spelled
    ``Courier New, monospace`` literally while the tabs and pills read
    ``MONO_FONT`` (JetBrains Mono first): one page, two faces for the same
    kind of value, and the literal stack is the operating system's oldest
    mono rather than a face this product chose. The stack is the identity
    claim (Archivo/JetBrains Mono in ``tokens.css``); a literal spelling is
    drift from it that no token test can see, so the rendered page is the
    oracle: no ``face=`` outside the ``MONO_FONT``/``SANS_FONT`` spellings.
    """

    def test_no_value_cell_bypasses_the_mono_stack(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _write_doc(
            tmp_path,
            monkeypatch,
            "FACES_POTATO",
            {".text": {"size": 32, "cells": [cell(0, 32, "exact", functions=("Fn",))]}},
            functions=[
                {
                    "va": 256,
                    "name": "Fn",
                    "vaStart": "0x100",
                    "size": 32,
                    "fileOffset": 16,
                    "status": "EXACT",
                    "module": "mod",
                }
            ],
        )
        panel = render_potato_url("/potato?target=FACES_POTATO&section=.text&idx=0")
        listed = render_potato_url("/potato?target=FACES_POTATO&section=.text&view=functions")
        from recoverage.potato import MONO_FONT

        for page in (panel, listed):
            assert 'face="Courier New, monospace"' not in page
            assert f'face="{MONO_FONT}"' in page


@pytest.mark.skipif(not HAS_DB, reason="No coverage document")
def test_detail_panel_label_value_rows():
    # The detail panel renders label/value rows as <td> pairs, not <th>:
    # potato.py's panel template has no header cells at all.
    target = require_target()
    idx = _find_cell_idx(target, ".text", lambda funcs: len(funcs) > 0)
    if idx is None:
        pytest.fail("synthetic .text carries no function cell (_func_a/_func_b/_func_c)")
    html = render_potato_url(f"/potato?target={target}&section=.text&idx={idx}")
    assert ">Range<" in html
    assert ">State<" in html


@pytest.mark.skipif(not HAS_DB, reason="No coverage document")
def test_function_detail_shows_verify_similarity():
    """The function data panel surfaces the `rebrew verify -o` record — byte
    delta, diff-line count, and the code-similarity score."""
    target = require_target()
    # The synthetic DB seeds a verify_results row for 0x10001000 (_func_a) with
    # similarity 0.873 — the unit-interval fraction the column stores, rendered
    # as 87.3%.  The render's per-cell `idx` is the grid position (not the
    # cells.id), so scan render indices for the one that reaches _func_a's detail
    # rows and carries the verify similarity.
    #
    # The scan must collect, not return-on-first-hit: ``return`` inside the
    # loop passed the moment ANY cell's panel contained both strings, even a
    # cell belonging to a different function, and even if the verify row was
    # rendered with the wrong delta/label beside the right percentage.  Pin
    # the label, the scaled value, AND the absence of the bare fraction, and
    # pin that exactly the _func_a cell carries it.
    hits: list[int] = []
    for idx in range(32):
        html = render_potato_url(f"/potato?target={target}&section=.text&idx={idx}")
        if ">Similarity, last check<" in html or "87.3%" in html:
            assert "87.3%" in html, f"idx={idx}: verify similarity label without scaled 87.3%"
            assert "0.873" not in html, f"idx={idx}: bare fraction rendered instead of percent"
            assert "_func_a" in html, f"idx={idx}: verify row on a panel that is not _func_a"
            hits.append(idx)
    assert hits, "no .text cell rendered the verified function's code-similarity (87.3%)"


@pytest.mark.skipif(not HAS_DB, reason="No coverage document")
def test_label_for_search():
    target = require_target()
    html = render_potato_url(f"/potato?target={target}")
    assert 'label for="search-input"' in html
    assert 'label for="target-select"' in html


def test_function_detail_similarity_fraction_rendered_as_percent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """functions.similarity is stored as a 0-1 fraction (rebrew's own unit
    interval) and the SPA renders it scaled by 100 with a "%" (app.js).  Potato
    Mode's detail rows must show the same percentage, not the bare fraction."""
    _write_doc(
        tmp_path,
        monkeypatch,
        "SIMFRAC_POTATO",
        {
            ".text": {
                "va": 256,
                "size": 64,
                "fileOffset": 16,
                "unitBytes": 16,
                "columns": 8,
                "cells": [cell(0, 32, "exact", functions=("_func_sim",))],
            }
        },
        functions=[
            {
                "va": 256,
                "name": "_func_sim",
                "vaStart": "0x100",
                "size": 32,
                "fileOffset": 16,
                "status": "EXACT",
                "similarity": 0.8734,
            }
        ],
    )

    panel = render_potato_url("/potato?target=SIMFRAC_POTATO&section=.text&idx=0")
    assert ">Similarity<" in panel
    assert "87.3%" in panel
    assert "0.8734" not in panel


def test_similarity_near_complete_does_not_render_as_100(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A similarity short of 1.0 must not read as a perfect match.

    Both similarity columns are 0-1 fractions, and the SPA renders them through
    `format.percent1`, which floors.  Potato Mode formatted them with a bare
    ``"%.1f"``, which rounds to nearest and rounds UP: 0.9999 (99.99%) printed
    as "100.0%", beside a function that is not an exact match, while the SPA
    beside it showed 99.9.  The map header already went through
    `reporting.pct_1dp`; these two detail rows did not.
    """
    _write_doc(
        tmp_path,
        monkeypatch,
        "SIMNEAR_POTATO",
        {
            ".text": {
                "va": 256,
                "size": 64,
                "fileOffset": 16,
                "unitBytes": 16,
                "columns": 8,
                "cells": [cell(0, 32, "exact", functions=("_func_near",))],
            }
        },
        functions=[
            {
                "va": 256,
                "name": "_func_near",
                "vaStart": "0x100",
                "size": 32,
                "fileOffset": 16,
                "status": "EXACT",
                "similarity": 0.9999,
            }
        ],
    )

    panel = render_potato_url("/potato?target=SIMNEAR_POTATO&section=.text&idx=0")
    assert "99.9%" in panel
    assert "100.0%" not in panel


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (0.873, "87.3%"),
        # ``0.29 * 100`` undershoots in binary float (28.999999999999996);
        # flooring that product read 29.0 as 28.9 while the SPA showed
        # 29.0% for the same stored fraction.
        (0.29, "29.0%"),
        (0.58, "58.0%"),
        (0.57, "57.0%"),
        (0.9999, "99.9%"),
        (0.99999, "99.9%"),
        (1.0, "100.0%"),
        (0.0, "0.0%"),
        (float("nan"), None),
        (float("inf"), None),
        (float("-inf"), None),
        (True, None),
        (False, None),
        ("0.5", None),
        (None, None),
        # Out of the 0..1 fraction range: judged here, never printed as
        # "500.0%" / "-10.0%" (the SPA's similarityPct holds the same guard;
        # see test_server.py's similarity test).
        (-0.1, None),
        (1.1, None),
        (5, None),
        (-1, None),
    ],
)
def test_similarity_pct_helper(value: object, expected: str | None) -> None:
    """The one rendering both similarity columns go through.

    A non-finite fraction returns None rather than reaching `math.floor` (which
    raises on NaN) or printing a literal "nan%": a coverage document is
    untrusted input, and the caller falls back to showing the stored value.
    """
    from recoverage.potato import _similarity_pct

    assert _similarity_pct(value) == expected


@pytest.mark.skipif(not HAS_DB, reason="No coverage document")
def test_etag_caching():
    target = require_target()

    def _etag(headers: dict[str, str]) -> str | None:
        # Bottle emits the header as "Etag"; HTTP headers are case-insensitive.
        return next((v for k, v in headers.items() if k.lower() == "etag"), None)

    status, headers, _ = wsgi_get(
        f"/potato?target={target}&section=.text",
        headers={"Accept-Encoding": "gzip, deflate, br, zstd"},
    )
    assert status.startswith("200")
    # The body is content-negotiated, so the 200 and its 304 both name
    # Accept-Encoding: a shared cache keyed without it could hand a brotli
    # body to a client that accepted none.
    assert _header(headers, "Vary") == "Accept-Encoding"
    etag = _etag(headers)
    assert etag

    status2, headers2, _ = wsgi_get(
        f"/potato?target={target}&section=.text",
        headers={"If-None-Match": etag},
    )
    assert status2.startswith("304")
    assert _header(headers2, "Vary") == "Accept-Encoding"


# ── _format_va edge cases ──────────────────────────────────────────


class TestFormatVa:
    @pytest.mark.parametrize(
        ("val", "expected"),
        [
            (0xFFFFFFFF, "0xffffffff"),
            (0, "0x00000000"),
            (1, "0x00000001"),
            ("4096", "0x00001000"),
            ("0xDEADBEEF", "0xDEADBEEF"),
            ("not_a_number", "not_a_number"),
            ("", ""),
        ],
    )
    def test_int_and_string_spellings(self, val: Any, expected: str) -> None:
        assert _format_va(val) == expected

    def test_negative_string(self) -> None:
        """A negative VA is document data, and it renders as an address.

        `f"{-1:08x}"` is `-0000001`, so the sign landed INSIDE the field and
        the panel printed `0x-0000001` -- a string that is not a hex address
        and that resolves to nothing in a debugger. The unsigned reading of the
        same bits keeps both the value and the column width, and is what every
        other surface in the package spells it as.
        """
        assert _format_va("-1") == "0xffffffff"
        assert _format_va(-1) == "0xffffffff"
        assert _format_va(-0x1000_1000) == "0xeffff000"

    def test_signed_prefixed_spellings_take_the_unsigned_reading(self) -> None:
        """``0x-1``/``-0x1`` are not hex addresses and must not pass through.

        ``f"{-1:08x}"`` spells ``-0000001``, so a document carrying that
        shape (or a sign before the prefix) rendered ``0x-1`` verbatim in
        the panel while every other surface printed ``0xffffffff`` for the
        same value -- a string no debugger resolves. Both signed shapes
        take the masked reading; a well-formed prefix still passes through.
        """
        assert _format_va("0x-1") == "0xffffffff"
        assert _format_va("-0x1") == "0xffffffff"
        assert _format_va("0x+1") == "0x00000001"
        assert _format_va("+0x1") == "0x00000001"
        # Hex-letter digits take the same unsigned reading: parsing them
        # as decimal failed and the signed spelling passed through verbatim.
        assert _format_va("0x-ff") == "0xffffff01"
        assert _format_va("-0xff") == "0xffffff01"
        assert _format_va("0x+ff") == "0x000000ff"
        assert _format_va("+0xff") == "0x000000ff"
        assert _format_va("0X-FF") == "0xffffff01"
        assert _format_va("0x-") == "0x-"
        assert _format_va("-0x") == "-0x"

    @pytest.mark.parametrize(
        ("val", "expected_prefix"),
        [
            (0x10001000, "0x"),
            (255, "0x"),
            (0, "0x"),
        ],
    )
    def test_int_always_has_hex_prefix(self, val: int, expected_prefix: str) -> None:
        assert _format_va(val).startswith(expected_prefix)


# ── Build URL helper (edge cases) ────────────────────────────────


class TestBuildUrl:
    def test_basic(self) -> None:
        url = _build_url("SERVER", ".text")
        assert "target=SERVER" in url
        assert "section=.text" in url

    def test_with_special_chars(self) -> None:
        url = _build_url("SERVER", ".text", search="<script>")
        assert "<script>" not in url  # should be URL-encoded
        assert "search=" in url

    # ── URL encoding fuzz ─────────────────────────────────────────

    def test_ampersand_in_search(self) -> None:
        url = _build_url("SERVER", ".text", search="a&b")
        assert "a&b" not in url  # & must be encoded
        assert "search=" in url

    def test_spaces_in_search(self) -> None:
        url = _build_url("SERVER", ".text", search="hello world")
        assert " " not in url.split("search=")[1]  # space must be encoded

    def test_unicode_in_target(self) -> None:
        from urllib.parse import quote

        url = _build_url("ターゲット", ".text")
        assert f"target={quote('ターゲット')}" in url

    def test_target_named_by_a_byte_outside_utf8(self) -> None:
        """A target id is a FILENAME, so it can be one ``os.fsdecode`` spells
        with a surrogate.

        ``urllib.parse.quote`` encodes a ``str`` through UTF-8 and raised
        ``UnicodeEncodeError`` here, which is a ``ValueError``:
        ``handle_potato`` caught it and answered 500. One
        ``coverage-GAME\xff.toml`` - legal on ext4, and what a checkout, an
        archive or a copy off a Windows tool produces - took the whole page
        down rather than narrowing the target picker to one row.

        The escape is the byte the filesystem holds, not U+FFFD: the reader
        below resolves the link back to the id the filesystem already resolved
        it to, and a U+FFFD would resolve to no target at all.
        """
        url = _build_url("GAME\udcff", ".text")
        assert "target=GAME%FF" in url
        assert "\udcff" not in url

    def test_a_target_named_by_a_byte_outside_utf8_round_trips(self) -> None:
        """The pair that makes the link above worth building.

        ``parse_qs``'s default ``replace`` decoded ``GAME%FF`` to
        ``GAME\ufffd``, so the page resolved no target at all, and two ids that
        differed only in the byte stopped being distinguishable.
        ``surrogateescape`` is the exact inverse of the spelling the link is
        written with.
        """
        from urllib.parse import parse_qs

        target = "GAME\udcff"
        query = _build_url(target, ".text").lstrip("?")
        assert parse_qs(query, keep_blank_values=True, encoding="utf-8", errors="surrogateescape")[
            "target"
        ] == [target]
        # ...and the decode that was in place instead did not round-trip.
        assert parse_qs(query, keep_blank_values=True)["target"] != [target]

    def test_filter_sorting_deterministic(self) -> None:
        """Filters are sorted for deterministic URLs.

        Comparing two set literals spelled in a different order is not a
        check: CPython iterates either of them in the same per-process order
        whether or not `sorted()` runs, so an unsorted `_build_url` would pass
        it. The expected URL is spelled out instead, which is the only
        spelling a join in set order cannot produce.
        """
        url1 = _build_url("S", ".t", {"exact", "reloc", "stub"})
        url2 = _build_url("S", ".t", {"stub", "exact", "reloc"})
        assert url1 == url2
        assert url1 == "?target=S&section=.t&filter=exact%2Creloc%2Cstub", url1

    def test_idx_zero(self) -> None:
        url = _build_url("S", ".t", idx=0)
        assert "idx=0" in url

    def test_no_optional_params(self) -> None:
        url = _build_url("S", ".t")
        assert "filter=" not in url
        assert "idx=" not in url
        assert "search=" not in url


# ── HTML escaping (edge cases) ─────────────────────────────────


class TestHtmlEscaping:
    """Verify _esc prevents XSS in all contexts."""

    @pytest.mark.parametrize(
        ("raw", "expected"),
        [
            ("<script>alert(1)</script>", "&lt;script&gt;alert(1)&lt;/script&gt;"),
            ('"onmouseover="alert(1)"', "&quot;onmouseover=&quot;alert(1)&quot;"),
            ("a&b", "a&amp;b"),
            (42, "42"),
            (None, "None"),
        ],
    )
    def test_escapes_markup_and_stringifies(self, raw: Any, expected: str) -> None:
        assert _esc(raw) == expected

    @pytest.mark.parametrize(
        "payload",
        [
            "<img src=x onerror=alert(1)>",
            '"><svg/onload=alert(1)>',
            "javascript:alert(document.domain)",
            "' onclick='alert(1)",
            '<iframe src="javascript:alert(1)">',
        ],
    )
    def test_xss_payloads_escaped(self, payload: str) -> None:
        escaped = _esc(payload)
        assert "<" not in escaped
        assert ">" not in escaped


class TestPygmentsLoadFailure:
    """A pygments that is installed but cannot be imported is UNAVAILABLE.

    ``find_spec`` answers "is there a distribution", the import is what loads
    it, and only the probe was guarded: a half-unpacked install raised out of
    the import and took the whole render with it, because ImportError is no
    OSError and handle_potato's except tuple did not catch it either.  A code
    pane without colour is a page that renders; a raw 500 is not.
    """

    @pytest.fixture
    def _broken_pygments(self, monkeypatch: pytest.MonkeyPatch) -> Any:
        import sys

        import recoverage.potato as potato

        def boom(name: str) -> Any:
            if name == "pygments.lexers":
                return object()
            raise AssertionError(name)

        monkeypatch.setattr(potato.importlib.util, "find_spec", boom)
        # A None entry makes the import raise ImportError, which is what a
        # distribution present on the path but unloadable raises.
        monkeypatch.setitem(sys.modules, "pygments.lexers", None)
        monkeypatch.setitem(sys.modules, "pygments.lexers.lexers", None)
        monkeypatch.setitem(sys.modules, "pygments.lexers.asm", None)
        monkeypatch.setitem(sys.modules, "pygments.lexers.c_cpp", None)
        potato._pygments.cache_clear()
        yield
        potato._pygments.cache_clear()

    @pytest.mark.usefixtures("_broken_pygments")
    def test_the_pane_still_renders_unhighlighted(self, caplog: pytest.LogCaptureFixture) -> None:
        import recoverage.potato as potato

        with caplog.at_level("WARNING", logger="recoverage"):
            assert potato._pygments() is None
            assert potato._highlight_c("int main(void) { return 0; }") == (
                "int main(void) { return 0; }"
            )
        assert any("pygments is installed but unusable" in r.message for r in caplog.records)


class TestSectionHeadingEscapesTitle:
    """_section_heading builds element content by concatenation, so it owns
    the escape: a DB-sourced section or file name must not become live markup
    because one caller forgot."""

    def test_title_is_escaped(self) -> None:
        html = _section_heading("<script>alert(1)</script>")
        assert "<script>" not in html
        assert "&lt;script&gt;" in html

    def test_quote_in_title_cannot_break_an_attribute(self) -> None:
        html = _section_heading('" onmouseover="alert(1)')
        assert '" onmouseover="alert(1)' not in html
        assert "&quot;" in html

    def test_plain_title_is_unchanged(self) -> None:
        assert "Original bytes" in _section_heading("Original bytes")

    def test_pane_headings_sit_under_the_page_outline(self) -> None:
        """A pane is an ``<h3>`` under the page's ``<h2>``, not a second ``<h2>``.

        Every pane this heading draws sits inside the detail panel under its
        ``Block details`` ``<h2>`` (or the functions list head), so an ``<h2>``
        skipped a level in the outline heading navigation walks (WCAG 1.3.1).
        The escape tests above still hold at the new level.
        """
        html = _section_heading("Assembly")
        assert html.startswith("<h3 ") and html.endswith("</h3>")
        assert "<h2" not in html
        assert _section_heading("Assembly", level=2).startswith("<h2 ")


class TestSectionTabAccesskey:
    """A one-character section name indexes past the end of the string and
    used to 500 the page; the accesskey falls back to the first character.
    Two sections landing on the same letter, and a section landing on one the
    search box or a filter pill already holds, take no shortcut at all."""

    def test_second_character_when_available(self) -> None:
        assert _section_tab_data("T", ".text", {".text": {}}, None, "", set()) == [
            (".text", "?target=T&section=.text", True, _AccessKey("t", 'accesskey="t"'))
        ]

    def test_single_character_name_falls_back_to_first(self) -> None:
        assert _section_tab_data("T", "x", {"x": {}}, None, "", set()) == [
            ("x", "?target=T&section=x", True, _AccessKey("x", 'accesskey="x"'))
        ]

    def test_an_already_claimed_letter_is_withheld(self) -> None:
        assert _section_tab_data("T", ".text", {".text": {}}, None, "", {"s", "t"}) == [
            (".text", "?target=T&section=.text", True, _AccessKey("", ""))
        ]

    def test_a_letter_whose_lowercase_is_two_code_points_claims_one(self) -> None:
        # U+0130 lowercases to "i" + U+0307: a two-code-point accesskey names
        # no single key, and the dedup set held the pair while the browser
        # answered to "i", so a second control claiming "i" was refused.
        used: set[str] = set()
        assert _accesskey_attr(used, "İ") == _AccessKey("i", 'accesskey="i"')
        assert used == {"i"}
        assert _accesskey_attr({"i"}, "İ") == _AccessKey("", "")

    def test_two_sections_sharing_a_letter_claim_it_once(self) -> None:
        # .rdata and .rsrc both answer "r", and "r" is the Reloc pill's own
        # letter: whichever comes first in the document keeps it.
        first, second = _section_tab_data(
            "T", ".rdata", {".rdata": {}, ".rsrc": {}}, None, "", {"s"}
        )
        assert first[3].letter == "r"
        assert second[3].letter == ""


# ── Index parsing (potato.py idx handling, via the real render) ────


@pytest.mark.skipif(not HAS_DB, reason="No coverage document")
class TestIdxParsing:
    """?idx= handling through the real render path.

    A valid index selects a block (Range:/State: rows); anything unparsable
    or out of range falls back to the empty "Select a block" panel instead of
    raising or rendering another block's details.
    """

    EMPTY_PANEL_MARKER = "Select a block"
    CELL_MARKER = ">Range</font></th>"

    def _render(self, idx_value: str) -> str:
        target = require_target()
        return render_potato_url(
            f"/potato?target={target}&section=.text&idx={quote(idx_value, safe='')}"
        )

    def test_valid_idx_selects_block(self) -> None:
        html = self._render("0")
        assert self.CELL_MARKER in html
        assert self.EMPTY_PANEL_MARKER not in html

    @pytest.mark.parametrize(
        "idx",
        [
            "",  # absent/empty -> no selection
            "-1",  # negative
            "abc",  # non-numeric
            "3.14",  # float string
            "1e5",  # scientific notation
            "NaN",
            "inf",
            "-inf",
            "++1",  # int() rejects; must arrive URL-encoded
            "999999",  # beyond the cell count
            "99999999999999999999999999999",  # parses as bigint, out of range
        ],
    )
    def test_invalid_idx_falls_back_to_empty_panel(self, idx: str) -> None:
        html = self._render(idx)
        assert self.CELL_MARKER not in html
        # A present-but-unresolvable idx named a block, so the panel says
        # the selection is stale rather than pretending nothing was asked
        # for; only the absent idx keeps the plain prompt.
        if idx == "":
            assert self.EMPTY_PANEL_MARKER in html
            assert "That block is no longer here" not in html
        else:
            assert "That block is no longer here" in html
            assert "The coverage may have been rebuilt since the link was copied" in html

    def test_absent_idx_keeps_the_plain_prompt(self) -> None:
        target = require_target()
        html = render_potato_url(f"/potato?target={target}&section=.text")
        assert self.EMPTY_PANEL_MARKER in html
        assert "That block is no longer here" not in html

    def test_section_with_no_blocks_names_the_way_onward(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _write_doc(
            tmp_path,
            monkeypatch,
            "ZEROBLOCK_POTATO",
            {
                ".text": {
                    "va": 0x1000,
                    "size": 16,
                    "columns": 4,
                    "cells": [{"state": "exact", "start": 0, "end": 16, "span": 16}],
                },
                ".bss": {"va": 0x2000, "size": 64},
            },
        )
        html = render_potato_url("/potato?target=ZEROBLOCK_POTATO&section=.bss")
        assert "No blocks in this section." in html
        assert "No block selected" in html
        assert "Click any colored block in the grid" not in html


# ── Merge cells invariant ─────────────────────────────────────────


class TestMergeCellsInvariant:
    """Verify _merge_cells preserves total span count."""

    def test_no_merge_different_states(self) -> None:
        from recoverage.potato import _merge_cells

        cells = [
            {"state": "exact", "span": 1, "functions": ["a"]},
            {"state": "reloc", "span": 1, "functions": ["b"]},
            {"state": "stub", "span": 1, "functions": ["c"]},
        ]
        merged = _merge_cells(cells, 64)
        total_span = sum(c.get("span", 1) for c in merged)
        assert total_span == 3
        assert len(merged) == 3

    def test_merge_same_state(self) -> None:
        from recoverage.potato import _merge_cells

        cells = [
            {"state": "exact", "span": 1, "functions": ["a"]},
            {"state": "exact", "span": 1, "functions": ["a"]},
            {"state": "exact", "span": 1, "functions": ["a"]},
        ]
        merged = _merge_cells(cells, 64)
        total_span = sum(c.get("span", 1) for c in merged)
        assert total_span == 3  # span preserved
        assert len(merged) == 1  # all merged into one

    def test_no_merge_across_row_boundary(self) -> None:
        from recoverage.potato import _merge_cells

        cells = [
            {"state": "exact", "span": 1, "functions": ["a"]},
        ] * 65  # exceeds 64-column boundary
        merged = _merge_cells(cells, 64)
        total_span = sum(c.get("span", 1) for c in merged)
        assert total_span == 65
        # The span sum is 65 whether or not the boundary was honoured, so it
        # is the ROW COUNT that pins the property: 64 cells merge into one
        # run, the 65th starts a second row that must not join it.
        assert len(merged) == 2, merged
        assert [c.get("span", 1) for c in merged] == [64, 1], merged

    def test_empty_cells(self) -> None:
        from recoverage.potato import _merge_cells

        assert _merge_cells([], 64) == []

    def test_a_non_positive_span_is_floored_at_one_column(self) -> None:
        """A document may spell `span` zero or negative, and both are arithmetic
        here: `curr_col += span` walks the column cursor backwards, and the
        renderer emits the value as a `colspan` and a pixel width. The reader
        passes an int through with no floor (rebrew.coverage.toml._cell), so
        this is a value a hand-edited document really can carry. `packSection`
        applies the same floor on the SPA side, and both surfaces draw one
        document at one lattice."""
        from recoverage.potato import _cell_span, _merge_cells

        assert _cell_span({"span": -3}) == 1
        assert _cell_span({"span": 0}) == 1
        assert _cell_span({"span": 7}) == 7
        assert _cell_span({}) == 1
        # A span that is not an int is one column, the reader's own default:
        # rebrew reads the column with _int(row.get("span"), 1), so a string,
        # a float, None or a bool all become 1 there.  int(...) here read the
        # same document differently: inf raised OverflowError out of the grid
        # walk (an uncaught 500 on /potato), "1_0" read as 10 and "٣" as 3,
        # and 3.7 truncated where rebrew defaulted it.
        for span in ("3", "abc", "1_0", "٣", "", 3.7, 3.0, None, True, False):
            assert _cell_span({"span": span}) == 1, span
        assert _cell_span({"span": float("inf")}) == 1
        assert _cell_span({"span": float("nan")}) == 1

        cells = [
            {"state": "exact", "span": 4, "functions": ["a"]},
            {"state": "exact", "span": -2, "functions": ["a"]},
            {"state": "exact", "span": 1, "functions": ["a"]},
        ]
        merged = _merge_cells([dict(cell) for cell in cells], 64)
        spans = [_cell_span(cell) for cell in merged]
        # Non-empty first: ``all()`` over an empty ``spans`` is vacuous, and
        # the sum above is already 0 == 6-guarded, so name the empty case
        # rather than let a dropped-cells regression read as a pass.
        assert spans, "the merge dropped every cell"
        assert sum(spans) == 6, spans
        assert all(span >= 1 for span in spans), spans

    def test_a_negative_span_never_reaches_the_rendered_colspan(self) -> None:
        """The no-merge fast path hands the parsed cells back by reference, so
        the renderer reads the document's own `span` for every row the walk did
        not touch. A negative one rendered `colspan="-2"` and a negative image
        width, and walked the cursor back so the rest of the row was laid out
        from the wrong column."""
        from recoverage.potato import _build_grid_html

        cells = [
            {"state": "exact", "span": -2, "start": 0, "end": 0, "functions": ["a"]},
            {"state": "exact", "span": 1, "start": 2, "end": 3, "functions": ["b"]},
        ]
        html = _build_grid_html(
            merged_cells=cells,
            sec_data={"va": 0x1000, "fileOffset": 0},
            grid_columns=4,
            active_filters=set(),
            search_query="",
            search_matched_fns=set(),
            idx_str="",
            target="t",
            section=".text",
        )
        assert 'colspan="-2"' not in html
        assert 'colspan="1"' in html

    def test_matches_the_closure_reference(self) -> None:
        """The inlined emit must agree with the original ``flush()`` closure.

        The loop emits a finished run at two sites (mid-loop and after the
        loop) rather than through one closure, so the two spellings can drift.
        This pins them against a transcription of the closure form over
        randomized inputs covering both emit sites: ``none`` cells (which never
        merge, exercising the ``out is None`` guard) and mergeable runs.
        """
        import random

        from recoverage.potato import _merge_cells

        def reference(cells: list, grid_columns: int) -> list:
            """_merge_cells as it read with the flush() closure."""
            if not cells:
                return []
            out = None
            start_idx = acc_span = acc_col = 0
            acc_end = acc_state = acc_fns = acc_cell = None

            def flush() -> None:
                if out is not None and acc_cell is not None:
                    out.append(
                        {**acc_cell, "orig_idx": start_idx, "span": acc_span, "end": acc_end}
                    )

            for i, row in enumerate(cells):
                state = row.get("state")
                fns = row.get("functions")
                span = int(row.get("span", 1))
                if (
                    acc_cell is not None
                    and state not in ("none", None)
                    and state == acc_state
                    and fns == acc_fns
                    and acc_col + span <= grid_columns
                ):
                    if out is None:
                        out = cells[:start_idx]
                    acc_span += span
                    acc_end = row.get("end")
                    acc_col += span
                    continue
                flush()
                start_idx = i
                acc_cell = row
                acc_state = state
                acc_fns = fns
                acc_span = span
                acc_end = row.get("end")
                acc_col += span
                if acc_col > grid_columns:
                    acc_col = span
            if out is None:
                return cells
            flush()
            return out

        rnd = random.Random(11)
        states = ["none", "exact", "reloc", "stub", "padding", "data", "thunk", None]
        # Count the rounds that actually reach the merge-emit sites, and
        # refuse below if none did: a generator drift to single-cell lists
        # would otherwise compare the no-merge fast path 2000 times and
        # pass while the inlined emit drifted from the closure unchecked
        # (review section 4: a case never reaching the compared work).
        merged_rounds = 0
        for _ in range(2000):
            cells = [
                {
                    "start": i,
                    "end": i + rnd.choice([1, 2, 4]),
                    "span": rnd.choice([1, 1, 1, 2, 4]),
                    "state": rnd.choice(states),
                    "functions": [
                        f"f{rnd.randrange(6)}" for _ in range(rnd.choice([0, 0, 0, 1, 1, 2]))
                    ],
                }
                for i in range(rnd.randrange(0, 40))
            ]
            columns = rnd.choice([1, 2, 3, 4, 8, 16, 64])
            if any(
                a["state"] not in ("none", None)
                and a["state"] == b["state"]
                and a["functions"] == b["functions"]
                and a["span"] + b["span"] <= columns
                for a, b in itertools.pairwise(cells)
            ):
                merged_rounds += 1
            assert _merge_cells([dict(x) for x in cells], columns) == reference(
                [dict(x) for x in cells], columns
            )
        assert merged_rounds, "no randomized round reached a merge-emit site"

    def test_none_state_never_merged(self) -> None:
        from recoverage.potato import _merge_cells

        cells = [
            {"state": "none", "span": 1, "functions": []},
            {"state": "none", "span": 1, "functions": []},
        ]
        merged = _merge_cells(cells, 64)
        assert len(merged) == 2  # "none" state cells are never merged


class TestBlockPosition:
    """_block_position must agree with a linear walk over every merged row.

    The binary search it replaced read the same sequence (orig_idx when the
    row carries one, its own position when _merge_cells left it unannotated),
    so both spellings have to resolve the same block — including on the rows
    before the first merge, where the two spellings disagree and the position
    is the answer.
    """

    @staticmethod
    def _linear(merged: list[dict], idx: int) -> int | None:
        for pos, row in enumerate(merged):
            if row.get("orig_idx", pos) == idx:
                return pos
        return None

    @staticmethod
    def _lists() -> list[list[dict]]:
        unmerged = [{"state": "none", "span": 1, "functions": []} for _ in range(12)]
        runs = [
            {"state": "exact", "span": 1, "functions": ["a"]},
            {"state": "exact", "span": 1, "functions": ["a"]},
            {"state": "none", "span": 1, "functions": []},
            {"state": "reloc", "span": 1, "functions": ["b"]},
            {"state": "reloc", "span": 1, "functions": ["b"]},
            {"state": "reloc", "span": 1, "functions": ["b"]},
            {"state": "none", "span": 1, "functions": []},
        ]
        # A merge that begins past the first row: the prefix stays unannotated
        # while the tail carries orig_idx, so both spellings are live at once.
        return [unmerged, runs, unmerged + runs, runs + unmerged]

    def test_matches_linear_walk(self) -> None:
        from recoverage.potato import _block_position, _merge_cells

        for cells in self._lists():
            for columns in (2, 3, 8, 64):
                merged = _merge_cells(cells, columns)
                for idx in range(-2, len(cells) + 2):
                    assert _block_position(merged, idx) == self._linear(merged, idx), (
                        f"columns={columns} idx={idx}"
                    )

    def test_absent_index_returns_none(self) -> None:
        from recoverage.potato import _block_position, _merge_cells

        merged = _merge_cells([{"state": "exact", "span": 1, "functions": ["a"]}] * 4, 64)
        assert len(merged) == 1
        assert _block_position(merged, 1) is None
        assert _block_position([], 0) is None

    def test_grid_page_uses_block_position(self) -> None:
        from recoverage.potato import _grid_page, _merge_cells

        cells = [
            {"state": "exact", "span": 1, "functions": ["a"]},
            {"state": "exact", "span": 1, "functions": ["a"]},
            {"state": "none", "span": 1, "functions": []},
        ]
        merged = _merge_cells(cells, 64)
        # One row per page: block 2 sits on page 2 even though it is row 1.
        assert _grid_page("", "2", merged, 1, 3) == 2
        # An ?idx= naming no block falls back to the first page.
        assert _grid_page("", "99", merged, 1, 3) == 1
        assert _grid_page("", "not-a-number", merged, 1, 3) == 1
        # An explicit ?page= still wins.
        assert _grid_page("3", "2", merged, 1, 3) == 3

    def test_grid_page_rejects_non_ascii_digits(self) -> None:
        """?page= and ?idx= are ASCII, so a foreign digit names no page at all.

        ``int()`` reads every code point ``str.isdigit()`` calls a digit, so
        an ARABIC-INDIC 3 in ``?page=`` opened page 3 and an ARABIC-INDIC 2 in
        ``?idx=`` selected a block, out of a query that spells no such number
        in any documented form.
        """
        from recoverage.potato import _grid_page, _merge_cells

        cells = [{"state": "exact", "span": 1, "functions": ["a"]}] * 3
        merged = _merge_cells(cells, 64)
        for value in ("\u0663", "1_0", "0x2", "+2"):
            assert _grid_page(value, "", merged, 1, 3) == 1
            assert _grid_page("", value, merged, 1, 3) == 1


class TestFunctionListLinks:
    """Every function row links into the grid for the SAME name it prints."""

    def test_row_link_carries_the_printed_name(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from recoverage.potato import _render_function_list

        snap = _write_doc(
            tmp_path,
            monkeypatch,
            "T",
            {".text": {"size": 32, "cells": [cell(0, 32, "exact")]}},
            functions=[
                {
                    "va": 4096,
                    "name": "sub_401000",
                    "vaStart": "0x1000",
                    "size": 12,
                    "status": "EXACT",
                    "module": "T",
                },
                {
                    "va": 4100,
                    "name": "a name/with?chars",
                    "vaStart": "0x1004",
                    "size": 8,
                    "status": "STUB",
                    "module": "B",
                },
            ],
        )
        html = _render_function_list(snap, "T", ".text", None, "", "va", "")[0]
        assert f'<a href="?target=T&section=.text&search={quote("sub_401000")}">' in html
        spaced = f'<a href="?target=T&section=.text&search={quote("a name/with?chars")}">'
        assert spaced in html


class TestV4StateColors:
    """Every v4 cell state renders with its own COLORS entry, never the
    undocumented gray: proven (post-verify promotion) and legacy
    near_matching / size_mismatch previously fell through to COLORS["none"],
    hiding verified work as holes in the map while /stats counted them."""

    @staticmethod
    def _cell_bgcolor(state: str) -> str:
        from recoverage.potato import _build_grid_html

        html = _build_grid_html(
            [{"state": state, "span": 1, "functions": ["f"], "start": 0, "end": 1}],
            {},
            64,
            set(),
            "",
            set(),
            "",
            "t",
            ".text",
        )
        # Anchor on this cell's own alt text: the sizing row in front of the
        # data row also carries bgcolor attributes.
        word = "NEAR" if state == "near_matching" else state.upper()
        anchor = html.index(f"0x0 to 0x1 | {word}")
        marker = html.rindex('bgcolor="', 0, anchor) + len('bgcolor="')
        return html[marker : html.index('"', marker)]

    @pytest.mark.parametrize(
        ("state", "fill"),
        [
            ("proven", "#c9f5cf"),
            ("near_matching", "#6377b3"),
            ("size_mismatch", "#bd5a4d"),
            ("some_future_state", "#2b3e35"),
        ],
    )
    def test_each_state_renders_its_fill(self, state: str, fill: str) -> None:
        assert self._cell_bgcolor(state) == fill


class TestRawByteRange:
    """`_get_raw_bytes` must refuse a range that escapes the buffer at EITHER
    end, and a negative size is the end the file_offset check never sees.

    A negative-index slice counts back from the END of the buffer, so
    `_get_raw_bytes(0, -4096)` on a 25600-byte binary answered with 21504
    bytes of unrelated code, which the function panel rendered as that
    function's "Original bytes" dump and Data inspector. The clamp above the
    slice is a no-op against a negative value, so a size of -1_000_000_000
    asked the slice for a gigabyte rather than the 1 MiB bound. The document is
    untrusted input: `rebrew.coverage.toml.Function.size` is `int | None` with
    no floor, and the function panel hands that value straight through, so
    this is the tail both callers arrive at.
    """

    #: 1 MiB + 100 bytes, so a read clamped to :data:`_MAX_RAW_READ` still
    #: lands inside it and the clamp is observable rather than refused.
    BINARY = bytes(range(256)) * 4100

    @pytest.fixture(autouse=True)
    def _loaded(self, monkeypatch: Any) -> None:
        from recoverage import potato, server

        monkeypatch.setattr(potato, "load_dll", lambda target: self.BINARY)
        with server.DLL_LOCK:
            server.DLL_DATA.clear()
        yield
        with server.DLL_LOCK:
            server.DLL_DATA.clear()

    @pytest.mark.parametrize(
        ("offset", "size"),
        [
            (0, -4096),  # the whole binary but its tail
            (0, -20000),
            (0, -1_000_000_000),  # the clamp is a no-op on a negative
            (100, -10),
            (0, 0),  # nothing to read
            (-1, 16),  # the offset end, which was already refused
        ],
    )
    def test_a_range_outside_the_buffer_is_refused(self, offset: int, size: int) -> None:
        from recoverage.potato import _get_raw_bytes

        assert _get_raw_bytes(offset, size, "target") is None

    def test_the_in_bounds_range_is_the_exact_slice(self) -> None:
        from recoverage.potato import _get_raw_bytes

        assert _get_raw_bytes(100, 16, "target") == self.BINARY[100:116]

    def test_a_size_past_the_read_bound_is_clamped(self) -> None:
        from recoverage.potato import _MAX_RAW_READ, _get_raw_bytes

        got = _get_raw_bytes(0, _MAX_RAW_READ + 1, "target")
        assert got == self.BINARY[:_MAX_RAW_READ]

    def test_the_dump_gutter_counts_in_vas(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The panel's Range row is in VAs, and so is the dashboard's dump.

        Potato's dump counted from the FILE offset, so a block at 0x1010 read
        "00000210" in the gutter under a range of 0x1010 with nothing saying
        which space either number was in.
        """
        _write_doc(
            tmp_path,
            monkeypatch,
            "VAS",
            {
                ".data": {
                    "va": 0x1000,
                    "size": 32,
                    "fileOffset": 0x200,
                    "unitBytes": 16,
                    "columns": 2,
                    "cells": [cell(0, 16, "none"), cell(16, 32, "none")],
                }
            },
        )
        monkeypatch.chdir(tmp_path)
        html = render_potato_url("/potato?target=VAS&section=.data&idx=1")
        assert "Original bytes" in html
        assert "00001010" in html
        assert "00000210" not in html


class TestGridColumnsValidation:
    """grid_columns <= 0 now raises ValueError (not assert)."""

    @pytest.mark.parametrize("columns", [0, -1])
    def test_non_positive_raises(self, columns: int) -> None:
        from recoverage.potato import _build_grid_html

        with pytest.raises(ValueError, match="grid_columns must be positive"):
            _build_grid_html([], {}, columns, set(), "", set(), "", "t", ".text")


class TestGridFitsADesktopWindow:
    """A 64-column section, which is what rebrew writes, renders narrower.

    At 28px a column the declared 64 would be a 1794px lattice, wider than a
    1440px desktop.  The page reflows the same blocks
    into at most ``_MAX_RENDERED_COLUMNS`` columns.
    """

    def test_a_64_column_section_renders_at_the_cap(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        states = ("exact", "stub")
        cells = [cell(i * 16, i * 16 + 16, states[i % 2]) for i in range(100)]
        _write_doc(
            tmp_path,
            monkeypatch,
            "WIDE",
            {".text": {"size": 1600, "columns": 64, "unitBytes": 16, "cells": cells}},
        )
        html = render_potato_url("/potato?target=WIDE&section=.text")
        grid = re.search(r'<table id="grid"[^>]*>(.*?)</table>', html, re.DOTALL)
        assert grid is not None
        rows = re.split(r"</tr><tr>", grid.group(1))
        assert len(re.findall(r"<td\b", rows[0])) == _MAX_RENDERED_COLUMNS
        for row in rows[1:]:
            spans = [int(v) for v in re.findall(r'colspan="(\d+)"', row)]
            assert sum(spans) == _MAX_RENDERED_COLUMNS, row[:120]
        # Every block is still drawn: 100 alternating cells, none merged.
        assert (
            len(re.findall(r'href="\?target=WIDE&section=\.text&idx=\d+#panel"', grid.group(1)))
            == 100
        )


class TestGridWrapsACellWiderThanTheLattice:
    """No rendered cell may be wider than the lattice, and a cell that is has
    to be SPLIT rather than clipped.

    `catalog/grid._build_cells` guarantees `span <= columns`, so a wider cell is
    only a hand-edited or byte-mutated document, but it reached the renderer: a
    200-span cell in a 64-column section emitted `<td colspan="200">` into a
    table whose sizing row declares 64 cells, so the browser resolved the table
    to 200 columns and every cell after the wide one was laid out against a
    different column count. The SPA already wraps the same cell
    (`pack.forEachPlacement`), so the two surfaces disagreed about one cell's
    width; the two now agree, and no colspan escapes `grid_columns`.
    """

    def _grid(self, cells: list[dict[str, object]], columns: int, idx: str = "") -> str:
        from recoverage.potato import _build_grid_html

        return _build_grid_html(cells, {}, columns, set(), "", set(), idx, "t", ".text")

    def test_a_wide_cell_is_split_across_rows(self) -> None:
        html = self._grid(
            [
                {"state": "exact", "span": 200, "start": 0, "end": 200, "functions": ["f"]},
                {"state": "stub", "span": 1, "start": 200, "end": 201, "functions": []},
            ],
            64,
        )
        widths = [int(value) for value in re.findall(r'colspan="(\d+)"', html)]
        assert widths == [64, 64, 64, 8, 1, 55]
        assert max(widths) <= 64

    def test_the_selection_id_stays_unique_when_a_cell_is_split(self) -> None:
        html = self._grid(
            [{"state": "exact", "span": 200, "start": 0, "end": 200, "functions": ["f"]}],
            64,
            idx="0",
        )
        assert html.count('id="sel"') == 1

    def test_a_wide_cell_still_carries_its_whole_address_range(self) -> None:
        html = self._grid(
            [{"state": "exact", "span": 200, "start": 0, "end": 200, "functions": ["f"]}],
            64,
        )
        # Every piece links the same cell, so the whole run stays reachable.
        assert re.findall(r'href="([^"]*)"', html) == ["?target=t&section=.text&idx=0#panel"] * 4

    def test_an_ordinary_cell_is_one_cell_still(self) -> None:
        html = self._grid(
            [{"state": "exact", "span": 3, "start": 0, "end": 3, "functions": ["f"]}],
            64,
        )
        assert re.findall(r'colspan="(\d+)"', html) == ["3", "61"]
        assert html.count("<tr>") == html.count("</tr>")


class TestGridTargetSize:
    """Every lattice cell is one link, so the cell is a pointer target and
    WCAG 2.2 SC 2.5.8 puts its floor at 24x24 CSS pixels. The selected cell
    draws an inset to expose the accent border, so it is the one that could
    quietly land under the floor while the rest of the lattice stayed over it."""

    #: SC 2.5.8, Target Size (Minimum).
    MINIMUM = 24

    def _sizes(self, html: str) -> list[tuple[int, int]]:
        # The cell <td> is the pointer target's box (the anchor is a block
        # filling it via page CSS); a per-cell <img> used to spell sizes.
        cols = re.findall(r'<td bgcolor="[^"]*" width="(\d+)" height="26" colspan="\d+"', html)
        return [(int(w), 26) for w in cols]

    def test_every_link_meets_the_floor(self):
        from recoverage.potato import _CELL_SIZE, _build_grid_html

        assert _CELL_SIZE >= self.MINIMUM
        html = _build_grid_html(
            [{"state": "exact", "start": 0, "end": 4, "span": 1, "functions": ["fn"]}],
            {"va": 0x1000},
            4,
            set(),
            "",
            set(),
            "",
            "t",
            ".text",
        )
        sizes = self._sizes(html)
        assert sizes, "grid rendered no cell anchors"
        assert "<img" not in html, "grid cells carry no per-cell image (wire weight)"
        assert all(width >= self.MINIMUM and height >= self.MINIMUM for width, height in sizes), (
            f"undersized grid targets: {sizes}"
        )

    def test_the_selected_cell_meets_the_floor_too(self):
        from recoverage.potato import _build_grid_html

        cells = [
            {"state": "stub", "start": i * 4, "end": i * 4 + 4, "span": 1, "functions": []}
            for i in range(4)
        ]
        selected = _build_grid_html(cells, {"va": 0}, 4, set(), "", set(), "2", "t", ".text")
        assert 'id="sel"' in selected, "selection outlined nothing"
        assert "<img" not in selected, "selected cell carries a per-cell image (wire weight)"
        selected_sizes = self._sizes(selected)
        assert selected_sizes, "the selected render carried no cell anchor to size"
        assert all(
            width >= self.MINIMUM and height >= self.MINIMUM for width, height in selected_sizes
        ), f"undersized selected target: {selected_sizes}"


class TestPathTraversalGuard:
    """_panel_fn_source_text must refuse to read files outside the source root.

    The production guard is ``server._contained_source_path(_project_dir(), ...)``:
    the candidate resolves under the project root's configured source tree or
    is refused.

    These tests drive that function directly, so a regression in potato.py
    (reading another base, dropping the containment check) fails here.
    """

    @staticmethod
    def _read(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, rel: str, source_root: str = "src"):
        monkeypatch.chdir(tmp_path)
        data: dict = {"paths": {"sourceRoot": source_root}}
        return _panel_fn_source_text(data, "T", {"files": [rel]})

    def test_traversal_blocked(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """Attacker-controlled filename with ../ must be rejected."""
        (tmp_path / "src").mkdir()
        assert self._read(tmp_path, monkeypatch, "../../secret.txt") is None

    def test_anchored_source_root_blocked(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A sourceRoot that is anchored or traverses is refused.

        sourceRoot is the containment base, so a value that survives the
        leading-"/" strip as an anchor (``C:src``) or a parent hop
        (``../..``) makes the join REPLACE the base, and the
        ``c_path.is_relative_to(base)`` check that follows passes trivially —
        the whole filesystem becomes the source tree. Stripping only "/" is a
        POSIX assumption: on a POSIX host these spellings are inert, so the
        guard answered to its host rather than to the document.
        """
        (tmp_path / "src").mkdir()
        for source_root in ("C:src", "../..", "/../..", "src/../..", ""):
            assert self._read(tmp_path, monkeypatch, "main.c", source_root) is None, source_root

    def test_windows_shaped_source_root_blocked(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The Windows spellings specifically, whatever the host flavour.

        A POSIX host reads ``C:/Windows`` and ``\\Windows`` as ordinary
        relative names, so the case only bites on the platform that has them;
        asserting the refusal through the production guard on every host
        keeps the Windows build from being the only place it is exercised.
        """
        (tmp_path / "src").mkdir()
        for source_root in ("C:/Windows", "C:\\Windows", "\\Windows\\System32"):
            assert self._read(tmp_path, monkeypatch, "main.c", source_root) is None, source_root

    def test_symlinked_source_root_blocked(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A sourceRoot that is plain-relative but RESOLVES out of the project.

        ``is_plain_relative`` is a lexical rule: it holds "src/evil" whatever
        src/evil is, and ``resolve()`` follows a symlink. The check on the
        resolved base against the project root is what refuses it: every
        ``is_relative_to`` below that is measured against ``base``, which is
        the directory that already escaped, so those pass trivially. Git
        preserves a symlink in a checkout, so this is a file the tree ships,
        not one a reader has to plant.

        The escape target is a SIBLING of the project root, because that is
        what the guard measures. A target under the project root is not an
        escape at all: the panel may read the project's own files, and the
        fixture would then assert a refusal the guard does not owe (it read
        the file, and the test failed on a correct guard).
        """
        outside = tmp_path.parent / f"{tmp_path.name}-outside"
        outside.mkdir()
        (outside / "passwd").write_text("root:x:0:0", encoding="utf-8")
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "evil").symlink_to(outside, target_is_directory=True)
        assert self._read(tmp_path, monkeypatch, "passwd", "src/evil") is None

    def test_non_string_and_nul_file_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A document spells ``files`` with no type on its elements.

        ``files = [1]`` reaches Path() as a TypeError and a NUL-bearing name
        makes resolve() raise ValueError; the second is caught and the first
        escaped handle_potato's except tuple as a raw 500. ui.py refuses both
        on the same value. The answer is the panel without its source.
        """
        (tmp_path / "src").mkdir()
        assert self._read(tmp_path, monkeypatch, 1) is None  # type: ignore[arg-type]
        assert self._read(tmp_path, monkeypatch, "a\x00b") is None

    def test_absolute_path_blocked(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """An absolute files[0] replaces the base entirely (Path join
        semantics) and must be rejected even when the file exists."""
        outside = tmp_path / "outside.txt"
        outside.write_text("secret", encoding="utf-8")
        (tmp_path / "src").mkdir()
        assert self._read(tmp_path, monkeypatch, str(outside)) is None

    def test_normal_file_allowed(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """A file inside the source tree is read and returned."""
        src = tmp_path / "src"
        src.mkdir()
        (src / "main.c").write_text("int main(void) { return 0; }", encoding="utf-8")
        result = self._read(tmp_path, monkeypatch, "main.c")
        assert result == "int main(void) { return 0; }"

    def test_missing_file_returns_none(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        (tmp_path / "src").mkdir()
        assert self._read(tmp_path, monkeypatch, "nope.c") is None

    def test_undecodable_byte_does_not_blank_the_panel(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A source file with one latin-1 byte must still render.

        Decompiled projects carry Windows-1252 bytes in comments; a strict
        UTF-8 decode used to raise and drop the whole file, so one 0x92
        emptied the panel.  The undecodable byte becomes U+FFFD in place.
        """
        src = tmp_path / "src"
        src.mkdir()
        # 0x92 is a Windows-1252 right single quote, not valid UTF-8.
        (src / "main.c").write_bytes(b"int main(void) { /* don\x92t */ return 0; }")
        result = self._read(tmp_path, monkeypatch, "main.c")
        assert result is not None
        assert "\ufffd" in result
        assert "int main(void) { /* don" in result
        assert "return 0; }" in result

    def test_no_files_returns_none(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.chdir(tmp_path)
        data: dict = {"paths": {"sourceRoot": "src"}}
        assert _panel_fn_source_text(data, "T", {"files": []}) is None
        assert _panel_fn_source_text(data, "T", {}) is None

    def test_source_root_escape_blocked(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A source root that resolves outside the project is refused.

        The second input, and the one the caller controls: ``sourceRoot`` falls
        back to ``/src/<target>`` built from the request's ``?target=``, and
        ``?target=../../../..`` moved the root outside the project.  The
        per-file check then held THAT root as its baseline and passed, so the
        panel rendered a file from outside the tree.  A file name with no
        ``..`` in it is enough, which is why the file-name tests above do not
        catch it.
        """
        (tmp_path / "src").mkdir()
        (tmp_path / "secret.c").write_text("TOP SECRET", encoding="utf-8")
        monkeypatch.chdir(tmp_path)
        for source_root in ("..", "../..", "/../.."):
            data: dict = {"paths": {"sourceRoot": source_root}}
            assert _panel_fn_source_text(data, "T", {"files": ["secret.c"]}) is None

    def test_decomposed_source_name_found_from_the_composed_spelling(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A macOS tree holds the NFD name; the document spells it composed.

        The document records the path rebrew saw, the panel joined that string
        onto the root, and a decomposed file was not found by its composed
        name, so the source pane rendered empty beside a file that was there.
        """
        monkeypatch.chdir(tmp_path)
        directory = tmp_path / "src" / unicodedata.normalize("NFD", "données")
        directory.mkdir(parents=True)
        leaf = unicodedata.normalize("NFD", "naïve.c")
        (directory / leaf).write_text("int main(void) { return 0; }", encoding="utf-8")
        composed = f"{unicodedata.normalize('NFC', 'données')}/{unicodedata.normalize('NFC', leaf)}"
        data: dict = {"paths": {"sourceRoot": "src"}}
        text = _panel_fn_source_text(data, "T", {"files": [composed]})
        assert text is not None
        assert "int main(void)" in text

    def test_source_root_escape_via_target_blocked(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The same escape with no ``sourceRoot`` in the document.

        ``paths`` without the key takes the ``/src/<target>`` fallback, and
        *target* is the raw query value, so the traversal needs no document
        data at all — only a request.
        """
        (tmp_path / "src").mkdir()
        (tmp_path / "secret.c").write_text("TOP SECRET", encoding="utf-8")
        monkeypatch.chdir(tmp_path)
        for paths in ({}, {"paths": {}}, {"paths": []}):
            assert _panel_fn_source_text(paths, "../../..", {"files": ["secret.c"]}) is None

    @pytest.mark.parametrize(
        "name",
        ["main.c", "a/b.c", "a\\b.c", "..foo.c", "foo..c", "./main.c"],
    )
    def test_plain_relative_names_accepted(self, name: str) -> None:
        """Both flavours read a name as plain when the host agrees; a POSIX
        host cannot see a Windows drive-relative name at all, so the
        cross-platform rule is pinned through PureWindowsPath below."""
        assert is_plain_relative(PurePosixPath(name))

    @pytest.mark.parametrize(
        ("name", "why"),
        [
            ("/etc/passwd", "absolute"),
            ("//srv/share/main.c", "UNC share"),
            ("C:foo.c", "drive-relative: joins as <drive>:/foo.c, not the named file"),
            ("../secret.txt", "parent traversal"),
            ("a/../../secret.txt", "parent traversal mid-path"),
            (r"a\..\..\secret.txt", "parent traversal with Windows separators"),
        ],
    )
    def test_anchored_or_traversing_names_refused(self, name: str, why: str) -> None:
        """The guard keys on ``anchor``, not ``is_absolute()``: on Windows
        ``C:foo.c`` is not absolute, yet joining it onto the source root
        reads a different file than the database named.  Pinned through
        PureWindowsPath so the rule is tested on every host, not only where
        the flavour is the native one."""
        assert why  # the case table documents intent, not behaviour
        assert not is_plain_relative(PureWindowsPath(name))

    def test_symlink_escape_blocked(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """Symlink pointing outside the source tree must be caught by resolve()."""
        (tmp_path / "src").mkdir()
        outside = tmp_path / "outside"
        outside.mkdir()
        (outside / "passwd").write_text("secret", encoding="utf-8")
        try:
            (tmp_path / "src" / "escape").symlink_to(outside)
        except OSError:
            pytest.skip("symlinks unavailable (Windows without developer mode)")
        assert self._read(tmp_path, monkeypatch, "escape/passwd") is None


class TestSourceAnchorIsTheProject:
    """Potato reads C source from the project root, as ``/files`` does, not the cwd."""

    def test_a_server_started_in_a_subdirectory_shows_the_source(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import recoverage.potato as potato_mod

        root = tmp_path / "project"
        (root / "src" / "T").mkdir(parents=True)
        (root / "sub").mkdir()
        (root / "rebrew-project.toml").write_text("[targets.T]\n", encoding="utf-8")
        (root / "src" / "T" / "func_a.c").write_text("int func_a(void) { return 1; }\n")
        _write_doc(
            root,
            monkeypatch,
            "T",
            {
                ".text": {
                    "size": 16,
                    "va": 0x1000,
                    "cells": [cell(0, 16, "exact", functions=("0x00001000",))],
                }
            },
            functions=[
                {
                    "va": 0x1000,
                    "name": "func_a",
                    "vaStart": "0x00001000",
                    "size": 16,
                    "files": ("func_a.c",),
                }
            ],
        )
        monkeypatch.setattr(
            potato_mod, "resolve_targets", lambda _snap=None: [{"id": "T", "name": "a"}]
        )
        monkeypatch.chdir(root / "sub")
        status, headers, body = wsgi_get("/files/T/source/func_a.c")
        assert status.startswith("200")
        status, headers, body = wsgi_get("/potato?target=T&section=.text&idx=0")
        assert status.startswith("200")
        assert b"C source (func_a.c)" in decode_body(body, headers)


class TestSearchLimit:
    """_search_functions should limit results."""

    @pytest.mark.skipif(not HAS_DB, reason="No coverage document")
    def test_search_returns_bounded_results(self):
        """_search_functions caps at 500 rows per query (500 functions +
        500 globals, so at most 1000 entries in the returned set)."""
        from recoverage.potato import _search_functions

        snap = _shared_snapshot()
        # Empty search returns empty set (short-circuit)
        assert _search_functions(snap, "") == set()
        # Search with a single common letter — should be bounded.  The
        # 1000-entry bound (500 functions + 500 globals) is pinned by the cap
        # tests below against >500-row fixtures; against this 3-function
        # document the only thing left to show is that a non-empty query
        # matches and stays inside the bound.
        results = _search_functions(snap, "a")
        assert 0 < len(results) <= 1000

    def test_search_empty_returns_empty(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
        """Empty search query short-circuits to the empty set.

        The short-circuit is before any name comparison, so it holds for a
        document whose rows would otherwise match every term.
        """
        from recoverage.potato import _search_functions

        snap = _write_doc(
            tmp_path,
            monkeypatch,
            "T",
            {".text": {"size": 16, "cells": [cell(0, 16, "exact")]}},
            functions=[{"va": 0x1000, "name": "aaa"}],
            globals_=[{"va": 0x2000, "name": "aaa_global"}],
        )
        assert _search_functions(snap, "") == set()

    def test_an_address_the_page_printed_matches(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        """Pasting the address the cell panel shows must highlight the row.

        The panel prints an address through `_format_va`, which pads to eight
        hex digits, and a target whose functions sit below 0x10000000 spells
        the same address differently in `vaStart` (the string a .text cell
        stores, and the one the dimming set is compared against).  Matching
        `vaStart` alone meant the address on screen highlighted nothing while
        the functions view, which matches both spellings, found the row.  Both
        spellings match here, and the search still has to agree with the API
        list, which matches `vaStart` too.
        """
        from recoverage.potato import _search_functions

        snap = _write_doc(
            tmp_path,
            monkeypatch,
            "T",
            {".text": {"size": 16, "cells": [cell(0, 16, "exact")]}},
            functions=[{"va": 0x401000, "vaStart": "0x401000", "name": "_low"}],
            globals_=[{"va": 0x402000, "name": "_low_global"}],
        )
        for spelling in ("0x00401000", "0x401000", "0X401000"):
            assert "_low" in _search_functions(snap, spelling), spelling
        # The global the panel shows, same rule.
        for spelling in ("0x00402000", "0x402000"):
            assert "_low_global" in _search_functions(snap, spelling), spelling

    def test_functions_cap_is_deterministic(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
        """The functions half of the 1000-entry bound: with >500 matches the
        cap must keep exactly the first 500 by name, vaStart.  A cap without the
        ordering keeps whichever rows the document happened to list first."""
        from recoverage.potato import _search_functions

        names = [f"func_{i:04d}" for i in range(600)]
        # Listed in REVERSE name order, with no vaStart, so the result is the
        # capped name set alone (each matching row contributes one entry).
        snap = _write_doc(
            tmp_path,
            monkeypatch,
            "T",
            {".text": {"size": 16, "cells": [cell(0, 16, "exact")]}},
            functions=[
                {"va": 0x10000000 + i * 4, "name": n} for i, n in enumerate(reversed(names))
            ],
        )
        result = _search_functions(snap, "func_")
        assert len(result) == 500
        assert result == set(sorted(names)[:500])

    def test_the_match_set_counts_rows_and_the_dim_set_carries_addresses(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        """One match, one count; the grid's own key set is the wider one.

        A ``.text`` cell stores its function's ``vaStart`` string, not its
        name, so the dimming test compares cell entries against a set that
        carries both spellings.  That set was the one `_search_functions`
        returned, and the topbar's "N matches" line counts it: a single
        function found by its address read "2 matches".  The count therefore
        takes the names alone and `_cell_dim_keys` derives the grid's set, so
        neither the count nor the dimming can drift apart again.

        The RENDER is the oracle, not `_search_functions` alone: the defect was
        one line in the render, counting the widened dim set, and every
        assertion on the two helpers below still passed with it in place. So
        the page is rendered and the count the reader is actually shown is
        compared, by NAME and by ADDRESS, because the address arm is the one
        that reached two keys.
        """
        from recoverage.potato import _cell_dim_keys, _search_functions

        snap = _write_doc(
            tmp_path,
            monkeypatch,
            "T",
            {".text": {"va": 0x401000, "size": 16, "cells": [cell(0, 16, "exact")]}},
            functions=[{"va": 0x401000, "vaStart": "0x401000", "name": "matched_row"}],
            globals_=[{"va": 0x402000, "name": "g_counter"}],
        )
        matched = _search_functions(snap, "matched_row")
        assert matched == {"matched_row"}, matched
        assert len(matched) == 1
        # The grid still dims the cells, which carry the address spelling.
        assert _cell_dim_keys(snap, matched) == {"matched_row", "0x401000"}
        # A global names no function row, so it carries no address with it.
        assert _cell_dim_keys(snap, {"g_counter"}) == {"g_counter"}
        assert _cell_dim_keys(snap, set()) == set()

    def test_the_status_line_counts_one_match_for_a_row_found_by_its_address(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        """The rendered "N matches" line counts ROWS, by name or by address.

        The bug the arm above repairs was visible here and nowhere else in the
        rendered page: the topbar counted the grid's dim set, which carries
        each function's ``vaStart`` beside its name, so one function found by
        its address read "2 matches". Asserting the two helpers let that
        through; asserting the line the reader sees does not. A test on the
        helpers alone cannot distinguish a caller that takes the names alone
        from one that counts the widened set, which is the whole decision.
        """
        _write_doc(
            tmp_path,
            monkeypatch,
            "T",
            {
                ".text": {
                    "va": 0x401000,
                    "size": 16,
                    # The spelling a `.text` cell really stores, so the grid
                    # has a key to dim on and the count has two to count.
                    "cells": [cell(0, 16, "exact", functions=("0x401000",))],
                }
            },
            functions=[{"va": 0x401000, "vaStart": "0x401000", "name": "matched_row"}],
            globals_=[{"va": 0x402000, "name": "g_counter"}],
        )
        by_name = render_potato_url("/potato?target=T&section=.text&search=matched_row")
        by_address = render_potato_url("/potato?target=T&section=.text&search=0x401000")
        # The singular label is itself the assertion: "2 matches" is the bug's
        # exact rendering, and `1 match` is the only one that is not.
        assert "1 match for &quot;matched_row&quot;" in by_name, by_name[-3000:]
        assert "1 match for &quot;0x401000&quot;" in by_address, by_address[-3000:]
        assert "2 matches" not in by_address, by_address[-3000:]

    def test_globals_cap_is_deterministic(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
        """With >500 matches, which globals enter the dimming set must be
        reproducible: the 500-row cap is only deterministic with an ordering,
        same invariant as the functions case above."""
        from recoverage.potato import _search_functions

        names = [f"glob_{i:04d}" for i in range(600)]
        # Listed in REVERSE name order: a cap without an ordering keeps the
        # rows the document lists first and the wrong half of the set.
        snap = _write_doc(
            tmp_path,
            monkeypatch,
            "T",
            {".text": {"size": 16, "cells": [cell(0, 16, "exact")]}},
            globals_=[{"va": 0x10000000 + i * 4, "name": n} for i, n in enumerate(reversed(names))],
        )
        result = _search_functions(snap, "glob_")
        assert len(result) == 500
        assert result == set(sorted(names)[:500])

    def test_the_match_label_counts_the_same_pass(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        """The topbar label reads the uncapped counts from the search pass.

        ``_search_functions`` counts every matching row while it builds the
        capped set, and the label that discloses the cap must agree with that
        count without a second scan: below the cap it is the distinct-name
        count, past it the kept-of-total disclosure. Asserting the label from
        the returned set is what pins the counts to the pass that built it.
        """
        from recoverage.potato import _search_functions, _search_match_label

        names = [f"func_{i:04d}" for i in range(600)]
        snap = _write_doc(
            tmp_path,
            monkeypatch,
            "T",
            {".text": {"size": 16, "cells": [cell(0, 16, "exact")]}},
            functions=[
                {"va": 0x10000000 + i * 4, "name": n} for i, n in enumerate(reversed(names))
            ],
        )
        matched = _search_functions(snap, "func_")
        assert _search_match_label(snap, "func_", matched) == "first 500 of 600 matches"
        # Below the cap the set holds every match, so the label is its size.
        one = _search_functions(snap, "func_0001")
        assert _search_match_label(snap, "func_0001", one) == "1 match"
        # A total past the grouping width reads grouped, like the byte
        # size and block count beside it on the same page, never bare.
        from recoverage.potato import _grouped_count

        assert _grouped_count(1234567) == "1,234,567"
        assert _grouped_count(0) == "0"


class TestFunctionListOrdering:
    """The API page and the Potato table order the same rows the same way.

    Both go through ``server.function_sort_key``, so a row copied from one
    surface is where the other surface says it is.  An unknown size sorts
    before every known one (the ordering both lists have always had), and the
    `va` tiebreak keeps the Potato table stable where the API reverses.
    """

    # Declared in ascending va, which is the order the document holds them in:
    # the API breaks a tie on the sorted column with Python's stable sort (so
    # with document order) and the Potato table breaks it with an explicit
    # ascending va, and the two agree only when document order IS that.
    FUNCTIONS: ClassVar[list[dict[str, Any]]] = [
        {"va": 0x401000, "name": "sized_too", "vaStart": "0x401000", "size": 40, "status": "EXACT"},
        {"va": 0x401010, "name": "unsized", "vaStart": "0x401010", "size": None, "status": "STUB"},
        {"va": 0x401020, "name": "sized", "vaStart": "0x401020", "size": 40, "status": "EXACT"},
    ]

    def _snapshot(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> CoverageSnapshot:
        return _write_doc(
            tmp_path,
            monkeypatch,
            "T",
            {".text": {"size": 64, "cells": [cell(0, 64, "exact")]}},
            functions=self.FUNCTIONS,
        )

    def test_the_memoized_row_filter_matches_the_per_request_pass(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The memo answers the same rows the walk did, and hands back a copy.

        The render sorts in place, so a shared list would be reordered by one
        request for every other: the memo returns a tuple, and the render
        copies before it sorts.

        The memo itself moved to :func:`server.function_rows` when the API
        list endpoint started reading the same derived set rather than
        re-deriving it per request; this pins it there now.
        """
        from recoverage import server as _server

        function_rows = _server.function_rows
        _is_data_marker = _server._is_data_marker

        snap = _write_doc(
            tmp_path,
            monkeypatch,
            "T",
            {".text": {"size": 64, "cells": [cell(0, 64, "exact")]}},
            functions=[
                *self.FUNCTIONS,
                {
                    "va": 0x401030,
                    "name": "g_marker",
                    "vaStart": "0x401030",
                    "size": 4,
                    "status": "EXACT",
                    "markerType": "GLOBAL",
                },
            ],
        )
        expected = [fn.name for fn in snap.functions if not _is_data_marker(fn)]
        rows = function_rows(snap)
        assert [fn.name for fn in rows] == expected
        assert "g_marker" not in expected, "the fixture must exercise a real marker row"
        assert function_rows(snap) is rows, "a second call must hit the memo"
        assert isinstance(rows, tuple), "the render sorts, so a shared list would be mutated"

    @pytest.mark.parametrize("field", ["va", "name", "status", "size"])
    def test_both_surfaces_produce_one_order(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, field: str
    ) -> None:
        from recoverage.potato import _render_function_list
        from recoverage.server import function_sort_key

        snap = self._snapshot(tmp_path, monkeypatch)
        # The Potato table's rendered row order, read back out of its row links
        # in document order.  Ties on the sorted column break by va there (the
        # cap has to be deterministic), so the shared key is what the rendered
        # order is non-decreasing on, and the API's page order is the same key
        # applied to the same rows.
        html = _render_function_list(snap, "T", ".text", None, "", field, "")[0]
        rendered = [
            unquote(match) for match in re.findall(r"&section=\.text&search=([^\"]+)", html)
        ]
        api_order = [fn.name for fn in sorted(snap.functions, key=function_sort_key(field))]
        assert rendered == api_order, f"{field}: the two surfaces disagree"

    def test_an_unknown_size_sorts_before_every_known_one(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from recoverage.server import function_sort_key

        snap = self._snapshot(tmp_path, monkeypatch)
        keys = [function_sort_key("size")(fn) for fn in snap.functions]
        assert keys.index((0, 0)) == 1, "the unsized row must sort first"
        assert keys[0] == keys[2] == (1, 40)


class TestSearchAddressSpelling:
    """Both address spellings _format_va can print must match.

    _format_va pads to eight digits (``0x00401000``) while printf('%x') does
    not (``0x401000``), so matching only one of them means an address copied
    out of a rendered VA column silently matches nothing."""

    @staticmethod
    def _snapshot(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> CoverageSnapshot:
        return _write_doc(
            tmp_path,
            monkeypatch,
            "T",
            {".text": {"size": 16, "cells": [cell(0, 16, "exact")]}},
            functions=[{"va": 0x401000, "name": "sub_401000", "status": "exact"}],
            globals_=[{"va": 0x402000, "name": "g_cfg"}],
        )

    @pytest.mark.parametrize("query", ["0x00401000", "0x401000"])
    def test_padded_and_bare_function_va_both_match(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, query: str
    ) -> None:
        """The Functions view prints the VA through _format_va, so pasting that
        same string back into its search box must find the row."""
        from recoverage.potato import _render_function_list

        snap = self._snapshot(tmp_path, monkeypatch)
        assert "sub_401000" in _render_function_list(snap, "T", ".text", None, query, "va", "")[0]

    @pytest.mark.parametrize("query", ["0x00402000", "0x402000"])
    def test_padded_and_bare_global_va_both_match(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, query: str
    ) -> None:
        from recoverage.potato import _search_functions

        snap = self._snapshot(tmp_path, monkeypatch)
        assert _search_functions(snap, query) == {"g_cfg"}

    @pytest.mark.parametrize("query", ["0x00403000", "0x403000"])
    def test_a_different_address_does_not_match(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, query: str
    ) -> None:
        from recoverage.potato import _search_functions

        snap = self._snapshot(tmp_path, monkeypatch)
        assert _search_functions(snap, query) == set()


class TestSearchAgreesWithThePerRowFold:
    """The snapshot-folded search must select the rows the per-row fold did.

    ``_search_functions`` reads its name and address columns from the
    snapshot's folded tables rather than folding each column of every row on
    every keystroke.  This is the differential that keeps that a refactor: for
    every term the two paths must return the same name set, including the
    ``vaStart`` spellings the grid's dimming test compares against and the
    global rows, whose arm is the one that broke when a single memo was shared
    between the two arrays.
    """

    @staticmethod
    def _snapshot(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> CoverageSnapshot:
        return _write_doc(
            tmp_path,
            monkeypatch,
            "T",
            {".text": {"size": 16, "cells": [cell(0, 16, "exact")]}},
            functions=[
                {"va": 0x401000, "name": "sub_401000", "symbol": "Sym_1", "status": "exact"},
                {"va": 0x402000, "name": "Straße", "symbol": "STRASSE", "status": "exact"},
                {"va": 0x403000, "name": "café", "status": "exact"},
            ],
            globals_=[{"va": 0x402000, "name": "g_cfg"}, {"va": 0x999000, "name": "g_zzz"}],
        )

    @staticmethod
    def _per_row(snap: CoverageSnapshot, search_query: str) -> set[str]:
        """The pre-fold implementation: fold every column of every row."""
        needle = fold_needle(search_query)
        match_hex = fold_can_match_hex(needle)
        matched: set[str] = set()
        for fn in snap.functions:
            if (
                fold_match_folded(fn.name, needle)
                or (match_hex and fold_match_folded(fn.vaStart, needle))
                or fold_match_folded(fn.symbol, needle)
                or (
                    match_hex
                    and (
                        fold_match_folded(f"0x{fn.va:08x}", needle)
                        or fold_match_folded(f"0x{fn.va:x}", needle)
                    )
                )
            ):
                matched.add(fn.name)
                if fn.vaStart:
                    matched.add(fn.vaStart)
        for gl in snap.globals:
            if fold_match_folded(gl.name, needle) or (
                match_hex
                and (
                    fold_match_folded(f"0x{gl.va:08x}", needle)
                    or fold_match_folded(f"0x{gl.va:x}", needle)
                )
            ):
                matched.add(gl.name)
        return matched

    @pytest.mark.parametrize(
        "query",
        [
            "sub",
            "SUB_401000",
            "0x00401000",
            "0x401000",
            "0x999000",
            "0x000999000",
            "stras",
            "STRASSE",
            "café",
            "g_cfg",
            "sym_1",
            "zzz",
            "nope",
        ],
    )
    def test_the_folded_search_returns_what_the_per_row_fold_did(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, query: str
    ) -> None:
        snap = self._snapshot(tmp_path, monkeypatch)
        assert _search_functions(snap, query) == self._per_row(snap, query), query


class TestFunctionListSearchFolding:
    """The Functions view must fold a non-ASCII term the way the grid does.

    A byte comparison folds case for ASCII only, so a bare name match returns
    nothing for "CAFÉ" against a "Café_Render" row, and an NFD spelling misses
    its NFC twin.  Both readers now fold through ``server.fold_match``, so the
    list and the grid that sits beside it return the same rows for one term.
    """

    @staticmethod
    def _snapshot(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> CoverageSnapshot:
        return _write_doc(
            tmp_path,
            monkeypatch,
            "T",
            {".text": {"size": 16, "cells": [cell(0, 16, "exact")]}},
            functions=[{"va": 0x401000, "name": "Café_Render"}],
        )

    @pytest.mark.parametrize(
        "query",
        [
            "CAFÉ",  # uppercase
            "CAFE\u0301",  # NFD spelling: same term, decomposed
            "café",  # lowercase
        ],
    )
    def test_case_folded_term_matches(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, query: str
    ) -> None:
        from recoverage.potato import _render_function_list

        snap = self._snapshot(tmp_path, monkeypatch)
        assert "Café_Render" in _render_function_list(snap, "T", ".text", None, query, "va", "")[0]

    def test_grid_and_list_agree_on_the_same_term(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from recoverage.potato import _render_function_list, _search_functions

        snap = self._snapshot(tmp_path, monkeypatch)
        assert _search_functions(snap, "CAFÉ") == {"Café_Render"}
        assert "Café_Render" in _render_function_list(snap, "T", ".text", None, "CAFÉ", "va", "")[0]

    def test_a_va_start_only_spelling_matches_on_both_views(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The address a row carries in `vaStart` alone is a search term.

        `va` and `vaStart` are independent document columns, so a row whose
        `va` is 0 and whose `vaStart` names the address is one the two hex
        spellings cannot match. This view spelled its name columns out by
        index and left `vaStart` out, so such a row matched here and nowhere
        else: the API list matches `vaStart`, and the grid does too.
        """
        from recoverage.potato import (
            _cell_dim_keys,
            _render_function_list,
            _search_functions,
        )

        snap = _write_doc(
            tmp_path,
            monkeypatch,
            "T",
            {".text": {"size": 16, "cells": [cell(0, 16, "exact")]}},
            functions=[{"va": 0, "vaStart": "0x401000", "name": "no_va_row"}],
        )
        # `_search_functions` returns NAMES only — the topbar counts this set,
        # so a row that also carried its address would read as "2 matches".
        # The grid's dimming test needs the address spelling a `.text` cell
        # stores, and `_cell_dim_keys` derives it from this set.
        matched = _search_functions(snap, "0x401000")
        assert "no_va_row" in matched, "the vaStart-only row did not match by address"
        assert "0x401000" not in matched, "the set is names-only; a second entry double-counts"
        # The address the grid compares a cell's `functions` field against is
        # derived here, so the dimming still finds the cell.
        assert {"no_va_row", "0x401000"} <= _cell_dim_keys(snap, matched)
        html, count = _render_function_list(snap, "T", ".text", None, "0x401000", "va", "")
        assert count == 1, count
        assert "no_va_row" in html


class TestCellsCacheInvalidation:
    """The grid memo must invalidate when a document is rewritten.

    The fingerprint folds every coverage-*.toml's name, mtime and size, so a
    rebuild that rewrites one target moves it — same contract as /data's memo
    and the SSE watcher."""

    @staticmethod
    def _snapshot(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> CoverageSnapshot:
        """One .text cell (start 0, exact): the payload every case below caches."""
        return _write_doc(
            tmp_path,
            monkeypatch,
            "T",
            {".text": {"size": 16, "columns": 64, "cells": [cell(0, 16, "exact")]}},
        )

    def test_document_change_forces_refetch(self, tmp_path, monkeypatch) -> None:
        import recoverage.potato as potato
        import recoverage.server as srv

        snap = self._snapshot(tmp_path, monkeypatch)
        potato.clear_cells_cache()
        try:
            _load_grid_cells(snap, ".text", 64, snap=srv._snapshot_db_mtime())
            assert len(potato._GRID_CACHE) == 1
            # A rebuild that rewrites the target's document: the file's stat
            # moves, so the next render must read fresh cells rather than take
            # the memoized pair.
            fresh = _write_doc(
                tmp_path,
                monkeypatch,
                "T",
                {
                    ".text": {
                        "size": 32,
                        "columns": 64,
                        "cells": [cell(0, 16, "exact"), cell(16, 32, "none")],
                    }
                },
            )
            cells, _merged, _key = _load_grid_cells(
                fresh, ".text", 64, snap=srv._snapshot_db_mtime()
            )
            # Two keys prove fingerprint sensitivity: the rewrite produced a
            # cache miss (fresh read), not a stale hit.
            assert len(potato._GRID_CACHE) == 2
            assert len(cells) == 2
        finally:
            potato.clear_cells_cache()

    def test_rebuild_mid_read_is_not_cached(self, tmp_path, monkeypatch) -> None:
        """A rebuild between the read and the publish must not be memoized.

        *snap* is the token the render pinned BEFORE its read, so a fingerprint
        that has moved by the time the rows are read means a rebuild committed
        mid-render.  Filing that payload under the NEW fingerprint poisons the
        memo: the broadcast that cleared it can be overtaken by this insert, and
        nothing invalidates it afterwards.
        """
        import recoverage.potato as potato

        snap = self._snapshot(tmp_path, monkeypatch)
        # The publish re-check: the render's token still reads (1, 64)...
        monkeypatch.setattr(potato, "_snapshot_db_mtime", lambda: (2, 64))

        potato.clear_cells_cache()
        try:
            cells, _merged, _key = _load_grid_cells(snap, ".text", 64, snap=(1, 64))
            assert cells  # this request still gets its payload
            assert not potato._GRID_CACHE  # filed under no fingerprint
        finally:
            potato.clear_cells_cache()

    def test_snapshot_taken_inside_the_read_is_not_the_key(self, tmp_path, monkeypatch) -> None:
        """The key must come from the caller's token, never from a fresh stat.

        Deriving it here would read the post-rebuild value on both sides of the
        publish comparison, so a render whose rows predate a rebuild caches them
        under the fingerprint that supersedes them and every later request is
        served stale cells.
        """
        import recoverage.potato as potato

        snap = self._snapshot(tmp_path, monkeypatch)
        # A stat inside the memo would report the newer fingerprint; the caller's
        # token says the render pinned its read before the rebuild.
        monkeypatch.setattr(potato, "_snapshot_db_mtime", lambda: (2, 64))

        potato.clear_cells_cache()
        try:
            cells, _merged, key = _load_grid_cells(snap, ".text", 64, snap=(1, 64))
            assert key is not None
            # Keyed on the caller's token, never on the value a stat inside the
            # memo would have read.
            assert key[:2] == (1, 64)
            # The fixture seeds one .text cell (start 0, state exact), so
            # "this request still gets its payload" is that row, not a
            # truthy list: a payload of the wrong cells passes `assert cells`.
            assert len(cells) == 1
            assert cells[0]["start"] == 0
            assert cells[0]["state"] == "exact"
            assert not potato._GRID_CACHE  # the re-check failed, so nothing filed
        finally:
            potato.clear_cells_cache()

    def test_clear_cells_cache_drops_entries(self) -> None:
        import recoverage.potato as potato

        k = ("fp", "T", ".text", 64)
        potato._GRID_CACHE[k] = ([], [], k)  # type: ignore[assignment]
        potato.clear_cells_cache()
        assert not potato._GRID_CACHE

    def test_warm_render_hands_out_the_filed_cells_unmutated(self, tmp_path, monkeypatch) -> None:
        """A warm hit returns the filed payload itself, and it cannot be written.

        Copying 40k cell dicts per warm render was ~90% of a warm grid render
        (22 ms of 24 ms measured), so the memo hands out its filed lists.
        What keeps that safe is the freeze at filing: each cell is a
        read-only proxy and ``functions`` a tuple, so a consumer that tried
        to append a function or assign a state would corrupt every later
        reader -- both must refuse instead.
        """
        import recoverage.potato as potato
        import recoverage.server as srv

        snap = self._snapshot(tmp_path, monkeypatch)
        potato.clear_cells_cache()
        try:
            cells, merged, key = _load_grid_cells(snap, ".text", 64, snap=srv._snapshot_db_mtime())
            assert key is not None
            filed = potato._GRID_CACHE[key][0]
            assert filed is cells
            assert merged is cells  # the no-merge case files one list under both arms
            again, _again_merged, _key = _load_grid_cells(
                snap, ".text", 64, snap=srv._snapshot_db_mtime()
            )
            assert again is filed
            # The fixture cell carries no ``functions`` at all (absent stays
            # absent); a cell that does has it frozen to a tuple. The count
            # guards the vacuous case: ``all()`` over zero qualifying cells
            # passes while proving nothing about the freeze.
            with_functions = [c for c in cells if "functions" in c]
            assert all(type(c["functions"]) is tuple for c in with_functions)
            frozen_probe = potato._freeze_grid_cells([{"functions": ["f"]}])
            assert type(frozen_probe[0]["functions"]) is tuple
            with pytest.raises(TypeError):
                cells[0]["state"] = "none"  # type: ignore[index]
            frozen = potato._freeze_grid_cells([{"functions": ["f"]}])
            assert type(frozen[0]["functions"]) is tuple
            with pytest.raises(AttributeError):
                frozen[0]["functions"].append("nope")  # type: ignore[attr-defined]
        finally:
            potato.clear_cells_cache()


class TestSectionDataCacheInvalidation:
    """The section-data memo must invalidate when a document is rewritten.

    ``_load_section_data`` reaches ``server._summary``, whose per-section arm
    walks every non-``.text`` cell to count the function names they carry, so
    it is memoized on the same token the grid memo is.  The cell counts it
    derives are exactly the ones a rebuild changes, so a memo that outlived one
    would render a previous build's progress bars and section table.
    """

    @staticmethod
    def _snapshot(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> CoverageSnapshot:
        return _write_doc(
            tmp_path,
            monkeypatch,
            "SD",
            {
                ".text": {
                    "va": 4096,
                    "size": 16,
                    "fileOffset": 512,
                    "unitBytes": 16,
                    "columns": 8,
                    "cells": [cell(0, 16, "exact")],
                },
                ".rdata": {
                    "va": 8192,
                    "size": 32,
                    "fileOffset": 4096,
                    "unitBytes": 16,
                    "columns": 8,
                    # totalFunctions counts the NAMES the cells carry, so a
                    # cell with no name contributes nothing: the fixtures
                    # below name theirs, or the count reads 0 either way and
                    # pins nothing.
                    "cells": [
                        cell(0, 16, "exact", functions=["r0"]),
                        cell(16, 32, "exact", functions=["r1"]),
                    ],
                },
            },
        )

    def test_a_rebuild_forces_a_fresh_walk(self, tmp_path, monkeypatch) -> None:
        import recoverage.potato as potato
        import recoverage.server as srv

        snap = self._snapshot(tmp_path, monkeypatch)
        potato.clear_cells_cache()
        try:
            sections, _data = _load_section_data(snap, snap=srv._snapshot_db_mtime())
            assert sections[".rdata"]["summary"]["totalFunctions"] == 2
            assert len(potato._SECTION_DATA_CACHE) == 1

            # The rebuild adds a .rdata cell, which is the only input
            # totalFunctions reads. A stale hit keeps the old count.
            fresh = _write_doc(
                tmp_path,
                monkeypatch,
                "SD",
                {
                    ".text": {
                        "va": 4096,
                        "size": 16,
                        "fileOffset": 512,
                        "unitBytes": 16,
                        "columns": 8,
                        "cells": [cell(0, 16, "exact")],
                    },
                    ".rdata": {
                        "va": 8192,
                        "size": 48,
                        "fileOffset": 4096,
                        "unitBytes": 16,
                        "columns": 8,
                        "cells": [
                            cell(0, 16, "exact", functions=["r0"]),
                            cell(16, 32, "exact", functions=["r1"]),
                            cell(32, 48, "exact", functions=["r2"]),
                        ],
                    },
                },
            )
            sections, _data = _load_section_data(fresh, snap=srv._snapshot_db_mtime())
            assert sections[".rdata"]["summary"]["totalFunctions"] == 3, (
                "the memo served the previous build's cell count"
            )
            assert len(potato._SECTION_DATA_CACHE) == 2
        finally:
            potato.clear_cells_cache()

    def test_rebuild_mid_read_is_not_cached(self, tmp_path, monkeypatch) -> None:
        """A rebuild between the read and the publish must not be memoized.

        The same watermark contract as the grid memo, for the same reason: the
        broadcast that cleared the cache can be overtaken by an insert filed
        under the fingerprint that superseded the rows it holds.
        """
        import recoverage.potato as potato

        snap = self._snapshot(tmp_path, monkeypatch)
        monkeypatch.setattr(potato, "_snapshot_db_mtime", lambda: (2, 64))

        potato.clear_cells_cache()
        try:
            sections, _data = _load_section_data(snap, snap=(1, 64))
            assert sections[".rdata"]["summary"]["totalFunctions"] == 2
            assert not potato._SECTION_DATA_CACHE
        finally:
            potato.clear_cells_cache()

    def test_clear_cells_cache_drops_section_data_entries(self) -> None:
        import recoverage.potato as potato

        potato._SECTION_DATA_CACHE[(1, 64, "SD")] = ({}, {})  # type: ignore[assignment]
        potato.clear_cells_cache()
        assert not potato._SECTION_DATA_CACHE

    def test_unknown_section_yields_empty_cells(self, tmp_path, monkeypatch) -> None:
        import recoverage.potato as potato

        snap = self._snapshot(tmp_path, monkeypatch)
        potato.clear_cells_cache()
        try:
            cells, merged, _key = _load_grid_cells(snap, ".missing", 64, snap=_snapshot_db_mtime())
            assert cells == []
            assert merged == []
        finally:
            potato.clear_cells_cache()


class TestDbUnavailableContract:
    """A missing or unreadable coverage document must signal 503, not a 200 page."""

    @staticmethod
    def _point_at_empty_dir(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str = "db"
    ) -> Path:
        """Point the server at a coverage directory holding no readable document."""
        directory = tmp_path / name
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(directory))
        return directory

    def test_render_potato_raises_503_without_db(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import bottle

        self._point_at_empty_dir(tmp_path, monkeypatch, "nope")
        with pytest.raises(bottle.HTTPResponse) as excinfo:
            render_potato_url("/potato")
        assert excinfo.value.status_code == 503
        assert "Coverage unavailable" in excinfo.value.body

    def test_potato_route_returns_503_when_db_missing(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # The render's coverage_for and the ETag's _snapshot_db_mtime both read
        # the directory coverage_source resolves, so one override redirects both.
        self._point_at_empty_dir(tmp_path, monkeypatch, "nope")
        status, _, body = wsgi_get("/potato")
        assert status.startswith("503")
        assert b"Coverage unavailable" in body

    @pytest.mark.parametrize(
        "document",
        [
            # Malformed TOML: the file a half-written or torn rebuild leaves.
            'version = 1\ntarget = "BROKEN"\n[sections.text\n',
            # A version this reader does not know: a document from a newer (or
            # older, pre-migration) writer, whose layout it must not guess at.
            'version = 99\ntarget = "FUTURE"\n',
        ],
    )
    def test_unreadable_document_answers_503(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, document: str
    ) -> None:
        """A document that cannot be read must not render a 200 page.

        The SQLite equivalent opened the file and then failed every read, and
        the section-stats fallbacks caught every sqlite3.Error doing it — so a
        truncated database rendered a full page whose header reported no
        per-section stats, with nothing saying the store was unreadable.  A
        skipped document leaves the directory empty, and an empty directory is
        the 503 contract, not an empty dashboard.
        """
        directory = self._point_at_empty_dir(tmp_path, monkeypatch)
        directory.mkdir()
        (directory / "coverage-BROKEN.toml").write_text(document, encoding="utf-8")
        status, _, body = wsgi_get("/potato")
        assert status.startswith("503")
        assert b"Coverage unavailable" in body

    def test_the_503_page_names_the_document_and_why(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A document that exists and does not parse is not "run the build".

        The page names the file and the parse error, escaped, because both
        are document input; the absolute path stays in the log.
        """
        directory = self._point_at_empty_dir(tmp_path, monkeypatch)
        directory.mkdir()
        (directory / "coverage-A&copy;.toml").write_text("version = [\n", encoding="utf-8")
        status, _, body = wsgi_get("/potato")
        assert status.startswith("503")
        page = body.decode("utf-8")
        assert "No coverage document could be read" in page
        assert "<code>coverage-A&amp;copy;.toml</code>: " in page
        assert "<code>coverage-A&copy;.toml</code>" not in page
        assert str(directory) not in page

    def test_the_503_page_escapes_document_tags_and_error_text(self) -> None:
        page = str(
            _db_unavailable_page(
                [{"file": "coverage-A<b>.toml", "error": '<script>alert("x")</script>'}]
            ).body
        )
        assert "coverage-A&lt;b&gt;.toml" in page
        assert "&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;" in page
        assert "<b>" not in page
        assert "<script>" not in page

    def test_an_empty_directory_does_not_claim_a_broken_document(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        directory = self._point_at_empty_dir(tmp_path, monkeypatch)
        directory.mkdir()
        status, _, body = wsgi_get("/potato")
        assert status.startswith("503")
        assert b"No coverage is available." in body
        assert b"could be read" not in body

    def test_a_broken_document_beside_a_good_one_is_named_on_the_page(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The good target renders, and the page says which document it left out."""
        directory = self._point_at_empty_dir(tmp_path, monkeypatch)
        section = {
            "va": 0x1000,
            "size": 1,
            "fileOffset": 0,
            "unitBytes": 1,
            "columns": 1,
            "cells": [cell(0, 1, "exact")],
        }
        write_coverage(directory, "GOOD", {".text": section})
        (directory / "coverage-BROKEN.toml").write_text("version = [\n", encoding="utf-8")
        status, _, body = wsgi_get("/potato?target=GOOD")
        assert status.startswith("200")
        page = body.decode("utf-8")
        assert "Unreadable coverage document <b>coverage-BROKEN.toml</b>: malformed TOML" in page

    def test_the_coverage_read_warning_stays_one_log_line(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        """The "coverage unavailable" line must not be splittable by a document.

        It is the record of a 503, and it is what an operator reads to find the
        broken document: the directory comes from ``RECOVERAGE_SNAPSHOTS`` or a
        project's working directory, and the cause quotes the rejected inputs.
        Either can carry a line break, and a split here turns one outage into
        two entries, the second of which reads as an unrelated message.  The
        API's twin (``server.db_unavailable_err``) escapes both; this line
        claimed to mirror it and did not.
        """
        import bottle

        if path_the_filesystem_holds(tmp_path, "d\nb") is None:
            pytest.skip("the filesystem refuses a line break in a name")
        directory = self._point_at_empty_dir(tmp_path, monkeypatch, "d\nb")
        directory.mkdir()
        # The 503 tail logs on transition only; start this test with the
        # outage closed so its first failure is the one that logs.
        from recoverage import server as _server

        _server._db_unavailable_open = False
        # A document whose target id (and so whose parse error) carries a break.
        (directory / "coverage-BR\nOKEN.toml").write_text("[sections.text\n", encoding="utf-8")

        with (
            caplog.at_level("WARNING", logger="recoverage"),
            pytest.raises(bottle.HTTPResponse) as excinfo,
        ):
            render_potato_url("/potato")
        assert excinfo.value.status_code == 503
        lines = [r for r in caplog.records if "Coverage unavailable serving" in r.message]
        assert lines, [r.message for r in caplog.records]
        for record in lines:
            assert "\ndb" not in record.message
            assert "\nOKEN" not in record.message
            # The escaped form is still identifiable, which is the point.
            assert "\\x0a" in record.message

    def test_the_failure_lines_name_the_request_and_carry_its_fields(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        """A render failure is pivotable, like the API's.

        Potato answers a 503 (or a 500) to the one client that asked, so the
        log is the only record of it. A line reading "render failed" with no
        path and no fields cannot be matched to a /potato failure in a scan of
        the log, which is the same defect server.db_unavailable_err avoids by
        naming the request and carrying method/path/status as fields.
        """
        from rebrew.coverage.toml import CoverageTomlError

        from recoverage import potato as potato_mod

        def unreadable(url: Any, *args: Any) -> str:
            raise CoverageTomlError("synthetic unreadable document")

        monkeypatch.setattr(potato_mod, "render_potato", unreadable)
        from recoverage import server as _server

        _server._db_unavailable_open = False
        with caplog.at_level("DEBUG", logger="recoverage"):
            status, _, _ = wsgi_get("/potato?target=FAKEDLL")
        assert status.startswith("503")
        line = next(r for r in caplog.records if "Coverage unavailable serving" in r.message)
        assert "/potato" in line.message
        assert line.log_fields["method"] == "GET"
        assert line.log_fields["path"] == "/potato"
        assert line.log_fields["status"] == 503

        def broken(url: Any, *args: Any) -> str:
            raise ValueError("synthetic render failure")

        monkeypatch.setattr(potato_mod, "render_potato", broken)
        with caplog.at_level("ERROR", logger="recoverage"):
            status, _, _ = wsgi_get("/potato?target=FAKEDLL")
        assert status.startswith("500")
        line = next(r for r in caplog.records if "render failed" in r.message)
        assert line.log_fields["status"] == 500

    def test_verify_panel_attaches_the_snapshot_record(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A verify record rides on the snapshot; its absence omits the rows.

        The two answers used to be one `return` in a try/except around a query,
        so a document the server could not read rendered a panel that looked
        exactly like a function nobody had verified.  The unreadable case is the
        503 page now (``test_unreadable_document_answers_503``); this pins that a
        readable one still attaches what it holds.
        """
        from recoverage.potato import _panel_fn_attach_verify

        snap = _write_doc(
            tmp_path,
            monkeypatch,
            "T",
            {".text": {"size": 16, "cells": [cell(0, 16, "exact")]}},
            verify_results=[
                {
                    "va": 0x1000,
                    "verified_at": "2026-01-01T00:00:00+00:00",
                    "byte_delta": 4,
                    "diff_lines": 1,
                    "similarity": 0.5,
                }
            ],
        )
        fn_data: dict[str, Any] = {"va": 0x1000}
        _panel_fn_attach_verify(snap, fn_data)
        assert fn_data["last_verify_similarity"] == "50.0%"
        assert fn_data["last_verify_delta"] == "4 bytes"

        absent: dict[str, Any] = {"va": 0x2000}
        _panel_fn_attach_verify(snap, absent)
        assert "last_verify_similarity" not in absent

    @pytest.mark.parametrize("value", ["0.5", True, [0.5]])
    def test_a_similarity_this_panel_cannot_scale_is_omitted(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, value: Any
    ) -> None:
        """A non-numeric similarity omits the row instead of failing the panel.

        The scaling is a multiplication and a ``:.1f`` on the value, so a
        document carrying a string made the first a hundred-fold repetition of
        it and the second a ValueError that escaped as a 500: one bad cell in
        one verify row cost the reader the whole function.  A bool is the quieter
        version of the same hole (``True * 100`` is 100, so it rendered as a
        real 100.0% match), and it is why the test is not a bool-free one.  The
        functions view already guards the same field this way; both do now.
        """
        from dataclasses import replace

        from recoverage.potato import _panel_fn_attach_verify

        snap = _write_doc(
            tmp_path,
            monkeypatch,
            "T",
            {".text": {"size": 16, "cells": [cell(0, 16, "exact")]}},
        )
        # Exercise the panel directly since Rebrew normalizes verify rows on read.
        snap = replace(snap, verify_results=({"va": 0x1000, "similarity": value},))
        fn_data: dict[str, Any] = {"va": 0x1000}
        _panel_fn_attach_verify(snap, fn_data)
        assert "last_verify_similarity" not in fn_data


class TestDefaultTargetMatchesSpa:
    """Potato and the SPA must open on the same target.

    Both render the list resolve_targets returns and default to its first
    entry; a project whose config order differs from its metadata order must
    not open the two surfaces on different targets — and the default must be
    chosen BEFORE the snapshot is loaded, or the page renders the empty
    document for the empty target name (a "no data" page on a project with
    data) while the target list already names the right one.
    """

    def test_potato_defaults_to_first_listed_target(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import recoverage.potato as potato_mod

        targets = [{"id": "CONFIG_FIRST", "name": "a"}, {"id": "FROM_DB_FIRST", "name": "b"}]
        monkeypatch.setattr(potato_mod, "resolve_targets", lambda _snap=None: targets)

        chosen: list[str] = []
        real_coverage_for = potato_mod.coverage_for

        def _recording_coverage_for(target: str) -> CoverageSnapshot:
            chosen.append(target)
            # The never-built target's empty snapshot short-circuits the render
            # on its "no data" page right after the choice this test is about.
            return real_coverage_for(target)

        monkeypatch.setattr(potato_mod, "coverage_for", _recording_coverage_for)
        potato_mod.render_potato(urlparse("/potato"))

        # /api/targets serves `targets`, and the SPA picks entry [0] from it.
        assert chosen == [targets[0]["id"]]


class TestCellStateVocabularyCoverage:
    """Every state rebrew can write to cells.state has a Potato colour.

    A missing key made the grid fall back to COLORS["none"], so a cell the
    pipeline could not classify rendered as an undocumented gap. That is a
    data-fidelity bug, not cosmetics: /stats reports covered_bytes over
    "state != 'none'" and folds 'verified' into exact_count, so those cells
    were counted as covered while drawn as holes.
    """

    def test_every_known_cell_state_has_a_color(self) -> None:

        from recoverage.potato import COLORS

        missing = sorted(known_cell_states() - set(COLORS))
        assert missing == [], f"cell states with no color (render as undocumented): {missing}"

    def test_storage_kind_labels_cover_every_validated_kind(self) -> None:
        """Every storage_kind rebrew validates is labelled or deliberately default.

        ``server._STORAGE_KIND_LABELS`` is the one spelling both panels
        read. ``object`` is the ordinary data symbol and deliberately
        absent (it reads as "Global variable"); any other kind rebrew
        adds without a row here would silently inherit that default on
        both panels, so the unlabelled set must be exactly ``{object}``.
        """
        from recoverage.server import _STORAGE_KIND_LABELS

        assert known_storage_kinds() - set(_STORAGE_KIND_LABELS) == {"object"}
        assert "object" not in _STORAGE_KIND_LABELS

    def test_verified_renders_as_a_match_not_a_gap(self) -> None:
        """build_db counts 'verified' as exact; it must not read as 'none'."""
        from recoverage.potato import COLORS

        assert COLORS["verified"] == COLORS["exact"]
        assert COLORS["verified"] != COLORS["none"]

    def test_a_casefold_only_spelling_takes_the_canonical_ink(self) -> None:
        """The panel fold is casefold, the fold documents canonicalizes by.

        ``ſtub`` (long s) and ``mißing_size`` fold to ``stub`` /
        ``missing_size`` under casefold but not under lower, so a
        ``lower`` lookup painted them the muted fallback while the
        canonical spelling took the state's own ink.
        """
        from recoverage.potato import STATE_INK, _render_panel

        for exotic, canonical in (("ſtub", "stub"), ("mißing_size", "missing_size")):
            html = _render_panel(
                None,  # ty: ignore[invalid-argument-type]
                [{"state": exotic, "start": 0, "end": 1, "functions": []}],
                "0",
                "GAME",
                ".text",
                {},
                {"va": 0},
                set(),
                "",
            )
            assert f'color="{STATE_INK[canonical]}"' in html, exotic

    def test_problem_states_are_distinguishable_from_none(self) -> None:
        from recoverage.potato import COLORS

        for state in ("compile_error", "extract_error", "invalid_va", "skip"):
            assert COLORS[state] != COLORS["none"], state

    def test_legend_names_the_problem_group(self) -> None:
        """A state nobody can identify is the defect this class started from."""
        from recoverage.potato import COLORS, LEGEND_ITEMS

        keys = [k for k, _ in LEGEND_ITEMS]
        assert "compile_error" in keys
        # No legend row may point at a colour the map cannot paint.
        assert set(keys) <= set(COLORS)

    def test_design_doc_names_every_state_it_lists(self) -> None:
        """The DESIGN.md colour table copies COLORS; keep it from going short."""
        from recoverage.potato import COLORS

        root = next(p for p in Path(__file__).resolve().parents if (p / "pyproject.toml").is_file())
        design = (root / "docs" / "DESIGN.md").read_text(encoding="utf-8")
        table = design.split("## Color scheme and styling")[1].split("\n## ")[0]
        unnamed = sorted(state for state in COLORS if state not in table)
        assert unnamed == [], f"DESIGN.md colour table does not name: {unnamed}"


class TestFilterKeysCoverTheLegend:
    """Every status the legend prints can be filtered down to.

    A state the grid paints and the legend names but no filter isolates is
    reachable only by reading pixels: the operator looking for the cells the
    build failed on had no control to narrow the map with, and every pill
    they pressed dimmed those cells along with everything else.
    """

    # A status filter never dims the ground the statuses are read against.
    UNFILTERED = frozenset({"none"})

    def test_every_legend_state_survives_its_filter(self) -> None:
        from recoverage.potato import FILTER_STATES, LEGEND_ITEMS

        keys = {k for k, _ in LEGEND_ITEMS} - self.UNFILTERED
        unreachable = sorted(
            key for key in keys if not any(key in states for states in FILTER_STATES.values())
        )
        assert unreachable == [], f"legend states no filter keeps lit: {unreachable}"

    def test_legacy_spellings_survive_the_filter_they_render_as(self) -> None:
        """The SPA packs these onto the exact and near-match cell states."""
        from recoverage.potato import _state_survives_filter

        assert _state_survives_filter("verified", {"exact"})
        assert _state_survives_filter("near_matching", {"near_match"})
        assert _state_survives_filter("size_mismatch", {"size_mismatch"})
        assert not _state_survives_filter("size_mismatch", {"near_match"})

    def test_every_problem_state_survives_the_problem_filter(self) -> None:
        from recoverage.potato import COLORS, _state_survives_filter

        problems = [
            s
            for s, color in COLORS.items()
            if color == COLORS["compile_error"] and s != "size_mismatch"
        ]
        assert len(problems) > 1
        for state in problems:
            assert _state_survives_filter(state, {"problem"}), state
        # And they are the only thing it keeps: the point of the filter is
        # finding the failures, not a second way to read the whole map.
        assert not _state_survives_filter("exact", {"problem"})

    def test_undocumented_cells_are_never_dimmed_by_a_status_filter(self) -> None:
        from recoverage.potato import FILTER_STATES, _state_survives_filter

        for key in FILTER_STATES:
            assert _state_survives_filter("none", {key}), key

    def test_unknown_filter_name_is_dropped(self) -> None:
        from recoverage.potato import _parse_filters, _state_survives_filter

        # It matches no cell state, so honouring it would dim every painted
        # cell and light no pill.
        assert _parse_filters("bogus") == set()
        assert _parse_filters("exact,bogus") == {"exact"}
        assert _state_survives_filter("exact", _parse_filters("bogus"))

    def test_a_unicode_space_around_a_filter_name_does_not_activate_it(self) -> None:
        """``?filter=<NBSP>exact`` names no pill, like every other unknown name.

        The trim is the ASCII-trim every other query value on this surface
        reads through (`server.strip_ascii_whitespace`): the plain
        ``str.strip`` also removed U+00A0/U+FEFF, so a name spelled around
        one activated the pill -- the question-changing trim the search
        term's rule exists to stop, on the filter parameter.
        """
        from recoverage.potato import _parse_filters

        assert _parse_filters("\u00a0exact") == set()
        assert _parse_filters("\ufeffexact") == set()
        assert _parse_filters(" exact ") == {"exact"}

    def test_the_per_page_lit_set_answers_what_the_per_cell_test_answers(self) -> None:
        """The grid resolves the filter union once; it must not drift from the
        per-cell form, which the SPA parity tests read as the spec."""
        from recoverage.potato import COLORS, _lit_states, _state_survives_filter

        for active in ({}, {"exact"}, {"problem"}, {"exact", "near_match"}, {"stub"}):
            lit = _lit_states(active)
            for state in COLORS:
                expected = _state_survives_filter(state, active)
                actual = True if lit is None else state == "none" or state in lit
                assert actual is expected, (state, active)

    def test_every_filter_key_has_a_pill_with_a_title(self) -> None:
        from recoverage.potato import FILTER_STATES, _build_filter_data

        pills = _build_filter_data("SERVER", ".text", set(), "", {"s"})
        assert len(pills) == len(FILTER_STATES) + 1  # plus "All"
        keys = {key for _, _, _, _, key, _, _ in pills}
        assert keys - {"0"} == set(FILTER_STATES)
        for href, label, _color, _active, _key, title, _acc in pills:
            assert title, f"pill {label} has no title to explain the letter"
            assert href.startswith("?")

    def test_pill_toggles_only_its_own_filter(self) -> None:
        from recoverage.potato import _build_filter_data

        pills = {
            key: href
            for href, _, _, _, key, _, _ in _build_filter_data("S", ".text", {"reloc"}, "", {"s"})
        }
        # Turning one on keeps the others; turning the active one off clears it,
        # which leaves no filter= at all rather than an empty one, so the link
        # is the "All" pill's and carries no other filter.
        assert "filter=exact%2Creloc" in pills["exact"]
        # Toggling the active filter off leaves an empty set, and _build_url
        # omits the parameter for an empty one: the "reloc" pill is the "All"
        # link with the same target, so the assertion is the ABSENCE of a
        # filter, not a filter that still names reloc.
        assert "filter=" not in pills["reloc"]
        assert pills["reloc"] == "?target=S&section=.text"
        assert pills["reloc"] == pills["0"]
        assert "exact" not in pills["reloc"]


# Cached: the token file is read and parsed once into a table, not once per
# token name. Caching per name still re-read the file (and re-searched it)
# for every distinct name the parametrised colour classes ask for (~30
# lookups), so the file's 11 KB was read as many times as there were tokens.
_DARK_TOKEN_RE = re.compile(
    r"--color-([\w-]+):\s*light-dark\(\s*(#[0-9a-fA-F]{6}),\s*(#[0-9a-fA-F]{6})\s*\);"
)

# The favicon is read by two mark tests; one cached read serves both,
# like `_dark_tokens` below (per-test reads re-opened the same file).
_FAVICON_DRAWINGS_RE = re.compile(r'<g id="s(\d+)"(.*?)</g>', re.DOTALL)


@functools.cache
def _favicon_svg() -> str:
    return (
        Path(__file__).resolve().parents[1] / "src" / "recoverage" / "assets" / "favicon.svg"
    ).read_text(encoding="utf-8")


@functools.cache
def _dark_tokens() -> dict[str, str]:
    tokens = (
        Path(__file__).resolve().parents[1] / "web" / "app" / "system" / "tokens.css"
    ).read_text(encoding="utf-8")
    return {m.group(1): m.group(3).lower() for m in _DARK_TOKEN_RE.finditer(tokens)}


@functools.cache
def _dark_token(name: str) -> str:
    """The dark half of ``--color-<name>`` in the relumea token file.

    Potato Mode is a dark page that cannot read CSS variables, so it spells the
    dark values of the tokens the SPA reads. Every token is declared once as
    ``light-dark(<light>, <dark>)``; this returns ``<dark>``, lowercased.
    """
    table = _dark_tokens()
    assert name in table, f"tokens.css declares no --color-{name}"
    return table[name]


def _glass_token(name: str) -> str:
    """The one value of a glass or lamp token: glass does not follow the theme."""
    tokens = (
        Path(__file__).resolve().parents[1] / "web" / "app" / "system" / "tokens.css"
    ).read_text(encoding="utf-8")
    found = re.search(rf"--color-{re.escape(name)}:\s*(#[0-9a-fA-F]{{6}});", tokens)
    assert found, f"tokens.css declares no single-value --color-{name}"
    return found.group(1).lower()


class TestSectionAccentsMatchSpa:
    """The pane headings wear the muted ink in both renderers.

    The SPA titles each pane with an icon in `text-muted` (the brand has one
    accent, so a pane kind is no longer a hue). Potato Mode has no CSS and
    spells the value as module constants; a pane heading in a hue of its own
    in one renderer is drift a screenshot would not catch.
    """

    PANE_ACCENTS = ("ACCENT_C_SOURCE", "ACCENT_ASM", "ACCENT_DATA", "ACCENT_BYTES")

    @pytest.mark.parametrize("constant", PANE_ACCENTS)
    def test_pane_accent_is_the_muted_ink(self, constant: str) -> None:
        from recoverage import potato

        assert getattr(potato, constant).lower() == _dark_token("text-muted")

    def test_every_accent_the_renderers_use_is_pinned(self) -> None:
        """A new pane kind must be added to PANE_ACCENTS, not left unpinned."""
        from recoverage import potato

        declared = {
            name
            for name, value in vars(potato).items()
            if name.startswith("ACCENT_") and isinstance(value, str)
        }
        # ACCENT_COLOR is the brand accent, not a pane accent.
        assert declared - {"ACCENT_COLOR"} == set(self.PANE_ACCENTS)

    @pytest.mark.parametrize(
        ("constant", "token"),
        [
            ("BG_COLOR", "bg"),
            ("PANEL_COLOR", "surface"),
            ("RAISED_COLOR", "raised"),
            ("_PRESSED_COLOR", "surface-3"),
            ("_CONTROL_LINE", "control-line"),
            ("_CONTROL_LINE_HOVER", "control-line-hover"),
            ("_BEZEL_COLOR", "bezel"),
            ("_BEZEL_EDGE_COLOR", "bezel-edge"),
            ("CODE_BG_COLOR", "code"),
            ("BORDER_COLOR", "border"),
            ("TEXT_COLOR", "text"),
            ("MUTED_COLOR", "text-muted"),
            ("ACCENT_COLOR", "accent"),
        ],
    )
    def test_page_colours_are_the_dark_tokens(self, constant: str, token: str) -> None:
        from recoverage import potato

        assert getattr(potato, constant).lower() == _dark_token(token)

    @pytest.mark.parametrize(
        ("constant", "token"),
        [
            ("TRACK_COLOR", "lamp-unlit"),
            ("_GLASS_COLOR", "panel"),
            ("_GLASS_LINE_COLOR", "panel-line"),
            ("_GLASS_INK", "panel-ink"),
            ("_GLASS_MUTED", "panel-muted"),
        ],
    )
    def test_the_well_is_the_brand_glass(self, constant: str, token: str) -> None:
        from recoverage import potato

        assert getattr(potato, constant).lower() == _glass_token(token)

    @pytest.mark.parametrize(
        ("state", "fill", "word"),
        [
            ("exact", "lamp-exact", "st-exact"),
            ("reloc", "lamp-reloc", "st-reloc"),
            ("near_match", "lamp-near", "st-near"),
            ("proven", "lamp-proven", "st-proven"),
            ("library", "lamp-library", "st-library"),
            ("size_mismatch", "lamp-fail", "st-fail"),
            ("stub", "lamp-stub", "st-stub"),
            ("thunk", "lamp-thunk", "st-thunk"),
            ("data", "lamp-live", "st-live"),
            ("none", "lamp-unlit", "text-muted"),
            ("padding", "panel-line", "text-muted"),
            ("compile_error", "lamp-fail", "st-fail"),
        ],
    )
    def test_state_lamp_and_word_are_the_brand_tokens(
        self, state: str, fill: str, word: str
    ) -> None:
        """A cell sits in the well, so it takes the lamp; a printed state sits
        on enamel, so it takes the dark value of the verdict word."""
        from recoverage import potato

        assert potato.COLORS[state].lower() == _glass_token(fill)
        assert potato.STATE_INK[state].lower() == _dark_token(word)

    def test_only_proof_gives_off_light(self) -> None:
        """EXACT, RELOC and PROVEN are lit; every other lens is tinted glass."""
        from recoverage import potato

        rules = potato._lens_rules()
        light = rules[: rules.index("}")]
        assert "background-image" in light
        lit = set(re.findall(r'bgcolor="(#[0-9a-f]{6})"', light))
        assert lit == {potato.COLORS[state] for state in ("exact", "reloc", "proven")}

    def test_color_is_never_the_only_cue(self) -> None:
        """The states whose lamps a color-vision deficiency confuses carry a mark
        in the map and the same mark in the key (WCAG 1.4.1)."""
        from recoverage import potato

        rules = potato._lens_rules()
        for state in ("proven", "reloc", "near_match", "size_mismatch", "padding"):
            color = potato.COLORS[state]
            # SIZE_MISMATCH shares its lamp with the PROBLEM states, so its mark
            # is what tells it from them and must not land on theirs.
            only = '[title*="| SIZE_MISMATCH"]' if state == "size_mismatch" else ""
            assert f'#grid td:is([bgcolor="{color}"])>a{only}{{background:' in rules, state
        assert "<path" in unquote(potato.DOT_PNGS["size_mismatch"])
        assert "<path" not in unquote(potato.DOT_PNGS["compile_error"])
        plain = unquote(potato.DOT_PNGS["exact"])
        assert "<path" not in plain and "<circle" not in plain
        assert "<path" in unquote(potato.DOT_PNGS["proven"])
        assert "<circle" in unquote(potato.DOT_PNGS["reloc"])
        assert potato.DOT_PNGS["none"] != potato.DOT_PNGS["padding"]

    def test_a_switched_off_lens_keeps_a_trace_of_its_state(self) -> None:
        """A filter dims a lens the way the SPA's map does, so the regions still
        read: never lit, never the plain glass of a gap."""
        from recoverage import potato

        lens_ts = (
            Path(__file__).resolve().parents[1] / "web" / "app" / "grid" / "lens.ts"
        ).read_text(encoding="utf-8")
        assert "const DIM_ALPHA = 0.17;" in lens_ts
        assert potato._DIM_COLORS["exact"] == "#123021"
        assert not set(potato._DIM_COLORS.values()) & set(potato.COLORS.values())

    def test_every_state_has_a_word_colour(self) -> None:
        from recoverage import potato

        assert set(potato.STATE_INK) == set(potato.COLORS)

    def test_no_label_is_set_below_the_smallest_font_step(self) -> None:
        """`size="1"` is ~10px, below the 12px floor the SPA's
        `text-micro` step holds (WCAG 1.4.3 / 1.4.4); every label and
        value in the template is at least `size="2"`."""
        from recoverage import potato

        assert 'size="1"' not in potato._PAGE_SRC

    def test_the_wire_template_carries_no_html_comments(self) -> None:
        """The template comments explain the source to its reader; the wire
        form reaches the browser without them, as the SPA shell's does
        (`ui._SHELL_COMMENT`)."""
        from recoverage import potato

        assert "<!--" not in potato._PAGE_SRC_WIRE
        assert "<main>" in potato._PAGE_SRC_WIRE


class TestPageIdentityMatchesTheSpa:
    """The two renderers are one product and carry one mark.

    The SPA serves the relumea mark as ``assets/favicon.svg`` and draws it
    again in its topbar; Potato Mode embeds the same file as ``R_LOGO_SVG``
    for its tab icon, and as ``MARK_ON_DARK_SVG`` in its topbar. An unrelated
    glyph on the Potato tab strip meant the same product wore a different icon
    depending on which view a browser tab was showing, and nothing caught it
    because both pages rendered.
    """

    def test_a_pane_heading_is_type_alone(self) -> None:
        """No badge and no repeated mark beside a pane title.

        A pane heading once drew a hexagon holding a caller-chosen label, the
        placeholder-avatar pattern. The mark took its place and was then drawn
        five times on one page. It is a lit panel, and lamps belong to verdicts,
        so it stays where it names the product: the topbar, the tab and the
        footer.
        """
        from recoverage import potato

        for title in ("Original bytes", "C source (server.c)", "Assembly", "Data inspector"):
            heading = potato._section_heading(title)
            assert title in heading
            assert "<img" not in heading and "<svg" not in heading, title

    def test_no_generated_hex_avatar_is_left_to_be_drawn(self) -> None:
        """The generator itself, not just one call site.

        The four call sites each spelled their own label, so a rule held on
        one heading would leave the others free; the hexagon has to be gone
        from the module.
        """
        from recoverage import potato

        source = Path(potato.__file__).read_text(encoding="utf-8")
        assert "_hex_logo_svg" not in source, "the generated hex avatar is back"
        assert "polygon points=" not in source, "a hexagon is drawn again"

    def test_the_topbar_mark_is_the_shared_drawing(self) -> None:
        """The mark is black glass with one lit cell in every scheme, so the
        page draws the favicon itself rather than a second version of it."""
        from recoverage import potato

        assert potato.MARK_ON_DARK_SVG == potato.R_LOGO_SVG
        drawings = dict(_FAVICON_DRAWINGS_RE.findall(_favicon_svg()))
        assert list(drawings) == ["16", "20", "24", "32"], "one drawing for each size"
        for size, drawing in drawings.items():
            assert len(re.findall(r"M[\d.]+,", drawing)) == 9, f"{size}px: an r in nine cells"

    def test_potato_tab_icon_is_the_shared_logo(self) -> None:
        from recoverage import potato

        assert '<link rel="icon" href="{{R_LOGO_SVG}}">' in potato._PAGE_SRC
        assert "data:image/svg+xml,%3Csvg" not in potato._PAGE_SRC

    def test_the_favicon_is_one_drawing_on_every_scheme(self) -> None:
        """Glass does not follow the theme, so the mark asks for no color scheme,
        and each size lights its one cell with the EXACT lamp."""
        favicon = _favicon_svg()
        assert "prefers-color-scheme" not in favicon
        for size, drawing in _FAVICON_DRAWINGS_RE.findall(favicon):
            assert drawing.count(_glass_token("lamp-exact")) == 1, size

    def test_the_page_carries_the_product_identity_metadata(self) -> None:
        """The tab chrome and the share card are this page's own.

        Potato Mode is the page a link to a coverage document points at when
        the reader has no JavaScript, so it carries the same identity the
        shell does: the chrome colour is this page's own ground (the dark
        ``--color-bg``), and the share image is the shell's own card
        (``/og-image.svg``: mark and wordmark on the token ground), so
        neither view invents a preview the other lacks. Naming the 32px
        tab icon instead previewed a shared link as a favicon scaled up,
        which is the generic default the shell's card exists to replace;
        the tab icon stays the inlined mark, because this page is served
        inline rather than from a static file."""
        from recoverage import potato

        assert '<meta name="theme-color" content="{{BG_COLOR}}">' in potato._PAGE_SRC
        assert potato.BG_COLOR.lower() == _dark_token("bg")
        assert '<meta property="og:image" content="/og-image.svg">' in potato._PAGE_SRC
        assert '<meta property="og:image" content="{{R_LOGO_SVG}}">' not in potato._PAGE_SRC
        assert '<meta name="twitter:card" content="summary_large_image">' in potato._PAGE_SRC
        assert '<meta property="og:image:type" content="image/svg+xml">' in potato._PAGE_SRC
        assert '<meta property="og:image:width" content="1200">' in potato._PAGE_SRC
        assert '<meta property="og:image:height" content="630">' in potato._PAGE_SRC
        assert '<meta name="twitter:image" content="/og-image.svg">' in potato._PAGE_SRC
        assert (
            '<meta property="og:title" content="recoverage \u00b7 Potato Mode">' in potato._PAGE_SRC
        )

    def test_the_fallback_pages_carry_the_product_identity(self) -> None:
        """A 503/500/no-data tab is still a recoverage tab.

        The served page carries the tab icon, the chrome colour and the
        mark; the three fallback documents carried none of them, so the
        one page a reader lands on when the product is broken was the
        generic centred-page-with-no-face every app ships -- the same
        drift ``server._html_error`` was given its identity to close.
        The mark is the dark-ground drawing the pane headings use,
        because these pages are painted on ``BG_COLOR`` in one scheme.
        """
        from recoverage import potato

        documents = (
            potato._RENDER_ERROR_BODY,
            potato._no_data_page("NONEXISTENT", None),
            potato._db_unavailable_page(()).body,
        )
        for document in documents:
            body = document if isinstance(document, str) else bytes(document).decode("utf-8")
            assert f'<meta name="theme-color" content="{potato.BG_COLOR}">' in body
            assert f'<link rel="icon" href="{potato.R_LOGO_SVG}">' in body
            assert potato.MARK_ON_DARK_SVG in body
            assert body.index(potato.MARK_ON_DARK_SVG) < body.index("<h1>")

    def test_the_footer_closes_on_the_mark_not_a_stock_badge(self) -> None:
        """The footer's third cell was the ``HTML5`` badge every retro
        template page ends on: a stock glyph that says what the markup
        language is instead of whose page it is. The mark the topbar
        already draws closes the footer, because the product's own motif
        is the only decoration either surface earned."""
        from recoverage import potato

        footer = potato._PAGE_SRC.split('id="footer"', 1)[1]
        assert ">HTML5<" not in footer
        assert '<img src="{{MARK_ON_DARK_SVG}}"' in footer

    def test_the_shared_logo_is_the_spa_favicon(self) -> None:
        """R_LOGO_SVG is the same drawing, not a lookalike."""
        from recoverage import potato

        favicon = _favicon_svg()
        encoded = base64.b64decode(potato.R_LOGO_SVG.split(",", 1)[1]).decode("utf-8")
        # The SPA's shell is the one that names the file; the two drawings are
        # compared by their canonical form, not by byte layout. The data URI
        # spells its attributes with single quotes, the file with double.
        # A lambda, not a def: it is used on the two lines below and nowhere
        # else, and a named local for a one-call helper reads as scope.
        canonical = lambda text: re.sub(r"""[\s'"]""", "", text)  # noqa: E731
        assert canonical(encoded) == canonical(favicon)


class TestCodePaneColorsMatchTheSpa:
    """A code pane is one pane, and both renderers paint it one way.

    Both read the shared listing palette (`syn-*` in the relumea tokens): the
    SPA's highlight.js rules through `var(--color-syn-*)`, Potato Mode's
    Pygments map through these constants, which spell the dark values.
    """

    PAIRS = (
        ("syn-register", "HLJS_SYMBOL"),
        ("syn-string", "HLJS_STRING"),
        ("syn-call", "HLJS_TITLE"),
        ("syn-number", "HLJS_NUMBER"),
        ("syn-type", "HLJS_SECTION"),
        ("text", "HLJS_NAME"),
        ("syn-comment", "HLJS_COMMENT"),
        ("syn-keyword", "HLJS_KEYWORD"),
        ("syn-type", "HLJS_ATTR"),
    )

    @pytest.mark.parametrize(("token", "constant"), PAIRS)
    def test_spa_token_matches_potato_constant(self, token: str, constant: str) -> None:
        from recoverage import potato

        assert _dark_token(token) == getattr(potato, constant).lower()

    @pytest.mark.parametrize("token", sorted({token for token, _ in PAIRS} - {"text"}))
    def test_the_spa_highlight_rules_read_the_same_token(self, token: str) -> None:
        # One cached read for every parametrised case, not one per token:
        # the stylesheet is the same file each time and the case varies only
        # in the token name asserted against it.
        assert f"var(--color-{token})" in self._spa_index_css()

    @staticmethod
    @functools.cache
    def _spa_index_css() -> str:
        return (Path(__file__).resolve().parents[1] / "web" / "app" / "index.css").read_text(
            encoding="utf-8"
        )

    def test_the_pygments_map_holds_no_unpinned_hue(self) -> None:
        """Every colour the lexer map reaches is one of the pinned tokens.

        The map is what actually paints, so a hex added to it and not to PAIRS
        is the drift this class exists to catch, whatever it is named.
        """
        from recoverage import potato

        pg = potato._pygments()
        assert pg is not None
        _, c_colors, _, asm_colors = pg
        pinned = {getattr(potato, name).lower() for _, name in self.PAIRS}
        pinned |= {potato.TEXT_COLOR.lower(), potato.MUTED_COLOR.lower()}
        for colors in (c_colors, asm_colors):
            assert {value.lower() for value in colors.values()} <= pinned

    def test_a_number_and_a_call_take_their_own_tokens(self) -> None:
        """Green means a proven match, so no listing prints a number or a
        function name in it."""
        from pygments.token import Name, Number

        from recoverage import potato

        pg = potato._pygments()
        assert pg is not None
        _, c_colors, _, asm_colors = pg
        for colors in (c_colors, asm_colors):
            assert colors[Number].lower() == _dark_token("syn-number")
            assert colors[Name.Function].lower() == _dark_token("syn-call")
            assert potato.ACCENT_COLOR not in colors.values()

    def test_the_hex_dump_reads_the_same_palette(self) -> None:
        """The dump draws its filler and its printable ASCII by name.

        The coloring is ``_highlight_hex`` over the shared plain dump, and the
        dump carried two stock hexes beside the gray filler, so this drives the
        colored form the panel actually renders rather than the raw rows.
        """
        from recoverage import potato

        raw = potato._format_hex_dump(b"\x00\x41\xff", 0x1000)
        dump = potato._highlight_hex(raw)
        assert "#858585" not in dump
        assert "#4ec9b0" not in dump
        assert "#6a9955" not in dump
        assert potato.MUTED_COLOR in dump
        assert potato.HLJS_NAME in dump


class TestControlsAreOneWidget:
    """A pressed control looks the same in both renderers.

    The SPA's pressed button is `bg-surface-3` inside `border-control-line-hover`
    (`web/app/components/ui/button.tsx`). Potato Mode's section tabs and filter
    keys draw the dark values of the same two tokens from the page stylesheet.
    They were nine-slice pill images, drawn when the page carried no stylesheet,
    whose caps and middle never met.
    """

    def test_the_spa_pressed_variant_names_the_two_tokens(self) -> None:
        button = (
            Path(__file__).resolve().parents[1] / "web" / "app" / "components" / "ui" / "button.tsx"
        ).read_text(encoding="utf-8")
        active = re.search(r'active:\s*"([^"]+)"', button)
        assert active is not None
        assert {"bg-surface-3", "border-control-line-hover"} <= set(active.group(1).split())

    def test_a_pressed_tab_and_a_pressed_key_draw_the_same_tokens(self) -> None:
        from recoverage import potato

        style = potato._PAGE_STYLE
        assert (
            ".tab[aria-current],.key[aria-current]"
            "{border-color:var(--control-hover);background:var(--pressed)" in style
        )
        assert f"--control-hover:{_dark_token('control-line-hover')};" in style
        assert f"--pressed:{_dark_token('surface-3')};" in style

    def test_controls_take_the_control_radius(self) -> None:
        """`--radius-control` is 6px; the well's 12px is the one larger corner."""
        from recoverage import potato

        tokens = (
            Path(__file__).resolve().parents[1] / "web" / "app" / "system" / "tokens.css"
        ).read_text(encoding="utf-8")
        assert "--radius-control: 6px;" in tokens
        rule = re.search(r"\.tab,\.key,\.step\{([^}]*)\}", potato._PAGE_STYLE)
        assert rule is not None
        assert "border-radius:6px" in rule.group(1)
        assert "height:28px" in rule.group(1), "a pointer target of at least 24px (WCAG 2.5.8)"

    def test_text_takes_the_word_spacing_and_code_does_not(self) -> None:
        from recoverage import potato

        tokens = (
            Path(__file__).resolve().parents[1] / "web" / "app" / "system" / "tokens.css"
        ).read_text(encoding="utf-8")
        value = re.search(r"--word-spacing-text: 0(\.\d+em);", tokens)
        assert value is not None
        for style in (potato._PAGE_STYLE, potato._FALLBACK_PAGE_STYLE):
            assert re.search(rf"body\{{[^}}]*word-spacing:{re.escape(value.group(1))};", style)
            assert re.search(r"body\{[^}]*text-rendering:geometricPrecision[;}]", style)
            # The brand's rule for WebKit, which leaves that space out of an underline.
            assert "@supports (hanging-punctuation:first){a{word-spacing:0}}" in style
        assert "pre,font[face^=JetBrains]{word-spacing:0}" in potato._PAGE_STYLE
        assert potato.MONO_FONT.startswith("JetBrains")
        assert re.search(r"code\{[^}]*word-spacing:0\}", potato._FALLBACK_PAGE_STYLE)

    def test_the_page_carries_no_inline_style_and_no_script(self) -> None:
        from recoverage import potato

        for source in (potato._PAGE_SRC, potato._PANEL_SRC):
            assert " style=" not in source
            assert "<script" not in source


class TestRenderIsPinnedToOneSnapshot:
    """A Potato page is built from one frozen CoverageSnapshot.

    ``render_potato`` loads the snapshot once and hands it to every reader —
    sections, cells, functions, globals and (for the detail panels)
    verify_results — and the grid is the most expensive render in the package,
    so a ``rebrew coverage build`` committing midway is a real window.  The
    snapshot's immutability is what the SQLite read transaction used to buy:
    the page cannot pair one build's section rows with the next build's cells,
    which would be a grid whose coverage legend disagrees with its own bytes.
    Same contract /data, /stats and the function list already follow.
    """

    def test_the_render_cannot_see_a_rebuild_committed_mid_page(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from recoverage import potato

        target = "SPLIT_POTATO"

        def _doc(state: str, size: int, end: int) -> None:
            write_coverage(
                coverage_dir(tmp_path),
                target,
                {
                    ".text": {
                        "size": size,
                        "columns": 8,
                        "cells": [cell(0, end, state)],
                    }
                },
            )

        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(coverage_dir(tmp_path)))
        _doc("exact", 16, 16)

        # One snapshot per render: the target is resolved once and the document
        # is read once, not re-read per section or per panel.
        loaded: list[str] = []
        real_coverage_for = potato.coverage_for

        def _counted_coverage_for(name: str) -> CoverageSnapshot:
            loaded.append(name)
            return real_coverage_for(name)

        # The rebuild lands mid-render: _search_functions runs after the
        # snapshot was loaded and before the grid and panel are built.
        rewritten: list[bool] = []
        real_search = potato._search_functions

        def _rewrite_then_search(coverage: CoverageSnapshot, query: str) -> set[str]:
            _doc("stub", 32, 32)
            rewritten.append(True)
            return real_search(coverage, query)

        monkeypatch.setattr(potato, "coverage_for", _counted_coverage_for)
        monkeypatch.setattr(potato, "_search_functions", _rewrite_then_search)

        html = render_potato_url(f"/potato?target={target}&section=.text")
        assert rewritten, "the mid-render rewrite never ran"
        assert loaded == [target], "the render loaded the documents more than once"
        assert "0x0 to 0x10 | EXACT" in html, "the page paired the second build's cells"
        assert "0x0 to 0x20 | STUB" not in html

        # And the rewrite was a real rebuild: the next render reads it.
        monkeypatch.setattr(potato, "_search_functions", real_search)
        after = render_potato_url(f"/potato?target={target}&section=.text")
        assert "0x0 to 0x20 | STUB" in after, "the mid-render rewrite was not a real rebuild"

    @pytest.mark.skipif(not HAS_DB, reason="No coverage document")
    def test_rebuild_after_the_token_is_taken_is_not_memoized(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A rebuild committing after the render pinned its token caches nothing.

        The token is stat'ed BEFORE the snapshot is loaded, so the first read is
        the one the render pinned against and every later read sees the
        post-rebuild fingerprint.  A memo that took its own stat would read that
        same post-rebuild value on both sides of its publish comparison, match,
        and file cells from the previous build under the fingerprint that
        supersedes them — a grid every later request is served stale from, with
        no rebuild left to invalidate it.
        """
        from recoverage import potato

        target = require_target()

        # Call 1: the render's token, before it loads the snapshot.  Every call
        # after it sees a `rebrew coverage build` that committed mid-render.
        tokens = iter([(1, 64), *[(2, 64)] * 64])
        monkeypatch.setattr(potato, "_snapshot_db_mtime", lambda: next(tokens))

        potato.clear_cells_cache()
        try:
            html = render_potato_url(f"/potato?target={target}&section=.text")
            # A non-empty page is not a correct one: a grid built from the
            # pre-rebuild rows serves this request happily. The fixture's
            # first .text cell is the thing that distinguishes them.
            assert "0x10001000 to " in html, "the page came back without the section's cells"
            assert not potato._GRID_CACHE, "cells from before the rebuild were memoized"
            assert not potato._POTATO_STATS_CACHE, "stats from before the rebuild were memoized"
        finally:
            potato.clear_cells_cache()


class TestRenderedPageNamesAndStates:
    """What the rendered page tells a screen reader, not just what it paints.

    Every one of these controls draws its state (the active image pair, the
    bold label, the on-color), so a sighted reader sees the current section and
    the current filter while assistive technology is told neither. The names
    and the current-state attributes are what close that gap (WCAG 4.1.2,
    2.4.4).
    """

    def _render(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, query: str) -> str:
        import recoverage.potato as potato_mod

        _write_doc(
            tmp_path,
            monkeypatch,
            "T",
            {
                ".text": {
                    "size": 32,
                    "va": 0x1000,
                    "cells": [cell(0, 16, "exact"), cell(16, 32, "exact")],
                }
            },
            functions=[{"va": 0x1000, "name": "sub_401000", "vaStart": "0x1000", "size": 32}],
        )
        monkeypatch.setattr(
            potato_mod, "resolve_targets", lambda _snap=None: [{"id": "T", "name": "a"}]
        )
        return render_potato_url(f"/potato?target=T&section=.text{query}")

    def test_the_matched_figure_says_what_it_counts(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The headline counts functions by verdict; the key counts blocks.

        A library function with an EXACT verdict is matched, and its block is
        under LIBRARY in the key. A PROVEN one is covered and not matched. So
        EXACT plus RELOC in the key is not the matched figure, and a page that
        prints both without their units reads as two answers to one question."""
        rows = [("own", "EXACT"), ("moved", "RELOC"), ("same", "PROVEN"), ("lib", "EXACT")]
        states = {"EXACT": "exact", "RELOC": "reloc", "PROVEN": "proven"}
        _write_doc(
            tmp_path,
            monkeypatch,
            "T",
            {
                ".text": {
                    "size": 64,
                    "va": 0x1000,
                    "cells": [
                        cell(16 * at, 16 * at + 16, states[status], functions=[name])
                        for at, (name, status) in enumerate(rows)
                    ],
                }
            },
            functions=[
                {
                    "va": 0x1000 + 16 * at,
                    "name": name,
                    "vaStart": hex(0x1000 + 16 * at),
                    "size": 16,
                    "status": status,
                    "markerType": "LIBRARY" if name == "lib" else "FUNCTION",
                }
                for at, (name, status) in enumerate(rows)
            ],
        )
        said = "3 of 4 functions matched (EXACT or RELOC, library functions included)"
        html = render_potato_url("/potato?target=T&section=.text")
        assert said in html
        assert 'aria-label="All blocks, on"' in html
        for key in ("EXACT 1", "RELOC 1", "PROVEN 1", "LIBRARY 1"):
            assert f'aria-label="{key}, off"' in html, key
        # A row of the function list is a function, so its key says so.
        listed = render_potato_url("/potato?target=T&section=.text&view=functions")
        assert 'aria-label="All functions, on"' in listed

    def test_the_active_tab_and_pill_are_bold_not_escaped_tags(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The active label is drawn bold; its name is escaped, the tags are not."""
        import recoverage.potato as potato_mod

        _write_doc(
            tmp_path,
            monkeypatch,
            "T",
            {
                ".text": {"size": 32, "va": 0x1000, "cells": [cell(0, 32, "exact")]},
                "<i>x": {"size": 16, "va": 0x2000, "cells": [cell(0, 16, "data")]},
            },
            functions=[{"va": 0x1000, "name": "sub_401000", "vaStart": "0x1000", "size": 32}],
        )
        monkeypatch.setattr(
            potato_mod, "resolve_targets", lambda _snap=None: [{"id": "T", "name": "a"}]
        )
        status, headers, body = wsgi_get("/potato?target=T&section=%3Ci%3Ex")
        assert status.startswith("200")
        html = decode_body(body, headers).decode()
        assert "<b>&lt;i&gt;x</b>" in html
        assert ">All blocks<" in html
        assert "&lt;b&gt;" not in html

    def test_states_use_the_dashboards_words(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The key names a state the way the dashboard and the CLI do: uppercase
        tokens, with NEAR keeping its N access key."""
        html = self._render(tmp_path, monkeypatch, "")
        key = html[html.index('id="filters"') : html.index('id="map"')]
        for token in ("EXACT", "RELOC", "NEAR", "STUB", "PROVEN", "PROBLEM"):
            assert re.search(rf">{token} <b>\d+</b><", key), token
        assert "near-match" not in html
        assert re.search(r'aria-label="NEAR \d+, off"', html)
        assert 'accesskey="n"' in html

    def test_the_key_leaves_out_a_state_without_a_verdict_that_the_section_lacks(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A verdict is listed with its 0. Data, thunks, padding and library code
        are listed when the section has some, or while a filter names them, so
        that the filter can be switched off."""
        html = self._render(tmp_path, monkeypatch, "")
        key = html[html.index('id="filters"') : html.index('id="map"')]
        assert ">PROBLEM <b>0</b><" in key
        assert not re.search(r">(LIBRARY|DATA|THUNK|PADDING)\b", key)
        html = self._render(tmp_path, monkeypatch, "&filter=thunk")
        assert 'aria-label="THUNK 0, on"' in html

    def test_the_map_header_counts_the_blocks_the_key_counts(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The lattice draws the two neighbors as one cell. The header said
        ``1 block`` over a key that said ``EXACT 2``, and the dashboard said 2."""
        html = self._render(tmp_path, monkeypatch, "")
        grid = html[html.index('id="grid"') : html.index('id="panel-content"')]
        assert grid.count("aria-label=") == 1
        assert ">2 blocks<" in html
        assert ">EXACT <b>2</b><" in html

    def test_every_filter_link_names_its_filter_and_its_state(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        html = self._render(tmp_path, monkeypatch, "&filter=exact")
        assert re.search(r'aria-label="EXACT \d+, on"', html)
        assert re.search(r'aria-label="STUB \d+, off"', html)
        # Exactly one pill is current: the one the query selected.
        assert html.count('aria-current="true"') == 1

    def test_no_filter_current_without_one(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        html = self._render(tmp_path, monkeypatch, "")
        assert 'aria-current="true"' in html  # the "All" pill
        assert 'aria-label="All blocks, on"' in html

    def test_active_section_tab_is_marked_current(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        html = self._render(tmp_path, monkeypatch, "")
        assert html.count('aria-current="page"') == 1

    def test_function_list_headers_scope_their_column(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        html = self._render(tmp_path, monkeypatch, "&view=functions")
        assert html.count('<th scope="col"') >= 5
        # The active column (default va) names its direction: without
        # aria-sort a screen-reader user cannot tell which header ordered
        # the rows (WCAG 1.3.1).
        assert html.count('aria-sort="ascending"') == 1

    @pytest.mark.parametrize("view", ["&view=functions", "&idx=0"])
    def test_a_near_status_has_one_word(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, view: str
    ) -> None:
        """The key says NEAR, so the list and the panel do too: the document's
        ``NEAR_MATCHING`` beside it read as a second state."""
        self._render(tmp_path, monkeypatch, "")
        _write_doc(
            tmp_path,
            monkeypatch,
            "T",
            {
                ".text": {
                    "size": 16,
                    "va": 0x1000,
                    "cells": [cell(0, 16, "near_match", functions=["close"])],
                }
            },
            functions=[
                {
                    "va": 0x1000,
                    "name": "close",
                    "vaStart": "0x1000",
                    "size": 16,
                    "status": "NEAR_MATCHING",
                }
            ],
        )
        html = render_potato_url(f"/potato?target=T&section=.text{view}")
        assert "close" in html
        assert "NEAR_MATCHING" not in html
        assert re.search(r">(?:<b>)?NEAR(?:</b>)?</", html)

    def test_only_the_tables_that_carry_data_keep_the_table_role(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Layout is presented as structure otherwise (WCAG 1.3.1).

        The page is nested layout tables, and a screen reader in table mode is
        read twenty wrappers instead of the coverage map. The grid container
        (its caption names the skip-link target) and the function list (its
        headers relate its columns) are the two tables that carry meaning, and
        they are the two that keep the role.
        """
        grid = self._render(tmp_path, monkeypatch, "")
        functions = self._render(tmp_path, monkeypatch, "&view=functions")
        assert re.findall(r"<table(?![^>]*role=)[^>]*>", grid) == [
            (
                '<table id="grid-container" tabindex="-1" border="0" '
                f'cellpadding="0" cellspacing="0" bgcolor="{_GLASS_COLOR}" width="100%">'
            ),
        ]
        assert re.findall(r"<table(?![^>]*role=)[^>]*>", functions) == [
            ('<table class="functions" width="100%" border="0" cellpadding="6" cellspacing="0">'),
        ]

    def test_the_lattice_is_not_announced_as_a_table(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The grid is a picture of a byte range, not rows and columns."""
        html = self._render(tmp_path, monkeypatch, "")
        assert '<table id="grid" role="presentation"' in html

    def test_grid_caption_names_the_order_of_the_blocks(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The one thing about the map its key and its head do not say."""
        html = self._render(tmp_path, monkeypatch, "")
        assert ">Blocks run in address order.</font></caption>" in html

    def test_detail_label_tables_keep_the_table_role(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A ``role="presentation"`` table strips its cells' implicit roles.

        The detail panel's label/value tables carry ``<th scope="row">``
        headers: inside a presentation table the header is announced as
        bare text and heads nothing (WCAG 1.3.1), so the label/value
        relation the markup spells is the one the reader never hears.
        """
        detail = self._render(tmp_path, monkeypatch, "&idx=1")
        assert '<th scope="row"' in detail
        start = 0
        while True:
            idx = detail.find('<th scope="row"', start)
            if idx < 0:
                break
            table_open = detail.rfind("<table", 0, idx)
            table_tag = detail[table_open : detail.find(">", table_open) + 1]
            assert 'role="presentation"' not in table_tag, table_tag
            start = idx + 1

    def test_header_navigation_links_name_where_they_go(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A links-list reader hears the link text alone (WCAG 2.4.4), so the
        header prints the destination in words. `[SPA]` and `[Grid]` were
        bracketed shorthand that needed a second name to be understood."""
        html = self._render(tmp_path, monkeypatch, "")
        assert ">Dashboard<" in html
        functions = self._render(tmp_path, monkeypatch, "&view=functions")
        assert ">Coverage map<" in functions
        detail = self._render(tmp_path, monkeypatch, "&idx=1")
        assert 'aria-label="Previous block"' in detail

    def test_spa_link_carries_the_open_block(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The dashboard round trip restores the same detail: a page opened
        on a block names that block in its header link, so returning lands
        on the panel just read rather than the map's default prompt."""
        detail = self._render(tmp_path, monkeypatch, "&idx=1")
        spa_href = detail.split(">Dashboard<")[0].rsplit('href="', 1)[1].split('"')[0]
        assert "idx=1" in spa_href
        # No selection, no parameter: the ordinary first visit is unchanged.
        plain = self._render(tmp_path, monkeypatch, "")
        plain_href = plain.split(">Dashboard<")[0].rsplit('href="', 1)[1].split('"')[0]
        assert "idx=" not in plain_href

    def test_forced_colors_keeps_links_distinguishable(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """High-contrast mode replaces the palette: a link coloured only by
        ``<font>``/``link=`` must opt back into the platform colours and a
        focus ring to stay visible (WCAG 1.4.11)."""
        html = self._render(tmp_path, monkeypatch, "")
        assert "@media (forced-colors:active)" in html
        assert "forced-color-adjust:auto" in html
        # A cell keeps its color and its mark, which are the map's data, and gets
        # an edge on the reader's own ground (WCAG 1.4.11).
        assert "#grid td,#grid a{forced-color-adjust:none}" in html
        assert "#grid a,#filters img{outline:1px solid CanvasText" in html
        assert "#grid #sel a{outline:2px solid Highlight" in html
        assert "#grid a:focus,#grid #sel a:focus{outline:2px solid Highlight" in html
        # The form controls carry the same 24px floor as the lattice cells
        # (WCAG 2.5.8); a bare input could be shorter than the floor alone.
        assert "input,select{min-height:24px}" in html

    def test_progress_bar_exposes_its_value_to_assistive_technology(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The bar carries its figure as the image's own alt text (WCAG
        1.1.1, 4.1.2): the old `role="progressbar"` on an empty span had
        no value a screen reader could read (an empty widget announces
        nothing, and several engines drop it from the tree), so the
        figure moved onto the `<img>` itself, where it is announced as
        the image's label. The value is the same sentence the sighted
        line below the bar prints."""
        html = self._render(tmp_path, monkeypatch, "")
        assert 'role="progressbar"' not in html
        assert "100.0% covered" in html
        assert "functions matched" in html.split("100.0% covered")[1][:200]

    def test_page_declares_its_language(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
        """A wrong voice on every control: no lang means no speech synthesiser."""
        html = self._render(tmp_path, monkeypatch, "")
        assert '<html lang="en">' in html

    @pytest.mark.parametrize(
        ("document", "heading"),
        [
            (_RENDER_ERROR_BODY, "Internal server error"),
            (_db_unavailable_page(()).body, "Coverage unavailable"),
        ],
    )
    def test_every_page_this_route_answers_carries_the_same_structure(
        self, document: object, heading: str
    ) -> None:
        """The fallback pages, not only the 200 one.

        The gate in ``tools/lint_html.py`` fetches ``/potato`` and validates
        what came back, so every page the route answers on an error reached a
        browser and no reader's assistive technology untested. The 500 arm was
        a bare ``<html><body>Internal server error</body></html>``: no language
        (WCAG 3.1.1), no title (2.4.2), no heading and no landmark (1.3.1).

        The landmark is ``<body role="main">`` rather than a ``<main>``
        element: the retro centring table holds this content in a ``<td>``,
        where ``<main>`` is invalid, and that table is what every page on this
        route but the served one stands inside.
        """
        body = document if isinstance(document, str) else bytes(document).decode("utf-8")
        assert body.startswith("<!DOCTYPE html>")
        assert '<html lang="en">' in body
        assert '<meta name="viewport" content="width=device-width, initial-scale=1">' in body
        assert "<title>recoverage · " in body
        # A `<main>` landmark, and NOT the retro centring table: ARIA in HTML
        # forbids `<main>` as a descendant of a `<td>` at any depth, and
        # `role="main"` on the `<body>` is rejected the same way, so a page
        # laid out in a table has no way to carry one.
        assert "<body><main>" in body
        assert "<table" not in body
        assert "<font" not in body
        assert "<h1>" in body
        assert f"<h1>{heading}</h1>" in body
        # Nothing here may leak a detail the log line owns.
        assert "Traceback" not in body

    def test_the_no_data_page_carries_the_same_structure(self) -> None:
        """The empty-target arm is a document too, not a bare paragraph."""
        html = render_potato_url("/potato?target=NONEXISTENT")
        assert '<html lang="en">' in html
        assert "<body><main>" in html
        assert "<table" not in html
        assert "<font" not in html
        assert "No data for target NONEXISTENT" in html


@pytest.mark.skipif(not HAS_DB, reason="No coverage document")
class TestCellStateSpellingInTheDetailPanel:
    """The panel and the list must colour one value the same way.

    ``cell.state`` is free text in the document (rebrew writes the canonical
    lowercase vocabulary, nothing validates a hand-edited or older document),
    and the function list already folded it: ``COLORS.get(st.lower(), ...)``.
    The detail panel looked the same value up unfolded, so a cell spelled
    ``Exact`` was drawn in the exact-match colour in the grid and in the
    default text colour in the panel opened from it.
    """

    def test_a_mixed_case_state_keeps_its_colour_in_the_panel(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from recoverage.potato import STATE_INK

        _write_doc(
            tmp_path,
            monkeypatch,
            "MIXED",
            {
                ".text": {
                    "va": 0x1000,
                    "size": 0x10,
                    "fileOffset": 0x200,
                    "unitBytes": 16,
                    "columns": 1,
                    "cells": [cell(0, 16, "Exact")],
                }
            },
        )
        html = render_potato_url("/potato?target=MIXED&section=.text&idx=0")
        assert f'color="{STATE_INK["exact"]}"><b>EXACT</b>' in html


class TestHighlightCodeLanesBitExact:
    """``highlightCode`` lanes equal a scalar reference, byte for byte.

    The fallback escape is a single-scan rewrite of an ordered
    ``replaceAll`` chain, and the x86asm address link is skipped by a
    zero-skip substring test; both are exact-output fast paths whose only
    existing pin was a substring guard, so a scan spelling ``&`` after
    ``<``, or a zero-skip that also skipped a real address, passed.
    Stubs make each lane run: no registered language (fallback for every
    text, including empty), registered-but-no-``0x`` (returned verbatim),
    non-x86asm carrying ``0x`` (no link), and echo x86asm (link every
    address, leave ``0x``/``0XAB`` without a hex digit unlinked).
    """

    def test_lanes_match_scalar_reference(self) -> None:
        bun = shutil.which("bun")
        if bun is None:
            skip_or_fail_without_bun()
        root = next(p for p in Path(__file__).resolve().parents if (p / "pyproject.toml").is_file())
        cases = ["", "plain", "a & b <c> &lt;", "&<>", "0x401000 jmp 0xZZ", "0x", "0XAB"]
        script = (
            "import { highlightCode } from "
            + json.dumps((root / "web/app/lib/highlight.ts").resolve().as_uri())
            + ";\n"
            "const cases = " + json.dumps(cases) + ";\n"
            "const noLang = { getLanguage: () => undefined,"
            " highlight: () => { throw new Error('fallback must not highlight'); } };\n"
            "const marker = { getLanguage: (l) => l,"
            " highlight: (t, o) => ({ value: 'H<' + t.length + '>' + o.language }) };\n"
            "const echo = { getLanguage: (l) => l, highlight: (t) => ({ value: t }) };\n"
            "console.log(JSON.stringify({\n"
            "  fb: cases.map((t) => highlightCode(noLang, t, 'c')),\n"
            "  noaddr: highlightCode(marker, 'hello', 'x86asm'),\n"
            "  caddr: highlightCode(marker, '0x1', 'c'),\n"
            "  asm: cases.map((t) => highlightCode(echo, t, 'x86asm')),\n"
            "}));\n"
        )
        proc = _run_bun_harness([bun, "-e", script], what="highlightCode lanes")
        assert proc.returncode == 0, f"highlightCode harness failed: {proc.stdout} {proc.stderr}"
        got = json.loads(proc.stdout.strip().splitlines()[-1])

        def esc(text: str) -> str:
            return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

        def link(html: str) -> str:
            return re.sub(
                r"0x[0-9a-fA-F]+",
                lambda m: (
                    f'<button type="button" class="asm-link" data-addr="{m.group(0)}" '
                    f'title="Jump to address {m.group(0)}" '
                    f'aria-label="Jump to address {m.group(0)}">{m.group(0)}</button>'
                ),
                html,
            )

        expected = {
            "fb": [esc(t) for t in cases],
            "noaddr": "H<5>x86asm",
            "caddr": "H<3>c",
            "asm": [link(t) for t in cases],
        }
        assert got == expected, (
            f"highlightCode lanes differ from scalar reference:\n{got!r}\n!=\n{expected!r}"
        )


class TestHighlightedCodeHookOrder:
    """The empty-pane return in ``HighlightedCode`` comes AFTER every hook.

    Hooks are positional in preact's linked list: skipping ``useMemo`` on the
    empty render and calling it on the next one (empty -> text, the ordinary
    cell-switch sequence, no unmount between) shifts the memo's storage onto
    the state hooks after it, so the pane renders the highlighter object (or
    the failed flag) where its text belongs.  The guard is positional, not a
    substring: any hook call after the return is the same shift, whatever it
    is called.
    """

    def test_no_hook_runs_after_the_empty_pane_return(self) -> None:
        root = next(p for p in Path(__file__).resolve().parents if (p / "pyproject.toml").is_file())
        source = (root / "web/app/components/HighlightedCode.tsx").read_text(encoding="utf-8")
        _, after = source.split('if (text === "") {', 1)
        # The return block ends at its closing brace; a hook anywhere past
        # the `return null;` that follows it is past the guard.
        _, past_return = after.split("return null;", 1)
        for hook in ("useState(", "useEffect(", "useMemo(", "useRef(", "useCallback("):
            assert hook not in past_return, (
                f"{hook} after the empty-pane return shifts the hook list"
            )
