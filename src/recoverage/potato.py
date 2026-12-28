"""Potato Mode — zero-JS, server-side HTML renderer for the recoverage dashboard.

Generates complete HTML pages (no JS, no external stylesheet, no `style=` attributes). Colors are HTML attributes, so the map reads without CSS; one embedded stylesheet (`_PAGE_STYLE`) carries the layout and the lens marks.
Uses Bottle's SimpleTemplate engine for layout and Pygments for optional syntax
highlighting via inline <font> tags.
"""

from __future__ import annotations

import logging
import re
import threading
from datetime import UTC, datetime
from types import MappingProxyType
from typing import Any, NamedTuple, cast, override
lazy import codecs
lazy import contextlib
lazy import importlib.util
lazy import math
lazy import struct
lazy import textwrap
lazy import unicodedata
lazy from collections.abc import Callable, Iterable, Mapping, Sequence
lazy from heapq import nlargest, nsmallest
lazy from html import escape as _html_escape
lazy from urllib.parse import ParseResult, parse_qs, quote, urlparse

from bottle import HTTPResponse, SimpleTemplate
lazy from rebrew.coverage.toml import CoverageSnapshot, CoverageTomlError, Function

from recoverage.server import (
    _SURROGATE_RE,
    CACHE_NO_STORE,
    CACHE_REVALIDATE,
    FUNCTION_SORT_COLUMNS,
    MAX_SEARCH_CHARS,
    MAX_SLICE_SIZE,
    STORAGE_KIND_LABELS,
    _attach_row_documentation,
    _compressed,
    _format_hex_dump,
    _log_db_unavailable,
    _newest_mtime_ns,
    app,
    binary_stamp,
    canonical_fn_status,
    cell_json,
    contained_source_path,
    coverage_for,
    db_target_ids,
    etag_or_304,
    fold_can_match_decimal,
    fold_can_match_hex,
    fold_needle,
    folded_columns_match,
    folded_decimal_match,
    folded_row_columns,
    folded_va_columns,
    fs_text_bytes,
    fs_url_quote,
    function_json,
    function_rows,
    function_sort_key,
    functions_by_name,
    global_json,
    hex_addr,
    library_keys,
    load_dll,
    load_metadata,
    lookup_function,
    lookup_global,
    mtime_ns_to_utc,
    painted_bucket_row,
    request,
    request_log_fields,
    resolve_targets,
    response,
    section_key,
    section_summary,
    set_auth_cookie,
    snapshot_db_mtime,
    status_rows,
    strip_ascii_whitespace,
    target_key,
    unreadable_documents,
    verify_by_va,
    verify_payload,
)
lazy import recoverage.metrics as _metrics
lazy import recoverage.reporting as _reporting
lazy from recoverage import __version__
lazy from recoverage._paths import project_dir as _project_dir
lazy from recoverage.config import parse_ascii_int, strip_sign
lazy from recoverage.disasm import (
    disassembly_available,
    get_disassembly,
    machine_is_decodable,
)
lazy from recoverage.logging_setup import log_safe as _log_safe
lazy from recoverage.reporting import (
    copy_json_value,
    coverage_pct,
    pct_1dp,
    truncate_graphemes,
    truncate_text,
)

__all__ = [
    "ACCENT_ASM",
    "ACCENT_BYTES",
    "ACCENT_COLOR",
    "ACCENT_C_SOURCE",
    "ACCENT_DATA",
    "BG_COLOR",
    "BORDER_COLOR",
    "CODE_BG_COLOR",
    "COLORS",
    "DOT_PNGS",
    "FILTER_OPTS",
    "FILTER_STATES",
    "FUNCTION_LIST_COLUMNS",
    "HLJS_ATTR",
    "HLJS_COMMENT",
    "HLJS_KEYWORD",
    "HLJS_NAME",
    "HLJS_NUMBER",
    "HLJS_SECTION",
    "HLJS_STRING",
    "HLJS_SYMBOL",
    "HLJS_TITLE",
    "LEGEND_ITEMS",
    "MARK_ON_DARK_SVG",
    "MONO_FONT",
    "MUTED_COLOR",
    "PANEL_COLOR",
    "RAISED_COLOR",
    "R_LOGO_SVG",
    "SANS_FONT",
    "SEARCH_ACCESSKEY",
    "STATE_INK",
    "TEXT_COLOR",
    "TRACK_COLOR",
    "TRACK_HEIGHT",
    "TRACK_UNITS",
    "TRANSPARENT_GIF",
    "clear_cells_cache",
    "handle_potato",
    "render_potato",
]

_log = logging.getLogger("recoverage")

# ── UI Constants ────────────────────────────────────────────────────────────────────────
# Every state rebrew's ``rebrew.coverage.db`` can write to cells.state needs a key here, or
# the grid falls back to COLORS["none"] and paints the cell as an undocumented
# gap.  That fallback is a data-fidelity bug, not a cosmetic one: ``rebrew.coverage.db``
# counts 'verified' as an exact match (section_cell_stats folds it into
# exact_count) and covered_bytes covers every state != 'none', so a VERIFIED
# byte shown as "undocumented" contradicts the number printed beside it.  The
# problem states (tooling failures and unclassified annotations) share one
# colour: they are distinguishable from a gap, which is the point, without
# spending nine legend rows on states an operator cannot act on individually.
#
# Potato Mode loads no stylesheet, so it cannot read the relumea tokens the SPA
# reads (web/app/system/tokens.css) and spells them here: the lamps and the
# glass, which have one value in every theme, and the DARK enamel, because the
# page has one theme. A token change there moves these too.
# The well: black glass, its engraved lines and the ink printed on it.
_GLASS_COLOR = "#070d0b"  # panel
_GLASS_LINE_COLOR = "#24352d"  # panel-line
_GLASS_INK = "#e6efe7"  # panel-ink
_GLASS_MUTED = "#93a89c"  # panel-muted
_BEZEL_COLOR = "#0b1713"  # bezel
_BEZEL_EDGE_COLOR = "#335046"  # bezel-edge
_COLORS_PROBLEM = "#bd5a4d"  # lamp-fail
COLORS: Mapping[str, str] = MappingProxyType(
    {
        "exact": "#46d98c",  # lamp-exact
        "reloc": "#4fc4c6",  # lamp-reloc
        "near_match": "#6377b3",  # lamp-near
        # Canonical spelling of near_match; the map palette is its own (rebrew's
        # document carries the terminal report's STATUS_HEX, a darker set).
        "near_matching": "#6377b3",
        # Post-verify semantic promotion, a state of its own rather than a match.
        "proven": "#c9f5cf",  # lamp-proven
        "size_mismatch": _COLORS_PROBLEM,
        "stub": "#6f7d75",  # lamp-stub
        "library": "#a1637a",  # lamp-library
        "padding": "#24352d",  # panel-line; its rule tells it from a gap
        "data": "#4f86a8",  # lamp-live
        "thunk": "#a87348",  # lamp-thunk
        "none": "#2b3e35",  # lamp-unlit
        # Data-metadata verdicts.  VERIFIED is a match (``rebrew.coverage.db`` counts it as
        # exact), so it takes the exact fill; DRIFT, DISPLACED and UNCHECKED are
        # the problem states here, and all three take _COLORS_PROBLEM, the fill the
        # SPA paints the problem slot with.  DISPLACED (the link map places the
        # symbol at another VA) is a kind of drift: rebrew counts it in data_drift
        # and folds it into the `other` bucket beside drift.
        "verified": "#46d98c",
        "drift": _COLORS_PROBLEM,
        "displaced": _COLORS_PROBLEM,
        "unchecked": _COLORS_PROBLEM,
        "compile_error": _COLORS_PROBLEM,
        "extract_error": _COLORS_PROBLEM,
        "invalid_va": _COLORS_PROBLEM,
        "missing_file": _COLORS_PROBLEM,
        "missing_size": _COLORS_PROBLEM,
        "skip": _COLORS_PROBLEM,
        "unknown": _COLORS_PROBLEM,
    }
)


def _switched_off(lamp: str) -> str:
    """*lamp* as a filter leaves it: 17% of its color over the black glass.

    The share the SPA's map keeps (``DIM_ALPHA`` in ``web/app/grid/lens.ts``),
    so the shape of the section still reads under a filter.
    """
    glass = _GLASS_COLOR
    parts = (
        round(int(lamp[i : i + 2], 16) * 0.17 + int(glass[i : i + 2], 16) * 0.83) for i in (1, 3, 5)
    )
    return "#" + "".join(f"{part:02x}" for part in parts)


#: What each state is painted while a filter or a search has it switched off.
_DIM_COLORS: Mapping[str, str] = MappingProxyType(
    {state: _switched_off(color) for state, color in COLORS.items()}
)
# The same states as TEXT: the verdict words (`st-*`, dark values), which clear
# 4.5:1 on the page and panel grounds where the fills above do not. A state
# printed as a word or a count takes this colour; a cell or a swatch takes
# COLORS.
_INK_PROBLEM = "#f08a80"  # st-fail
STATE_INK: Mapping[str, str] = MappingProxyType(
    {
        "exact": "#4cc98b",  # st-exact
        "verified": "#4cc98b",
        "reloc": "#33b6c4",  # st-reloc
        "near_match": "#a8b8ed",  # st-near
        "near_matching": "#a8b8ed",
        "size_mismatch": _INK_PROBLEM,
        "proven": "#8ae1af",  # st-proven
        "stub": "#a4a4ac",  # st-stub
        "library": "#d492a8",  # st-library
        "padding": "#b1c4ba",  # text-muted
        "data": "#6cb4e4",  # st-live
        "thunk": "#d99a70",  # st-thunk
        "none": "#b1c4ba",  # text-muted
    }
)
STATE_INK = MappingProxyType(
    {**STATE_INK, **{st: _INK_PROBLEM for st in COLORS if st not in STATE_INK}}
)
BG_COLOR = "#10201a"  # bg
PANEL_COLOR = "#172a23"  # surface
RAISED_COLOR = "#1b3028"  # raised, the panel heads
TRACK_COLOR = "#2b3e35"  # lamp-unlit, the bar track
CODE_BG_COLOR = "#0c1713"  # code
BORDER_COLOR = "#2b443a"  # border
TEXT_COLOR = "#e9f1ea"  # text
MUTED_COLOR = "#b1c4ba"  # text-muted
ACCENT_COLOR = "#43c581"  # accent
_CONTROL_LINE = "#7b9387"  # control-line
_CONTROL_LINE_HOVER = "#9db4a8"  # control-line-hover
_PRESSED_COLOR = "#264036"  # surface-3
#: The states that give off light. Only proof does; every other lens is
#: tinted glass.
_LIT_STATES = ("exact", "reloc", "proven")
# The pane headings. The SPA titles each pane with a muted icon rather than a
# hue per pane kind (the brand has one accent), so all four are the muted ink.
ACCENT_C_SOURCE = MUTED_COLOR
ACCENT_ASM = MUTED_COLOR
ACCENT_DATA = MUTED_COLOR
ACCENT_BYTES = MUTED_COLOR
# The code-pane hues: the shared listing palette (`syn-*`) the SPA's
# highlight.js rules read in `web/app/index.css`, dark values.
# TestCodePaneColorsMatchTheSpa holds the two sets together.
HLJS_COMMENT = "#a6b9af"  # syn-comment
HLJS_KEYWORD = "#d99a70"  # syn-keyword
HLJS_SYMBOL = "#6cb4e4"  # syn-register
HLJS_STRING = "#a8b8ed"  # syn-string
HLJS_TITLE = "#e9f1ea"  # syn-call
HLJS_NUMBER = "#d7a6dc"  # syn-number
HLJS_ATTR = "#6cb4e4"  # syn-type
HLJS_SECTION = "#6cb4e4"  # syn-type
HLJS_NAME = TEXT_COLOR
# The brand faces, used when installed: Potato Mode loads no font files.
SANS_FONT = "Archivo, Arial, Helvetica Neue, Liberation Sans, sans-serif"
MONO_FONT = "JetBrains Mono, Consolas, Liberation Mono, Courier New, monospace"

#: The stylesheet the three fallback pages carry: the 503 a missing coverage
#: directory answers, the 500 a failed render answers, and the "no data for
#: target" page a target the project has not built answers.
#:
#: It exists so those pages can hold a real ``<main>`` landmark.  Each used to
#: centre itself with the retro ``<table role="presentation">`` / ``<font>``
#: nest the served Potato page is built from, and ARIA in HTML forbids a
#: ``<main>`` as a descendant of a ``<td>`` at ANY depth — a ``<div>`` in the
#: cell does not help — so a table-laid-out page has no way to carry one, and
#: the role that would substitute is invalid on the ``<body>`` in turn. The
#: lint gate covers these fallback pages alongside the served 200 response.
#:
#: The declarations do the centring the table did, so these pages are no longer
#: the retro surface a reader chooses — they are diagnostics — and they are now
#: valid documents rather than valid-looking ones.  The served page keeps its
#: table, its ``<font>`` and its obsolete attributes: that is the design, and
#: ``lint_html.py`` filters the obsolete-element family for it by name.
_FALLBACK_PAGE_STYLE = (
    "<style>html,body{height:100%;margin:0}"
    "body{display:flex;align-items:center;justify-content:center;"
    f"background:{BG_COLOR};color:{TEXT_COLOR};font:16px/calc(22 / 14) {SANS_FONT};"
    "word-spacing:.06em;text-rendering:geometricPrecision}"
    "main{max-width:27rem;padding:1.5rem}img{display:block;margin:0 0 1.5rem}"
    "h1{margin:0 0 .75rem;font-size:1.75rem;line-height:1.15}p{overflow-wrap:anywhere}"
    f"code{{font-family:{MONO_FONT};font-size:.875rem;word-spacing:0}}"
    # The fallback pages' only control is the link back, often the same sentence
    # the reader just arrived on: it needs the served page's visible focus ring
    # (WCAG 2.4.7) and the 24px target floor (2.5.8) a bare inline link misses.
    "a{color:inherit;padding:4px 0;text-underline-offset:3px}"
    # WebKit leaves the space word-spacing adds out of an underline.
    "@supports (hanging-punctuation:first){a{word-spacing:0}}"
    f"a:focus,a:focus-visible{{outline:2px solid {ACCENT_COLOR};outline-offset:2px}}"
    "@media (forced-colors:active){a{forced-color-adjust:auto}}</style>"
)


#: The head every fallback page shares: doctype, language, charset and
#: viewport, with *title* interpolated and escaped here, so no caller can
#: forget it (a target id is document input, and one spelling ``</title>``
#: would close the element and inject markup into the fallback page).
#:
#: It also carries the product identity the served page carries, for the
#: same reason ``server._html_error`` does: the tab icon and the chrome
#: colour tint this page's ground instead of the browser's guess, so a
#: 503/500/no-data tab is recognizably recoverage rather than the generic
#: centred page every app ships. Both names resolve at call time, the
#: constants live below this function, because the bytes are built when a
#: page is rendered rather than when the module loads.
def _fallback_head(title: str) -> str:
    return (
        '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f'<meta name="color-scheme" content="dark">'
        f'<meta name="theme-color" content="{BG_COLOR}">'
        f'<link rel="icon" href="{R_LOGO_SVG}">'
        f"<title>recoverage · {_esc(title)}</title>{_FALLBACK_PAGE_STYLE}</head>"
    )


# The keys a ?filter= may name, and the cell states each one stands for.  A
# filter is a key, not a state name, so the states the SPA packs onto one cell
# state (its STATE_ID: VERIFIED onto exact, NEAR_MATCHING
# onto near_match) stay reachable from the same pill here: without this, a
# VERIFIED byte dimmed out under the exact filter in Potato Mode while the SPA
# kept it lit.  The two renderers disagreed about what a filter shows.
FILTER_STATES: Mapping[str, frozenset[str]] = MappingProxyType(
    {
        "exact": frozenset({"exact", "verified"}),
        "reloc": frozenset({"reloc"}),
        "near_match": frozenset({"near_match", "near_matching"}),
        "stub": frozenset({"stub"}),
        "library": frozenset({"library"}),
        "data": frozenset({"data"}),
        "thunk": frozenset({"thunk"}),
        "size_mismatch": frozenset({"size_mismatch"}),
        "padding": frozenset({"padding"}),
        "proven": frozenset({"proven"}),
        "problem": frozenset(
            s for s, color in COLORS.items() if color == _COLORS_PROBLEM and s != "size_mismatch"
        ),
    }
)


def _state_survives_filter(state: str, active_filters: set[str]) -> bool:
    """Whether *state* is lit under *active_filters*.

    An empty filter set lights everything, and an undocumented cell is never
    dimmed by a status filter: the grid's gaps are the background the
    statuses are read against, not one of the statuses.
    """
    return _state_survives_lit_states(state, _lit_states(active_filters))


def _state_survives_lit_states(state: str, lit_states: set[str] | None) -> bool:
    """Whether *state* survives a filter, against an already-resolved union.

    The grid resolves the union once for the page (see :func:`_lit_states`);
    a ``None`` union (no filter) lights everything, as does ``"none"``.
    """
    if lit_states is None or state == "none":
        return True
    return state in lit_states


def _lit_states(active_filters: set[str]) -> set[str] | None:
    """The union of the active filters' states, or None when none is active.

    :func:`_state_survives_filter` asks this of one cell; the grid asks it of
    every cell on a page, so the union is resolved once here rather than per
    cell. ``None`` (rather than an empty set) is the "no filter" answer: an
    undocumented cell is never dimmed by a status filter, which an empty set
    would dim.
    """
    if not active_filters:
        return None
    return set().union(*(FILTER_STATES[f] for f in active_filters))


def _parse_filters(filter_str: str) -> set[str]:
    """The filter keys named by a ``?filter=`` value, minus the ones no pill offers.

    An unknown name matches no cell state, so keeping it would dim every
    painted block and light no pill: a map that looks broken, with the "All"
    link the reader has to find to undo it.  Dropping it leaves the view
    unfiltered, which is what the name was worth.  Each name is trimmed
    with :func:`server.strip_ascii_whitespace`, the one trim every query
    value on this surface reads through: the plain ``str.strip`` it used
    also removed U+00A0/U+2000-U+200A/U+3000/U+FEFF, so a filter spelled
    around one of those spaces activated a pill the writer never named --
    the same question-changing trim the search term's rule exists to stop.
    """
    return {name for f in filter_str.split(",") if (name := strip_ascii_whitespace(f))} & set(
        FILTER_STATES
    )


# Struct format tuples for Data inspector: (min_bytes, label, struct_format)
_INT_FMTS: tuple[tuple[int, str, str], ...] = (
    (1, "int8", "<b"),
    (1, "uint8", "<B"),
    (2, "int16", "<h"),
    (2, "uint16", "<H"),
    (4, "int32", "<i"),
    (4, "uint32", "<I"),
)

TRANSPARENT_GIF = "data:image/gif;base64,R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7"


def _svg_uri(svg: str) -> str:
    """Inline an SVG document as a percent-encoded data URI.

    Percent-encoded, not base64: these short, flat SVGs are full of ASCII
    tag/attribute text that brotli/zstd already compress well, and base64
    inflates that text by a third before the compressor ever sees it.
    Measured on a synthetic Potato page: -114 B brotli / -74 B gzip per
    render (51 repeated URIs). The hand-written MARK/R_LOGO constants stay
    base64, pinned by tests that decode them.
    """
    return "data:image/svg+xml," + quote(svg, safe="")


#: The mark etched into a state's lens: the cue that is not color, and the one
#: thing that tells SIZE_MISMATCH from the PROBLEM states, which share its lamp.
#: Same marks as the SPA's ``MARK_CLASS``.
_LENS_MARKS: Mapping[str, str] = MappingProxyType(
    {
        "reloc": "dot",
        "near_match": "dot",
        "near_matching": "dot",
        "proven": "hatch",
        "size_mismatch": "hatch",
        "padding": "rule",
    }
)


def _dot_uri(state: str) -> str:
    """The 16px lamp of *state* in its housing, as a data URI, for the key."""
    fill = COLORS[state]
    mark = {
        "dot": f'<circle cx="8" cy="8" r="1.5" fill="{_GLASS_COLOR}"/>',
        "hatch": (f'<path d="M3.5 9 9 3.5M3.5 12.5l9-9M7 12.5 12.5 7" stroke="{_GLASS_COLOR}"/>'),
        "rule": f'<path d="M3 8h10" stroke="{_GLASS_MUTED}"/>',
    }.get(_LENS_MARKS.get(state, ""), "")
    svg = (
        '<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16">'
        f'<rect x=".5" y=".5" width="15" height="15" rx="4" fill="{_GLASS_COLOR}"'
        f' stroke="{_BEZEL_EDGE_COLOR}"/>'
        f'<rect x="3" y="3" width="10" height="10" rx="2.4" fill="{fill}"/>{mark}</svg>'
    )
    return _svg_uri(svg)


# Derived from COLORS so a legend key can never drift from the block colour it
# documents (these were six hand-encoded PNG blobs, and the states without one —
# data, thunk — rendered on the grid with nothing in the legend to explain them).
DOT_PNGS: Mapping[str, str] = MappingProxyType({st: _dot_uri(st) for st in COLORS})

# ── Progress bar SVG ────────────────────────────────────────


#: Width of the progress bar's lattice, in viewBox units.  Percentages are
#: scaled against it, and it is the hard right edge: no segment list may draw
#: past it (see _progress_svg).
TRACK_UNITS = 700

#: Height of the bar, in viewBox units: the track rect and its clipPath draw
#: at it, and the template's fixed height scales that.  The rounded ends
#: (rx/ry 10) are independent of it.
TRACK_HEIGHT = 32


def _progress_svg(segments: tuple[tuple[str, float], ...]) -> str:
    """SVG (data URI) with one colored segment per (state, pct), rounded corners.

    viewBox-only (no fixed width/height): the <td> renders it at 100% width
    via width="100%", so the bar fills any viewport — a fixed 700px lattice
    overflowed phones and clipped the stats text mid-word.  Segment geometry
    is in 0..TRACK_UNITS viewBox units; the browser scales it to the cell width.

    Deliberately uncached: the segment list is rebuilt per render, and a memo
    keyed on the float percentages would pin entries without ever hitting."""
    svg = [
        (
            f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {TRACK_UNITS} {TRACK_HEIGHT}"'
            ' preserveAspectRatio="none">'
            f'<defs><clipPath id="rc"><rect width="{TRACK_UNITS}" height="{TRACK_HEIGHT}"'
            ' rx="10" ry="10"/></clipPath></defs>'
            f'<rect width="{TRACK_UNITS}" height="{TRACK_HEIGHT}" fill="{TRACK_COLOR}" rx="10" ry="10"/>'
            '<g clip-path="url(#rc)">'
        )
    ]

    # A segment list summing past 100% would otherwise run off the right end
    # of the track, where the rounded-corner clipPath silently eats it: the
    # last band lost its tail instead of the bar growing.  Clamp to the width
    # still free, so the track is the hard bound no input list can pass.
    current_x = 0.0
    for status, pct in segments:
        # A non-finite pct (a summary byte count a document spelled as
        # inf/nan, divided through _build_progress) is not a width: min()
        # with NaN returns NaN on one operand order and the track width on
        # the other, and formatting NaN writes `width="nan"` into the SVG.
        # Skip it, as a non-positive width is skipped below.
        if isinstance(pct, bool) or not isinstance(pct, int | float):
            continue
        # math.isfinite() raises OverflowError on an int wider than a float
        # (10**400), so the range test stays in ints: past the track (or below
        # zero) the segment is clamped/skipped by the widths below, never
        # converted.  A finite pct within 0..100 converts without overflow.
        if isinstance(pct, float) and not math.isfinite(pct):
            continue
        if pct <= 0 or pct >= 100:
            seg_w = TRACK_UNITS - current_x if pct >= 100 else 0.0
        else:
            seg_w = min(TRACK_UNITS * pct / 100.0, TRACK_UNITS - current_x)
        if seg_w <= 0:
            continue
        hex_color = COLORS.get(status, TRACK_COLOR)
        svg.append(
            f'<rect x="{current_x:.2f}" y="0" width="{seg_w:.2f}"'
            f' height="{TRACK_HEIGHT}" fill="{hex_color}"/>'
        )
        current_x += seg_w

    svg.append("</g></svg>")

    return _svg_uri("".join(svg))


# The relumea mark: the SPA's assets/favicon.svg, byte for byte. An r in lamp
# cells set in black glass, which is one drawing on every scheme.
R_LOGO_SVG = (
    "data:image/svg+xml;base64,"
    "PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHdpZHRoPSIzMiIgaGVp"
    "Z2h0PSIzMiIgdmlld0JveD0iMCAwIDQ4MCA0ODAiPgogIDx0aXRsZT5yZWx1bWVhPC90aXRs"
    "ZT4KICA8IS0tIFRoZSBtYXJrIHVuZGVyIDQwcHggKEJSQU5ELm1kIHNlY3Rpb24gMiksIG9u"
    "ZSBkcmF3aW5nIGZvciBlYWNoIHNpemUgYSB0YWIgdXNlcy4gR2VuZXJhdGVkIGJ5IGBidW4g"
    "cnVuIG1hcmtgLiAtLT4KICA8c3R5bGU+QG1lZGlhIChtYXgtd2lkdGg6MTcuOXB4KXsjczIw"
    "e2Rpc3BsYXk6bm9uZX0jczE2e2Rpc3BsYXk6aW5saW5lfX1AbWVkaWEgKG1pbi13aWR0aDoy"
    "M3B4KSBhbmQgKG1heC13aWR0aDoyNy45cHgpeyNzMjB7ZGlzcGxheTpub25lfSNzMjR7ZGlz"
    "cGxheTppbmxpbmV9fUBtZWRpYSAobWluLXdpZHRoOjI4cHgpeyNzMjB7ZGlzcGxheTpub25l"
    "fSNzMzJ7ZGlzcGxheTppbmxpbmV9fTwvc3R5bGU+CiAgPGcgaWQ9InMxNiIgZGlzcGxheT0i"
    "bm9uZSIgdHJhbnNmb3JtPSJzY2FsZSgzMCkiPjxyZWN0IHdpZHRoPSIxNiIgaGVpZ2h0PSIx"
    "NiIgcng9IjMuNSIgZmlsbD0iIzA3MGQwYiIgLz48cGF0aCBmaWxsPSIjZTZlZmU3IiBkPSJN"
    "MiwxaDJhMSwxIDAgMCAxIDEsMXYyYTEsMSAwIDAgMSAtMSwxaC0yYTEsMSAwIDAgMSAtMSwt"
    "MXYtMmExLDEgMCAwIDEgMSwtMXpNNywxaDJhMSwxIDAgMCAxIDEsMXYyYTEsMSAwIDAgMSAt"
    "MSwxaC0yYTEsMSAwIDAgMSAtMSwtMXYtMmExLDEgMCAwIDEgMSwtMXpNMiw2aDJhMSwxIDAg"
    "MCAxIDEsMXYyYTEsMSAwIDAgMSAtMSwxaC0yYTEsMSAwIDAgMSAtMSwtMXYtMmExLDEgMCAw"
    "IDEgMSwtMXpNMiwxMWgyYTEsMSAwIDAgMSAxLDF2MmExLDEgMCAwIDEgLTEsMWgtMmExLDEg"
    "MCAwIDEgLTEsLTF2LTJhMSwxIDAgMCAxIDEsLTF6IiAvPjxwYXRoIGZpbGw9IiMyNDM1MmQi"
    "IGQ9Ik03LDZoMmExLDEgMCAwIDEgMSwxdjJhMSwxIDAgMCAxIC0xLDFoLTJhMSwxIDAgMCAx"
    "IC0xLC0xdi0yYTEsMSAwIDAgMSAxLC0xek0xMiw2aDJhMSwxIDAgMCAxIDEsMXYyYTEsMSAw"
    "IDAgMSAtMSwxaC0yYTEsMSAwIDAgMSAtMSwtMXYtMmExLDEgMCAwIDEgMSwtMXpNNywxMWgy"
    "YTEsMSAwIDAgMSAxLDF2MmExLDEgMCAwIDEgLTEsMWgtMmExLDEgMCAwIDEgLTEsLTF2LTJh"
    "MSwxIDAgMCAxIDEsLTF6TTEyLDExaDJhMSwxIDAgMCAxIDEsMXYyYTEsMSAwIDAgMSAtMSwx"
    "aC0yYTEsMSAwIDAgMSAtMSwtMXYtMmExLDEgMCAwIDEgMSwtMXoiIC8+PHBhdGggZmlsbD0i"
    "IzQ2ZDk4YyIgZD0iTTEyLDFoMmExLDEgMCAwIDEgMSwxdjJhMSwxIDAgMCAxIC0xLDFoLTJh"
    "MSwxIDAgMCAxIC0xLC0xdi0yYTEsMSAwIDAgMSAxLC0xeiIgLz48L2c+CiAgPGcgaWQ9InMy"
    "MCIgdHJhbnNmb3JtPSJzY2FsZSgyNCkiPjxyZWN0IHdpZHRoPSIyMCIgaGVpZ2h0PSIyMCIg"
    "cng9IjQuNSIgZmlsbD0iIzA3MGQwYiIgLz48cmVjdCB4PSIuNSIgeT0iLjUiIHdpZHRoPSIx"
    "OSIgaGVpZ2h0PSIxOSIgcng9IjQiIGZpbGw9Im5vbmUiIHN0cm9rZT0iIzI0MzUyZCIgLz48"
    "cGF0aCBmaWxsPSIjZTZlZmU3IiBkPSJNNCwzaDJhMSwxIDAgMCAxIDEsMXYyYTEsMSAwIDAg"
    "MSAtMSwxaC0yYTEsMSAwIDAgMSAtMSwtMXYtMmExLDEgMCAwIDEgMSwtMXpNOSwzaDJhMSwx"
    "IDAgMCAxIDEsMXYyYTEsMSAwIDAgMSAtMSwxaC0yYTEsMSAwIDAgMSAtMSwtMXYtMmExLDEg"
    "MCAwIDEgMSwtMXpNNCw4aDJhMSwxIDAgMCAxIDEsMXYyYTEsMSAwIDAgMSAtMSwxaC0yYTEs"
    "MSAwIDAgMSAtMSwtMXYtMmExLDEgMCAwIDEgMSwtMXpNNCwxM2gyYTEsMSAwIDAgMSAxLDF2"
    "MmExLDEgMCAwIDEgLTEsMWgtMmExLDEgMCAwIDEgLTEsLTF2LTJhMSwxIDAgMCAxIDEsLTF6"
    "IiAvPjxwYXRoIGZpbGw9IiMyNDM1MmQiIGQ9Ik05LDhoMmExLDEgMCAwIDEgMSwxdjJhMSwx"
    "IDAgMCAxIC0xLDFoLTJhMSwxIDAgMCAxIC0xLC0xdi0yYTEsMSAwIDAgMSAxLC0xek0xNCw4"
    "aDJhMSwxIDAgMCAxIDEsMXYyYTEsMSAwIDAgMSAtMSwxaC0yYTEsMSAwIDAgMSAtMSwtMXYt"
    "MmExLDEgMCAwIDEgMSwtMXpNOSwxM2gyYTEsMSAwIDAgMSAxLDF2MmExLDEgMCAwIDEgLTEs"
    "MWgtMmExLDEgMCAwIDEgLTEsLTF2LTJhMSwxIDAgMCAxIDEsLTF6TTE0LDEzaDJhMSwxIDAg"
    "MCAxIDEsMXYyYTEsMSAwIDAgMSAtMSwxaC0yYTEsMSAwIDAgMSAtMSwtMXYtMmExLDEgMCAw"
    "IDEgMSwtMXoiIC8+PHBhdGggZmlsbD0iIzQ2ZDk4YyIgZD0iTTE0LDNoMmExLDEgMCAwIDEg"
    "MSwxdjJhMSwxIDAgMCAxIC0xLDFoLTJhMSwxIDAgMCAxIC0xLC0xdi0yYTEsMSAwIDAgMSAx"
    "LC0xeiIgLz48L2c+CiAgPGcgaWQ9InMyNCIgZGlzcGxheT0ibm9uZSIgdHJhbnNmb3JtPSJz"
    "Y2FsZSgyMCkiPjxyZWN0IHdpZHRoPSIyNCIgaGVpZ2h0PSIyNCIgcng9IjUuNSIgZmlsbD0i"
    "IzA3MGQwYiIgLz48cmVjdCB4PSIuNSIgeT0iLjUiIHdpZHRoPSIyMyIgaGVpZ2h0PSIyMyIg"
    "cng9IjUiIGZpbGw9Im5vbmUiIHN0cm9rZT0iIzI0MzUyZCIgLz48cGF0aCBmaWxsPSIjZTZl"
    "ZmU3IiBkPSJNNSw0aDJhMSwxIDAgMCAxIDEsMXYyYTEsMSAwIDAgMSAtMSwxaC0yYTEsMSAw"
    "IDAgMSAtMSwtMXYtMmExLDEgMCAwIDEgMSwtMXpNMTEsNGgyYTEsMSAwIDAgMSAxLDF2MmEx"
    "LDEgMCAwIDEgLTEsMWgtMmExLDEgMCAwIDEgLTEsLTF2LTJhMSwxIDAgMCAxIDEsLTF6TTUs"
    "MTBoMmExLDEgMCAwIDEgMSwxdjJhMSwxIDAgMCAxIC0xLDFoLTJhMSwxIDAgMCAxIC0xLC0x"
    "di0yYTEsMSAwIDAgMSAxLC0xek01LDE2aDJhMSwxIDAgMCAxIDEsMXYyYTEsMSAwIDAgMSAt"
    "MSwxaC0yYTEsMSAwIDAgMSAtMSwtMXYtMmExLDEgMCAwIDEgMSwtMXoiIC8+PHBhdGggZmls"
    "bD0iIzI0MzUyZCIgZD0iTTExLDEwaDJhMSwxIDAgMCAxIDEsMXYyYTEsMSAwIDAgMSAtMSwx"
    "aC0yYTEsMSAwIDAgMSAtMSwtMXYtMmExLDEgMCAwIDEgMSwtMXpNMTcsMTBoMmExLDEgMCAw"
    "IDEgMSwxdjJhMSwxIDAgMCAxIC0xLDFoLTJhMSwxIDAgMCAxIC0xLC0xdi0yYTEsMSAwIDAg"
    "MSAxLC0xek0xMSwxNmgyYTEsMSAwIDAgMSAxLDF2MmExLDEgMCAwIDEgLTEsMWgtMmExLDEg"
    "MCAwIDEgLTEsLTF2LTJhMSwxIDAgMCAxIDEsLTF6TTE3LDE2aDJhMSwxIDAgMCAxIDEsMXYy"
    "YTEsMSAwIDAgMSAtMSwxaC0yYTEsMSAwIDAgMSAtMSwtMXYtMmExLDEgMCAwIDEgMSwtMXoi"
    "IC8+PHBhdGggZmlsbD0iIzQ2ZDk4YyIgZD0iTTE3LDRoMmExLDEgMCAwIDEgMSwxdjJhMSwx"
    "IDAgMCAxIC0xLDFoLTJhMSwxIDAgMCAxIC0xLC0xdi0yYTEsMSAwIDAgMSAxLC0xeiIgLz48"
    "L2c+CiAgPGcgaWQ9InMzMiIgZGlzcGxheT0ibm9uZSIgdHJhbnNmb3JtPSJzY2FsZSgxNSki"
    "PjxyZWN0IHdpZHRoPSIzMiIgaGVpZ2h0PSIzMiIgcng9IjcuNSIgZmlsbD0iIzA3MGQwYiIg"
    "Lz48cmVjdCB4PSIuNSIgeT0iLjUiIHdpZHRoPSIzMSIgaGVpZ2h0PSIzMSIgcng9IjciIGZp"
    "bGw9Im5vbmUiIHN0cm9rZT0iIzI0MzUyZCIgLz48cGF0aCBmaWxsPSIjZTZlZmU3IiBkPSJN"
    "Ni41LDVoM2ExLjUsMS41IDAgMCAxIDEuNSwxLjV2M2ExLjUsMS41IDAgMCAxIC0xLjUsMS41"
    "aC0zYTEuNSwxLjUgMCAwIDEgLTEuNSwtMS41di0zYTEuNSwxLjUgMCAwIDEgMS41LC0xLjV6"
    "TTE0LjUsNWgzYTEuNSwxLjUgMCAwIDEgMS41LDEuNXYzYTEuNSwxLjUgMCAwIDEgLTEuNSwx"
    "LjVoLTNhMS41LDEuNSAwIDAgMSAtMS41LC0xLjV2LTNhMS41LDEuNSAwIDAgMSAxLjUsLTEu"
    "NXpNNi41LDEzaDNhMS41LDEuNSAwIDAgMSAxLjUsMS41djNhMS41LDEuNSAwIDAgMSAtMS41"
    "LDEuNWgtM2ExLjUsMS41IDAgMCAxIC0xLjUsLTEuNXYtM2ExLjUsMS41IDAgMCAxIDEuNSwt"
    "MS41ek02LjUsMjFoM2ExLjUsMS41IDAgMCAxIDEuNSwxLjV2M2ExLjUsMS41IDAgMCAxIC0x"
    "LjUsMS41aC0zYTEuNSwxLjUgMCAwIDEgLTEuNSwtMS41di0zYTEuNSwxLjUgMCAwIDEgMS41"
    "LC0xLjV6IiAvPjxwYXRoIGZpbGw9IiMyNDM1MmQiIGQ9Ik0xNC41LDEzaDNhMS41LDEuNSAw"
    "IDAgMSAxLjUsMS41djNhMS41LDEuNSAwIDAgMSAtMS41LDEuNWgtM2ExLjUsMS41IDAgMCAx"
    "IC0xLjUsLTEuNXYtM2ExLjUsMS41IDAgMCAxIDEuNSwtMS41ek0yMi41LDEzaDNhMS41LDEu"
    "NSAwIDAgMSAxLjUsMS41djNhMS41LDEuNSAwIDAgMSAtMS41LDEuNWgtM2ExLjUsMS41IDAg"
    "MCAxIC0xLjUsLTEuNXYtM2ExLjUsMS41IDAgMCAxIDEuNSwtMS41ek0xNC41LDIxaDNhMS41"
    "LDEuNSAwIDAgMSAxLjUsMS41djNhMS41LDEuNSAwIDAgMSAtMS41LDEuNWgtM2ExLjUsMS41"
    "IDAgMCAxIC0xLjUsLTEuNXYtM2ExLjUsMS41IDAgMCAxIDEuNSwtMS41ek0yMi41LDIxaDNh"
    "MS41LDEuNSAwIDAgMSAxLjUsMS41djNhMS41LDEuNSAwIDAgMSAtMS41LDEuNWgtM2ExLjUs"
    "MS41IDAgMCAxIC0xLjUsLTEuNXYtM2ExLjUsMS41IDAgMCAxIDEuNSwtMS41eiIgLz48cGF0"
    "aCBmaWxsPSIjNDZkOThjIiBkPSJNMjIuNSw1aDNhMS41LDEuNSAwIDAgMSAxLjUsMS41djNh"
    "MS41LDEuNSAwIDAgMSAtMS41LDEuNWgtM2ExLjUsMS41IDAgMCAxIC0xLjUsLTEuNXYtM2Ex"
    "LjUsMS41IDAgMCAxIDEuNSwtMS41eiIgLz48L2c+Cjwvc3ZnPgo="
)
#: The same drawing where the page itself carries it.
MARK_ON_DARK_SVG = R_LOGO_SVG

# One row per color a reader has to be able to name.
# `problem` names all nine states sharing _COLORS_PROBLEM at once, and the
# states that share an existing row's colour (near_matching, verified) need no
# entry of their own.  COLORS, not this list, is what must cover every state.
LEGEND_ITEMS: tuple[tuple[str, str], ...] = (
    ("none", "UNDOCUMENTED"),
    ("exact", "EXACT"),
    ("reloc", "RELOC"),
    ("near_match", "NEAR"),
    ("stub", "STUB"),
    ("proven", "PROVEN"),
    ("library", "LIBRARY"),
    ("size_mismatch", "SIZE_MISMATCH"),
    ("data", "DATA"),
    ("thunk", "THUNK"),
    ("padding", "PADDING"),
    ("compile_error", "PROBLEM"),
)

#: The word the panel's State row prints for a cell state: the legend's, so
#: the row uses the same uppercase tokens as the legend. A problem state
#: keeps its own name, as does any state the legend does not list.
#: ``NEAR_MATCHING`` is the document's word for NEAR.
_STATE_WORD: Mapping[str, str] = MappingProxyType(
    {st: w for st, w in LEGEND_ITEMS if w != "PROBLEM"} | {"near_matching": "NEAR"}
)

#: The state the key names and no filter isolates: the gap a status filter never
#: dims. The key leaves it out of a section that holds none.
_GROUND_KEY = "none"

#: The mark a fallback page shows above its heading, sized for a page whose
#: only other content is one heading and one paragraph. Built
#: here, after ``MARK_ON_DARK_SVG``, because ``_fallback_head`` sits above
#: that constant in the module and the fallback bodies are built below it.
_FALLBACK_MARK = f'<img src="{MARK_ON_DARK_SVG}" width="32" height="32" alt="" decoding="async">'


#: Side of one lattice cell, in CSS pixels.  A cell IS a link, and WCAG 2.2 SC
#: 2.5.8 puts the floor for a pointer target at 24x24, which the 12px lattice
#: this page shipped with missed on both axes.
_CELL_SIZE = 26


# ── HTML Helpers ────────────────────────────────────────────────────────────────────────


def _section_heading(title: str, *, level: int = 3) -> str:
    """Render a subordinate pane heading.

    ``title`` is escaped here, not by the caller: the heading is built by
    string concatenation into element content, so a caller that forgot the
    escape would emit a DB-sourced section or file name as live markup.
    Callers pass the raw text.

    ``level`` defaults to 3: every pane this draws sits under the page's
    ``<h2>`` (the panel head, or the functions list head), so an ``<h2>``
    here skipped a level in the outline a screen-reader user navigates by
    (WCAG 1.3.1).  The one caller that legitimately needs ``<h2>`` passes it.
    """
    return f'<h{level} class="pane-title"><font size="3">{_esc(title)}</font></h{level}>'


def _code_block_raw(highlighted_html: str) -> str:
    """Wrap pre-highlighted HTML in a code block table.

    The block scrolls inside itself on both axes, so it takes keyboard focus:
    a listing no Tab stop reaches cannot be scrolled without a pointer.
    """
    return (
        f'<table role="presentation" class="listing" width="100%" border="0" cellpadding="12"'
        f' cellspacing="0" bgcolor="{CODE_BG_COLOR}">'
        f'<tr><td><font face="{MONO_FONT}" size="2">'
        f'<pre tabindex="0">{highlighted_html}</pre></font></td></tr></table>'
    )


#: The row labels of the detail table, by the served field: the words the
#: dashboard's panel prints for the same fields (``CoveragePanel.tsx``). A
#: field without one keeps its own name.
_ROW_LABELS: Mapping[str, str] = MappingProxyType(
    {
        "va": "VA",
        "vaStart": "VA",
        "name": "Name",
        "size": "Size",
        "fileOffset": "Offset",
        "textOffset": "Offset in .text",
        "status": "Status",
        "module": "Module",
        "cflags": "Compiler",
        "symbol": "Symbol",
        "markerType": "Kind",
        "ghidra_name": "Ghidra",
        "list_name": "Function list",
        "detected_by": "Detected by",
        "size_by_tool": "Size by tool",
        "size_reason": "Size source",
        "blocker": "Blocker",
        "blockerDelta": "Delta",
        "similarity": "Similarity",
        "updated_by": "Updated by",
        "updated_at": "Updated",
        "last_verify_time": "Last check",
        "last_verify_delta": "Byte delta",
        "last_verify_diff_lines": "Diff lines",
        "last_verify_similarity": "Similarity, last check",
        "last_verify_reg_delta": "Register delta",
        "last_verify_effective": "Effective",
        "decl": "Declaration",
        "backing": "Backing",
        "type": "Type",
        "owner": "Owner",
        "users": "Users",
        "declarations": "Declarations",
    }
)

_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


def _stamp_label(value: Any) -> str | None:
    """An ISO instant as ``Dec 20, 2026, 4:30 PM UTC``, or None to print it as stored.

    The page has no script to ask for the reader's zone, so it names its own. A
    stamp without an offset names no instant and stays as the document wrote it.
    """
    try:
        instant = datetime.fromisoformat(value) if isinstance(value, str) else None
        if instant is None or instant.tzinfo is None:
            return None
        instant = instant.astimezone(UTC)
    except ValueError, OverflowError:
        return None
    hour = instant.hour % 12 or 12
    return (
        f"{_MONTHS[instant.month - 1]} {instant.day}, {instant.year}, "
        f"{hour}:{instant.minute:02d} {'AM' if instant.hour < 12 else 'PM'} UTC"
    )


def _bytes_label(size: int) -> str:
    """A byte count with its noun, as the dashboard's ``byteCount`` prints it."""
    return f"{size:,} {'byte' if size in (1, -1) else 'bytes'}"


def _detail_rows(
    data_dict: dict[str, Any],
    skip_fields: set[str],
    hex_fields: set[str],
    val_fn: Callable[[str, Any, str], str] | None = None,
) -> str:
    """Generate <tr> rows for a key-value detail table, skipping absent values."""
    rows: list[str] = []
    for k, v in data_dict.items():
        if k in skip_fields:
            continue
        # NULL/empty cells are noise, not information: a test DB function
        # carries ~8 of them (ghidra_name, similarity, size_reason...), which
        # buried the rows that name the function.  The SPA panel renders the
        # same fields conditionally, so both surfaces omit the same absence.
        if v is None or v in ("", [], {}):
            continue
        if k in hex_fields:
            val = _esc(_format_va(v))
        else:
            sv = str(v)
            val = _esc(_wrap_text(sv, 40)) if len(sv) > 40 else _esc(sv)
        if val_fn:
            val = val_fn(k, v, val)
        rows.append(
            # scope="row" is what relates this label cell to its value cell
            # (WCAG 1.3.1): without it a screen reader announces a bare
            # header with no row it heads.
            f'<tr><th scope="row" width="28%">'
            f'<font size="2" color="{MUTED_COLOR}">{_esc(_ROW_LABELS.get(k, k))}</font></th>'
            # dir="auto" reads the value's own first strong character, so a
            # symbol, module name or Ghidra label written right to left fills
            # the cell the way its author wrote it, and the ASCII values (a VA,
            # a size) keep the left-to-right cell they had.
            f'<td dir="auto">'
            f'<font face="{MONO_FONT}" size="2">{val}</font></td></tr>'
        )
    return "".join(rows)


# ── Pygments Highlighting ───────────────────────────────────────────────────────────────


def _highlight_tokens(tokens: Iterable[tuple[Any, str]], color_map: dict[Any, str]) -> str:
    """Convert Pygments (token_type, value) pairs to <font color> HTML.

    A pane carries thousands of tokens over a handful of token types, so the
    ancestor walk that resolves a type to its colour is memoized here for
    the one call: the walk itself is the same answer on every repeat, and
    repeating it per token re-walked the same parent chain per token.
    """
    parts: list[str] = []
    # ``prefixes`` maps a token type to its ``<font ...>`` open tag ("" for
    # a type with no colour).  Caching the tag, not the colour, drops the
    # per-token f-string and the colour test: the open tag is the same
    # string every repeat reuses.  The five-way clean test is `_esc`'s own,
    # inlined so a token that needs no escape pays no call; `_esc` returns
    # the string itself on exactly that test and `_html_escape(s)` otherwise.
    prefixes: dict[Any, str] = {}
    append = parts.append
    for ttype, value in tokens:
        prefix = prefixes.get(ttype)
        if prefix is None:
            color = None
            tt = ttype
            while tt:
                if tt in color_map:
                    color = color_map[tt]
                    break
                tt = getattr(tt, "parent", None)
            prefix = f'<font color="{color}">' if color else ""
            prefixes[ttype] = prefix
        # Pygments token values are always `str`.
        escaped = (
            value
            if "&" not in value
            and "<" not in value
            and ">" not in value
            and '"' not in value
            and "'" not in value
            else _html_escape(value)
        )
        append(prefix + escaped + "</font>" if prefix else escaped)
    return "".join(parts)


_PYGMENTS_LOCK = threading.Lock()
#: The memoized gate answer, published as ONE reference: the tuple, a cached
#: ``None`` (pygments missing or broken), or this sentinel while nothing has
#: loaded yet.  A separate ``_pygments_cached`` flag beside the value was a
#: torn pair — the fast path read the flag, a concurrent clear (under the
#: lock) then stored ``None``/``False``, and the reader returned the cleared
#: ``None`` as if the load had failed: one pane per clear rendered
#: unhighlighted for no reason.  One reference loads and stores atomically,
#: so the fast path needs no lock and a clear either lands wholly before
#: the read (miss, reload under the lock) or wholly after it (the answer
#: that was current when the read began).
_PYGMENTS_UNSET: Any = object()
_pygments_cache: Any = _PYGMENTS_UNSET

#: Per-thread lexer pairs: ``_pygments`` shares one import gate, but handing
#: every request thread the same ``CLexer``/``NasmLexer`` instances means
#: concurrent ``get_tokens`` generators interleave on one lexer object.
#: Pygments lexers carry mutable per-instance state (options, filters, the
#: token-definition table), so — like capstone's per-thread handles in
#: ``disasm`` — each thread builds and keeps its own pair.  The colour maps
#: are read-only after construction and stay shared.
_PYGMENTS_LEXERS_TLS = threading.local()


def _pygments_lexers() -> tuple[Any, Any] | None:
    """This thread's ``(CLexer, NasmLexer)`` pair, or None when unavailable."""
    pg = _pygments()
    if pg is None:
        return None
    cached: Any = getattr(_PYGMENTS_LEXERS_TLS, "entry", None)
    # The pair is keyed on the gate tuple it was built from: a clear on
    # another thread cannot reach this thread's local, so without the key
    # a thread that built its pair under the old gate keeps handing out
    # lexers from the superseded classes beside the new gate's colour maps.
    if cached is not None and cached[0] is pg:
        return cached[1]
    # ``pg`` holds the template instances built at import-gate time; a fresh
    # pair per thread keeps concurrent tokenization off shared lexer state.
    # ``type(...)()`` reuses the classes the gate already proved importable.
    pair = (type(pg[0])(), type(pg[2])())
    _PYGMENTS_LEXERS_TLS.entry = (pg, pair)
    return pair


def _pygments() -> tuple[Any, dict[Any, str], Any, dict[Any, str]] | None:
    """(CLexer, c_colors, NasmLexer, asm_colors), or None when unavailable.

    ONE lazy loader for the optional pygments stack: the availability probe,
    both lexers, and both color maps share one import gate and one lifetime,
    so they share one cache.  The loader runs at most once per process
    under ``_PYGMENTS_LOCK``: ``functools.lru_cache`` computes a cold entry
    once per concurrent caller (every thread past the barrier pays the
    import and builds its own lexers and maps), and publishes the winner
    while the losers' duplicate work is discarded.  A lock-held double
    check sends every caller after the first to the published answer, and
    the broken-install ``None`` is cached the same way, so it costs one
    attempt per process rather than one per barrier herd.

    The IMPORT shares that gate, not just the probe.  ``find_spec`` answers
    "is there a pygments distribution", and the import is what actually loads
    it: a half-unpacked install, or a package that raises while it initializes,
    either of which used to escape the probe and take the whole /potato render
    with it (ImportError is no OSError, so the render handler's except tuple
    did not catch it either) — a raw 500 for a page that renders perfectly well
    without colour.  The answer is None, the code pane renders as plain text,
    and one warning names the install that needs fixing.  This is the contract
    ``disasm.capstone_unavailable_reason`` already keeps for capstone.
    """
    global _pygments_cache
    result = _pygments_cache
    if result is not _PYGMENTS_UNSET:
        return result
    with _PYGMENTS_LOCK:
        result = _pygments_cache
        if result is not _PYGMENTS_UNSET:
            return result
        result = _load_pygments()
        _pygments_cache = result
        return result


def _load_pygments() -> tuple[Any, dict[Any, str], Any, dict[Any, str]] | None:
    try:
        if importlib.util.find_spec("pygments.lexers") is None:
            return None
        from pygments.lexers.asm import NasmLexer
        from pygments.lexers.c_cpp import CLexer
        from pygments.token import (
            Comment,
            Keyword,
            Name,
            Number,
            Operator,
            Punctuation,
            String,
        )
    except Exception as exc:
        # find_spec imports only the parent package, so a missing pygments
        # raises ModuleNotFoundError here too.  Returning None (cached by
        # the caller under the lock) is what keeps a broken install costing
        # one attempt per process instead of one per rendered pane.
        _log.warning(
            "pygments is installed but unusable; Potato code panes render unhighlighted (%s: %s)",
            type(exc).__name__,
            exc,
            extra=request_log_fields(500),
        )
        return None

    # The product's own hues, the same steps the SPA's highlight.js theme
    # reads by name out of `web/app/index.css`: a comment in the two renderers
    # of one pane was a phosphor green here and --muted there, because this map
    # was VS Code Dark+ shipped verbatim. Every value clears 4.5:1 on both the
    # code ground (CODE_BG_COLOR) and the panel it is drawn on.
    base = {
        Comment: HLJS_COMMENT,
        Keyword: HLJS_KEYWORD,
        Keyword.Type: HLJS_SYMBOL,
        String: HLJS_STRING,
        Operator: TEXT_COLOR,
        Punctuation: TEXT_COLOR,
    }
    c_colors = {
        **base,
        Comment.Preproc: HLJS_ATTR,
        Comment.PreprocFile: HLJS_STRING,
        Number: HLJS_NUMBER,
        Name.Function: HLJS_TITLE,
    }
    asm_colors = {
        **base,
        Name.Builtin: HLJS_SYMBOL,
        Name.Function: HLJS_TITLE,
        Name.Label: HLJS_SECTION,
        Name.Variable: HLJS_NAME,
        Number: HLJS_NUMBER,
        Number.Hex: HLJS_NUMBER,
        Number.Integer: HLJS_NUMBER,
    }
    return CLexer(), c_colors, NasmLexer(), asm_colors


def _clear_pygments_cache() -> None:
    """Drop the memoized pygments answer and every thread-local lexer pair.

    The test seam the old ``lru_cache.cache_clear`` provided: a broken-install
    fixture clears the cached ``None`` so the next probe re-runs the gate.
    Other threads' pairs are not cleared here (a thread-local cannot be
    reached from this thread); :func:`_pygments_lexers` keys each pair on
    the gate tuple it was built from, so a pair built under the cleared
    gate is rebuilt on its owner's next call rather than handed out stale
    beside the new gate's colour maps.
    """
    global _pygments_cache
    with _PYGMENTS_LOCK:
        _pygments_cache = _PYGMENTS_UNSET
    if hasattr(_PYGMENTS_LEXERS_TLS, "entry"):
        del _PYGMENTS_LEXERS_TLS.entry
    # Legacy attribute, cleared for any direct holder of the old spelling.
    if hasattr(_PYGMENTS_LEXERS_TLS, "pair"):
        del _PYGMENTS_LEXERS_TLS.pair


# The ``lru_cache`` seam the broken-install fixture drives, kept as an
# attribute so the fixture's ``_pygments.cache_clear()`` spelling still
# lands on the locked clear above.
setattr(_pygments, "cache_clear", _clear_pygments_cache)  # noqa: B010 - direct assignment fails ty (function has no such attribute)


_HEX_ADDR_RE = re.compile(r"0x[0-9a-f]{8}")

#: A pane's lines split on CR/LF only, never on ``str.splitlines``' wider
#: vocabulary: U+001C-U+001D, U+0085, U+2028/U+2029 are line boundaries to
#: ``splitlines`` but ordinary source bytes to a lexer and a browser, so
#: splitting on them rewrote ``a\x1db`` as two lines ``a``/``b`` joined by
#: ``\n`` -- source the pane did not hold, and the C pane (which never
#: splits) disagreed with the asm pane on the same bytes.  CR and CRLF
#: normalize to LF the way Pygments' lexer already does, so the joined
#: text reads the same either way; nothing else changes spelling.
_PANE_LINE_RE = re.compile(r"\r\n|\r|\n")


def _pane_lines(text: str) -> list[str]:
    """*text* split into pane lines on CR/LF (see ``_PANE_LINE_RE``)."""
    if not text:
        return [text]
    lines = _PANE_LINE_RE.split(text)
    # ``split`` keeps the trailing empty field a final terminator leaves
    # (``"a\n" -> ["a", ""]``) exactly as ``splitlines`` drops it; a text
    # that is only a terminator still yields its one empty line, which
    # ``"a\n".splitlines()``-joined reconstruction also drops -- the join
    # in the caller is what a trailing terminator costs, and it carried
    # no source either way.
    if lines and lines[-1] == "" and text[-1] in ("\r", "\n"):
        lines.pop()
    return lines


def _split_asm_line(line: str) -> tuple[str, str] | None:
    """(addr, code) for disassembly lines shaped ``0xADDR  MNEMONIC``, else None."""
    if line.startswith("0x") and "  " in line:
        addr_end = line.index("  ")
        return line[:addr_end], line[addr_end:]
    return None


def _highlight_c(code: str) -> str:
    """Syntax-highlight C code using Pygments tokens and <font> tags (no `style=` or classes)."""
    pg = _pygments()
    lexers = _pygments_lexers()
    if pg is None or lexers is None:
        return _esc(code)
    c_lexer, _ = lexers
    return _highlight_tokens(c_lexer.get_tokens(code), pg[1])


def _highlight_asm(text: str, target: str) -> str:
    """Syntax-highlight x86 assembly using Pygments tokens and <font> tags (no `style=` or classes).

    Addresses and bare hex references become search links into *target*'s grid.
    """

    # The target is the same string on every line of this pane, so it is
    # quoted once here rather than per address (a several-hundred-line
    # disassembly quoted it several hundred times over identical input).
    quoted_target = fs_url_quote(target)

    # ``title="Jump to address …"`` on both arms: the grid cells beside this
    # pane already name their destination in a hover title, and an address
    # link with none reads as plain coloured text until the hover — a reader
    # who cannot tell the address is clickable does not click it, misses the
    # jump, and reads the operand as decoration. The SPA's `.asm-link`
    # buttons name the same action. The address is hex digits, so it needs
    # no escaping beyond the quote the attribute already carries.
    def _addr_link(addr: str) -> str:
        stripped = addr.strip()
        return (
            f'<a href="?target={quoted_target}&search={fs_url_quote(stripped)}"'
            f' title="Jump to address {_esc(stripped)}">'
            f'<font color="{MUTED_COLOR}">{_esc(addr)}</font></a>'
        )

    def _link_hex_refs(html: str) -> str:
        return _HEX_ADDR_RE.sub(
            lambda m: (
                f'<a href="?target={quoted_target}&search={fs_url_quote(m.group(0))}"'
                f' title="Jump to address {m.group(0)}">'
                f"{m.group(0)}</a>"
            ),
            html,
        )

    def _plain_line(line: str) -> str:
        return _link_hex_refs(_esc(line))

    _render_code: Callable[[str], str]
    pg = _pygments()
    lexers = _pygments_lexers()
    if pg is None or lexers is None:
        # Without pygments the code half renders exactly like an address-only
        # line, so it is the same function rather than a copy of its body.
        _render_code = _plain_line
    else:
        _, lexer = lexers
        colors = pg[3]

        def _render_code(code: str) -> str:
            return _link_hex_refs(_highlight_tokens(lexer.get_tokens(code), colors).rstrip("\n"))

    # One loop for both: only the code half's rendering differs between the
    # pygments and no-pygments paths, and the address half is identical.
    result_lines: list[str] = []
    for line in _pane_lines(text):
        split = _split_asm_line(line)
        if split is None:
            result_lines.append(_plain_line(line))
        else:
            addr_part, code_part = split
            result_lines.append(_addr_link(addr_part) + _render_code(code_part))
    return "\n".join(result_lines)


def _highlight_hex(text: str) -> str:
    """Syntax-highlight hex dump using <font> tags (no `style=` or classes)."""
    # Per-line fragments fixed for the whole dump, spelled once here rather
    # than per line / per gutter byte: they are pure functions of module
    # constants, so hoisting them verbatim cannot change a byte.
    _muted_open = f'<font color="{MUTED_COLOR}">'
    _muted_pipe = f"{_muted_open}|</font>"
    # One fragment per distinct gutter character, filed for the dump:
    # a 256-byte dump repeats each of its ~16 gutter characters 16 times,
    # and spelling the same <font> tag per byte was the loop's whole cost
    # beyond the joins.  The dot and the five html.escape specials take
    # their own fragment (the specials through _html_escape, as before);
    # every other character escapes to itself.
    _gutter_fragments: dict[str, str] = {".": f"{_muted_open}.</font>"}
    result_lines: list[str] = []
    for line in _pane_lines(text):
        if len(line) >= 10 and line[8:10] == "  " and "|" in line:
            offset = line[:8]
            rest = line[8:]
            pipe_start = rest.rfind("  |")
            if pipe_start < 0:
                result_lines.append(_esc(line))
                continue
            hex_part = rest[: pipe_start + 2]
            ascii_part = rest[pipe_start + 2 :]
            out = f"{_muted_open}{_esc(offset)}</font>"
            out += f'<font color="{HLJS_ATTR}">{_esc(hex_part)}</font>'
            out += _muted_pipe
            inner = ascii_part[1:-1] if len(ascii_part) >= 2 else ascii_part
            ascii_pieces: list[str] = []
            for ch in inner:
                fragment = _gutter_fragments.get(ch)
                if fragment is None:
                    if ch in "&<>\"'":
                        fragment = f'<font color="{HLJS_NAME}">{_html_escape(ch)}</font>'
                    else:
                        # The common gutter character carries none of
                        # html.escape's five specials, so it escapes to
                        # itself: spelling it directly saves one escape
                        # call per byte of every dump.
                        fragment = f'<font color="{HLJS_NAME}">{ch}</font>'
                    _gutter_fragments[ch] = fragment
                ascii_pieces.append(fragment)
            out += "".join(ascii_pieces)
            out += _muted_pipe
            result_lines.append(out)
        elif line.startswith("... ("):
            result_lines.append(f"{_muted_open}{_esc(line)}</font>")
        else:
            result_lines.append(_esc(line))
    return "\n".join(result_lines)


# ── Data Helpers ────────────────────────────────────────────────────────────────────────


def _wrap_text(text: str, width: int) -> str:
    """Hard-wrap text to a specific width for HTML display.

    A break never lands between a character and a combining mark that follows
    it.  ``textwrap`` counts code points, so a detail value whose 41st code
    point is U+0301 COMBINING ACUTE ACCENT (an NFD-spelled symbol or field
    name, which is what a macOS-side tool writes into a coverage document)
    wrapped to a line OPENING with the mark, and the accent then landed on the
    first character of the next line instead of the one it belongs to.

    The rejoined line is one code point over ``width``, which is the cheaper
    trade than a character split across two rows.  This is not grapheme
    segmentation: counting extended clusters needs a table this package does
    not depend on, so the joiner-mediated and flag cases are covered by the
    two specific continuation rules below rather than by cluster counting.
    """
    lines: list[str] = []
    for line in _pane_lines(text):
        if len(line) > width:
            wrapped = textwrap.wrap(line, width, break_long_words=True, replace_whitespace=False)
            lines.extend(_rejoin_combining(wrapped))
        else:
            lines.append(line)
    return "\n".join(lines)


def _rejoin_combining(wrapped: list[str]) -> list[str]:
    """*wrapped* with every piece that opens on a combining mark closed back up.

    ``unicodedata.combining`` is the combining class, which is zero for the
    marks a real grapheme carries besides accents: a ZWJ (U+200D, Cf) and
    an emoji modifier (U+1F3FB, Sk) all have class zero, so a piece opening
    on one was left on its own line — a ZWJ that started a line joins
    nothing, an emoji modifier that started one re-colours the wrong glyph.
    A piece is rejoined when its first character is a combining mark, a
    format character, a modifier symbol, or a second Regional Indicator:
    a flag is two So code points with no mark between them, and a line that
    ends on an odd number of Regional Indicators leaves the next one its
    pair, so it rejoins that line rather than rendering as a letter. It also
    rejoins when it opens on a base character following a trailing ZWJ
    (the joiner-mediated half of an emoji sequence, where the cut landed
    after the joiner rather than before it).
    """
    out: list[str] = []
    for piece in wrapped:
        if not out:
            out.append(piece)
            continue
        if piece and _is_continuation(piece[0], out[-1]):
            out[-1] += piece
        else:
            out.append(piece)
    return out


def _is_continuation(char: str, previous: str = "") -> bool:
    """Whether *char* continues the grapheme the previous line ended.

    A base character after a trailing ZWJ is joined to it by the joiner
    itself, and a regional indicator after an odd run of regional
    indicators is the second half of a flag: both are checked against the
    tail of the previous line rather than against the character alone,
    because neither is a continuation in isolation. Mirrors the flag and
    joiner arms of ``reporting.truncate_text``.
    """
    if previous.endswith("\u200d"):
        return True
    # CR LF is one cluster: a piece opening on the LF rejoins the CR.
    if char == "\n" and previous.endswith("\r"):
        return True
    if unicodedata.combining(char):
        return True
    category = unicodedata.category(char)
    if category in ("Cf", "Mn", "Me", "Mc"):
        return True
    # Hangul Jamo syllables (see ``reporting._is_hangul_continuation``):
    # a vowel or final opening a piece rejoins the syllable it belongs to
    # rather than rendering as an isolated jamo glyph.
    if _reporting._is_hangul_continuation(char, previous[-1:]):
        return True
    # Emoji modifiers (skin tones) are Sk; they recolour the preceding emoji.
    if category == "Sk" and "\U0001f3fb" <= char <= "\U0001f3ff":
        return True
    # A Regional Indicator pairs with the one before it: a flag is two So
    # code points with no mark between them, so a second RI rejoins a line
    # that ends on an odd number of them.
    if 0x1F1E6 <= ord(char) <= 0x1F1FF:
        trailing = 0
        for prev in reversed(previous):
            if 0x1F1E6 <= ord(prev) <= 0x1F1FF:
                trailing += 1
            else:
                break
        return trailing % 2 == 1
    return False


def _esc_clean(s: str) -> bool:
    """Whether *s* carries none of ``html.escape``'s five specials.

    Five substring tests, not a regex search: each is a C substring scan
    that stops at its first hit, and the common clean text pays five short
    scans against the regex engine's setup plus one full scan.  No figure
    is claimed for the saving itself; the exactness is what is pinned
    (``tests/test_api.py``, ``TestEscFastPathMatchesHtmlEscape``): a clean
    text escapes to itself here exactly as ``html.escape`` spells it, and
    any text carrying a special takes the escape.  The test is the same
    five-way check the escape itself makes.
    """
    return "&" not in s and "<" not in s and ">" not in s and '"' not in s and "'" not in s


def _esc(text: object) -> str:
    """HTML-escape text for safe rendering."""
    s = text if type(text) is str else str(text)
    return s if _esc_clean(s) else _html_escape(s)


def _esc_strict(text: object) -> str:
    """HTML-escape text a strictly-encoded response body carries.

    The main page returns through ``fs_text_bytes``, which spells a lone
    surrogate back to its original byte, so ``_esc`` leaves one in place
    and the browser replaces the invalid byte: byte-faithful, and pinned
    by the highlighter fuzz campaign.  The fallback pages instead return
    an ``HTTPResponse`` body whose ``str`` Bottle encodes UTF-8 strictly,
    so the same surrogateescape filename byte (``coverage-GAME\\xdcFF.toml``)
    raised ``UnicodeEncodeError`` out of the 503 page.  Those pages go
    through here: a lone surrogate becomes U+FFFD, the ``server._plain``
    wire policy, and the rest of the escaping is ``_esc``'s.
    """
    s = text if type(text) is str else str(text)
    if not s.isascii():
        s = _SURROGATE_RE.sub("\ufffd", s)
    return s if _esc_clean(s) else _html_escape(s)


_MAX_RAW_READ = 1 << 20  # 1 MiB — more than any plausible function or data cell

# The panel's disassembly pane reads at most server.MAX_SLICE_SIZE bytes,
# the same bound api.py's /asm serves ``?size=`` at: the size reaching here
# is the document's own ``size`` column, and capstone expands a byte range
# into a Python object per instruction, so a document declaring 10**9
# turned one ?idx= request into tens of millions of objects.


def _get_raw_bytes(file_offset: int, size: int, target: str) -> bytes | None:
    """Read raw bytes from the target DLL using the shared DLL cache.

    Both ends of the range are refused, not only the start.  A negative
    ``size`` is a negative-index slice, which counts back from the END of the
    buffer: ``data[0:-4096]`` is the whole binary but its last 4096 bytes, so a
    document spelling a function's ``size`` as -4096 answered with tens of
    thousands of unrelated bytes as that function's "Original bytes" and Data
    Inspector, and a size of -1_000_000_000 asked the slice for a gigabyte
    while the bound above was applied to the negative number and left it
    negative.  ``rebrew.coverage.toml.Function.size`` is ``int | None`` with no
    floor, and this is the one tail both callers arrive at (the cell panel
    refuses a non-positive size of its own; the function panel hands the
    document's value straight through), so the refusal belongs here, beside
    the ``file_offset < 0`` check ``disasm._disassemble_loaded`` carries for
    the same reason.
    """
    # Both arguments are document columns at the function-panel call site
    # (``fn_data`` is handed through unchecked), so a string size raised
    # TypeError on the comparison and a float offset raised it at the
    # slice — a document spelling either lost the page, not the pane.
    # ``bool`` is an ``int`` subclass: ``True`` as a size is 1 byte of a
    # function that has none, not a size.
    if isinstance(size, bool) or isinstance(file_offset, bool):
        return None
    if not isinstance(size, int) or not isinstance(file_offset, int):
        return None
    if size <= 0:
        return None
    size = min(size, _MAX_RAW_READ)
    dll_data = load_dll(target)
    if dll_data is None:
        return None
    end = file_offset + size
    if file_offset < 0 or end > len(dll_data):
        return None
    return dll_data[file_offset:end]


def _shortest_float32(raw: bytes) -> str:
    """The shortest decimal that reads back as the float32 in *raw*.

    ``repr`` of the double it widens to is 49.20000076293945 for 49.2.
    """
    value = struct.unpack("<f", raw)[0]
    for digits in range(6, 9):
        short = float(f"{value:.{digits}g}")
        if struct.pack("<f", short) == raw:
            return repr(short)
    return repr(float(f"{value:.9g}"))


def _format_data_inspector(raw_bytes: bytes | None) -> str:
    """Format raw bytes as a Data inspector table (like the main UI)."""
    if not raw_bytes:
        return ""

    parts: list[str] = []
    parts.append(
        _section_heading("Data inspector")
        + '<table class="facts" width="100%" border="0" cellpadding="3" cellspacing="0">'
    )

    def _row(label: str, value: object) -> None:
        parts.append(
            f'<tr><th scope="row" width="35%">'
            f'<font size="2" color="{MUTED_COLOR}">{_esc(label)}</font></th>'
            f'<td><font face="{MONO_FONT}" size="2">{_esc(value)}</font></td></tr>'
        )

    b = raw_bytes
    for min_len, label, fmt in _INT_FMTS:
        if len(b) >= min_len:
            _row(label, str(struct.unpack_from(fmt, b)[0]))
    # Both spellings round-trip the stored value, as the dashboard's do.
    if len(b) >= 4:
        _row("float32", _shortest_float32(b[:4]))
    if len(b) >= 8:
        _row("float64", repr(struct.unpack_from("<d", b)[0]))

    null_terminated = b[:64].split(b"\x00")[0]
    ascii_str = "".join(chr(x) if 32 <= x < 127 else "." for x in null_terminated)
    if ascii_str:
        display = ascii_str if len(ascii_str) <= 40 else ascii_str[:37] + "..."
        _row("string (ascii)", display)

    parts.append("</table>")
    return "".join(parts)


def _cell_file_offset(cell: Mapping[str, Any], sec_data: dict[str, Any]) -> int | None:
    """Calculate file offset for a cell from its section metadata.

    None means "no file backing", which is a NULL fileOffset — the .bss shape
    the api.py /asm and /bytes endpoints answer 422 for.  A fileOffset of 0 is
    a real offset (a section at the head of the file) and is served as one by
    those endpoints, so it must not be lumped in with NULL here either; a falsy
    test dropped the whole Original bytes block for such a section.
    """
    if not sec_data:
        return None
    sec_file_offset = sec_data.get("fileOffset")
    if sec_file_offset is None:
        return None
    # ``int()`` of a float truncates silently (``int(1.5) == 1``), of a
    # string parses it, and of ``inf`` raises OverflowError: a cell or
    # section spelling its offset/size in any of those forms is a pane
    # with no bytes, not a wrong offset into the binary.  ``bool`` is an
    # ``int`` subclass with the same off-by-one-by-True problem.
    # ``cell.get("start") or 0`` would fold every falsy spelling (``False``,
    # ``""``, ``None``, ``0.0``) to ``0`` before the guards below could
    # refuse it, serving bytes at the section head for a cell that named
    # no plain-int start.  A missing start is the one spelling that
    # defaults (the test above pins ``{}`` -> fileOffset), so the default
    # is keyed on absence, not on falsiness.
    start = cell.get("start", 0)
    if isinstance(sec_file_offset, bool) or isinstance(start, bool):
        return None
    if not isinstance(sec_file_offset, int) or not isinstance(start, int):
        return None
    return sec_file_offset + start


def _format_va(val: int | str) -> str:
    """Format a VA value as hex string.

    ``server.hex_addr`` for every value that IS a number, so a document's
    negative ``va`` does not render as ``0x-0000001`` here while every other
    surface spells it as the unsigned bits of the same value. A well-formed
    ``0x``-prefixed string is passed through: it is a document's own spelling,
    and second-guessing one the writer chose is not this function's call. A
    prefixed spelling with the sign inside it (``0x-1``, the shape
    ``f"{v:08x}"`` puts on a negative) is the one exception: it is not a hex
    address, so it takes the same unsigned reading instead of reaching the
    panel verbatim beside the masked spellings every other surface carries.
    """
    if isinstance(val, bool):
        return str(val)
    if isinstance(val, int):
        return hex_addr(val)
    if not isinstance(val, str):
        return str(val)
    s = val
    if s.startswith(("0x", "0X")) and s[2:3] not in ("-", "+"):
        return s
    # A signed prefix (``-0x1``) and the signed-inside spelling (``0x-1``)
    # both name a negative address: strip the sign and the prefix in either
    # order, then let ``hex_addr`` take the unsigned reading.
    base = 10
    if s.startswith(("0x", "0X")):
        sign, digits = strip_sign(s[2:])
        base = 16
    else:
        sign, digits = strip_sign(s)
        if digits.startswith(("0x", "0X")):
            inner_sign, digits = strip_sign(digits[2:])
            sign *= inner_sign
            base = 16
    try:
        return hex_addr(sign * parse_ascii_int(digits, base))
    except ValueError:
        return s


def _filter_arg(filters: set[str]) -> str:
    """The quoted ``?filter=`` value for *filters* (no leading ``&filter=``).

    ``",".join(sorted(filters))`` was spelled at every URL build: the grid
    pills rebuild it per toggle (nine symmetric differences of one set), the
    section tabs per section, and the pager per page link, all from the same
    handful of states. Sorting and quoting the same set repeatedly is the
    redundant work this hoists: callers that already hold the value pass it
    through ``_build_url(filter_arg=...)`` instead of re-deriving it.
    """
    return fs_url_quote(",".join(sorted(filters)))


def _build_url(
    target: str,
    section: str,
    filters: set[str] | None = None,
    idx: int | None = None,
    search: str | None = None,
    page: int | None = None,
    status: str | None = None,
    view: str | None = None,
    *,
    filter_arg: str | None = None,
    _prefix: str | None = None,
) -> str:
    """Build the relative "?target=...&section=..." URL.

    Options that are ``None``, an empty set, or an empty string are omitted.
    ``idx`` is the exception: it is emitted whenever it is not ``None``, so
    cell index 0 keeps its ``&idx=0`` and the reader's position survives the
    round trip.  ``status`` is the function list's own criterion; the links
    that move between the top-level views carry it, so a reader who set it
    does not watch the list silently change under them by way of a section tab.
    ``view`` is the same idea for the view itself, and the omission is what
    makes it worth spelling out: a link that omits it is a link back to the
    grid, so every link a reader follows from inside the function list has to
    pass it, not only the ones that leave the list on purpose.
    """
    # ``_prefix`` is the pre-quoted ``?target=...&section=...`` for callers that
    # build many links for one page (the filter pills quote the same pair ten
    # times over); it must spell exactly what the two quotes below spell.
    url = (
        _prefix
        if _prefix is not None
        else "?target=" + fs_url_quote(target) + "&section=" + fs_url_quote(section)
    )
    if filter_arg is not None:
        if filter_arg:
            url += "&filter=" + filter_arg
    elif filters:
        url += "&filter=" + _filter_arg(filters)
    if idx is not None:
        url += "&idx=" + str(idx)
    if search:
        url += "&search=" + fs_url_quote(search)
    if page:
        url += "&page=" + str(page)
    if status:
        url += "&status=" + fs_url_quote(status)
    if view:
        url += "&view=" + fs_url_quote(view)
    return url


# ── SimpleTemplate: Page Layout ─────────────────────────────────────

#: The rules of the served page. The markup keeps its attributes (``bgcolor``,
#: ``width``, ``<font>``), so a browser that reads no CSS still gets a map and a
#: key in the right colors; everything here is what such a browser goes without.
_PAGE_CSS = """
*{box-sizing:border-box}
body{margin:0;word-spacing:.06em;text-rendering:geometricPrecision}
h1,h2,h3{margin:0;font-size:inherit}
input,select{min-height:24px;word-spacing:inherit;text-rendering:inherit}
pre,font[face^=JetBrains]{word-spacing:0}
a{color:inherit;padding:4px 0;text-decoration-color:var(--edge);text-underline-offset:3px}
/* WebKit leaves the space word-spacing adds out of an underline. */
@supports (hanging-punctuation:first){a{word-spacing:0}}
a:hover{text-decoration-color:currentColor}
a:focus,a:focus-visible,input:focus,select:focus,pre:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
#skip:not(:focus){position:absolute;width:1px;height:1px;padding:0;overflow:hidden;clip-path:inset(50%)}

#topbar{border-bottom:1px solid var(--line)}
#topbar .bar{display:flex;flex-wrap:wrap;align-items:center;gap:10px 20px;padding:12px 24px}
#topbar .bar>td{padding:0}
#topbar .grow{flex:1 1 auto}
#logo a{display:inline-flex;align-items:center;gap:10px;padding:0;text-decoration:none}
#section-tabs tr{display:flex;flex-wrap:wrap;gap:2px}
#section-tabs{padding:3px;border:1px solid var(--line);border-radius:8px;background:var(--raised)}
.tab,.key,.step{display:inline-flex;align-items:center;gap:6px;padding:0 7px;height:28px;border:1px solid transparent;border-radius:6px;text-decoration:none}
.tab:hover,.key[href]:hover,.step:hover{border-color:var(--control)}
.tab[aria-current],.key[aria-current]{border-color:var(--control-hover);background:var(--pressed);color:var(--ink)}
#controls form{display:flex;align-items:center;gap:6px;margin:0}
#controls input,#controls select{height:34px;border:1px solid var(--control);border-radius:6px;background:transparent;color:var(--ink);font:14px var(--sans);padding:0 11px}
#controls input:hover,#controls select:hover{border-color:var(--control-hover)}
#controls input[type=text]{flex:1 1 15rem;min-width:0;width:15rem;text-overflow:ellipsis}
#controls input[type=text]::placeholder{color:var(--muted);opacity:1}
#controls select{appearance:none;padding-right:30px;background:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='12' height='12' fill='none' stroke='%23b1c4ba' stroke-width='1.6'%3E%3Cpath d='m2 4 4 4 4-4'/%3E%3C/svg%3E") right 10px center no-repeat}
#controls option{background:var(--surface);color:var(--ink)}

#summary>tbody>tr>td{padding:20px 24px 0}
#stats{margin:0 0 12px;display:flex;flex-wrap:wrap;align-items:baseline;gap:2px 14px}
#stats b{font-variant-numeric:tabular-nums}
#stats font[size="3"],#panel-content p{line-height:1.45}
#progress-bar{height:12px;margin:0 1px;padding:3px;border-radius:6px;background:var(--glass);box-shadow:0 0 0 1px var(--bezel-edge)}
#progress-bar img{display:block;height:6px}
#filters{display:flex;flex-wrap:wrap;gap:4px 0;margin:12px 0 0 -7px;padding:0;list-style:none}
#filters>:first-child{margin-left:7px}
.key{padding:0 6px;color:var(--muted)}
.key b{color:var(--ink);font-weight:400}

#layout,#map,#grid-container,.card{table-layout:fixed}
#layout>tbody>tr>td{padding:20px 24px 0}
#map{width:calc(100% - 10px);margin:5px;border-radius:12px;background:var(--glass);color:var(--glass-ink);box-shadow:inset 0 0 0 1px var(--glass-line),inset 0 2px 3px rgb(0 0 0/70%),0 0 0 4px var(--bezel),0 0 0 5px var(--bezel-edge)}
#map>tbody>tr>td{padding:16px 16px 0}
#map-header{display:flex;flex-wrap:wrap;align-items:baseline;gap:4px 22px}
#map a:focus,#map a:focus-visible{outline-color:var(--glass-ink)}
.engraved{margin-right:6px;color:var(--glass-muted);font:600 11px var(--sans);letter-spacing:.08em;text-transform:uppercase}
#grid-container caption{padding:12px 0 14px;text-align:left}
#grid{border-spacing:2px;margin:0 auto}
#grid td{height:__CELL__px;padding:0;border-radius:5px}
#grid td:empty{height:0}
#grid a{display:block;height:__CELL__px;padding:0;border-radius:5px;background-image:linear-gradient(rgb(255 255 255/10%),rgb(0 0 0/14%));box-shadow:inset 0 0 0 1px rgb(255 255 255/7%)}
#grid a:hover{box-shadow:inset 0 0 0 1px var(--glass-ink)}
#grid #sel{border-radius:7px;outline:2px solid var(--glass-ink);outline-offset:1px}
#grid #sel table,#grid #sel td{border:0;border-spacing:0}
#grid a:hover::after,#grid a:focus-visible::after{position:fixed;z-index:1;left:0;bottom:0;max-width:100%;padding:8px 14px;border-top-right-radius:8px;background:var(--glass);box-shadow:0 0 0 1px var(--bezel-edge);color:var(--glass-ink);content:attr(aria-label);font:13px var(--mono);word-spacing:0;overflow-wrap:anywhere}
#pager{margin:10px auto 0}

.card{border:1px solid var(--line);border-collapse:separate;border-radius:8px;overflow:hidden}
.card-head{padding:12px 16px;border-bottom:1px solid var(--line)}
#panel-content{padding:16px}
#block{display:flex;flex-wrap:wrap;align-items:baseline;gap:4px 8px;margin:0 0 12px}
.facts>tbody{display:grid;grid-template-columns:repeat(auto-fill,minmax(min(100%,20rem),1fr));column-gap:28px}
.facts tr{display:flex;align-items:baseline;gap:12px;padding:6px 0;border-bottom:1px solid var(--line)}
.facts th,.facts td{padding:0;text-align:left}
.facts th{flex:none;width:8.5rem;font-weight:400}
.facts td{flex:1;min-width:0;overflow-wrap:anywhere}
#panes{display:flex;flex-wrap:wrap;gap:20px 16px;margin-top:20px}
.pane{flex:1 1 22.5rem;min-width:0}
.bytes{flex:1 1 37rem}
.pane-title{margin:0 0 8px;font-weight:600}
.listing{table-layout:fixed;border:1px solid var(--line);border-collapse:separate;border-radius:8px;overflow:hidden}
.listing td{padding:0}
pre{margin:0;padding:12px 14px;max-height:34rem;overflow:auto;font-family:inherit;font-size:12px;line-height:1.6;tab-size:4}
pre a{padding:0}
.pane>.facts{margin-top:16px}
.functions th,.functions td{padding:8px 12px 8px 16px;border-bottom:1px solid var(--line);text-align:left}
.functions tr:last-child td{border-bottom:0}
.scroll{overflow-x:auto}
#footer td{padding:20px 24px 24px}
#footer time{white-space:nowrap}

@media (max-width:75rem){
#grid{display:block;width:auto}
#grid>tbody{display:flex;flex-wrap:wrap;gap:2px}
#grid>tbody>tr{display:contents}
#grid>tbody>tr>td{display:block;max-width:100%}
#grid>tbody>tr>td:empty{display:none}
}
@media (max-width:48rem){
#topbar .bar{padding:12px 16px}
#topbar .grow{display:none}
#topbar .bar>td:has(#controls){flex:1 0 100%}
#controls,#controls tbody,#controls tr{display:block}
#controls td{display:block;padding:0 0 8px}
#controls td:empty{display:none}
#controls input[type=text],#controls select{flex:1 1 0;width:0}
#controls label{width:3.25rem}
.facts th{width:6rem}
#summary>tbody>tr>td,#layout>tbody>tr>td{padding:16px 16px 0}
#map>tbody>tr>td{padding:12px 12px 0}
#footer tr{display:flex;flex-direction:column;gap:8px;padding:16px}
#footer td{padding:0;text-align:left}
}
@media (forced-colors:active){a{forced-color-adjust:auto}#grid td,#grid a{forced-color-adjust:none}#grid a,#filters img{outline:1px solid CanvasText;outline-offset:-1px}#grid #sel a{outline:2px solid Highlight;outline-offset:-2px}#grid a:focus,#grid #sel a:focus{outline:2px solid Highlight;outline-offset:1px}.tab[aria-current],.key[aria-current]{border-color:Highlight}input,select{min-height:24px}}
@media (prefers-reduced-motion:reduce){html{scroll-behavior:auto!important}}
"""


def _lens_rules() -> str:
    """The rules that light a cell and etch its mark, one per map color.

    Keyed on the cell's own ``bgcolor`` rather than a class on each of the
    ~1,300 cells a page holds, and generated from :data:`COLORS` so a selector
    cannot name a color the map no longer paints. No halo: this page is for
    weak clients, and a shadow on every lit cell doubled its raster time.
    """

    def cells(colors: Iterable[str]) -> str:
        return "#grid td:is(" + ",".join(f'[bgcolor="{c}"]' for c in colors) + ")>a"

    light = (
        "radial-gradient(ellipse 100% 90% at 50% 45%,rgb(255 255 255/26%),"
        "transparent 60%,rgb(0 0 0/20%))"
    )
    ink = _GLASS_COLOR
    pictures = {
        "dot": f"radial-gradient(circle,{ink} 2px,transparent 2.5px) center/26px 100% space",
        "hatch": f"repeating-linear-gradient(-45deg,{ink} 0 1px,transparent 1px 5px)",
        "rule": f"linear-gradient({_GLASS_MUTED},{_GLASS_MUTED}) center/100% 1px no-repeat",
    }
    lit = [COLORS[state] for state in _LIT_STATES]
    rules = [f"{cells(lit)}{{background-image:{light}}}"]
    for state, mark in _LENS_MARKS.items():
        color = COLORS[state]
        # The title is the cell's only other fact: "<range> | <word> | <name>".
        only = '[title*="| SIZE_MISMATCH"]' if state == "size_mismatch" else ""
        under = f",{light}" if color in lit else ""
        rules.append(f"{cells([color])}{only}{{background:{pictures[mark]}{under}}}")
    return "".join(dict.fromkeys(rules))


#: The served page's ``<style>`` body: the tokens as custom properties, the
#: rules above with their line breaks taken out, and the lens rules.
_PAGE_STYLE = (
    ":root{color-scheme:dark;"
    + "".join(
        f"--{name}:{value};"
        for name, value in (
            ("ink", TEXT_COLOR),
            ("muted", MUTED_COLOR),
            ("accent", ACCENT_COLOR),
            ("surface", PANEL_COLOR),
            ("raised", RAISED_COLOR),
            ("pressed", _PRESSED_COLOR),
            ("line", BORDER_COLOR),
            ("edge", _CONTROL_LINE),
            ("control", _CONTROL_LINE),
            ("control-hover", _CONTROL_LINE_HOVER),
            ("glass", _GLASS_COLOR),
            ("glass-line", _GLASS_LINE_COLOR),
            ("glass-ink", _GLASS_INK),
            ("glass-muted", _GLASS_MUTED),
            ("bezel", _BEZEL_COLOR),
            ("bezel-edge", _BEZEL_EDGE_COLOR),
            ("sans", SANS_FONT),
            ("mono", MONO_FONT),
        )
    )
    + "}"
    + _PAGE_CSS.replace("__CELL__", str(_CELL_SIZE)).replace("\n", "")
    + _lens_rules()
)


# Every <table> in this page except five carries role="presentation".
#
# The retro look is nested layout tables, and a screen reader walking the page
# in table-navigation mode is read the chrome: a twenty-deep table of one-cell
# wrappers around the content, which is the WCAG 1.3.1 failure of presenting
# layout as structure. The ones that keep the table role because they have
# structure to relate are `#grid-container`, whose <caption> names the target
# the "[Skip to grid]" link lands on, the function list's inner table, whose
# <th scope="col"> headers head its columns, and the detail panel's
# label/value tables (Range/State, the function and global detail rows, and
# Annotations), whose <th scope="row"> headers head their value cells.
# role="presentation" on a <table> strips the implicit roles of its
# descendants too, so a <th scope="row"> inside one is announced as bare text
# and heads nothing. The Data inspector's table keeps its role the same way:
# its rows are _detail_rows-shaped <th scope="row"> labels, so it is the
# fifth, not the exception the count once named it.
_PAGE_SRC = r"""<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="color-scheme" content="dark"><title>recoverage · Potato Mode</title><style>{{!PAGE_STYLE}}</style><meta name="description" content="The recoverage coverage map as plain server-rendered HTML, for a browser without JavaScript."><meta name="theme-color" content="{{BG_COLOR}}"><meta property="og:type" content="website"><meta property="og:title" content="recoverage · Potato Mode"><meta property="og:description" content="The recoverage coverage map as plain server-rendered HTML, for a browser without JavaScript."><meta name="twitter:card" content="summary_large_image"><!-- The tab icon is the relumea mark as a data URI, because this page is served inline rather than from a static file. The share image is the shell's own card (``assets/og-image.svg``): the 32px tab icon scaled up previewed a shared link as a favicon. --><link rel="icon" href="{{R_LOGO_SVG}}"><meta property="og:image" content="/og-image.svg"><meta property="og:image:type" content="image/svg+xml"><meta property="og:image:width" content="1200"><meta property="og:image:height" content="630"><meta name="twitter:image" content="/og-image.svg"></head>
<body bgcolor="{{BG_COLOR}}" text="{{TEXT_COLOR}}" link="{{TEXT_COLOR}}" vlink="{{TEXT_COLOR}}" alink="{{TEXT_COLOR}}">
<font face="{{SANS_FONT}}">
<main>
<!-- Top Bar -->
<table role="presentation" id="topbar" width="100%" border="0" cellpadding="4" cellspacing="0" bgcolor="{{PANEL_COLOR}}">
  <tr>
    <td><a id="skip" href="#grid-container"><font size="2" color="{{MUTED_COLOR}}">[Skip to grid]</font></a></td>
  </tr>
  <tr class="bar">
    <td valign="middle" nowrap id="logo"><h1><a href="/"><img src="{{MARK_ON_DARK_SVG}}" width="24" height="24" border="0" alt="" decoding="async"><font face="{{SANS_FONT}}" size="5" color="{{TEXT_COLOR}}"><b>recoverage</b></font></a></h1></td>
    <td valign="middle">
      <table role="presentation" id="section-tabs" border="0" cellpadding="0" cellspacing="0"><tr>
      % for s_name, s_url, s_active, s_acc in section_tab_data:
        <td valign="middle"><a class="tab" href="{{s_url}}" {{!s_acc}}{{!(' aria-current="page"' if s_active else '')}}><font face="{{MONO_FONT}}" size="2" color="{{TEXT_COLOR if s_active else MUTED_COLOR}}" dir="auto">{{!'<b>' if s_active else ''}}{{s_name}}{{!'</b>' if s_active else ''}}</font></a></td>
      % end
      </tr></table>
    </td>
    <td class="grow"></td>
    <td valign="middle">
      <table role="presentation" id="controls" border="0" cellpadding="0" cellspacing="2"><tr>
        <td valign="middle" nowrap>
          <form id="search-form" action="/potato" method="GET"><input type="hidden" name="target" value="{{target}}"><input type="hidden" name="section" value="{{section}}">
          % if active_filters:
            <input type="hidden" name="filter" value="{{','.join(sorted(active_filters))}}">
          % end
          <!-- The view and the status criterion are the reader's own state, so
               the topbar's two forms carry them: submitting a search from the
               functions list used to land in the grid view instead, and a
               status-filtered list lost the filter to the same submit. -->
          % if view == "functions":
            <input type="hidden" name="view" value="functions">
          % end
          % if status_filter:
            <input type="hidden" name="status" value="{{status_filter}}">
          % end
          <label for="search-input"><font size="2" color="{{MUTED_COLOR}}">Search</font></label><input id="search-input" type="text" name="search" size="24" value="{{search_query}}" placeholder="Function name or address" accesskey="{{search_accesskey}}"> <input type="submit" value="Search"></form>
        </td>
        <!-- Spacer cells, not &nbsp; text: <form> is a block box, so a leading
             text node in the same cell pushed the form onto its own line and
             left the Search and Target groups on staggered baselines. -->
        <td width="12"></td>
        <td valign="middle" nowrap>
          <form id="target-form" action="/potato" method="GET">
            <input type="hidden" name="section" value="{{section}}">
          % if view == "functions":
            <input type="hidden" name="view" value="functions">
          % end
          % if status_filter:
            <input type="hidden" name="status" value="{{status_filter}}">
          % end
          % if search_query:
            <input type="hidden" name="search" value="{{search_query}}">
          % end
          % if active_filters:
            <input type="hidden" name="filter" value="{{','.join(sorted(active_filters))}}">
          % end
            <label for="target-select"><font size="2" color="{{MUTED_COLOR}}">Target</font></label><select id="target-select" name="target">
            % for t in targets:
              <option value="{{t['id']}}" {{"selected" if t['id'] == target else ""}}>{{t['name']}}</option>
            % end
            </select>
            <input type="submit" value="Show">
          </form>
        </td>
      </tr></table>
    </td>
    <td valign="middle" nowrap>
      % if functions_nav_url:
      <a href="{{functions_nav_url}}"><font size="2" color="{{TEXT_COLOR}}">Functions</font></a>&nbsp;&nbsp;
      % end
      % if grid_nav_url:
      <a href="{{grid_nav_url}}"><font size="2" color="{{TEXT_COLOR}}">Coverage map</font></a>&nbsp;&nbsp;
      % end
      <a href="{{spa_nav_url}}"><font size="2" color="{{TEXT_COLOR}}">Dashboard</font></a>
    </td>
  </tr>
</table>

<table role="presentation" id="summary" width="100%" border="0" cellpadding="14" cellspacing="0"><tr><td>
  % for doc in unreadable:
  <p><font size="2" color="{{FAIL_INK}}">Unreadable coverage document <b>{{doc['file']}}</b>: {{doc['error']}}</font></p>
  % end
  % if progress:
  <!-- The bar is one image stretched to the cell, so it fits any width; its
       alt text carries the figures for a reader who cannot see it. -->
  <p id="stats"><font size="6"><b>{{"{:.1f}".format(progress['coverage_pct_1dp'])}}%</b></font> <font size="3" color="{{MUTED_COLOR}}">of <font face="{{MONO_FONT}}" color="{{TEXT_COLOR}}">{{section}}</font> covered{{f", {progress['matched_fn_label']} of {progress['total_fn_label']} functions matched (EXACT or RELOC, library functions included)" if progress['total_fn'] else ''}}{{f", {progress['sec_size']:,}\N{NO-BREAK SPACE}bytes" if view == "functions" else ""}}</font></p>
  <div id="progress-bar"><img src="{{progress_bar_png}}" width="100%" height="6" border="0" alt="{{'{:.1f}'.format(progress['coverage_pct_1dp'])}}% covered, {{'{:,}'.format(progress['sec_size'])}} bytes{{f", {progress['matched_fn_label']}/{progress['total_fn_label']} functions matched" if progress['total_fn'] else ''}}" decoding="async"></div>
  % end
  <!-- The key to the map, and its filter: one lamp, one word and one count per
       state. UNDOCUMENTED, which no filter isolates, closes the list as plain text. -->
  <ul id="filters">
  % for fb_href, fb_label, fb_lamp, fb_active, fb_key, fb_title, fb_acc in filter_btn_data:
    % fb_count = key_counts.get(fb_key, "")
    <li><a class="key" href="{{fb_href}}" {{!fb_acc}} aria-label="{{fb_label}}{{' ' + fb_count if fb_count else ''}}, {{'on' if fb_active else 'off'}}"{{!(' aria-current="true"' if fb_active else '')}}>\\
    % if fb_lamp:
<img src="{{fb_lamp}}" width="16" height="16" border="0" alt="" decoding="async">\\
    % end
<font {{!'' if fb_key == '0' else 'face="' + MONO_FONT + '" '}}size="2">{{fb_label}}{{!' <b>' + fb_count + '</b>' if fb_count else ''}}</font></a></li>
  % end
  % if ground_count != "0":
    <li><span class="key"><img src="{{ground_key[0]}}" width="16" height="16" border="0" alt="" decoding="async"><font face="{{MONO_FONT}}" size="2">{{ground_key[1]}}{{!' <b>' + ground_count + '</b>' if ground_count else ''}}</font></span></li>
  % end
  </ul>
  % if search_query:
  <p><font size="2">{{"No function matches" if search_match_count == 0 else search_match_label + " for"}} &quot;{{search_query}}&quot;{{"." if search_match_count == 0 else ""}}</font>
  <a href="{{clear_search_url}}"><font size="2">Clear search</font></a></p>
  % end
</td></tr></table>

<table role="presentation" id="layout" width="100%" border="0" cellpadding="14" cellspacing="0">
  % if view == "functions":
  <tr>
    <td valign="top" width="100%">
      {{!functions_html}}
    </td>
  </tr>
    % else:
  <tr>
    <td valign="top" width="100%">
      <table role="presentation" id="map" width="100%" border="0" cellpadding="12" cellspacing="0" bgcolor="{{GLASS_COLOR}}">
        <tr><td id="map-header"><h2><font face="{{MONO_FONT}}" color="{{GLASS_INK}}" size="3">{{section}}</font></h2>
        % for fact, value in map_facts:
          <span>{{!f'<font class="engraved" color="{GLASS_MUTED}" size="2">{fact}</font> ' if fact else ''}}<font face="{{MONO_FONT}}" color="{{GLASS_INK}}" size="2">{{value}}</font></span>
        % end
        </td></tr>
        <tr><td>
          <table id="grid-container" tabindex="-1" border="0" cellpadding="0" cellspacing="0" bgcolor="{{GLASS_COLOR}}" width="100%">
          <!-- Labels the grid for the "[Skip to grid]" target, which lands here. -->
          <caption align="bottom"><font size="2" color="{{GLASS_MUTED}}">Blocks run in address order.</font></caption>
          <tr><td>
          {{!grid_html}}
          </td></tr></table>
        </td></tr>
      </table>
    </td>
  </tr>
  <tr>
    <td valign="top" width="100%">
      <table role="presentation" id="panel" class="card" width="100%" border="0" cellpadding="10" cellspacing="0" bgcolor="{{PANEL_COLOR}}">
        <tr><td id="panel-header" class="card-head" bgcolor="{{RAISED_COLOR}}"><h2><font size="3"><b>Block details</b></font></h2></td></tr>
        <tr><td id="panel-content" bgcolor="{{PANEL_COLOR}}" valign="top">{{!panel_html}}</td></tr>
      </table>
    </td>
  </tr>
    % end
</table>
<table role="presentation" id="footer" width="100%" border="0" cellpadding="8" cellspacing="0"><tr>
<td><font size="2" color="{{MUTED_COLOR}}">recoverage v{{version}}\\
% if db_mtime:
, coverage updated <time datetime="{{db_mtime_iso}}">{{db_mtime}}</time>
% end
</font></td>
<td align="center"><font size="2" color="{{MUTED_COLOR}}">{{!shortcuts_html}}</font></td>
<td align="right"><img src="{{MARK_ON_DARK_SVG}}" width="16" height="16" border="0" alt="" decoding="async"></td>
</tr></table>
</main>
</font></body></html>"""

#: The wire form of ``_PAGE_SRC``: its HTML comments are for the reader of
#: this module, not the browser, so they are stripped once at import,
#: mirroring the SPA shell (``ui._SHELL_COMMENT``).  Measured on the
#: synthetic fixture the comments were 5,881 of 49,672 bytes raw and
#: 1,430 of a 5,343-byte brotli-11 body.
_PAGE_SRC_WIRE = re.sub(r"<!--.*?-->", "", _PAGE_SRC, flags=re.DOTALL)

_PAGE_TPL = SimpleTemplate(source=_PAGE_SRC_WIRE)


def _shortcuts_html(
    section_tab_data: list[tuple[str, str, bool, _AccessKey]],
    filter_btn_data: list[tuple[str, str, str, bool, str, str, _AccessKey]],
) -> str:
    """The footer's line naming every accesskey the page handed out.

    An accesskey nobody can discover is a shortcut only the author knows, and
    the footer's reader is the one person who does not have the source in
    front of them.  The letters listed here are exactly the ones that were
    claimed, so a pill whose letter lost a collision is absent from both the
    markup and this line rather than listed and not working (WCAG 2.1.4).
    The browser picks the keys that go with a letter.
    """
    parts = [f"{SEARCH_ACCESSKEY.upper()} search"]
    parts.extend(
        f"{acc.letter.upper()} {name}" for name, _, _, acc in section_tab_data if acc.letter
    )
    parts.extend(
        f"{acc.letter.upper()} {title}"
        for _, _, _, _, _, title, acc in filter_btn_data
        if acc.letter
    )
    # A letter and what it opens stay on one line.
    listed = ", ".join(part.replace(" ", "\N{NO-BREAK SPACE}") for part in parts)
    return _esc("Access keys, with Alt (Alt+Shift in Firefox, Control+Option on a Mac): " + listed)


# ── SimpleTemplate: Detail Panel ────────────────────────────────────

_PANEL_SRC = r"""
% if not has_cell:
<p><font size="3"><b>{{"That block is no longer here" if stale_selection else "No block selected"}}</b></font></p><p><font color="{{MUTED_COLOR}}">{{"The coverage may have been rebuilt since the link was copied. " if stale_selection else ""}}{{("" if has_sibling_sections else "Check whether the build that wrote this target covered this section.") if no_blocks else "Select a block to see its C source, disassembly and original bytes."}}</font></p>
% else:
<p id="block"><font size="3"><b>Block {{idx}}</b></font>
% if prev_url:
<a class="step" href="{{prev_url}}" aria-label="Previous block"><font size="2">&laquo; Prev</font></a>
% end
% if next_url:
<a class="step" href="{{next_url}}" aria-label="Next block"><font size="2">Next &raquo;</font></a>
% end
</p>
<table class="facts" width="100%" border="0" cellpadding="3" cellspacing="0"><tr><th scope="row" width="28%"><font size="2" color="{{MUTED_COLOR}}">Range</font></th><td><font face="{{MONO_FONT}}" size="2">{{cell_range}}</font></td></tr><tr><th scope="row"><font size="2" color="{{MUTED_COLOR}}">State</font></th><td><font face="{{MONO_FONT}}" size="2" color="{{state_color}}"><b>{{state_label}}</b></font></td></tr>
% if cell_label:
<tr><th scope="row"><font size="2" color="{{MUTED_COLOR}}">Label</font></th><td dir="auto"><font face="{{MONO_FONT}}" size="2">{{cell_label}}</font></td></tr>
% end
% if parent_function:
<tr><th scope="row"><font size="2" color="{{MUTED_COLOR}}">Parent</font></th><td dir="auto"><font face="{{MONO_FONT}}" size="2"><a href="{{parent_url}}">{{parent_function}}</a></font></td></tr>
% end
% if funcs and fn_data:
{{!detail_rows_html}}
  % for tag, text in annotations:
    % tag_color = STATE_INK["near_match"] if tag == "BLOCKER" else MUTED_COLOR
<tr><th scope="row"><font size="2" color="{{tag_color}}">{{tag}}</font></th><td><font size="2">{{text}}</font></td></tr>
  % end
% elif funcs and gl_data:
{{!gl_detail_rows}}
% end
</table>
  % if not funcs:
<p><font color="{{MUTED_COLOR}}">No function in this block.</font></p>
    % if hex_dump_html:
<div id="panes"><div class="pane bytes">{{!hex_heading}}{{!hex_dump_html}}</div>
      % if inspector_html:
<div class="pane">{{!inspector_html}}</div>
      % end
</div>
    % end
  % elif fn_data:
<div id="panes">
    % if code_html:
<div class="pane">{{!c_heading}}{{!code_html}}</div>
    % end
    % if asm_html:
<div class="pane">{{!asm_heading}}{{!asm_html}}</div>
    % end
    % if bytes_html:
<div class="pane bytes">{{!bytes_heading}}{{!bytes_html}}</div>
      % if inspector_html:
<div class="pane">{{!inspector_html}}</div>
      % end
    % end
</div>
  % elif not gl_data:
<p><font color="{{MUTED_COLOR}}">relumea could not find {{fn_name}} in {{target}}.</font></p>
    % if bytes_html:
<div id="panes"><div class="pane bytes">{{!bytes_heading}}{{!bytes_html}}</div>
      % if inspector_html:
<div class="pane">{{!inspector_html}}</div>
      % end
</div>
    % end
  % end
% end
"""

_PANEL_TPL = SimpleTemplate(source=_PANEL_SRC)


# ── Rendering Logic ─────────────────────────────────────────────────


def _db_unavailable_page(broken: Sequence[Mapping[str, str]]) -> HTTPResponse:
    """503 HTML page for unreadable coverage in Potato Mode.

    ONE definition, so the page a reader gets is the same whichever tail
    answered: the connect guard in :func:`render_potato` raises it and
    :func:`handle_potato` returns it from the same exception.  The two inline
    copies it replaced had already drifted ("to create it" vs "to create or
    rebuild it").  The route's own ``except CoverageTomlError`` cannot fire
    today — :func:`render_potato` is the only reader of a document on this path
    and it converts the error itself — so the arm is the second tail to keep,
    not a second code path.

    The 500 page beside it (:data:`_RENDER_ERROR_BODY`) carries the same four
    things: a declared language, a charset, a title and a main landmark with
    one h1.  Neither uses the retro centring table the served page does, and
    :data:`_FALLBACK_PAGE_STYLE` is why: a ``<main>`` may not be a descendant
    of a ``<td>`` at any depth (ARIA in HTML), so
    a table-based page has no way to carry the landmark, and ``role="main"`` on
    the ``<body>`` is rejected the same way.  These pages are diagnostics rather
    than the retro surface a reader chooses, so they centre with a
    two-declaration flexbox and are valid documents instead of valid-looking
    ones.

    *broken* is :func:`server.unreadable_documents`: documents that exist and
    do not parse are named with their error, because "run the build" is the
    wrong advice for a file the build already wrote.  Both are document input
    and escaped.
    """
    if broken:
        items = "".join(
            f"<li><code>{_esc_strict(doc['file'])}</code>: {_esc_strict(doc['error'])}</li>"
            for doc in broken
        )
        cause = (
            f"<p>No coverage document could be read:</p><ul>{items}</ul>"
            "<p>Fix the reported project inputs or selected offline snapshots, then "
        )
    else:
        cause = (
            "<p>No coverage is available. Check the project configuration and target binaries "
            "or the selected offline snapshots, then "
        )
    return HTTPResponse(
        status=503,
        body=(
            _fallback_head("coverage unavailable")
            + f"<body><main>{_FALLBACK_MARK}<h1>Coverage unavailable</h1>{cause}"
            '<a href="/potato">retry Potato Mode</a> or '
            '<a href="/">open the dashboard</a>.</p></main></body></html>'
        ),
        headers={"Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store"},
    )


def _no_data_page(target: str, error: str | None) -> str:
    """The page a target the project declares but nothing has built answers.

    A function rather than an inline literal, so ``tools/lint_html.py`` can
    validate it the way it validates the other two: a document that only ever
    reaches a reader on a status no successful fetch sees is a document no gate
    sees, and the 500 page this file keeps beside it is exactly the one that
    shipped unvalidated.  The target id is escaped, and it is a value rebrew
    names out of a PE image, so it is untrusted input like every other value
    read from a document.

    *error* is why the target's document did not load, or None when there is
    no document: the two need different fixes, so the page names the one that
    applies.
    """
    if error is None:
        cause = "Check the target configuration and binary, or pick"
    else:
        cause = (
            f"Coverage inputs for {_esc_strict(target)} cannot be read: {_esc_strict(error)}. "
            "Fix the reported inputs, or pick"
        )
    return (
        _fallback_head(f"no data for {_SURROGATE_RE.sub('\ufffd', target)}")
        + f"<body><main>{_FALLBACK_MARK}<h1>No data for target {_esc_strict(target)}</h1>"
        f'<p>{cause} a built target from <a href="/potato">Potato Mode</a> or '
        '<a href="/">the dashboard</a>.</p></main></body></html>'
    )


#: The page a render failure answers with.  A module constant rather than a
#: literal inside the handler, so ``tests/test_fuzz.py`` pins the exact bytes
#: against this one definition instead of a restatement of it that can drift.
#: The shape it replaces, a bare ``<html><body>``, is a document a screen reader reads as an untitled page in an unknown language with
#: nothing to navigate (WCAG 1.3.1 / 2.4.2 / 3.1.1).  The detail itself belongs
#: in the log line, never in the body.
_RENDER_ERROR_BODY = (
    _fallback_head("internal server error")
    + f"<body><main>{_FALLBACK_MARK}<h1>Internal server error</h1>"
    "<p>Potato Mode could not render this page. The server log has the cause. "
    '<a href="/potato">Retry</a> or <a href="/">open the dashboard</a>.</p>'
    "</main></body></html>"
)


def render_potato(
    parsed_url: ParseResult,
    snap: tuple[int, int] | None = None,
    mtime_ns: int | None = None,
) -> str:
    """Render the Potato Mode page for *parsed_url*'s query string.

    Raises the 503 page from :func:`_db_unavailable_page` when the coverage
    documents cannot be read; the route below does not catch it, so it leaves
    the route as a response rather than a render error.

    *snap* and *mtime_ns* are the route's just-taken change token and
    newest-document stamp, threaded in so one page does not scan the
    coverage directory twice for the same facts (once for the ETag, once
    here).  They are taken with the same before-the-read ordering below,
    so every memo this render publishes keys and rechecks exactly as it
    did when it took them itself; ``None`` keeps the take-here default
    every direct caller gets.
    """
    qs = parse_qs(
        parsed_url.query,
        keep_blank_values=True,
        encoding="utf-8",
        # ``surrogateescape``, the inverse of fs_url_quote above: a target id
        # whose name the filesystem held as a byte outside UTF-8 is written
        # into every link as one escape (``GAME%FF``), and the default
        # ``replace`` decoded that escape to U+FFFD instead.  The page then
        # resolved no target at all, and the ids that did differ stopped
        # being distinguishable.  ``path_param`` spells the same rule for
        # the API's own segments.
        errors="surrogateescape",
    )
    target = qs.get("target", [""])[0]
    # ASCII trim only, like the API's ?section=: a section name is a
    # document value, so a Unicode space at its edge is part of the name.
    section = strip_ascii_whitespace(qs.get("section", [".text"])[0])
    filter_str = ",".join(qs.get("filter", [""]))
    active_filters = _parse_filters(filter_str)
    idx_str = qs.get("idx", [""])[0]
    search_query = strip_ascii_whitespace(qs.get("search", [""])[0])
    # The same cap the API list applies, for a reason that bites harder here:
    # the term is copied into the href of EVERY cell on the page, so the work
    # a render does with it scales with the page (up to _GRID_PAGE_ROWS *
    # _MAX_GRID_COLUMNS cells) rather than with the number of rows compared.
    # An uncapped term is only a per-row comparison on /functions; here one
    # request line is enough to ask for a page of hundreds of megabytes.
    search_query = truncate_graphemes(search_query, MAX_SEARCH_CHARS)
    view = qs.get("view", [""])[0]
    sort_key = qs.get("sort", ["va"])[0]
    status_filter = qs.get("status", [""])[0]
    page_str = qs.get("page", [""])[0]

    # The render's change token, taken BEFORE the snapshot is loaded.  Every
    # memo this render publishes is keyed on it, and a payload may only be filed
    # under a fingerprint that is not newer than the rows it was read from.  A
    # stat taken after the read cannot say that: a rebuild committing between
    # the read and the stat leaves both the key and the re-check reporting the
    # new fingerprint while the rows are the old build's, so the stale payload
    # is cached under the new key and served until the next rebuild.  Same order
    # api.handle_api_stats and api.handle_api_data use.
    if snap is None:
        snap = _snapshot_db_mtime()
    try:
        # The target default is resolved BEFORE the snapshot, and both come from
        # the same read: the SPA prefers ?target=, then a localStorage choice,
        # then /api/targets[0].  Potato Mode honours ?target= and otherwise
        # takes the first target, so the two surfaces agree on the first target
        # unless localStorage names a different one.  Loading the snapshot
        # first and defaulting afterwards rendered the empty document for the
        # empty target name — a "no data" page on a project with data.
        targets = resolve_targets(snap)
        if not target and targets:
            target = targets[0]["id"]
        coverage = coverage_for(target)
    except CoverageTomlError as exc:
        # The cause rides on the line: a missing directory, a malformed
        # document and a broken project file all land here, and the operator
        # cannot tell them apart from the path alone.  Mirrors
        # server.db_unavailable_err, which logs the same pair for the API.
        _log_db_unavailable(exc, method=request.method, path=request.path, route="/potato")
        # Signal failure, not a 200 page: monitoring and scripts must see the
        # outage (same contract as the API's 503 db_unavailable).
        raise _db_unavailable_page(unreadable_documents()) from None

    # ONE frozen snapshot for the whole render.  A Potato page reads metadata,
    # sections, cells, functions, globals and (for the detail panels)
    # verify_results, and takes long enough doing it — the grid is the most
    # expensive render in the package — that a metadata update or portable export committing
    # midway is a real window.  The snapshot's immutability is the pin the read
    # transaction used to provide: the page cannot pair one build's section rows
    # with the next build's cells.
    return _render_potato_inner(
        coverage,
        target,
        section,
        targets=targets,
        snap=snap,
        mtime_ns=mtime_ns,
        active_filters=active_filters,
        idx_str=idx_str,
        search_query=search_query,
        view=view,
        sort_key=sort_key,
        status_filter=status_filter,
        page_str=page_str,
    )


# ── HTTP surface ───────────────────────────────────────────────────
#
# The /potato route lives with the renderer it serves, not in recoverage.ui:
# the handler's only job is ETag + cache policy around render_potato.


@app.get("/potato")
def handle_potato() -> bytes | Any:
    """Render the Potato Mode page: the dashboard as pure-HTML tables.

    Same coverage documents as the SPA, no JavaScript; revalidates on the
    coverage snapshot's fingerprint like ``/data`` and ``/asm`` do.
    """
    # Before the ETag check, which raises a bare 304: the cookie rides on the
    # 200 the first visit gets, and a repeat already has it.  Every href on the
    # page is relative, so without this a reader who arrived at
    # /potato?token=... lost the credential on their first click.
    set_auth_cookie()
    try:
        # The coverage-document fingerprint (see snapshot_db_mtime), not raw
        # st_mtime: a rebuild that rewrote any target's document must still
        # mint a new ETag or browsers keep a stale 304.  Same contract as
        # /data, /asm, /bytes.  The newest mtime joins it because the footer
        # renders it: the fingerprint keys on content, so a rebuild that wrote
        # the same bytes keeps it, and a 304 would keep the previous build's
        # "coverage updated" stamp.
        qs = request.query_string
        if isinstance(qs, bytes):
            # ``surrogateescape``, the inverse of ``fs_url_quote``: a target
            # id the filesystem held as a byte outside UTF-8 reaches the
            # ETag in the same spelling ``render_potato`` parses it under
            # (``parse_qs`` with the same handler), not as U+FFFD for the
            # one and the surrogate for the other.
            qs = qs.decode("utf-8", errors="surrogateescape")
        # Redact token from ETag input so query-string ETag doesn't leak it.
        if "token=" in qs:
            qs = "&".join(p for p in qs.split("&") if not p.startswith("token="))
        # Taken once and threaded into the render below: the token and the
        # newest mtime are the ETag's inputs and the render's memo key and
        # footer stamp, and rescanning the coverage directory for the
        # second copy paid a glob+stat per document a page that had just
        # paid it for the validator.
        snap = _snapshot_db_mtime()
        newest_ns = _newest_mtime_ns()
        etag = etag_or_304(
            snap,
            newest_ns,
            tuple(binary_stamp(t) for t in db_target_ids()),
            qs,
        )
        # fs_text_bytes, not a bare encode: the page embeds the target id in
        # its title, its nav and every cell's href, so a name the filesystem
        # spelled in a byte outside UTF-8 reaches here holding its U+DCFF and
        # the strict encode raised — a 500 on the page that was otherwise
        # renderable, over the same value every digest in this package already
        # reads as a value rather than an error.
        body = fs_text_bytes(render_potato(urlparse(request.url), snap, newest_ns))
        # Every other DB-derived response carries an explicit cache policy;
        # /potato was the one surface sent with none, which leaves the browser
        # free to apply heuristic freshness and a shared cache free to store
        # and replay a page that may have been rendered for a token-bearing
        # client.  CACHE_REVALIDATE keeps the ETag's cheap 304s while forcing
        # revalidation before every reuse.  Vary: Accept-Encoding is why:
        # the body is content-negotiated (br/zstd/gzip), so a shared cache
        # keyed without it could hand a brotli body to a client that accepted
        # none — the same rule every other negotiated body here follows,
        # /data and /stats included.
        resp_body = _compressed(
            body,
            "text/html; charset=utf-8",
            Cache_Control=CACHE_REVALIDATE,
            Vary="Accept-Encoding",
        )

    except CoverageTomlError as exc:
        # Transition-logged like every other 503 (server._log_db_unavailable):
        # a broken document fails every /potato render with the same cause, so
        # a per-request WARNING (or a per-request traceback) floods the log for
        # the whole outage.  First failure at WARNING with the cause, repeats
        # at DEBUG, one INFO recovery line when coverage reads again.
        _log_db_unavailable(exc, method=request.method, path=request.path, route="/potato")
        return _db_unavailable_page(unreadable_documents())
    # json.JSONDecodeError needs no entry: it subclasses ValueError.
    except OSError, ValueError, KeyError, TypeError:
        _log.exception(
            "Potato mode render failed serving %s %s",
            _log_safe(request.method),
            _log_safe(request.path),
            extra=request_log_fields(500),
        )
        return HTTPResponse(
            status=500,
            body=_RENDER_ERROR_BODY,
            headers={"Content-Type": "text/html; charset=utf-8", "Cache-Control": CACHE_NO_STORE},
        )

    if etag:
        response.set_header("ETag", etag)
    return resp_body


#: The per-section descriptor table and the metadata blob every Potato render
#: reads, memoized per DB snapshot.  Same self-invalidating contract as
#: :data:`_GRID_CACHE` and :data:`_POTATO_STATS_CACHE`, which are keyed on the
#: render's own change token for the reason :func:`_load_grid_cells` documents.
#: Entries are read-only after publication: the grid, the panel, the progress
#: bar and the section list all only read them, and the one caller
#: (``_render_potato_inner``) is the sole owner for the life of the render.
_SECTION_DATA_CACHE: dict[
    tuple[int, int, str],
    tuple[dict[str, dict[str, Any]], dict[str, Any]],
] = {}
_SECTION_DATA_CACHE_LOCK = threading.Lock()
_SECTION_DATA_CACHE_MAX = 4


def _copy_section_data(
    cached: tuple[dict[str, dict[str, Any]], dict[str, Any]],
) -> tuple[dict[str, dict[str, Any]], dict[str, Any]]:
    """A caller-owned copy of a memoized ``(sections, data)`` pair.

    The descriptors are copied with their ``summary`` and ``cells`` arms,
    and the metadata blob is copied to the depth it actually holds, so no
    assignment a caller makes reaches the filed objects.  A shallow copy of
    the blob left its ``summary``/``paths`` values (and the lists ``_plain``
    thawed into them) shared with the memo, and a caller mutating one raced
    every concurrent reader of the filed copy.
    """
    sections, data = cached
    copied_sections = {
        name: {
            **descriptor,
            "cells": list(descriptor.get("cells") or ()),
            **(
                {"summary": copy_json_value(descriptor["summary"])}
                if isinstance(descriptor.get("summary"), dict)
                else {}
            ),
        }
        for name, descriptor in sections.items()
    }
    return copied_sections, cast("dict[str, Any]", copy_json_value(data))


def _load_section_data(
    coverage: CoverageSnapshot,
    *,
    snap: tuple[int, int] | None,
) -> tuple[dict[str, dict[str, Any]], dict[str, Any]]:
    """The section descriptors and metadata blob for *coverage*, memoized.

    Each non-``.text`` descriptor carries its ``summary``
    (:func:`server.section_summary`), which walks EVERY cell of the section to
    count the function names those cells carry.  That is the whole
    cost of this call, and it is a pure function of the frozen snapshot, yet it
    ran once per render while the two things computed immediately after it
    (:data:`_GRID_CACHE` and :data:`_POTATO_STATS_CACHE`) were memoized: a
    filter-pill click, a pager click or a search submit re-walked a ``.rdata``
    or ``.rsrc`` of tens of thousands of cells to produce a dict it then
    discarded.  *snap* is the render's change token, taken before the snapshot
    was pinned, and the publish re-checks it for the reason
    :func:`_load_grid_cells` documents.
    """
    key = (*snap, coverage.target) if snap is not None else None
    if key is not None:
        with _SECTION_DATA_CACHE_LOCK:
            cached = _SECTION_DATA_CACHE.get(key)
            if cached is not None:
                _metrics.touch(_SECTION_DATA_CACHE, key)
        # Counted here, at the memo read, as the ``/stats`` memo is in
        # ``api.handle_api_stats``: ``/api/health``'s ``caches`` block names
        # the reads the handlers actually served from, Potato included.
        if cached is not None:
            _metrics.CACHES.hit(_metrics.POTATO_CACHE)
        else:
            _metrics.CACHES.miss(_metrics.POTATO_CACHE)
        if cached is not None:
            # The memo's objects are shared across request threads, so a
            # caller mutating its result would corrupt every later render
            # (and race a concurrent reader).  Hand out copies: the
            # descriptors and their summaries are per-section small, and
            # the metadata blob's mutable arms are copied one level down,
            # which is as deep as any reader reaches.
            return _copy_section_data(cached)

    data: dict[str, Any] = load_metadata(coverage)

    sections: dict[str, dict[str, Any]] = {}
    for name, section in coverage.sections.items():
        sections[name] = {
            "name": name,
            "va": section.va,
            "size": section.size,
            "fileOffset": section.file_offset,
            "columns": section.columns,
            "cells": [],
        }
        if name != ".text":
            sections[name]["summary"] = section_summary(section)
    # PE load order (ascending VA), matching the SPA's sectionNames sort: the
    # section carrying the work (.text) leads instead of trailing an
    # alphabetical row.  Sections without a VA sort last, behind every real
    # address.  Only a plain int ranks by its value: ``int()`` of a float
    # truncates (1.9 ties with 1), of inf/nan raises, and of a bool reads
    # True as 1 -- the funnel every other VA reader here takes, so a
    # wrong-typed va ranks with the missing instead of ordering wrong. Several
    # sections at VA 0 rank with the missing too: an ELF file writes 0 for a
    # section it does not load.
    unloaded = sum(type(row["va"]) is int and row["va"] == 0 for row in sections.values()) > 1

    def _load_order(row: Mapping[str, Any]) -> int:
        va = row["va"]
        return va if type(va) is int and not (unloaded and va == 0) else 1 << 64

    sections = dict(sorted(sections.items(), key=lambda kv: _load_order(kv[1])))

    # Publish guard: snap was taken before pinning, so a rebuild landing
    # during the build must not file this payload under the old key.
    # The re-check reads the directory a second time; reusing the
    # pre-build token would file a payload built from partly stale
    # input under a fingerprint newer than it.  Kept deliberately.
    if key is not None and _snapshot_db_mtime() == snap:  # review-loop: keep
        with _SECTION_DATA_CACHE_LOCK:
            _metrics.evict_oldest(_SECTION_DATA_CACHE, _SECTION_DATA_CACHE_MAX)
            _SECTION_DATA_CACHE[key] = (sections, data)
        # Published: the caller gets its own copy, not the filed objects.
        return _copy_section_data((sections, data))
    return sections, data


def _db_updated_stamp(mtime_ns: int | None = None) -> tuple[str, str]:
    """``(label, iso)`` for the newest document mtime, from ONE directory scan.

    The two renderings are the same instant read twice, and the read behind
    them (``server._newest_mtime_ns``) is a full ``glob`` plus a ``stat`` per
    coverage document.  Rendering them independently meant a single Potato
    page walked the coverage directory twice for one footer, so a page whose
    markup is already the expensive part also paid two directory scans it had
    no reason to repeat.
    """
    if mtime_ns is None:
        mtime_ns = _newest_mtime_ns()
    if mtime_ns is None:
        return "", ""
    # Both arms from their field-formatters, not ``strftime``: a C runtime
    # that does not zero-pad ``%Y`` (Windows) would spell the clamped
    # year-1 extreme unpadded here while ``_db_updated_label`` beside it
    # (and the ISO arm) pad, so the visible label and the footer's
    # machine-readable instant would name different years for one stamp.
    return (_db_updated_label(mtime_ns), _db_updated_iso(mtime_ns))


def _db_updated_label(mtime_ns: int | None) -> str:
    """The newest coverage-document mtime as "YYYY-MM-DD HH:MM UTC" ("" with no DB).

    A rebuild rewrites one document per target, so the footer reads the newest
    of them; reading any single one would display a stale instant for a target
    that did not move (same contract as snapshot_db_mtime, rendered as
    wall-clock time instead of folded into an opaque change token).

    Truncating to the minute, and the conversion truncating rather than
    rounding (see server.mtime_ns_to_utc), together mean the stamp never runs
    ahead of the served data: a rebuild landing in the last microsecond of a
    minute reads as the minute it started in, not the one it has not reached.

    The visible text is a fixed pattern on purpose: this page carries its own
    English copy in the markup and is served to a reader whose locale the
    server never learns (``Accept-Language`` names a preference, not a format,
    and Python has no locale-aware formatter in the stdlib). :func:`
    _db_updated_iso` carries the same instant in a form a reader's own tooling
    can re-render, which the footer's ``<time datetime>`` publishes.

    Takes the instant rather than reading it: the caller walks the coverage
    directory once and hands the same value to both renderings, so a rebuild
    landing between two walks cannot file the label and the ``datetime``
    attribute under different builds.
    """
    if mtime_ns is None:
        return ""
    instant = mtime_ns_to_utc(mtime_ns)
    # Formatted from the fields, not ``strftime``: a C runtime that does not
    # zero-pad ``%Y`` (Windows) would render the clamped year-1 extreme as
    # "1-01-01 ..." while ``_db_updated_iso`` beside it pads, so the label and
    # the machine-readable instant would disagree on the same footer.
    return (
        f"{instant.year:04d}-{instant.month:02d}-{instant.day:02d} "
        f"{instant.hour:02d}:{instant.minute:02d} UTC"
    )


def _db_updated_iso(mtime_ns: int | None) -> str:
    """The same instant as :func:`_db_updated_label`, in ISO 8601 ("" with no DB).

    Truncated to the minute for the same reason and from the same read of the
    same documents, so the two cannot disagree: the footer's ``<time>``
    element carries this as its machine-readable value beside the label a
    reader sees, and a consumer that re-renders the instant in a locale gets
    the one the truncation names rather than one recovered from the text.
    """
    if mtime_ns is None:
        return ""
    return mtime_ns_to_utc(mtime_ns).replace(second=0, microsecond=0).isoformat()


# Potato mode re-derived the grid input on EVERY page render: a per-cell JSON
# projection plus a full-list merge pass dominated each request even though
# the snapshot beneath them was already memoized — every filter toggle,
# search, and pager click re-paid it.  Cache the derived (projected, merged) pair instead, keyed by the
# snapshot fingerprint + target + section + column count: a rebuild changes
# the fingerprint and misses, so the cache self-invalidates with the same
# contract as /data's memo.  Entries are read-only after publication (grid,
# pager, and panel only read them), so sharing across requests/threads is
# safe; each retained entry costs roughly what one render already allocated
# transiently, and _GRID_CACHE_MAX bounds retention across rebuilds.  The key is
# carried in the value so a derived memo can adopt the exact one this payload
# was filed under instead of re-deriving it from a fresh stat.
_GridKey = tuple[int, int, str, str, int]
#: One filed grid cell: a read-only view over the dict ``cell_json`` built,
#: with its ``functions`` list frozen to a tuple at the same moment.  The
#: payload is filed once per rebuild and then read by every render until the
#: next one, and copying 40k cell dicts per warm render was the render;
#: consumers only read
#: (``_merge_cells`` builds fresh dicts for the runs it emits, the lattice
#: builder and the panel read scalar fields), so the filed object itself is
#: handed out and the proxy is what stops a writer corrupting it for every
#: later reader.  Absent ``functions`` stays absent, exactly as ``cell_json``
#: spelled it; an empty/absent list needs no tuple.
_GridCell = Mapping[str, Any]  # noqa: TID255 -- alias reads lazy Mapping at module load, by design (see _GridKey above)


class _FrozenCells(list[_GridCell]):
    """A filed grid payload: a list that refuses every write.

    The memo hands the filed object itself to every render (warm and cold
    alike), so a plain list let the building thread — which receives the
    same object back from the publish arm — append entries every concurrent
    reader then iterates.  The cells inside are read-only proxies, but the
    outer lists were plain ``list`` objects handed to every concurrent
    render thread: one ``append``/``sort``/item assignment from any reader
    would corrupt the memo every later render reads (and tear a concurrent
    reader's binary search or iteration mid-flight).  Subclassing ``list``
    keeps the equality and slicing the consumers and tests already rely on
    (``== []``, ``== [...]``, ``cells[a:b]``) while every mutator raises; a
    slice is a fresh plain list the caller owns outright, and equality with
    a plain list is ``list`` equality, so the filed form reads exactly like
    the list it replaces.
    """

    # Mutators that return a value (`pop`) are spelled out instead of
    # aliased to one helper: the alias's ``None`` return is an incompatible
    # override ty rightly refuses, and each spelling says what it refuses.
    @override
    def append(self, _obj: _GridCell) -> None:
        raise TypeError("filed grid cells are read-only")

    @override
    def extend(self, _iterable: Any) -> None:
        raise TypeError("filed grid cells are read-only")

    @override
    def insert(self, _index: Any, _obj: _GridCell) -> None:
        raise TypeError("filed grid cells are read-only")

    @override
    def pop(self, _index: int = -1) -> _GridCell:  # ty: ignore[incompatible-method-override]
        raise TypeError("filed grid cells are read-only")

    @override
    def remove(self, _obj: _GridCell) -> None:
        raise TypeError("filed grid cells are read-only")

    @override
    def clear(self) -> None:
        raise TypeError("filed grid cells are read-only")

    @override
    def sort(self, *, key: Any = None, reverse: bool = False) -> None:
        raise TypeError("filed grid cells are read-only")

    @override
    def reverse(self) -> None:
        raise TypeError("filed grid cells are read-only")

    @override
    def __setitem__(self, _index: Any, _obj: Any) -> None:
        raise TypeError("filed grid cells are read-only")

    @override
    def __delitem__(self, _index: Any) -> None:
        raise TypeError("filed grid cells are read-only")

    @override
    def __iadd__(self, _iterable: Any) -> _FrozenCells:
        raise TypeError("filed grid cells are read-only")

    @override
    def __imul__(self, _n: int) -> _FrozenCells:  # ty: ignore[incompatible-method-override]
        raise TypeError("filed grid cells are read-only")


# The filed payloads are ``_FrozenCells`` (see above).  Consumers take
# ``Sequence[_GridCell]`` and only read, index and slice.
_GRID_CACHE: dict[_GridKey, tuple[_FrozenCells, _FrozenCells, _GridKey]] = {}
_GRID_CACHE_LOCK = threading.Lock()
_GRID_CACHE_MAX = 4


def _freeze_grid_cells(
    cells: list[dict[str, Any]] | tuple[_GridCell, ...] | list[_GridCell],
) -> _FrozenCells:
    """The filed form of one freshly built grid payload (see ``_GridCell``).

    Runs once per rebuild, never per render: a non-empty ``functions`` list
    becomes a tuple so the one mutable value in a cell cannot be appended
    to through the filed dict, and each cell becomes a ``MappingProxyType``
    so no assignment reaches it at all.  A cell whose ``functions`` is
    already a tuple (a merged row over frozen input) keeps it.
    """
    out: list[_GridCell] = []
    append = out.append
    for cell in cells:
        functions = cell.get("functions")
        frozen = (
            {**cell, "functions": tuple(functions)}
            if functions and type(functions) is not tuple
            else cell
        )
        # Already a proxy (a merged row over frozen input): wrapping again
        # is harmless but copies nothing; keep the filed view itself.
        append(frozen if type(frozen) is MappingProxyType else MappingProxyType(frozen))
    return _FrozenCells(out)


def clear_cells_cache() -> None:
    """Clear the memoized potato grid payloads (called on DB rebuild)."""
    with _GRID_CACHE_LOCK:
        _GRID_CACHE.clear()
    with _COVERAGE_MAP_LOCK:
        _COVERAGE_MAP_CACHE.clear()
    with _PARENT_INDEX_LOCK:
        _PARENT_INDEX.clear()
    with _POTATO_STATS_CACHE_LOCK:
        _POTATO_STATS_CACHE.clear()
    with _SECTION_DATA_CACHE_LOCK:
        _SECTION_DATA_CACHE.clear()


def _load_grid_cells(
    coverage: CoverageSnapshot,
    section: str,
    grid_columns: int,
    *,
    snap: tuple[int, int] | None,
) -> tuple[_FrozenCells, _FrozenCells, _GridKey | None]:
    """Return ``(cells, merged_cells, key)`` for *section*, memoized per DB snapshot.

    Only the requested section's JSON is fetched and decoded — sibling
    sections never render cells, so materializing their multi-MB payloads
    was pure waste.

    *snap* is the caller's change token over the coverage documents, taken
    BEFORE the snapshot this cursor reads through was pinned
    (:func:`render_potato`).
    It is the key's fingerprint, and the publish below re-checks it, which is
    what keeps a payload read through an older snapshot from being filed under
    a newer fingerprint: a rebuild that commits mid-render moves the token, the
    re-check fails, and nothing is memoized.  Deriving the fingerprint here
    instead would read the post-rebuild value on both sides of that comparison
    and cache the stale rows under the key that supersedes them.

    *key* is the memo key the pair was filed under, which is ``None`` when the
    caller passed no change token.  The render path always has one: an
    unreadable document answers 503 before this is reached.  It travels with
    the cells so a
    caller deriving anything else from them — the panel's parent index, see
    :func:`_parent_index` — files its own memo under the SAME key rather than
    re-deriving one from a fresh stat, which a rebuild landing in between would
    let disagree with the payload it describes.
    """
    key = (*snap, coverage.target, section, int(grid_columns)) if snap is not None else None
    if key is not None:
        with _GRID_CACHE_LOCK:
            cached = _GRID_CACHE.get(key)
            if cached is not None:
                _metrics.touch(_GRID_CACHE, key)
        if cached is not None:
            _metrics.CACHES.hit(_metrics.POTATO_CACHE)
        else:
            _metrics.CACHES.miss(_metrics.POTATO_CACHE)
        if cached is not None:
            # The filed ``_FrozenCells`` themselves (see ``_GridCell``): every
            # cell is a read-only proxy with its ``functions`` frozen to a
            # tuple, and the sequence itself refuses every write, so a render
            # cannot mutate the memo its successors read on either level, and
            # no per-render copy of 40k cells is owed.  The no-merge case
            # files ONE sequence under both arms (``_merge_cells`` returns its
            # input untouched), and both arms alias it exactly as filed.
            return cached

    # An unknown or cell-less section has no cells and the grid renders empty.
    # The join is on section_key (NFC) on both sides, like the API's
    # section lookup: an NFD query against an NFC document must find it.
    # The requested key is keyed once here, not once per section: the lookup
    # re-keyed `section` for every name it compared against.
    requested_key = section_key(section)
    found = next(
        (sec for name, sec in coverage.sections.items() if section_key(name) == requested_key),
        None,
    )
    # Hoisted out of the per-cell comprehension: library_keys is one frozenset
    # per snapshot, so resolving it per cell paid a snapshot-index lock plus a
    # _metrics.touch on every one of the section's cells to fetch the same object.
    lib_keys = library_keys(coverage) if found is not None else frozenset()
    # Frozen at publication, not at build: ``_merge_cells`` appends to its
    # own fresh output list while building, and its no-merge arm returns
    # *cells* itself, so freezing both arms here — the one seam where the
    # payload enters the shared memo — covers every aliasing case (both
    # arms filed, and the no-merge case where they are the same list).
    # ``_freeze_grid_cells`` already files ``cells`` as ``_FrozenCells``.
    cells: _FrozenCells = _freeze_grid_cells(
        [cell_json(cell, lib_keys) for cell in found.cells] if found is not None else []
    )
    merged_raw = _merge_cells(cells, grid_columns)
    merged: _FrozenCells = cells if merged_raw is cells else _FrozenCells(merged_raw)
    # The watermark re-check: *snap* predates this cursor's read snapshot, so
    # equality here means no rebuild committed while these rows were read.  A
    # broadcast that cleared the cache can then still be overtaken by this
    # insert only under a key no later request will ask for.
    if key is not None and _snapshot_db_mtime() == snap:
        with _GRID_CACHE_LOCK:
            _metrics.evict_oldest(_GRID_CACHE, _GRID_CACHE_MAX)
            _GRID_CACHE[key] = (cells, merged, key)
    # Published sequences are handed out as filed: every reader only reads
    # (see _merge_cells), and ``_FrozenCells`` refuses the builder's own append
    # after publication that a plain filed list allowed.
    return cells, merged, key


#: Function name -> index of the first cell listing it, for the panel's Parent
#: link.  The grid memo already decoded the section's cells, so this is a
#: derived index over those, keyed by the SAME grid key: it is built once per
#: grid entry instead of re-walking the whole section on every ``?idx=`` render
#: that opens a panel on a cell with a parent.  Built on first use, not with
#: the grid: a page with no parent link never pays for it.
_PARENT_INDEX: dict[_GridKey, Mapping[str, int]] = {}
_PARENT_INDEX_LOCK = threading.Lock()
_PARENT_INDEX_MAX = 4


def _parent_index(key: _GridKey | None, cells: Sequence[_GridCell]) -> Mapping[str, int]:
    """``function name -> first cell index`` for *cells*, memoized per grid key.

    FIRST occurrence, matching the linear walk this replaced: a name listed by
    several cells links to the earliest one.
    """
    if key is not None:
        with _PARENT_INDEX_LOCK:
            cached = _PARENT_INDEX.get(key)
            if cached is not None:
                _metrics.touch(_PARENT_INDEX, key)
        if cached is not None:
            _metrics.CACHES.hit(_metrics.POTATO_CACHE)
        else:
            _metrics.CACHES.miss(_metrics.POTATO_CACHE)
        if cached is not None:
            # The filed object itself: a read-only MappingProxyType over
            # the built dict. The memo is shared across request threads,
            # so handing out a mutable dict would let one render's write
            # race every concurrent reader and corrupt later ones; the
            # proxy refuses the write. Values never change after filing.
            return cached
    index: dict[str, int] = {}
    for i, cell in enumerate(cells):
        for name in cell.get("functions") or ():
            index.setdefault(name, i)
    if key is None:
        # Same read-only view as the filed arm: a mutable dict handed to a
        # render is one write away from racing every concurrent reader.
        return MappingProxyType(index)
    # Same watermark re-check as the grid memo this index is derived from:
    # *key* carries the render's pre-read snapshot token as its first two
    # items, so a rebuild that committed while this walk ran moves the
    # current token and the stale index must not be filed under the old key
    # (a later render asking for that key would then link a parent name to
    # the cell it held in the superseded build). A key whose first items are
    # not the token's ints (a direct caller with no snapshot) has nothing to
    # re-check and publishes as before.
    snap_key = key[:2]
    if (
        isinstance(snap_key[0], int)
        and isinstance(snap_key[1], int)
        and _snapshot_db_mtime() != snap_key
    ):
        # Not filed, so this dict has one owner — but the return type is the
        # read-only Mapping every other arm hands out, and a mutable dict
        # here lets one render's write race a concurrent reader of the same
        # object (the sole consumer only reads, so the proxy costs nothing).
        return MappingProxyType(index)
    filed: Mapping[str, int] = MappingProxyType(index)
    with _PARENT_INDEX_LOCK:
        _metrics.evict_oldest(_PARENT_INDEX, _PARENT_INDEX_MAX)
        _PARENT_INDEX[key] = filed
    # Published: hand out the filed read-only view itself (see hit arm).
    return filed


# Per-section bucket stats for the map header (see _section_stats_cached).
_POTATO_STATS_CACHE: dict[tuple[int, int, str], dict[str, dict[str, Any]]] = {}
_POTATO_STATS_CACHE_LOCK = threading.Lock()
_POTATO_STATS_CACHE_MAX = 16


def _section_stats_cached(
    coverage: CoverageSnapshot,
    sections: dict[str, dict[str, Any]],
    data: dict[str, Any],
    *,
    snap: tuple[int, int] | None,
) -> dict[str, dict[str, Any]]:
    """:func:`_compute_section_stats`, memoized per snapshot + target.

    Walks every cell of every section, yet the result changes only when the
    documents do, and every pager/filter click used to re-pay it.  All three
    inputs derive from the same state, so the snapshot alone keys the memo
    (same self-invalidating contract as _GRID_CACHE), and *snap* is the
    render's own token for the reason :func:`_load_grid_cells` documents.

    Entries are small — one dict per section — so the cap is generous.
    """
    key = (*snap, coverage.target) if snap is not None else None
    if key is not None:
        with _POTATO_STATS_CACHE_LOCK:
            cached = _POTATO_STATS_CACHE.get(key)
            if cached is not None:
                _metrics.touch(_POTATO_STATS_CACHE, key)
        if cached is not None:
            _metrics.CACHES.hit(_metrics.POTATO_CACHE)
        else:
            _metrics.CACHES.miss(_metrics.POTATO_CACHE)
        if cached is not None:
            return {name: dict(row) for name, row in cached.items()}
    stats = _compute_section_stats(coverage, sections, data)
    # Same watermark re-check as _load_grid_cells, over the same token: a
    # rebuild that committed after this render pinned its read snapshot must
    # not leave its rows filed under the new fingerprint.
    if key is not None and _snapshot_db_mtime() == snap:
        with _POTATO_STATS_CACHE_LOCK:
            _metrics.evict_oldest(_POTATO_STATS_CACHE, _POTATO_STATS_CACHE_MAX)
            _POTATO_STATS_CACHE[key] = stats
        return {name: dict(row) for name, row in stats.items()}
    # Uncached arm (no snapshot token, or a rebuild moved it mid-build):
    # nothing was filed, so the built dict has no other owner — but the
    # caller still gets its own rows, matching the hit arm's contract that
    # no returned row aliases shared state.
    return {name: dict(row) for name, row in stats.items()}


def _compute_section_stats(
    coverage: CoverageSnapshot,
    sections: dict[str, dict[str, Any]],
    data: dict[str, Any],
) -> dict[str, dict[str, Any]]:
    # A non-object summary (valid JSON of another type in a document written
    # by something other than rebrew) would crash .get() below with
    # AttributeError.
    summary = data.get("summary", {})
    if not isinstance(summary, dict):
        summary = {}
    per_section_stats: dict[str, dict[str, Any]] = {}
    # The buckets come from server.bucket_row, the same reader /stats and
    # /data use, over the section's own cells: the three cases a materialized
    # cache used to create (present, partial, absent) are one case now that the
    # counts are derived rather than stored.
    # One lookup for every section, and one _section_pct per section: both are
    # pure functions of inputs fixed for the whole call, so the per-section
    # spellings paid a snapshot-index lock per section and computed the same
    # coverage percentage twice to floor it once.
    lib_keys = library_keys(coverage)
    for name, section in coverage.sections.items():
        if name not in sections:
            continue
        buckets = painted_bucket_row(section, lib_keys)
        pct = _section_pct(summary, sections, name)
        per_section_stats[name] = {
            **buckets,
            "total": buckets["total_cells"],
            "pct": pct,
            "pct_1dp": pct_1dp(pct),
        }
    return per_section_stats


def _section_pct(summary: dict[str, Any], sections: dict[str, dict[str, Any]], name: str) -> float:
    """Covered percentage for section *name*, from the summary's byte counts.

    A non-``.text`` section reads its descriptor's own ``summary``; ``.text``
    reads the top-level summary.  ``or 0``, not
    .get("size", 0): a NULL size is schema-legal (.bss-style sections carry
    NULL columns like va/fileOffset) and dict.get returns the stored None,
    which then raises TypeError on ``> 0`` and 500s the whole page.
    """
    descriptor = sections.get(name, {})
    # The same funnel _build_progress takes: coverage_pct raises TypeError
    # on a string count and ``size > 0`` on a string size, and a missing
    # summary's stored None has no .get at all -- each a raw 500 on a
    # document worded that way, where pct 0 is the answer a NULL size
    # already gets. Only a plain, non-negative int is a count.
    summ = descriptor.get("summary", summary)
    if not isinstance(summ, dict):
        summ = {}
    covered_raw = summ.get("coveredBytes")
    covered = (
        covered_raw
        if isinstance(covered_raw, int) and not isinstance(covered_raw, bool) and covered_raw >= 0
        else 0
    )
    size_raw = descriptor.get("size")
    size = (
        size_raw
        if isinstance(size_raw, int) and not isinstance(size_raw, bool) and size_raw >= 0
        else 0
    )
    # reporting.coverage_pct, the rounding /stats serves this section's row with:
    # int() floor made the map header read "87% covered" beside the topbar's
    # "88.0%" for the same section, and round() made a section three bytes
    # short of complete read "100.0%".
    if size <= 0:
        return 0
    # covered >= size is >=100% in ints, never a float conversion: past
    # float range (10**400 of 1) coverage_pct answers its 10**6 floor_pct
    # saturation sentinel, which is a gate sentinel, not a percentage —
    # rendering it here read "1000000.0% covered" in the map header beside
    # the topbar's capped 100.0% for the same section (_build_progress's
    # _count clamps both counts to 2**64-1 first, so its floored units
    # stay float-sized).  A finite overshoot caps at 100 the same way,
    # as coverage_pct's int arm caps it; below size the floored units
    # are under 10000, so no conversion here can overflow.
    if covered >= size:
        return coverage_pct(size, size)
    return coverage_pct(covered, size)


#: Rows each search may match.  The cap bounds the work a single search box
#: keystroke can cause on a large project; the rows are the first
#: _SEARCH_ROW_LIMIT of the sort-key order, which is what keeps the selection
#: deterministic (the snapshot's own order plays no part in it).
_SEARCH_ROW_LIMIT = 500


def _va_matches_folded(columns: tuple[str, str] | None, needle: str, match_hex: bool) -> bool:
    """Whether *needle* matches the row's VA in either hex spelling this page prints.

    ``0x%08x`` and ``0x%x`` are both matched because both spellings reach the
    reader: the padded form is what the cell panel and the functions table
    print, and the bare form is what a target's ``vaStart`` spells below
    0x10000000, so a reader who pasted back the address the page had just
    shown matched nothing when only one arm ran.

    *columns* is :func:`server.folded_va_columns`'s entry for this row — the
    two spellings, folded once for the snapshot rather than re-formatted and
    re-folded for every row on every keystroke — and *match_hex* is the
    caller's :func:`server.fold_can_match_hex` answer: a term no hex address
    can hold skips both arms, and neither spelling is even built for it.
    ``None`` answers False, which is what a caller with no snapshot to fold
    against gets; that path is the one the ``va``-in-hand form served.
    """
    if not match_hex or columns is None:
        return False
    return needle in columns[0] or needle in columns[1]


def _folded_row_matches(
    row: Any,
    cols_by_id: Mapping[int, tuple[str, str, str, str]],
    vas_by_id: Mapping[int, tuple[str, str]] | None,
    needle: str,
    match_decimal: bool,
    match_hex: bool,
) -> bool:
    """Whether one folded row matches *needle* by name, decimal VA or hex VA.

    The hex arm is guarded on ``match_hex``/``vas_by_id`` rather than left to
    :func:`_va_matches_folded`'s own False: calling it per missed row paid a
    function call (and ``vas_by_id`` is None exactly then) to learn what the
    guard already knows. The common name search misses on nearly every row
    of a large target.
    """
    cols = cols_by_id[id(row)]
    return (
        folded_columns_match(cols, needle)
        or (match_decimal and folded_decimal_match(cols, needle))
        or (
            match_hex
            and vas_by_id is not None
            and _va_matches_folded(vas_by_id[id(row)], needle, match_hex)
        )
    )


class _SearchMatches(set[str]):
    """The capped name set from :func:`_search_functions`, plus the row counts.

    ``function_matches`` / ``global_matches`` are the UNCAPPED matching-row
    counts per side, counted in the same pass that built this set (``nsmallest``
    consumes its whole iterable, so a counting generator sees every match).
    The topbar label needs those totals to disclose the cap; carrying them
    here lets the render read the label off the set it already built instead
    of scanning every row a second time to recount the same matches.
    """

    __slots__ = ("function_matches", "global_matches")

    function_matches: int
    global_matches: int

    def __init__(self, function_matches: int = 0, global_matches: int = 0) -> None:
        super().__init__()
        self.function_matches = function_matches
        self.global_matches = global_matches


def _search_functions(coverage: CoverageSnapshot, search_query: str) -> _SearchMatches:
    """Names the grid should highlight for *search_query*.

    Both sides fold through :func:`server.fold_match`, so a non-ASCII term
    matches and the grid highlights exactly what the API's ``?search=``
    returns.  Addresses go through :func:`_va_matches_folded`, and ``vaStart``
    is matched as well because it is the spelling a ``.text`` cell stores.

    The returned set is NAMES, one per matching row and no address spelling
    beside it, because that is what the reader is told: the topbar's
    "N matches" line counts it, and a row that added its ``vaStart`` too
    counted twice, so one function found by address read as "2 matches".  The
    grid needs those address strings as well, to dim the cells that store one,
    and :func:`_cell_dim_keys` derives them from this set rather than this
    function returning a set with two kinds of entry in it.

    The row cap bounds what the page can show, so it also bounds the dimming:
    a project matching more rows than the cap dims the first
    ``_SEARCH_ROW_LIMIT`` of them, and the rest read as no match.  Naming the
    cap on the returned set is what tells a reader which of the two a row past
    it belongs to.
    """
    search_matched_fns = _SearchMatches()
    if not search_query:
        return search_matched_fns

    needle = fold_needle(search_query)
    # A term no hex address can hold cannot match an address spelling, so the
    # two address spellings are built and folded only when it can
    # (server.fold_can_match_hex).  That is the same guard the functions table
    # puts on its own two VA arms, and the common case, a name the reader
    # typed, does not build a single address string.  The bare decimal VA
    # spelling carries the same guard (server.fold_can_match_decimal): the
    # API list matches it, so the grid highlights what it returns.
    match_hex = fold_can_match_hex(needle)
    match_decimal = fold_can_match_decimal(needle)
    # The three name columns and the two address spellings are folded ONCE for
    # the snapshot (server.folded_row_columns / folded_va_columns) rather than
    # re-folded for every row on every keystroke: the rows are frozen while the
    # term changes, and one pass over 20k rows was three folds each.
    folded_fns = folded_row_columns(coverage, coverage.functions)
    folded_vas = folded_va_columns(coverage, coverage.functions) if match_hex else None
    folded_gls = folded_row_columns(coverage, coverage.globals)
    folded_gl_vas = folded_va_columns(coverage, coverage.globals) if match_hex else None

    def _fn_matches(fn: Any) -> bool:
        return _folded_row_matches(fn, folded_fns, folded_vas, needle, match_decimal, match_hex)

    def _fn_candidates() -> Any:
        for fn in coverage.functions:
            if _fn_matches(fn):
                search_matched_fns.function_matches += 1
                yield fn

    def _gl_matches(gl: Any) -> bool:
        return _folded_row_matches(gl, folded_gls, folded_gl_vas, needle, match_decimal, match_hex)

    def _gl_candidates() -> Any:
        for gl in coverage.globals:
            if _gl_matches(gl):
                search_matched_fns.global_matches += 1
                yield gl

    # The cap takes the FIRST rows of the sorted match set, so only that many
    # have to be ordered: nsmallest is the documented equivalent of
    # ``sorted(rows, key=...)[:_SEARCH_ROW_LIMIT]`` and keeps the same answer,
    # stable and all, at O(n log k) against the O(n log n) a full sort of a
    # match set several times the cap's size costs on every keystroke. The
    # counting generators above see every match nsmallest consumes, so the
    # uncapped per-side totals ride on the returned set for the topbar label
    # (see _search_match_label) without a second scan.
    for fn in nsmallest(_SEARCH_ROW_LIMIT, _fn_candidates(), key=lambda fn: (fn.name, fn.vaStart)):
        search_matched_fns.add(fn.name)

    gl_rows = nsmallest(_SEARCH_ROW_LIMIT, _gl_candidates(), key=lambda gl: gl.name)
    search_matched_fns.update(gl.name for gl in gl_rows)
    return search_matched_fns


def _grouped_count(count: int) -> str:
    """*count* with en-US digit grouping, the grouping this fixed-English
    page already uses for byte sizes (``{:,}``) and its block count.

    Counts a document can make arbitrarily wide (a match total, a page
    total) rendered bare beside those grouped figures, so one header
    mixed ``38919 blocks`` with ``1,234,567 B``.  The page is English
    (``lang="en"``), so the separator is the ``,`` its other counts use;
    the SPA renders the same figures through ``format.count`` in the
    reader's locale.  Saturation is the caller's job: a count past the
    4300-digit ``str`` limit raises here exactly as ``_count`` documents
    for its own ``{:,}`` formatting, so callers pass the saturated
    counts they already hold."""
    return f"{count:,}"


def _search_match_label(
    coverage: CoverageSnapshot,
    search_query: str,
    matched: _SearchMatches | None = None,
) -> str:
    """The topbar's match count, disclosing the search row cap it is under.

    :func:`_search_functions` keeps only the first ``_SEARCH_ROW_LIMIT``
    rows per side, so its set size is a capped figure: 600 matching
    functions read as "500 matches" with no sign the rest exist, exactly
    the silent drop the functions view avoids by labelling its capped
    list "first 500 of N results".  Below the cap this label is exactly
    the set size the topbar always showed (distinct names, across both
    sides); only when a side's matching ROWS pass the cap does it switch
    to the capped-row disclosure, counting rows so the kept figure names
    what the selection kept.  The highlight set above keeps its capped
    selection unchanged, so the dimming a reader sees does not move.

    *matched* is that function's own return value when the caller already
    ran it (the grid render does): its uncapped per-side row counts answer
    here, so the render does not scan every row a second time to recount
    the same matches.  Below the cap the set holds every matching name, so
    its size is the distinct-name count this label always showed.
    """
    # The cap is per side (functions and globals each keep their first
    # _SEARCH_ROW_LIMIT rows), so the disclosure triggers per side.
    if isinstance(matched, _SearchMatches):
        fn_matches = matched.function_matches
        gl_matches = matched.global_matches
        if fn_matches > _SEARCH_ROW_LIMIT or gl_matches > _SEARCH_ROW_LIMIT:
            kept = min(fn_matches, _SEARCH_ROW_LIMIT) + min(gl_matches, _SEARCH_ROW_LIMIT)
            return (
                f"first {_grouped_count(kept)} of {_grouped_count(fn_matches + gl_matches)} matches"
            )
        return f"{_grouped_count(len(matched))} match{'' if len(matched) == 1 else 'es'}"
    if not search_query:
        return "0 matches"
    needle = fold_needle(search_query)
    match_hex = fold_can_match_hex(needle)
    match_decimal = fold_can_match_decimal(needle)
    folded_fns = folded_row_columns(coverage, coverage.functions)
    folded_vas = folded_va_columns(coverage, coverage.functions) if match_hex else None

    # Count rows without materializing them, and collect names only while the
    # uncapped disclosure cannot trigger: past the cap the label needs just
    # the two totals, so a match set several times the cap pays no list of
    # every matching row (and its name set) to learn two integers. Below the
    # cap the name set is the distinct count the label always showed.
    fn_count = 0
    fn_names: set[str] = set()
    for fn in coverage.functions:
        if _folded_row_matches(fn, folded_fns, folded_vas, needle, match_decimal, match_hex):
            fn_count += 1
            if fn_count <= _SEARCH_ROW_LIMIT:
                fn_names.add(fn.name)
    folded_gls = folded_row_columns(coverage, coverage.globals)
    folded_gl_vas = folded_va_columns(coverage, coverage.globals) if match_hex else None
    gl_count = 0
    gl_names: set[str] = set()
    for gl in coverage.globals:
        if _folded_row_matches(gl, folded_gls, folded_gl_vas, needle, match_decimal, match_hex):
            gl_count += 1
            if gl_count <= _SEARCH_ROW_LIMIT:
                gl_names.add(gl.name)
    if fn_count > _SEARCH_ROW_LIMIT or gl_count > _SEARCH_ROW_LIMIT:
        kept = min(fn_count, _SEARCH_ROW_LIMIT) + min(gl_count, _SEARCH_ROW_LIMIT)
        return f"first {_grouped_count(kept)} of {_grouped_count(fn_count + gl_count)} matches"
    names = fn_names | gl_names
    return f"{_grouped_count(len(names))} match{'' if len(names) == 1 else 'es'}"


def _cell_dim_keys(coverage: CoverageSnapshot, matched: set[str]) -> set[str]:
    """The values a grid cell's ``functions`` field is tested against for *matched*.

    A ``.text`` cell does not store the function's name: it stores the
    ``vaStart`` string, so the dimming test in :func:`_build_grid_html` finds
    no match for a name-only set and greys every cell of a row the search had
    found.  The address spellings are therefore added here rather than folded
    into :func:`_search_functions`'s return value, which counts rows for the
    topbar and would count each function twice.

    The walk is over *matched*, resolved through the snapshot's name index, so
    it is O(len(matched)) rather than another pass over every function; a name
    naming no row contributes nothing, which is what keeps a global's entry
    from carrying an address no function cell holds.
    """
    if not matched:
        return set()
    keys = set(matched)
    # `.exact`, not `_name_match`: every name here came out of this same
    # snapshot's own rows, so it is a byte-equal hit and the folded arm cannot
    # resolve one the exact arm misses.
    by_name = functions_by_name(coverage).exact
    for name in matched:
        fn = by_name.get(name)
        if fn is not None and fn.vaStart:
            keys.add(fn.vaStart)
    return keys


#: The search box's own accesskey.  Claimed before anything else derives one,
#: because it is the only shortcut on the page whose control is not a pill.
SEARCH_ACCESSKEY = "s"


class _AccessKey(NamedTuple):
    """One claimed shortcut: the letter, and the attribute to write.

    Both are carried because the template needs the attribute (a control with
    no claim writes none at all) and the footer's key legend needs the letter.
    """

    letter: str
    attr: str

    @override
    def __str__(self) -> str:
        """The attribute, because that is what ``{{!s_acc}}`` writes.

        A NamedTuple's own ``__str__`` is its repr, and the repr landing in the
        markup reads as an unknown attribute to the browser.
        """
        return self.attr


def _accesskey_attr(used: set[str], key: str) -> _AccessKey:
    """Claim *key*'s first character as an accesskey, or nothing if it is taken.

    Two controls claiming one letter is a shortcut the browser resolves to the
    first of them in document order, so the second is unreachable by key while
    looking identical to the first (WCAG 2.1.4).  Claiming is one-pass in the
    order the controls appear: the search box, the section tabs, then the
    filter pills, so a collision costs the later control its shortcut rather
    than the one the reader is likelier to be reaching for.

    The attribute is assembled here rather than in the template because an
    unclaimed control has to write no attribute at all, and it reaches the
    document through ``{{!s_acc}}`` (unescaped, as the assembled attribute
    must be).
    """
    # One code point, folded with casefold then truncated back to one: ``lower``
    # on U+0130 (LATIN CAPITAL LETTER I WITH DOT ABOVE) yields two code points
    # ("i" + U+0307), and a two-code-point accesskey names no single key -- the
    # browser resolves it as its first code unit while the dedup set holds the
    # pair, so a second control claiming "i" was refused beside a shortcut
    # that answered to "i".  The claim is the folded first code point.
    letter = key[:1].casefold()[:1]
    if letter == "" or letter in used:
        return _AccessKey("", "")
    used.add(letter)
    return _AccessKey(letter, f'accesskey="{_esc(letter)}"')


#: The filter keys, as ``(state, letter, word)``.  Module scope
#: because every row is invariant to the request: the target, the section and
#: the active set only decide which of them is highlighted, never what they
#: are.  The state is the filter name a ?filter= spells: it is what the pill
#: toggles and what FILTER_STATES is keyed on, so it is the one field that says
#: which entry a row stands for.  The letter is the pill's accesskey, resolved through :func:`_accesskey_attr` so a letter another
#: control already holds is dropped rather than duplicated.
#: A pill's name is the word the dashboard's pill and legend print for the
#: state (verdicts as their code tokens), and its letter is that word's initial
#: unless another pill holds it: PROVEN takes V because padding holds P.
FILTER_OPTS: tuple[tuple[str, str, str], ...] = (
    ("exact", "E", "EXACT"),
    ("reloc", "R", "RELOC"),
    ("proven", "V", "PROVEN"),
    ("near_match", "N", "NEAR"),
    ("stub", "S", "STUB"),
    ("size_mismatch", "Z", "SIZE_MISMATCH"),
    ("problem", "X", "PROBLEM"),
    ("library", "L", "LIBRARY"),
    ("data", "D", "DATA"),
    ("thunk", "T", "THUNK"),
    ("padding", "P", "PADDING"),
)


def _build_filter_data(
    target: str,
    section: str,
    active_filters: set[str],
    search_query: str,
    used_accesskeys: set[str],
    view: str = "",
    status_filter: str = "",
) -> list[tuple[str, str, str, bool, str, str, _AccessKey]]:
    # The key to the map is its filter: each entry prints the state's lamp and
    # its word. The first entry spells the state every filter is off, so
    # it has no lamp and claims no shortcut.
    # `view` and `status_filter` both ride along for the reason
    # `_section_tab_data` gives: a pill pressed from inside the function list
    # stays in the function list, and under the criterion the list was
    # narrowed to, rather than dropping the reader into the grid with every
    # status back on.
    view_arg = view or None
    status_arg = status_filter or None
    # One quoted target/section pair for all ten pill links: each _build_url
    # re-quoted the same two strings.
    url_prefix = "?target=" + fs_url_quote(target) + "&section=" + fs_url_quote(section)
    filter_btn_data: list[tuple[str, str, str, bool, str, str, _AccessKey]] = [
        (
            _build_url(
                target,
                section,
                search=search_query,
                status=status_arg,
                view=view_arg,
                _prefix=url_prefix,
            ),
            "All functions" if view == "functions" else "All blocks",
            "",
            not active_filters,
            "0",
            "Show all statuses",
            _AccessKey("", ""),
        )
    ]
    # Symmetric difference toggles one filter on or off; an empty result is a
    # falsy set, which _build_url omits exactly like the "All" link does.
    # The fifth slot is the filter key, not the pill's letter: it is what
    # names the filter the href toggles, and the template reads it as
    # fb_key. A letter there cannot be matched back to a FILTER_STATES key.
    for f, letter, word in FILTER_OPTS:
        filter_btn_data.append(
            (
                _build_url(
                    target,
                    section,
                    active_filters ^ {f},
                    search=search_query,
                    status=status_arg,
                    view=view_arg,
                    _prefix=url_prefix,
                ),
                word,
                DOT_PNGS[min(FILTER_STATES[f])],
                f in active_filters,
                f,
                word,
                _accesskey_attr(used_accesskeys, letter),
            )
        )
    return filter_btn_data


#: The states that are no verdict. The key leaves one out of a section that holds
#: none of it, unless the reader filters by it. The SPA's ``NO_VERDICT``.
_NO_VERDICT: frozenset[str] = frozenset({"library", "data", "thunk", "padding"})

#: The section-stats field behind each entry of the key. ``problem`` is the
#: ``other`` bucket: every state the map paints as one.
_KEY_COUNTS: Mapping[str, str] = MappingProxyType(
    {
        **{key: key for key, _, _ in FILTER_OPTS if key != "problem"},
        "problem": "other",
        _GROUND_KEY: _GROUND_KEY,
    }
)


def _key_counts(sec_stats: Mapping[str, Any]) -> dict[str, str]:
    """How many blocks each entry of the key stands for, grouped for print.

    Empty for a section with no statistics (the function list reads none), and
    the key then prints its words alone.
    """
    return {
        key: f"{count:,}"
        for key, field in _KEY_COUNTS.items()
        if type(count := sec_stats.get(field)) is int
    }


def _map_facts(sec_data: Mapping[str, Any], block_count: int) -> list[tuple[str, str]]:
    """The engraved line over the lattice: the address range, size and blocks."""
    va, size = sec_data.get("va"), sec_data.get("size")
    facts: list[tuple[str, str]] = []
    if type(va) is int and type(size) is int and size > 0:
        facts.append(("Range", f"{hex_addr(va)} to {hex_addr(va + size)}"))
    if type(size) is int:
        facts.append(("Size", f"{size:,} bytes"))
    facts.append(("", _block_count_label(block_count)))
    return facts


def _build_progress(
    section: str,
    sec_data: dict[str, Any],
    data: dict[str, Any],
    sections: dict[str, dict[str, Any]],
) -> dict[str, Any] | None:
    if not sections:
        return None

    def _count(value: Any) -> Any:
        # A count or size a document spelled as a string, a bool, a
        # non-finite float or a negative reads as 0, not as a share: a
        # string crashed ``total_fn > 0``, True read as 1, NaN made
        # ``100 - seg`` NaN and the segments sum to NaN, and a negative
        # byte count painted a negative-width segment. The funnel the
        # span reader and _cell_file_offset take: only a plain int is a
        # count.
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            return 0
        # Saturate at 2**64 - 1, the widest count/size a 64-bit image or
        # a PE section can spell: an int past the 4300-digit str limit
        # (10**5000 here) raised ValueError out of the header's
        # ``{:,}`` formatting (a caught 500, but a page lost to one
        # hostile count), and a ratio against a 1-wide denominator
        # overflowed float conversion in _share_pct before it could
        # saturate.  Every legitimate count fits far below this.
        return min(value, 2**64 - 1)

    summary = data.get("summary", {})
    if not isinstance(summary, dict):
        # Valid JSON of another type (foreign DB): .get() below would raise
        # AttributeError.  Same guard as _compute_section_stats.
        summary = {}
    # `or 0`, not .get("size", 0): a NULL size is schema-legal and .get would
    # return the stored None, crashing every `sec_size > 0` guard below with
    # TypeError (which escapes handle_potato's except tuple as a raw 500).
    sec_size = _count(sec_data.get("size"))
    sec_summ = sec_data.get("summary", summary)
    if not isinstance(sec_summ, dict):
        sec_summ = {}
    # `or 0` on every count for the reason the size above uses it: a NULL
    # count is schema-legal, and .get's default only covers a MISSING key.
    # _count on top of it: a count is a quantity, so only a plain,
    # non-negative int is one (see _count above).
    covered_bytes = _count(sec_summ.get("coveredBytes"))
    total_fn = _count(sec_summ.get("totalFunctions"))
    exact_matches = _count(sec_summ.get("exactMatches"))
    reloc_matches = _count(sec_summ.get("relocMatches"))
    near_match_matches = _count(sec_summ.get("nearMatchCount"))
    stub_matches = _count(sec_summ.get("stubCount"))
    matched_fn = exact_matches + reloc_matches  # NEAR_MATCHING/STUB are not matched

    # ONE denominator for the whole bar.  .text's bar tracks FUNCTIONS (the
    # "matched" stat beside it is a function count), every other section's
    # tracks BYTES.  The two are different partitions of the section, so a
    # segment computed against the other one is not a share of this bar: the
    # padding band used to be bytes/sec_size even on the function-denominated
    # .text bar, where 500+200+100+100 matched of 1000 functions plus a 20 KB
    # padding run in a 100 KB section summed to 110%.  That clamped seg_none to
    # 0, so the unmatched functions were painted no grey at all, and
    # _progress_svg drew the trailing segments past the 700-unit track, which
    # clipped them.  Padding is a cell state with no function counterpart, so
    # it belongs only to the byte-denominated bar; on .text those bytes are
    # already inside the "none" remainder.
    padding_bytes = _count(sec_summ.get("paddingBytes"))

    def _share_units(part: int, whole: int) -> int:
        # ``part / whole`` converts the ratio to float, so a part wider
        # than a float (10**400 of 1) raised OverflowError where a
        # percentage past 100 is the answer _progress_svg already clamps
        # to the track.  Test the ratio in ints first, as
        # reporting.coverage_pct does: ``part >= whole`` is >=100% with
        # no conversion, and below it the floored-to-2dp units are one
        # integer division (units <= 10000 whenever the denominator is
        # positive).  Units are hundredths of a percent, the smallest
        # unit any segment is floored to, so the remainder below is an
        # integer subtraction rather than a float one: ``100 - 33.33 -
        # 33.33 - 33.33`` is ``0.010000000000005116`` in binary floating
        # point, while the units remainder for the same counts (three
        # thirds, each floored to 3333 units) is exactly the one-hundredth
        # flooring gap, ``10000 - 3 * 3333 == 1``.
        if part <= 0:
            return 0
        if part >= whole:
            return 10_000
        return part * 10_000 // whole

    if section == ".text" and total_fn > 0:
        units_exact = _share_units(exact_matches, total_fn)
        units_reloc = _share_units(reloc_matches, total_fn)
        units_near_match = _share_units(near_match_matches, total_fn)
        units_stub = _share_units(stub_matches, total_fn)
        units_padding = 0
    elif sec_size > 0:
        units_exact = _share_units(_count(sec_summ.get("exactBytes")), sec_size)
        units_reloc = _share_units(_count(sec_summ.get("relocBytes")), sec_size)
        units_near_match = _share_units(_count(sec_summ.get("nearMatchBytes")), sec_size)
        units_stub = _share_units(_count(sec_summ.get("stubBytes")), sec_size)
        units_padding = _share_units(padding_bytes, sec_size)
    else:
        units_exact = units_reloc = units_near_match = units_stub = units_padding = 0

    seg_exact = units_exact / 100.0
    seg_reloc = units_reloc / 100.0
    seg_near_match = units_near_match / 100.0
    seg_stub = units_stub / 100.0
    seg_padding = units_padding / 100.0

    # max(0, ...) still guards a summary whose state counts exceed its own
    # total (a foreign or hand-edited DB); it is not what keeps a mixed
    # denominator inside the track.  In units, so the remainder carries
    # no float residue past the flooring gap itself.
    seg_none = (
        max(
            0,
            10_000 - units_exact - units_reloc - units_near_match - units_stub - units_padding,
        )
        / 100.0
    )
    section_pct = coverage_pct(covered_bytes, sec_size) if sec_size > 0 else 0
    return {
        "sec_size": sec_size,
        "coverage_pct": section_pct,
        # The 1dp rendering of the figure above, for the header. "%.1f" of the
        # 2dp value rounds 99.99 up to 100.0 and reads a section one byte short
        # of complete as complete, which is the one thing the flooring in
        # reporting.coverage_pct exists to prevent.
        "coverage_pct_1dp": pct_1dp(section_pct),
        "total_fn": total_fn,
        "matched_fn": matched_fn,
        # Grouped spellings for the header: the raw ints sit beside a
        # ``{:,}``-grouped byte size, so ``1234567/2345678 functions
        # matched`` read as one ungrouped pair in an otherwise grouped
        # row.  The ints stay for any arithmetic reader.
        "total_fn_label": _grouped_count(total_fn),
        "matched_fn_label": _grouped_count(matched_fn),
        "segments": [
            ("exact", seg_exact),
            ("reloc", seg_reloc),
            ("near_match", seg_near_match),
            ("stub", seg_stub),
            ("padding", seg_padding),
            ("none", seg_none),
        ],
    }


def _cell_span(cell: Mapping[str, Any]) -> int:
    """A cell's lattice width in columns, between 1 and the lattice ceiling.

    ``span`` reaches this module as rebrew read it: a plain int, with no
    ceiling and no floor (a document may spell it zero, negative, or as a
    value no lattice has a column for).  Every use of it is arithmetic —
    ``curr_col += span`` walks the column cursor, ``colspan`` and the image
    width are the cell's rendered size — so a non-positive span walks the
    cursor BACKWARDS and the row that follows is laid out from the wrong
    column, and a negative one renders a negative width.  Floor of 1 is the
    one bound both the walk and the renderer take, and it is the same bound
    ``packSection`` applies on the SPA side, so the two surfaces draw one
    document at one lattice.

    The ceiling is the other half of the same bound, and it is a
    response-size one: the row renderer emits a ``<td>`` per row-width of a
    cell wider than the lattice, so a document spelling ``span = 1 << 64``
    asked for 2^58 table cells and the render died in a ``MemoryError`` long
    before it answered.  No lattice is wider than :data:`_MAX_GRID_COLUMNS`
    (the same cap the section's declared column count takes), so a span above
    it is already a width no surface draws and is clamped there rather than
    wrapped into a page nobody can receive.

    Absent (``span`` omitted) reads as 1, the reader's own default.  So does
    anything that is not an int: rebrew reads the column with
    ``_int(row.get("span"), 1)``, and this reader takes the same default
    rather than ``int(...)`` of whatever arrived — a string, a float, None or
    a bool would otherwise read as a width rebrew never gave the cell
    (``"1_0"`` as 10, ``3.7`` truncated), and a non-finite float would raise
    out of the walk instead of drawing one column.
    """
    span = cell.get("span", 1)
    if isinstance(span, bool) or not isinstance(span, int):
        return 1
    return min(_MAX_GRID_COLUMNS, max(1, span))


def _merge_cells(cells: Sequence[_GridCell], grid_columns: int) -> _FrozenCells:
    """Merge adjacent cells with identical state+functions within a grid row.

    Invariant: sum of spans in output == sum of spans in input.
    Cells with state "none" are never merged (they represent undocumented gaps
    that should remain individually clickable).
    """
    if not cells:
        return _FrozenCells()

    # The output list is built LAZILY, at the first merge.  Until one happens
    # the rows are the input cells unchanged, so they are handed back by
    # reference instead of copied.  The no-merge case is the common one by a
    # wide margin: merging needs a real match state on BOTH cells (see the guard
    # below) and the large sections are 99.7-100% "none" cells, so a 39k-cell
    # .text grid produces ZERO merged runs — 38,919 flushes for 38,918 cells.
    # Copying a row per cell was the cold render's dominant cost.
    #
    # Returning the parsed cells is safe because every consumer reads
    # span/end/state/functions off the cell (all present in the parsed JSON) and
    # reconstructs orig_idx from its own position when the key is absent — the
    # render loop defaults to page_offset + i, _grid_page to its enumerate pos.
    # For any row before the first merge those positions ARE the original
    # indices, which is why the untouched prefix needs no annotation.
    out: list[_GridCell] | None = None
    start_idx = 0
    acc_span = 0
    acc_end: Any = None
    acc_col = 0
    acc_state: Any = None
    acc_fns: Any = None
    acc_cell: _GridCell | None = None

    for i, cell in enumerate(cells):
        state = cell.get("state")
        fns = cell.get("functions")
        # The plain-int arm of _cell_span spelled inline: a section's cells
        # arrive from cell_json carrying an int span, so the common cell
        # takes no call, no isinstance and no min/max pair.  ``type(span) is
        # int`` (not isinstance) keeps a bool on the helper's arm, and every
        # other spelling -- missing, bool, float including non-finite, str --
        # still resolves through _cell_span itself, so the two answers cannot
        # drift: this arm is _cell_span's floor/ceiling applied verbatim.
        span_raw = cell.get("span", 1)
        if type(span_raw) is int:
            span = span_raw
            if span < 1:
                span = 1
            elif span > _MAX_GRID_COLUMNS:
                span = _MAX_GRID_COLUMNS
        else:
            span = _cell_span(cell)
        if (
            acc_cell is not None
            and state not in ("none", None)
            and state == acc_state
            and fns == acc_fns
            and acc_col + span <= grid_columns
        ):
            if out is None:
                # First merge: every row before the pending run is untouched.
                # ``cells`` is a Sequence here (tests pass plain lists), so
                # the slice is copied into the mutable accumulator explicitly.
                out = list(cells[:start_idx])
            acc_span += span
            acc_end = cell.get("end")
            acc_col += span
            continue
        # Emit the previous run inline.  Before the first merge `out` is None
        # and there is nothing to emit: those rows are already covered by the
        # `cells[:start_idx]` slice taken at the first merge below, so the
        # no-merge path never touches the accumulator at all.
        if out is not None and acc_cell is not None:
            out.append(
                MappingProxyType(
                    {**acc_cell, "orig_idx": start_idx, "span": acc_span, "end": acc_end}
                )
            )
        start_idx = i
        acc_cell = cell
        acc_state = state
        acc_fns = fns
        acc_span = span
        acc_end = cell.get("end")
        # A run that would overflow the row starts over from this cell alone;
        # `_cell_span` guarantees span > 0 whatever the document spelled, so a
        # pending run sitting on the last column always overflows on the next
        # cell.
        acc_col += span
        if acc_col > grid_columns:
            acc_col = span

    if out is None:
        # No merge happened: hand back the input torn-free.  A frozen input
        # is already the filed object; a plain sequence (tests) is frozen
        # into the same read-only form the memo files.
        return cells if type(cells) is _FrozenCells else _FrozenCells(cells)
    if acc_cell is not None:
        out.append(
            MappingProxyType({**acc_cell, "orig_idx": start_idx, "span": acc_span, "end": acc_end})
        )
    return _FrozenCells(out)


# One page of grid is this many rows × the section's column count (~2k cells at
# 64 columns, ~700 KB of table markup).  Potato Mode exists for clients that
# cannot run the SPA, and those are the last clients that should be handed a
# 7 MB response with 74k DOM nodes.
_GRID_PAGE_ROWS = 32


def _block_position(merged_cells: Sequence[_GridCell], idx: int) -> int | None:
    """Position in *merged_cells* of original cell *idx*, or None if absent.

    A merged row carries the ``orig_idx`` of the run it stands for; a row
    _merge_cells handed back unannotated (the no-merge fast path, and the
    prefix before the first merge) carries none, and its original index IS its
    own position — the same default the render loop applies.  Reading that
    sequence either way is strictly increasing, because a merge only ever
    collapses a run and stamps the index the run started at, so the row that
    follows it starts later.

    That monotonicity is what makes the search logarithmic.  Walking the list
    instead cost one dict lookup per cell of the whole section on every click
    that carries an ``?idx=``, growing with the section.
    """
    lo, hi = 0, len(merged_cells)
    while lo < hi:
        mid = (lo + hi) // 2
        if merged_cells[mid].get("orig_idx", mid) < idx:
            lo = mid + 1
        else:
            hi = mid
    if lo < len(merged_cells) and merged_cells[lo].get("orig_idx", lo) == idx:
        return lo
    return None


def _grid_page(
    page_str: str,
    idx_str: str,
    merged_cells: Sequence[_GridCell],
    page_cells: int,
    page_count: int,
) -> int:
    """Resolve which grid page to render, clamped to 1..page_count.

    An explicit ?page= wins.  Otherwise a selected ?idx= pulls its own page into
    view, so following a link to a block never lands on a page without it.
    """
    if page_str:
        try:
            return max(1, min(page_count, parse_ascii_int(page_str)))
        except ValueError:
            return 1
    if idx_str:
        # An unparseable idx has no block to pull into view, so it pages to 1
        # like an unparseable page does.
        try:
            idx = parse_ascii_int(idx_str)
        except ValueError:
            return 1
        pos = _block_position(merged_cells, idx)
        if pos is not None and page_cells > 0:
            return max(1, min(page_count, pos // page_cells + 1))
    return 1


def _pager_html(
    target: str,
    section: str,
    active_filters: set[str],
    search_query: str,
    page: int,
    page_count: int,
    *,
    active_filter_arg: str | None = None,
) -> str:
    """Prev/Next links plus a page counter, in the surrounding table idiom."""
    filters = active_filters or None

    def link(p: int, text: str) -> str:
        if not 1 <= p <= page_count:
            return f'<font size="2" color="{_GLASS_MUTED}">{text}</font>'
        href = _build_url(
            target, section, filters, search=search_query, page=p, filter_arg=active_filter_arg
        )
        return f'<a href="{href}"><font size="2" color="{_GLASS_INK}">{text}</font></a>'

    return (
        f'<table role="presentation" id="pager" border="0" cellpadding="4" cellspacing="0"><tr>'
        f"<td>{link(page - 1, 'Previous page')}</td>"
        f'<td><font size="2" color="{_GLASS_INK}">'
        f"&nbsp;Page {_grouped_count(page)} of {_grouped_count(page_count)}&nbsp;</font></td>"
        f"<td>{link(page + 1, 'Next page')}</td>"
        f"</tr></table>"
    )


#: Ceiling on a section's declared column count.  A sections row can claim a
#: lattice far wider than any real PE, and the sizing row emits one <td> per
#: column, so the cap is a response-size bound, applied wherever the count is
#: resolved.
_MAX_GRID_COLUMNS = 256
#: Column count used when a sections row declares none (NULL or not a positive
#: int), which is schema-legal the way a NULL va in a .bss cell is.
_DEFAULT_GRID_COLUMNS = 64
#: Widest lattice the page draws, whatever the section declares.  Cells flow
#: left to right and wrap, so a narrower lattice shows the same blocks in more
#: rows.  At :data:`_CELL_SIZE` plus the 2px gap a column is 28px, so 40 of
#: them (1122px with the outer gaps) and the page chrome fit a 1280px window;
#: the 64 columns rebrew writes would scroll a 1440px desktop sideways.
_MAX_RENDERED_COLUMNS = 40


class _MapPiece(NamedTuple):
    """One fragment of a coverage map.

    ``orig_idx`` is the block a selection of this fragment outlines, or None
    for a row break. ``outlined`` is whether this is that block's first piece,
    the one piece a selection outlines; later pieces of a wrapped span are
    never outlined. The outlined spelling itself is NOT stored here: a render
    outlines at most one block, so building it per piece paid a full markup
    build per page piece for a spelling every render but one discards.
    :func:`_render_coverage_map` rebuilds it through :func:`_map_piece` from
    the piece's own fields (``w``/``take``/``link``/``escaped_title``/
    ``bgcolor`` — already built for ``plain``, so held by reference).
    """

    orig_idx: int | None
    plain: str
    outlined: bool
    w: int = 0
    take: int = 0
    link: str = ""
    escaped_title: str = ""
    bgcolor: str = ""


class _CoverageMap(NamedTuple):
    """The lattice of one opened file, selection outline held aside."""

    head: str
    pieces: tuple[_MapPiece, ...]
    tail: str
    #: Every piece spelled plain and joined, so a render whose selection
    #: matches no piece's first fragment is one join instead of a per-piece
    #: loop over the page.  ``_render_coverage_map`` is the only reader
    #: besides the builder that writes it.
    plain_body: str = ""
    #: ``orig_idx -> position in pieces`` for a piece that is its block's
    #: first fragment (``outlined``), so the selected piece is one lookup
    #: instead of a scan of every piece on every click.  The builder fills
    #: it as it walks; a hand-built map with no first pieces leaves it empty.
    #: A shared empty proxy: a mutable ``{}`` default on a NamedTuple would be
    #: process-wide state every hand-built map shares a write with.
    first_piece_at: Mapping[int, int] = MappingProxyType({})
    #: ``pieces[i].plain`` spelled out beside the pieces, so the hit arm
    #: joins the plains before and after the outlined piece with C-level
    #: joins instead of a Python loop over every piece.
    plain_parts: tuple[str, ...] = ()


#: ``(snapshot, target, section, columns, page, filters, search, matched names)``.
#: The selection index is absent on purpose: two clicks in one opened file are
#: two outlines over one lattice.
_MapKey = tuple[object, ...]
_COVERAGE_MAP_CACHE: dict[_MapKey, _CoverageMap] = {}
_COVERAGE_MAP_LOCK = threading.Lock()
_COVERAGE_MAP_CACHE_MAX = 4


def _map_piece(
    take: int,
    w: int,
    *,
    outlined: bool,
    link: str,
    escaped_title: str,
    bgcolor: str,
) -> str:
    # No per-cell img: the <td> already carries the cell's size and colour,
    # and the anchor inside it is the pointer target (26px cell, WCAG
    # 2.2 SC 2.5.8). A 78-byte transparent GIF data URI repeated on every
    # cell (~1,280 per grid page) was pure wire weight: browsers decode it
    # 1,280 times for a picture the bgcolor already paints. The page CSS
    # makes `#grid a` a block box filling the cell (height _CELL_SIZE), so
    # the whole cell stays clickable; the selected cell's inner table
    # border shows the inset the img used to provide.
    cell_h = _CELL_SIZE
    # aria-label on the anchor is the accessible name (WCAG 2.4.4).
    anchor = f'<a href="{link}" title="{escaped_title}" aria-label="{escaped_title}"></a>'
    if outlined:
        return (
            f'<td id="sel" bgcolor="{_GLASS_COLOR}" width="{w}" height="{cell_h}" colspan="{take}">'
            f'<table role="presentation" border="1" cellpadding="0" cellspacing="0" bordercolor="{_GLASS_INK}" width="100%">'
            f'<tr><td bgcolor="{bgcolor}">{anchor}</td></tr></table></td>'
        )
    return f'<td bgcolor="{bgcolor}" width="{w}" height="{cell_h}" colspan="{take}">{anchor}</td>'


def _render_coverage_map(cmap: _CoverageMap, sel_idx: int | None) -> str:
    """The map with *sel_idx* outlined, or with no outline when *sel_idx* matches nothing.

    Only the selected block's first piece is rebuilt outlined; every other
    piece serves the plain spelling the builder stored.  The builder filed
    the index of each block's first piece, so the outlined piece is one dict
    lookup rather than a scan over every piece of the page, and the plain
    runs beside it are joins over the plains the builder already spelled:
    the render joins those runs where it used to walk ~2k pieces to join
    the same bytes.  A map built without the index
    (``first_piece_at`` empty, a direct ``_CoverageMap`` construction) keeps
    the scan, so its bytes are the scan's bytes either way.
    """
    pos = cmap.first_piece_at.get(sel_idx) if sel_idx is not None else None
    indexed = bool(cmap.plain_parts) and len(cmap.plain_parts) == len(cmap.pieces)
    if pos is None and indexed and cmap.first_piece_at:
        # The index is present and this selection is not in it: the plain
        # body is the whole answer, spelled identically to the scan's
        # all-plain join.
        return cmap.head + cmap.plain_body + cmap.tail
    if pos is not None and indexed:
        piece = cmap.pieces[pos]
        outlined = _map_piece(
            piece.take,
            piece.w,
            outlined=True,
            link=piece.link,
            escaped_title=piece.escaped_title,
            bgcolor=piece.bgcolor,
        )
        return "".join(
            (
                cmap.head,
                "".join(cmap.plain_parts[:pos]),
                outlined,
                "".join(cmap.plain_parts[pos + 1 :]),
                cmap.tail,
            )
        )
    parts = [cmap.head]
    for piece in cmap.pieces:
        if piece.outlined and piece.orig_idx == sel_idx:
            parts.append(
                _map_piece(
                    piece.take,
                    piece.w,
                    outlined=True,
                    link=piece.link,
                    escaped_title=piece.escaped_title,
                    bgcolor=piece.bgcolor,
                )
            )
        else:
            parts.append(piece.plain)
    parts.append(cmap.tail)
    return "".join(parts)


def _coverage_map(
    merged_cells: Sequence[_GridCell],
    sec_data: dict[str, Any],
    grid_columns: int,
    active_filters: set[str],
    search_query: str,
    search_matched_fns: set[str],
    target: str,
    section: str,
    page_offset: int,
) -> _CoverageMap:
    """The coverage lattice for one opened file, built without a selection.

    A click names a byte range or a span inside the file. The outline is the
    only part of the lattice that click changes, so both spellings of the
    first piece of each block are stored here and a later selection joins the
    one it needs. The bytes of every unselected cell are the bytes this build
    wrote.
    """
    # One cell is one link, so the cell and the image inside it are the target
    # size SC 2.5.8 asks for rather than the pitch a denser map would prefer.
    # The page renders at most _MAX_RENDERED_COLUMNS, and a window too narrow for
    # them wraps the row (`_PAGE_CSS`); shrinking the cell instead is the spacing
    # exception, and two cells 12px apart do not satisfy it.
    cell_w = _CELL_SIZE
    cell_h = _CELL_SIZE
    sizing_tds = f'<td width="{cell_w}" height="1"></td>' * grid_columns
    # A full-width lattice stretches to the well; a narrower one (a section
    # that declares a few columns) keeps the lens size and sits in the middle.
    width = ' width="100%"' if grid_columns == _MAX_RENDERED_COLUMNS else ""
    head = (
        f'<table id="grid" role="presentation" border="0" cellpadding="0" cellspacing="2"{width}>'
        f"<tr>{sizing_tds}</tr><tr>"
    )

    # Link/attribute fragments that are identical for every cell on the page,
    # hoisted out of the loop (quoting + escaping ~2k times per render was
    # measurable).  The pieces reassemble to exactly what _build_url produces
    # for each cell: ?target&section[&filter]&idx=N[&search].
    link_prefix = f"?target={fs_url_quote(target)}&section={fs_url_quote(section)}" + (
        f"&filter={_filter_arg(active_filters)}" if active_filters else ""
    )
    link_suffix = f"&search={fs_url_quote(search_query)}" if search_query else ""

    # The union of the active filters' states, resolved once for the page
    # rather than per cell: the grid asks the same question of each of the
    # ~2k cells, and _state_survives_filter is the per-cell form of it.
    lit_states = _lit_states(active_filters)
    # One entry per distinct state: (verdict word, whether it needs escaping).
    # Both are pure functions of the state string, fixed for the page.
    _state_words: dict[str, tuple[str, bool]] = {}
    _fn_clean: dict[Any, bool] = {}
    # Hoisted out of the per-cell loop: COLORS.get's default is evaluated on
    # every call even when the state is present, so the unlisted-state colour
    # is one subscript per page instead of ~2k.
    _none_color = COLORS["none"]
    # Fixed for the page: bool(search_query) inside the per-cell dim test
    # was re-derived from the same string on every cell of the page.
    _has_search = bool(search_query)

    pieces: list[_MapPiece] = []
    # orig_idx -> pieces position for each block's first fragment, filed as
    # the builder walks so a later selection is one lookup (see
    # _render_coverage_map).  A block spans several pieces only when it
    # wraps the row, and only its first is outlineable, which is the one
    # ``first_piece`` marks.
    first_piece_at: dict[int, int] = {}
    curr_col = 0
    # Sections without file backing (.bss) carry a NULL va (the api.py /asm
    # and /bytes endpoints document and guard this shape): fall back to 0 so
    # titles show file-relative offsets instead of raising TypeError on
    # None + int, which 500s the whole page. Only a plain int is a VA: a
    # bool read as 1, a float crashed ``f"{v:x}"`` below, and a str raised
    # TypeError on the addition -- each a page lost to a document spelling.
    _va_raw = sec_data.get("va")
    sec_va = _va_raw if type(_va_raw) is int else 0
    for i, cell in enumerate(merged_cells):
        # The plain-int arm of _cell_span spelled inline, as _merge_cells does:
        # cells arrive from cell_json carrying an int span, so the common cell
        # takes no call; every other spelling resolves through _cell_span.
        _span_raw = cell.get("span", 1)
        if type(_span_raw) is int:
            span = _span_raw
            if span < 1:
                span = 1
            elif span > _MAX_GRID_COLUMNS:
                span = _MAX_GRID_COLUMNS
        else:
            span = _cell_span(cell)
        # Absent orig_idx means the no-merge fast path returned the parsed cells;
        # the global index is then this page's offset plus this position.
        orig_idx = cell.get("orig_idx", page_offset + i)
        state = cell.get("state", "none")
        funcs = cell.get("functions", [])

        # _state_survives_lit_states spelled inline: its two tests verbatim
        # (no filter, or the "none" gap, survives; anything else survives iff
        # it is lit), so the common cell pays no call.  The ``or`` keeps the
        # old short-circuit: a filter-dimmed cell never runs the search arm.
        # ``not funcs or not any(...)`` is the old ``not any(...)`` verbatim:
        # any() over no functions is False, so the empty list -- the common
        # cell -- takes no generator at all.
        dimmed = (lit_states is not None and state != "none" and state not in lit_states) or (
            _has_search and (not funcs or not any(fn in search_matched_fns for fn in funcs))
        )
        bgcolor = (_DIM_COLORS if dimmed else COLORS).get(state, _none_color)
        # ``#panel``, not ``#sel``: the reader clicked a cell to READ its
        # detail, and the panel is below the map on this surface, so landing
        # on the outlined cell in the map left the click looking like it did
        # nothing — the SPA scrolls the panel into view on the same tap for
        # the same reason. Prev/Next and the Parent link keep ``#sel``:
        # there the reader is already in the panel, walking blocks, and the
        # outline in the map is the next thing they need to see.
        link = f"{link_prefix}&idx={orig_idx}{link_suffix}#panel"
        # hex_addr at width 1: the shortest spelling (this title is on every cell
        # of the page), and the unsigned reading of a negative VA. The verdict
        # word is a pure function of the state string, and a page carries a
        # handful of states over ~2k cells, so it is resolved once per distinct
        # state beside the cell it came from: the miss arm below is the old
        # expression verbatim (lower, then upper), so an unlisted
        # state still spells upper-cased exactly as before. Its clean test
        # is filed in the same entry, so the common cell pays one lookup
        # for both instead of one per dictionary.
        _st_entry = _state_words.get(state)
        if _st_entry is None:
            _word = _STATE_WORD.get(state.casefold(), state.upper())
            _st_entry = (_word, _esc_clean(_word))
            _state_words[state] = _st_entry
        st_word, word_clean = _st_entry
        # hex_addr(v, 1) for a non-negative v is f"0x{v:x}" verbatim (width 1
        # is a floor the magnitude already clears), so the common cell needs
        # no call; a negative address still takes hex_addr -- the one arm the
        # f-string cannot spell.  It must NOT take width 1 there: hex_addr
        # reads a negative at the caller's width, so width 1 masked the VA
        # to one nibble (va=-1 titled "0xf to 0xf", [-16, 0) "0x0 to 0x0",
        # two different ranges announced as one) beside the panel range,
        # which reads the same addresses at the default width 8.  Width 8 is
        # also a floor for non-negatives, so the shortest-spelling intent
        # survives on every address that is not negative.  The alt text IS
        # the link's accessible name here, so it carries the same address
        # range the title does; with state alone, thousands of links
        # announced as "none" with no way to tell them apart (WCAG 2.4.4).
        _start_raw = cell.get("start")
        _end_raw = cell.get("end")
        _va0 = sec_va + (_start_raw if type(_start_raw) is int else 0)
        _va1 = sec_va + (_end_raw if type(_end_raw) is int else 0)
        # The pieces of the title and which one can carry a special: the
        # addresses are hex digits and the separators are " to " / " | ", so
        # only the verdict word and the function name can.  Both are tested
        # once per distinct value (the word beside its memo above, the name
        # in _fn_clean) rather than the assembled title once per cell, and
        # a title whose word and name are both clean escapes to itself
        # exactly as the whole-title search answered.  Any special still
        # takes _esc on the whole title, so the spelling cannot drift.
        # ``word_clean`` arrived with the word from the memo above.
        suffix = ""
        if funcs:
            _fn0 = funcs[0]
            clean = _fn_clean.get(_fn0)
            if clean is None:
                clean = _esc_clean(_fn0)
                _fn_clean[_fn0] = clean
            if not clean:
                word_clean = False
            suffix = f" | {_fn0}"
        # hex_addr(v, 1) for a non-negative v is f"0x{v:x}" verbatim (width 1
        # is a floor the magnitude already clears), so the common cell needs
        # no call; a negative address still takes hex_addr at the default
        # width -- the one arm the f-string cannot spell.
        title = (
            f"{f'0x{_va0:x}' if _va0 >= 0 else hex_addr(_va0)} to "
            f"{f'0x{_va1:x}' if _va1 >= 0 else hex_addr(_va1)} | {st_word}{suffix}"
        )
        escaped_title = title if word_clean else _esc(title)

        # A cell wider than the lattice cannot be one <td>. A colspan past
        # grid_columns adds columns the sizing row never declared, so the row
        # above it stops being a row of uniform 26px cells and every cell after
        # the wide one is laid out against a different column count: a 200-span
        # cell in a 64-column section turned the map into a 200-column table
        # with a 64-cell sizing row. rebrew's writer guarantees span <= columns
        # (catalog/grid._build_cells splits the same run itself), so only a
        # hand-edited or byte-mutated document arrives here, and the SPA already
        # draws it the other way (pack.forEachPlacement wraps a cell that does
        # not fit), so the two surfaces cannot disagree about one cell's width.
        # Fill the row this cell starts on, close it, and continue the rest on
        # the next; the selection outline goes on the FIRST piece only, so
        # `id="sel"` stays the one id it is.
        left = span
        first_piece = True
        while left > 0:
            room = grid_columns - curr_col
            if room <= 0:
                pieces.append(_MapPiece(None, "</tr><tr>", False))
                curr_col = 0
                room = grid_columns
            take = min(left, room)
            w = cell_w * take
            if first_piece:
                first_piece_at[orig_idx] = len(pieces)
            # Only the plain spelling is built here. The outlined spelling is
            # rebuilt by _render_coverage_map for the one selected block, so
            # every other piece no longer pays its markup build — and keeps
            # only the references plain already holds, not a second string.
            pieces.append(
                _MapPiece(
                    orig_idx,
                    _map_piece(
                        take,
                        w,
                        outlined=False,
                        link=link,
                        escaped_title=escaped_title,
                        bgcolor=bgcolor,
                    ),
                    first_piece,
                    w,
                    take,
                    link,
                    escaped_title,
                    bgcolor,
                )
            )
            curr_col += take
            left -= take
            first_piece = False

    tail_parts: list[str] = []
    remaining = grid_columns - curr_col
    if remaining > 0:
        tail_parts.append(
            f'<td width="{cell_w * remaining}" height="{cell_h}" colspan="{remaining}"></td>'
        )
    tail_parts.append("</tr></table>")
    frozen = tuple(pieces)
    plains = tuple(piece.plain for piece in frozen)
    # The filed map is shared across request threads (and handed out under
    # no lock on the hit path), so its index must be read-only like the
    # default: a plain dict would let one render's write race every
    # concurrent reader of `_render_coverage_map` and corrupt later ones.
    return _CoverageMap(
        head,
        frozen,
        "".join(tail_parts),
        "".join(plains),
        # Filed in _COVERAGE_MAP_CACHE and shared across request threads:
        # publish a read-only view, as _parent_index does for its memo, so
        # no holder of ``cmap.first_piece_at`` can mutate the index every
        # concurrent render reads (``_render_coverage_map`` does ``.get``).
        MappingProxyType(first_piece_at),
        plains,
    )


def _build_grid_html(
    merged_cells: Sequence[_GridCell],
    sec_data: dict[str, Any],
    grid_columns: int,
    active_filters: set[str],
    search_query: str,
    search_matched_fns: set[str],
    idx_str: str,
    target: str,
    section: str,
    page_offset: int = 0,
    *,
    snap: tuple[int, int] | None = None,
) -> str:
    """Render the coverage grid as an HTML table.

    The lattice is a picture of a byte range, not tabular data: it has no
    headers, no row or column relationship, and reading it as a table gives a
    screen reader a grid-shaped announcement and nothing about any block. It is
    ``role="presentation"`` so its links are reached in reading order instead,
    each named by the same address range and state its ``title`` carries.

    grid_columns controls the number of cells per row. A sizing row of empty
    cells painted in the grid background is emitted first so the browser
    allocates uniform column widths regardless of colspan usage in data rows.

    *page_offset* is the index of this page's first row within the whole merged
    list, needed only to reconstruct ``orig_idx`` for rows that carry none:
    _merge_cells returns the parsed cells untouched when a section cannot merge
    anything, and those cells have no ``orig_idx`` of their own.

    *snap* is the render's coverage-document token. When it is present the
    lattice is built once for that opened file and reused for a later
    selection; the selection outline is applied on the way out. A missing
    token builds and returns, which is what a direct call with no snapshot does.
    """
    if grid_columns <= 0:
        raise ValueError(f"grid_columns must be positive, got {grid_columns}")
    grid_columns = min(grid_columns, _MAX_GRID_COLUMNS)
    # Selection target parsed ONCE for the whole page: comparing each cell's
    # orig_idx against it replaces a per-cell int() (up to ~2k parses/render).
    try:
        sel_idx: int | None = parse_ascii_int(idx_str)
    except ValueError:
        sel_idx = None

    key: _MapKey | None = None
    if snap is not None:
        key = (
            snap,
            target,
            section,
            grid_columns,
            page_offset,
            frozenset(active_filters),
            search_query,
            frozenset(search_matched_fns) if search_query else frozenset(),
        )
        with _COVERAGE_MAP_LOCK:
            cached = _COVERAGE_MAP_CACHE.get(key)
            if cached is not None:
                _metrics.touch(_COVERAGE_MAP_CACHE, key)
        if cached is not None:
            _metrics.CACHES.hit(_metrics.POTATO_CACHE)
        else:
            _metrics.CACHES.miss(_metrics.POTATO_CACHE)
        if cached is not None:
            return _render_coverage_map(cached, sel_idx)

    built = _coverage_map(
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
    # Same watermark as the cell memo: a rebuild that moved the token while
    # this lattice was walked must not be filed under the token the next
    # request will ask for.
    if key is not None and _snapshot_db_mtime() == snap:
        with _COVERAGE_MAP_LOCK:
            _metrics.evict_oldest(_COVERAGE_MAP_CACHE, _COVERAGE_MAP_CACHE_MAX)
            _COVERAGE_MAP_CACHE[key] = built
    return _render_coverage_map(built, sel_idx)


#: The columns this table renders, and therefore the ones it can be ordered by:
#: a sort on a column the list does not show gives a reader an order with
#: nothing in the page to check it against.  Narrowed from the package's one
#: vocabulary (`server.FUNCTION_SORT_COLUMNS`) rather than spelled here, so a
#: column the server stops sorting by cannot linger as a spelling this surface
#: accepts and then quietly answers with the default order.
FUNCTION_LIST_COLUMNS = frozenset(FUNCTION_SORT_COLUMNS) & {"va", "name", "size", "status"}


def _order_key(field: str) -> Callable[[Function], Any]:
    """``(column, ascending va)`` order, the table's whole ordering.

    The secondary key is what makes a capped list deterministic: the API page
    breaks a tie on the sorted column with the document order a stable sort
    keeps, and the two agree only when document order IS ascending va.  The
    column is resolved once for the list rather than per row, for the reason
    :func:`server.function_sort_key` documents.
    """
    column = function_sort_key(field)
    return lambda fn: (column(fn), fn.va)


def _sort_header(
    key: str,
    label: str,
    base: str,
    active: str,
    descending: bool = False,
) -> str:
    """One sortable column header, with ``aria-sort`` on the active column.

    ``aria-sort`` belongs on the ``<th>`` (WCAG 1.3.1): the link alone cannot
    say which column ordered the rows, so a screen-reader user reading the
    table had no programmatic way to know.  Clicking the column the list is
    already sorted by flips the direction rather than re-sorting identically;
    the current column carries its arrow.
    """
    current = key == active
    direction = "desc" if current and not descending else "asc"
    arrow = (" &darr;" if descending else " &uarr;") if current else ""
    aria_sort = (f' aria-sort="{"descending" if descending else "ascending"}"') if current else ""
    href = (
        f"{base}&sort={key}:{direction}" if current or direction == "desc" else f"{base}&sort={key}"
    )
    return (
        f'<th scope="col"{aria_sort}><a href="{href}">'
        f'<font color="{MUTED_COLOR}">{label}{arrow}</font></a></th>'
    )


def _render_function_list(
    coverage: CoverageSnapshot,
    target: str,
    section: str,
    active_filters: set[str] | None,
    search_query: str,
    sort_key: str,
    status_filter: str,
) -> tuple[str, int]:
    """The list's markup, and how many rows the search behind it matched.

    The count is the topbar's, which sits above this view as well as the grid:
    the grid view gets its own from ``_search_functions``, so a search that
    matched and still read "0 matches" on this one was the branch that never
    filled it in.
    """
    # `?sort=field:dir` mirrors the API list: a bare field is ascending,
    # `:desc` is its reverse. An unknown field or direction falls back to the
    # default (`va` ascending) rather than refusing, which is Potato's own
    # rule for a column it does not carry.
    raw_field, _, raw_dir = sort_key.partition(":")
    order_by = raw_field if raw_field in FUNCTION_LIST_COLUMNS else "va"
    descending = order_by == raw_field and raw_dir.lower() == "desc"

    # `active_filters` rides along through every link below for the reason
    # `status_filter` does: the filter pills are drawn on this view too (they
    # keep `view=functions`, see `_build_filter_data`), so a reader who narrows
    # the map and opens the list has pills that read as set, and every link
    # that leaves the list used to land on a map with all of them cleared.
    # The spelling is the one `_build_url` emits for the same value.
    filter_arg = f"&filter={_filter_arg(active_filters)}" if active_filters else ""

    # Base filter: the data-marker rows (server.DATA_MARKER_TYPES) live in the
    # functions array but are data markers, not functions — same exclusion as
    # the API list endpoint and server.section_stats, so all three read the
    # one memoized set (`server.function_rows`) and cannot list different rows.
    # Memoized per snapshot, so a search keystroke no longer re-walks the whole
    # array.
    # The status subset comes from server.status_rows, the same memoised
    # grouping the API list reads, instead of re-canonicalising every row on
    # every keystroke: canonical_fn_status folds the stored status per row,
    # for a grouping that cannot change until the next build.  An unknown
    # status answers the empty subset, which is the per-row test's answer too.
    if status_filter:
        rows = list(status_rows(coverage).get(status_filter, ()))
    else:
        rows = list(function_rows(coverage))
    if search_query:
        # The same three folded name columns and the two folded address
        # spellings `_search_functions` selects on, through the same two
        # helpers, so a term that finds the row on the grid finds it in this
        # list: the arms were once spelled out here and this one dropped the
        # `vaStart` column, so a document whose row carries that address in
        # `vaStart` alone matched nothing on this view while the API list and
        # the grid both returned it.
        needle = fold_needle(search_query)
        match_hex = fold_can_match_hex(needle)
        match_decimal = fold_can_match_decimal(needle)
        folded = folded_row_columns(coverage, coverage.functions)
        folded_vas = folded_va_columns(coverage, coverage.functions) if match_hex else None

        def _row_matches(fn: Any) -> bool:
            return _folded_row_matches(fn, folded, folded_vas, needle, match_decimal, match_hex)

        rows = [fn for fn in rows if _row_matches(fn)]
    # The rendered list is capped (same bound as the search above) so a large
    # project's ?view=functions page doesn't build a multi-MB HTML document on
    # every request.  The secondary `va` key keeps the cap deterministic.  The
    # count is read before the cap: a header reading "(500 results)" on a
    # target with thousands tells the reader the list is complete when the page
    # they are looking at is a slice.  Only the capped slice is ordered, by the
    # same stable selection _search_functions uses: the count needs every row,
    # the page needs the first 500 of the sorted set, and sorting all of them
    # to throw most away costs O(n log n) on every keystroke.
    total = len(rows)
    truncated = total > _SEARCH_ROW_LIMIT
    order_key = _order_key(order_by)
    # One arm for both cases: below the cap select returns every row
    # ordered (stable, same head as a full sort), above it the capped
    # page, so no row set pays a full sort to keep one page.
    select = nlargest if descending else nsmallest
    rows = select(_SEARCH_ROW_LIMIT, rows, key=order_key)
    if truncated:
        count_label = f"first {_grouped_count(len(rows))} of {_grouped_count(total)} results"
    else:
        count_label = f"{_grouped_count(total)} result{'' if total == 1 else 's'}"
    # `?status=` narrows this list and nothing else on the page says so: the
    # header count and the search box both read as if the list were the whole
    # one, so a reader who set it (or followed a link carrying it) sees a
    # shorter list with no sign of the criterion and no way back off it here.
    # Clearing it stays in the list, as do the sort headers and `[Clear
    # search]`: each is built from `base`, which carries `view=functions`.  The
    # `[Grid View]` link leaves it on purpose, and so does a row's function
    # link, whose `link_prefix` below drops `view` and lands on the grid.
    status_note = ""
    if status_filter:
        status_note = (
            f'<font size="2" color="{MUTED_COLOR}">Status: </font>'
            f'<font size="2"><b>{_esc(status_filter)}</b></font> '
            f'<a href="{_build_url(target, section, active_filters, search=search_query, view="functions")}">'
            '<font size="2">Clear</font></a> '
        )
    cap_note = ""
    if truncated:
        cap_note = (
            f'<br><font size="2" color="{MUTED_COLOR}">This list is capped at '
            f"{_SEARCH_ROW_LIMIT} rows. Narrow the search above to reach the rest.</font>"
        )

    prefix = (
        f"?target={fs_url_quote(target)}&section={fs_url_quote(section)}{filter_arg}&view=functions"
    )
    base = prefix
    if search_query:
        base += f"&search={fs_url_quote(search_query)}"
    if status_filter:
        base += f"&status={fs_url_quote(status_filter)}"

    parts = [
        f'<table role="presentation" class="card" width="100%" border="0" cellpadding="0" cellspacing="0" bgcolor="{PANEL_COLOR}">',
        (
            f'<tr><td class="card-head" bgcolor="{RAISED_COLOR}">'
            f'<h2><font size="3">Functions</font></h2> '
            f'<font size="2" color="{MUTED_COLOR}">({count_label})</font> '
            + status_note
            + f'<a href="{_build_url(target, section, active_filters, search=search_query, status=status_filter)}"><font size="2">Coverage map</font></a>'
            + cap_note
            + "</td></tr>"
        ),
        '<tr><td><div class="scroll">',
        '<table class="functions" width="100%" border="0" cellpadding="6" cellspacing="0">',
        (
            "<tr>"
            # scope="col" is what tells a screen reader that these header cells
            # head the column below them rather than the row they sit in.
            # aria-sort names the active column (WCAG 1.3.1): without it a
            # screen-reader user cannot tell which header ordered the rows.
            + "".join(
                [
                    _sort_header("name", "Name", base, order_by, descending),
                    _sort_header("va", "VA", base, order_by, descending),
                    _sort_header("size", "Size", base, order_by, descending),
                    _sort_header("status", "Status", base, order_by, descending),
                    f'<th scope="col"><font color="{MUTED_COLOR}">Origin</font></th>',
                ]
            )
            + "</tr>"
        ),
    ]

    # The same view, minus whichever criterion emptied it.  A bare "No
    # functions found." does not say the query caused it, and this list has no
    # other sign of the active search: the user is left hunting the form at the
    # top of the page for the box they just typed in.
    without_search = prefix
    if status_filter:
        without_search += f"&status={fs_url_quote(status_filter)}"

    if not rows:
        if search_query:
            parts.append(
                f'<tr><td colspan="5"><font color="{MUTED_COLOR}">No function matches '
                f"&quot;{_esc(search_query)}&quot;. "
                f'<a href="{without_search}">Clear search</a>'
                "</font></td></tr>"
            )
        elif status_filter:
            parts.append(
                f'<tr><td colspan="5"><font color="{MUTED_COLOR}">No function has the status '
                f"{_esc(status_filter)}. "
                f'<a href="{without_search}">Clear filter</a>'
                "</font></td></tr>"
            )
        else:
            # No search and no status criterion emptied this list, so the
            # cause is the section itself rather than a query the reader set:
            # saying only that nothing was found left the next step unstated,
            # while the two arms above name theirs. The grid view of this same
            # (section, target) is the way onward the reader already has.
            parts.append(
                f'<tr><td colspan="5"><font color="{MUTED_COLOR}">No functions in this section. '
                f'<a href="{_build_url(target, section, active_filters)}">Coverage map</a>'
                "</font></td></tr>"
            )
    else:
        # One row's link differs from the next only in the quoted name; the
        # quoted target and section are the same string 500 times, so they are
        # built once (same hoist as _build_grid_html's link_prefix).  The
        # section is the one this list was rendered under: a hardcoded .text
        # here opened the panel in the wrong section for every other list.
        # The status criterion rides along beside them, so opening a function's
        # panel and stepping back to the list finds the same list.
        link_prefix = f"?target={fs_url_quote(target)}&section={fs_url_quote(section)}{filter_arg}"
        if status_filter:
            link_prefix += f"&status={fs_url_quote(status_filter)}"
        link_prefix += "&search="
        _status_ink: dict[str, tuple[str, str]] = {}
        for fn in rows:
            name, va, size, module = fn.name, fn.va, fn.size, fn.module
            status = canonical_fn_status(fn)
            st = status or "none"
            # The ink and the upper-cased verdict are pure functions of the
            # status word, and a capped list carries a handful of verdicts over
            # up to 500 rows, so both are resolved once per distinct status:
            # the miss subsurface below is the old expression verbatim.
            # `st` is never None here, so _status_ink.get() returns exactly
            # what STATE_INK.get(st.casefold(), TEXT_COLOR) did per row: the
            # casefold is the fold documents canonicalizes cell states by,
            # so a spelling that fold accepts cannot miss the ink here.
            verdict = _status_ink.get(st)
            if verdict is None:
                state = st.casefold()
                verdict = (
                    STATE_INK.get(state, TEXT_COLOR),
                    _STATE_WORD.get(state, st.upper()),
                )
                _status_ink[st] = verdict
            color, st_upper = verdict
            name_link = link_prefix + fs_url_quote(name)
            parts.append(
                "<tr>"
                f'<td dir="auto"><a href="{name_link}">{_esc(name)}</a></td>'
                f'<td><font face="{MONO_FONT}" size="2">{_esc(_format_va(va))}</font></td>'
                f'<td><font face="{MONO_FONT}" size="2">{_esc(size or "")}</font></td>'
                f'<td><font color="{color}" face="{MONO_FONT}" size="2"><b>{_esc(st_upper)}</b></font></td>'
                f'<td><font face="{MONO_FONT}" size="2">{_esc(module or "")}</font></td>'
                "</tr>"
            )

    parts.append("</table></div></td></tr></table>")
    return "".join(parts), total


def _section_tab_data(
    target: str,
    section: str,
    sections: dict[str, dict[str, Any]],
    active_filters: set[str] | None,
    search_query: str,
    used_accesskeys: set[str],
    status_filter: str = "",
    view: str = "",
    *,
    active_filter_arg: str | None = None,
) -> list[tuple[str, str, bool, _AccessKey]]:
    """(name, url, is_active, accesskey attribute) for the section tabs.

    The accesskey is the section name's second character, falling back to the
    first: a one-character section name would otherwise index off the end of
    the string and 500 the whole page.  Two sections can land on the same one
    (``.data`` and ``.rdata`` both answer ``d``), so each letter goes through
    :func:`_accesskey_attr` and the later tab takes none.
    ``status_filter`` and ``view`` both ride along, so a section switch from
    inside the function list neither drops that list's own criterion nor drops
    the reader out of the list itself.
    """
    # Keyed once per tab build, not once per tab: the comprehension below
    # re-keyed `section` for every `s` it compared against.
    requested_key = section_key(section)
    return [
        (
            s,
            _build_url(
                target,
                s,
                active_filters or None,
                search=search_query,
                status=status_filter,
                view=view or None,
                filter_arg=active_filter_arg,
            ),
            section_key(s) == requested_key,
            _accesskey_attr(used_accesskeys, s[1:2] or s[:1]),
        )
        for s in sections
    ]


def _render_grid_view(
    coverage: CoverageSnapshot,
    target: str,
    section: str,
    sec_data: dict[str, Any],
    sections: dict[str, dict[str, Any]],
    data: dict[str, Any],
    active_filters: set[str],
    idx_str: str,
    search_query: str,
    search_matched_fns: set[str],
    page_str: str,
    snap: tuple[int, int] | None,
) -> tuple[str, int, str, dict[str, Any]]:
    """Assemble the map view: (grid_html, block_count, panel_html, sec_stats).

    Linear pipeline over the section's cells — fetch, merge, paginate, render
    grid + detail panel.  Only the grid view calls this, so the functions view
    never pays any cells work (fetch, decode, or merge).  *snap* is the
    render's DB change token, carried straight into the two memos below.
    """
    # A NULL columns value (schema-legal, like the NULL va/fileOffset a .bss
    # section carries) must fall back to the default, not TypeError on
    # None <= 0 — which escapes handle_potato's except tuple as a raw HTML 500.
    # Only a plain positive int is a lattice width: the funnel _cell_span
    # takes. A string columns crashed ``<= 0``, a float survived min()
    # and page_cells/slicing then took a float, and True read as width 1.
    # rebrew's reader already defaults a non-int columns to 0, which the
    # ``or`` arm reads as the default here.
    _cols = sec_data.get("columns")
    grid_columns = _cols if isinstance(_cols, int) and not isinstance(_cols, bool) else 0
    if grid_columns <= 0:
        grid_columns = _DEFAULT_GRID_COLUMNS
    grid_columns = min(grid_columns, _MAX_RENDERED_COLUMNS)
    cells, merged_cells, grid_key = _load_grid_cells(coverage, section, grid_columns, snap=snap)
    per_section_stats = _section_stats_cached(coverage, sections, data, snap=snap)
    # The document's blocks, which the key's counts add up to. The lattice draws
    # fewer: neighbors of one function and state are one cell on the page.
    block_count = len(cells)
    if block_count == 0:
        # A section the document names but holds no blocks in: the lattice
        # below would render one empty sizing row and the panel would still
        # say "Select a block", a prompt with nothing to select — the same
        # dead end the SPA's MapArea and this module's own empty function
        # list already answer with the fact and the way onward. The sibling
        # sections are the tabs above.
        others = [s for s in sections if s != section]
        sec_stats = per_section_stats.get(section, {})
        panel_html = _render_panel(
            coverage,
            cells,
            idx_str,
            target=target,
            section=section,
            data=data,
            sec_data=sec_data,
            active_filters=active_filters,
            search_query=search_query,
            grid_key=grid_key,
            has_sibling_sections=bool(others),
        )
        empty_grid = (
            '<table id="grid" width="100%" border="0" cellpadding="0" cellspacing="0" role="presentation">'
            f'<tr><td><font color="{_GLASS_MUTED}">No blocks in this section.</font></td></tr></table>'
        )
        return empty_grid, block_count, panel_html, sec_stats

    # Paginate: one page is _GRID_PAGE_ROWS rows of the grid.
    page_cells = _GRID_PAGE_ROWS * grid_columns
    page_count = max(1, -(-len(merged_cells) // page_cells))
    page = _grid_page(page_str, idx_str, merged_cells, page_cells, page_count)
    page_offset = (page - 1) * page_cells
    page_slice = merged_cells[page_offset : page_offset + page_cells]

    grid_html = _build_grid_html(
        merged_cells=page_slice,
        sec_data=sec_data,
        grid_columns=grid_columns,
        active_filters=active_filters,
        search_query=search_query,
        search_matched_fns=search_matched_fns,
        idx_str=idx_str,
        target=target,
        section=section,
        page_offset=page_offset,
        snap=snap,
    )
    if page_count > 1:
        grid_html += _pager_html(
            target,
            section,
            active_filters,
            search_query,
            page,
            page_count,
            active_filter_arg=_filter_arg(active_filters) if active_filters else "",
        )
    sec_stats = per_section_stats.get(section, {})
    panel_html = _render_panel(
        coverage,
        cells,
        idx_str,
        target=target,
        section=section,
        data=data,
        sec_data=sec_data,
        active_filters=active_filters,
        search_query=search_query,
        grid_key=grid_key,
    )
    return grid_html, block_count, panel_html, sec_stats


def _render_potato_inner(
    coverage: CoverageSnapshot,
    target: str,
    section: str,
    targets: list[dict[str, str]],
    active_filters: set[str],
    idx_str: str,
    search_query: str,
    view: str,
    sort_key: str,
    status_filter: str,
    page_str: str,
    *,
    snap: tuple[int, int] | None,
    mtime_ns: int | None = None,
) -> str:
    # *targets* came from render_potato, from the same read that produced
    # *coverage*: calling resolve_targets() again would answer the same list and
    # pay its directory scan and fingerprint a second time per render.

    sections, data = _load_section_data(coverage, snap=snap)
    # One read serves the empty-target error below and the page's unreadable
    # notice: unreadable_documents() re-lists the saved snapshot ids (a full
    # directory walk) on every call, so two reads per render pay twice for
    # the same list. Pinned to this render's snapshot like every other read.
    unreadable = unreadable_documents()
    if not sections:
        # One keying of the requested target, not one per unreadable row: the
        # generator re-keyed `target` inside every comparison.
        readable_target = target_key(target)
        error = next(
            (doc["error"] for doc in unreadable if target_key(doc["target"]) == readable_target),
            None,
        )
        return _no_data_page(target, error)

    # One NFC pass answers both arms below: the membership set and the
    # resolver each normalized `section` (and every name, a second time)
    # per render. Resolve once to the document's own spelling, verbatim
    # the set-membership default when the requested key names no section.
    requested_key = section_key(section)
    resolved = next(
        (name for name in sections if section_key(name) == requested_key),
        None,
    )
    section = resolved if resolved is not None else next(iter(sections))

    sec_data: dict[str, Any] = sections.get(section, {})

    search_matched_fns: set[str] = set()
    # What the topbar's "N matches for ..." counts.  The grid view
    # takes the names `_search_functions` found; the function list takes the
    # row count of the list it just built, the same match set narrowed by
    # `?status=`.  Neither branch may leave it at zero: the line is above both
    # views, so a functions-view search used to read "0 matches for ...
    # Check the spelling" directly over a table full of rows that had matched.
    search_match_count = 0
    # One pass of accesskey claims in document order: the search box, the
    # section tabs, then the filter pills.  A letter already claimed is not
    # offered again, so no two controls on the page answer to the same key.
    used_accesskeys = {SEARCH_ACCESSKEY}
    # Quoted once per render: the section tabs, the filter pills, the pager,
    # the panel's prev/next lines and the header nav all carry the same
    # active set, and each used to re-sort and re-quote it. ``""`` when no
    # pill is on, which is the omission every one of those links spells.
    active_filter_arg = _filter_arg(active_filters) if active_filters else ""
    progress = _build_progress(section, sec_data, data, sections)
    section_tab_data = _section_tab_data(
        target,
        section,
        sections,
        active_filters or None,
        search_query,
        used_accesskeys,
        status_filter,
        view,
        active_filter_arg=active_filter_arg,
    )
    filter_btn_data = _build_filter_data(
        target, section, active_filters, search_query, used_accesskeys, view, status_filter
    )

    # Defaults for whichever view the request selects.
    grid_html = ""
    block_count = 0
    panel_html = ""
    sec_stats: dict[str, Any] = {}
    functions_html = ""
    # The functions view labels its own capped list; the grid view's
    # topbar count is capped by _search_functions, so it needs the
    # disclosure _search_match_label gives it.  Both views render the
    # same topbar line, so the label is decided here, not in the template.
    search_match_label: str | None = None
    if view == "functions":
        functions_html, search_match_count = _render_function_list(
            coverage,
            target,
            section,
            active_filters or None,
            search_query=search_query,
            sort_key=sort_key,
            status_filter=status_filter,
        )
    else:
        # The highlight set is the GRID's own: it is what dims the cells whose
        # function matched, and the functions table below prints the matched
        # rows in full. Folding every function to build it is a per-keystroke
        # pass over the whole list, and the functions view renders none of it.
        #
        # The COUNT is the matched NAMES, one per row, which is what the reader
        # is told; the grid below is handed the wider dim set, which carries the
        # `vaStart` spellings a .text cell stores beside them. One set served
        # both and read "2 matches" for a single function found by its address.
        matched_fns = _search_functions(coverage, search_query)
        search_match_count = len(matched_fns)
        # The set carries the uncapped per-side counts from the pass that
        # built it, so the label costs no second scan of every row.
        search_match_label = _search_match_label(coverage, search_query, matched_fns)
        search_matched_fns = _cell_dim_keys(coverage, matched_fns)
        grid_html, block_count, panel_html, sec_stats = _render_grid_view(
            coverage,
            target,
            section,
            sec_data=sec_data,
            sections=sections,
            data=data,
            active_filters=active_filters,
            idx_str=idx_str,
            search_query=search_query,
            search_matched_fns=search_matched_fns,
            page_str=page_str,
            snap=snap,
        )

    # The topbar's [Clear search] is the third of the three ways a reader
    # leaves the topbar, so it carries what the two forms beside it carry: the
    # view and the status criterion.  Without them it drops a reader standing
    # in the function list into the grid, and quietly widens a status-filtered
    # list, which is the same loss the hidden inputs in the template were
    # added to prevent.
    clear_search_url = _build_url(
        target,
        section,
        active_filters or None,
        status=status_filter,
        view="functions" if view == "functions" else None,
        filter_arg=active_filter_arg,
    )

    # The header's [Functions] link is built here, not from `{{target}}` /
    # `{{section}}` in the template: those get HTML-escaped only, so a target
    # or section holding "&" would append attacker-chosen query parameters to
    # this one href.  Every other href in the page goes through _build_url.
    functions_nav_url = f"?target={fs_url_quote(target)}&section={fs_url_quote(section)}"
    if active_filters:
        # The pills a reader set on the grid travel into the list with them, the
        # same way the criterion below does: the list draws those pills, so a
        # [Functions] link that dropped them landed on a page whose controls read
        # as unset over a grid that had been narrowed.
        functions_nav_url += "&filter=" + active_filter_arg
    # The grid-view link is the inverse of this one: omitted on the grid itself,
    # where it would point at the page already open, and rendered on the
    # function list so a reader who opened the list has a labeled way back to
    # the map. The label states where the link goes rather than repeating the
    # link beside it ("[Functions]" the way "[SPA]" names its destination).
    grid_nav_url = functions_nav_url if view == "functions" else None
    # The [SPA] header link carries the same view back: a bare "/" dropped the
    # reader on the SPA's default target and section, so the way back from a
    # Potato search or a filtered grid lost the place they had come from.
    spa_nav_url = "/"
    spa_params = [f"target={fs_url_quote(target)}", f"section={fs_url_quote(section)}"]
    if search_query:
        # The SPA reads its query from ?q=, not Potato's ?search=: the round
        # trip above already translates the name in that direction.
        spa_params.append(f"q={fs_url_quote(search_query)}")
    if active_filters:
        # The SPA reads repeated ?filter= params, not Potato's comma join.
        spa_params.extend(f"filter={fs_url_quote(state)}" for state in sorted(active_filters))
    # Carry the open block back too: the SPA restores it from ?idx=, so the
    # round trip lands on the same detail instead of a fresh default panel.
    # Only the grid view holds a selection, and only a spelling that names a
    # cell (`parse_ascii_int` refuses signs, separators and non-ASCII digits)
    # is forwarded, so an unparseable idx stays a Potato-side stale notice.
    if view != "functions" and idx_str:
        with contextlib.suppress(ValueError):
            spa_params.append(f"idx={parse_ascii_int(idx_str)}")
    spa_nav_url += "?" + "&".join(spa_params)
    functions_nav_url += "&view=functions"
    if status_filter:
        # The criterion the list is narrowed by travels with the link into it,
        # so leaving for the grid and coming back does not quietly widen it.
        functions_nav_url += "&status=" + fs_url_quote(status_filter)
    # The functions link is omitted on the list itself, as the grid link is
    # omitted on the grid above: a link to the page already open reads as a
    # control that does nothing, and the [Grid] link beside it is the way
    # out. Blanking it here, after every reader of the built URL has taken
    # its value, keeps the omission in this one place.
    if view == "functions":
        functions_nav_url = ""

    progress_bar_png_uri = _progress_svg(tuple(progress["segments"])) if progress else ""

    # ONE walk answers both footer stamps: `_newest_mtime_ns` is a fresh scan
    # of the coverage directory, and a rebuild landing between two of them
    # filed the visible label and the `<time datetime>` attribute under
    # different builds.
    db_mtime_str, db_mtime_iso = _db_updated_stamp(mtime_ns)

    key_counts = _key_counts(sec_stats)
    filter_btn_data = [
        pill
        for pill in filter_btn_data
        if pill[3] or pill[4] not in _NO_VERDICT or key_counts.get(pill[4]) != "0"
    ]
    rendered = _PAGE_TPL.render(
        BG_COLOR=BG_COLOR,
        PANEL_COLOR=PANEL_COLOR,
        TEXT_COLOR=TEXT_COLOR,
        MUTED_COLOR=MUTED_COLOR,
        SANS_FONT=SANS_FONT,
        MONO_FONT=MONO_FONT,
        RAISED_COLOR=RAISED_COLOR,
        GLASS_COLOR=_GLASS_COLOR,
        GLASS_INK=_GLASS_INK,
        GLASS_MUTED=_GLASS_MUTED,
        PAGE_STYLE=_PAGE_STYLE,
        R_LOGO_SVG=R_LOGO_SVG,
        MARK_ON_DARK_SVG=MARK_ON_DARK_SVG,
        target=target,
        section=section,
        functions_nav_url=functions_nav_url,
        spa_nav_url=spa_nav_url,
        grid_nav_url=grid_nav_url,
        view=view,
        active_filters=active_filters,
        status_filter=status_filter,
        search_query=search_query,
        search_match_count=search_match_count,
        # "1 match" reads as a count; "1 matches" reads as a bug beside it.
        # The grid view's label discloses its search cap (see
        # _search_match_label); the functions view keeps this spelling.
        search_match_label=(
            search_match_label
            if search_match_label is not None
            else f"{_grouped_count(search_match_count)} match{'' if search_match_count == 1 else 'es'}"
        ),
        clear_search_url=clear_search_url,
        targets=targets,
        section_tab_data=section_tab_data,
        filter_btn_data=filter_btn_data,
        shortcuts_html=_shortcuts_html(section_tab_data, filter_btn_data),
        search_accesskey=SEARCH_ACCESSKEY,
        progress=progress,
        progress_bar_png=progress_bar_png_uri,
        unreadable=unreadable,
        FAIL_INK=_INK_PROBLEM,
        key_counts=key_counts,
        ground_key=(DOT_PNGS[_GROUND_KEY], _STATE_WORD[_GROUND_KEY]),
        ground_count=key_counts.get(_GROUND_KEY, ""),
        map_facts=_map_facts(sec_data, block_count),
        grid_html=grid_html,
        functions_html=functions_html,
        panel_html=panel_html,
        db_mtime=db_mtime_str,
        db_mtime_iso=db_mtime_iso,
        version=__version__,
    )

    return cast(str, rendered)


def _panel_base_ctx() -> dict[str, Any]:
    """Fresh template context: defaults for every panel state + color constants."""
    return {
        "has_cell": False,
        "stale_selection": False,
        "no_blocks": False,
        "has_sibling_sections": False,
        "idx": 0,
        "cell_range": "",
        "state_label": "",
        "state_color": TEXT_COLOR,
        "funcs": [],
        "fn_data": None,
        "gl_data": None,
        "fn_name": "",
        "detail_rows_html": "",
        "annotations": [],
        "code_html": "",
        "c_heading": "",
        "asm_html": "",
        "asm_heading": "",
        "bytes_html": "",
        "bytes_heading": "",
        "hex_dump_html": "",
        "hex_heading": "",
        "inspector_html": "",
        "gl_detail_rows": "",
        "cell_label": "",
        "parent_function": "",
        "parent_url": "",
        "prev_url": "",
        "next_url": "",
        "target": "",
        "section": "",
        "PANEL_COLOR": PANEL_COLOR,
        "BORDER_COLOR": BORDER_COLOR,
        "MUTED_COLOR": MUTED_COLOR,
        "ACCENT_COLOR": ACCENT_COLOR,
        "COLORS": COLORS,
        "STATE_INK": STATE_INK,
        "MONO_FONT": MONO_FONT,
    }


def _render_original_bytes(raw_bytes: bytes, address: int) -> str:
    """Hex dump of *raw_bytes* as an Original bytes code block (shared by the
    empty-cell and function-detail panel paths so both stay in one format).

    The gutter counts from *address*, the block's VA: the panel's Range row
    and the dashboard's dump (``web/app/hooks/useSelection.ts``) both read
    in VAs, and a gutter in file offsets put ``00001000`` under a range of
    ``0x1001a00`` with nothing saying which space either number was in.

    The dump must NOT be re-wrapped: _format_hex_dump emits fixed-width
    16-byte lines (~78 chars), and _wrap_text(…, 72) split each one mid-row,
    orphaning the |ascii| column on its own line and defeating
    _highlight_hex's line-shape detection (offset/hex/ASCII colouring).

    Capped at _format_hex_dump's default 256 bytes: a cell or a function larger
    than that renders 256 bytes and a ``… N more bytes`` line, which the
    panel renders as it stands.  _format_hex_dump's max_bytes=None is what
    dumps a whole slice; nothing here needs one.
    """
    hex_dump = _format_hex_dump(raw_bytes, address)
    return _code_block_raw(_highlight_hex(hex_dump))


def _panel_empty_cell_bytes(
    ctx: dict[str, Any],
    cell: Mapping[str, Any],
    sec_data: dict[str, Any],
    target: str,
) -> None:
    """Fill hex dump + data inspector context for a cell with no functions."""
    cell_file_offset = _cell_file_offset(cell, sec_data)
    cell_end, cell_start = cell.get("end", 0), cell.get("start", 0)
    if not isinstance(cell_end, int) or not isinstance(cell_start, int):
        return
    if isinstance(cell_end, bool) or isinstance(cell_start, bool):
        return
    cell_size = cell_end - cell_start
    if cell_file_offset is None or cell_size <= 0:
        return
    raw_bytes = _get_raw_bytes(cell_file_offset, cell_size, target)
    if not raw_bytes:
        return
    ctx["hex_heading"] = _section_heading("Original bytes")
    section_va = sec_data.get("va")
    address = (section_va if type(section_va) is int else 0) + cell_start
    ctx["hex_dump_html"] = _render_original_bytes(raw_bytes, address)
    inspector = _format_data_inspector(raw_bytes)
    if inspector:
        ctx["inspector_html"] = inspector


def _similarity_pct(fraction: Any) -> str | None:
    """A stored 0-1 similarity fraction as a floored 1dp percentage, or None.

    Both ``functions.similarity`` and ``verify_results.similarity`` are 0-1
    fractions (rebrew's verify import divides its percent scale by 100), and
    both render here and in the SPA's panel (``percent1``).  The formatting goes
    through :func:`reporting.pct_1dp` rather than a bare ``"%.1f"`` because that
    rounds to nearest and rounds UP: a 0.9999 fraction (99.99%) printed as
    ``"100.0%"``, beside a function that is not an exact match, is precisely the
    false completion ``pct_1dp`` and ``coverage_pct`` exist to keep off the
    page.  The SPA already floored, so the two surfaces disagreed about the
    same number on the same function.  Potato Mode serves a fixed English
    page, so the percent sign follows the figure without a locale-aware
    decimal separator; the machine-readable value is the stored fraction
    itself, re-rendered by the reader's own tools in their locale.

    None for a non-finite value: a coverage document is untrusted input, and
    ``pct_1dp`` reaches ``math.floor`` (which raises on NaN), while a bare
    format would have printed a literal "nan%".  The callers fall back to the
    generic detail-row rendering, which shows the stored value unchanged.
    A fraction far outside 0..1 (e.g. 5) is judged here rather than printed
    as "500.0%", a percentage that cannot describe a fraction.
    """
    if isinstance(fraction, bool) or not isinstance(fraction, int | float):
        return None
    # The range test stays in the value's own type: math.isfinite() raises
    # OverflowError on an int wider than a float (10**400), which is outside
    # 0..1 anyway, so it is judged here rather than converted.  Only an
    # in-range fraction reaches the float scaling below.
    if isinstance(fraction, float) and not math.isfinite(fraction):
        return None
    if fraction < 0 or fraction > 1:
        return None
    return f"{pct_1dp(fraction * 100):.1f}%"


def _block_count_label(block_count: int) -> str:
    """The map header's block count: grouped digits and a singular noun
    at one.

    A bare ``{{block_count}}`` printed ``38919 blocks`` beside the header
    above it, which groups its ``sec_size`` through ``{:,}``, and
    ``1 blocks`` for a one-cell section: the SPA spells the same count
    through ``format.count`` + ``format.plural`` (locale digits, and a
    noun that agrees), so the two surfaces disagreed about the same
    number on the same page shape. Potato serves a fixed English page
    (``lang="en"``, and ``_similarity_pct`` records the same: the reader's
    own tools re-render the machine-readable value), so the grouping is
    the en-US ``,`` this page's other counts already use and the noun
    rule is the English singular at exactly one.
    """
    noun = "block" if block_count == 1 else "blocks"
    return f"{block_count:,} {noun}"


def _panel_fn_attach_verify(coverage: CoverageSnapshot, fn_data: dict[str, Any]) -> None:
    """Attach the latest `rebrew verify -o` record (byte_delta / diff_lines /
    code-similarity) so the detail panel shows verification stats the same
    way the SPA's last_verify does.  Keyed on the function's resolved VA
    (works for both name-form and VA-form cell references).  Best-effort:
    a function with no verify record just omits these rows.

    A function with no verify record omits these rows; a document that could
    not be read never reaches here — the whole render answers 503 instead.
    """
    fn_va_resolved = fn_data.get("va")
    # Only a plain int binds a verify row: int() truncates a float (3.7 -> 3,
    # attaching another function's record) and OverflowErrors on inf, parses
    # "_" and non-ASCII digits in a string, and reads True as 1 — the same
    # guard _cell_file_offset takes.  function_json's va is rebrew's int
    # column, so this loses no legitimate row.
    if isinstance(fn_va_resolved, bool) or not isinstance(fn_va_resolved, int):
        return
    wanted = fn_va_resolved
    record = verify_by_va(coverage).get(wanted)
    if record is None:
        return
    fields = verify_payload(record)
    fn_data["last_verify_time"] = fields["verified_at"]
    if fields["byte_delta"] is not None:
        fn_data["last_verify_delta"] = _bytes_label(fields["byte_delta"])
    if fields["diff_lines"] is not None:
        fn_data["last_verify_diff_lines"] = fields["diff_lines"]
    similarity = fields["similarity"]
    if isinstance(similarity, int | float) and not isinstance(similarity, bool):
        # verify_results.similarity is a 0-1 fraction (rebrew's verify import
        # divides its percent scale by 100), same unit as functions.similarity
        # below.  Rendered unscaled it read 100x low: a 87.3% match showed as
        # "0.9%".
        #
        # The isinstance test above is _fn_val's, applied here too: a document
        # that carries a string for this field made `* 100` a 100-fold
        # repetition of it and `:.1f` raise ValueError, which took the whole
        # detail panel down over one bad cell, and a bool would have rendered as
        # a real 100.0%.  A field this panel cannot scale is a row it omits, the
        # same answer the functions view gives for the same value, and so is a
        # non-finite fraction rather than a fabricated figure (see
        # _similarity_pct).
        rendered = _similarity_pct(similarity)
        # One measure read twice: a second row only when the two differ.
        if rendered is not None and rendered != _similarity_pct(fn_data.get("similarity")):
            fn_data["last_verify_similarity"] = rendered
    if fields["reg_delta"] is not None:
        fn_data["last_verify_reg_delta"] = fields["reg_delta"]
    if fields["effective_match"]:
        fn_data["last_verify_effective"] = "register-only delta, a candidate for a proof"


def _panel_fn_source_text(data: dict[str, Any], target: str, fn_data: dict[str, Any]) -> str | None:
    """Read the function's C source, or None when unresolvable.

    Containment lives in :func:`recoverage.server.contained_source_path`:
    the source root and the file name are separate inputs, and either one
    can leave the tree. Anchored at the project directory (cwd).
    """
    # A non-object paths value (valid JSON of another type in a foreign DB)
    # would crash .get() below with AttributeError, which escapes
    # handle_potato's except tuple as a raw 500. Same guard as the summary
    # reads in _compute_section_stats/_build_progress.
    paths = data.get("paths") if isinstance(data, dict) else None
    c_path = contained_source_path(_project_dir(), paths, target, fn_data.get("files", []))
    if c_path is None:
        return None
    try:
        # errors="replace": a decompiled project's C sources carry
        # Windows-1252 bytes in comments often enough that a strict decode
        # blanks the whole panel over one 0x92.  The undecodable byte
        # renders as U+FFFD in place and the rest of the file stays readable.
        # Capped at _MAX_RAW_READ BYTES, the same 1 MiB bound the raw-bytes pane
        # above reads through: an uncapped read() pulls the whole file into
        # memory and then pygments-highlights it, so one ?idx= panel over a
        # multi-MB generated file (or a symlink target that slipped the
        # containment check) pays for the whole file twice per request.  No
        # figure is claimed for the cost itself; the cap and its exact-cap
        # arm are what ``tests/test_perf.py`` pins.
        # One extra byte is read only to tell a truncated file from one that
        # ends exactly at the cap, so the pane can say which.  A text-mode
        # ``read(_MAX_RAW_READ)`` counts CHARACTERS instead: a CJK source
        # held three times the stated bound, and the cut landed between the
        # two Regional Indicators of a flag or before a combining mark,
        # orphaning both.  Reading bytes makes the bound the unit the
        # comment names.  The truncated arm decodes only the capped prefix
        # through an incremental decoder that withholds an incomplete tail
        # sequence rather than replacing it -- a plain ``decode`` of the
        # prefix manufactures a U+FFFD out of a character the cap merely
        # halved -- and then ``truncate_text`` (not a slice) takes the
        # grapheme-safe cut the rest of the package takes, dropping a lone
        # Regional Indicator the prefix ended on.  The untruncated arm
        # decodes the whole read with ``replace`` as before, so a complete
        # file's undecodable bytes still render in place.
        with c_path.open("rb") as f:
            raw = f.read(_MAX_RAW_READ + 1)
        if len(raw) > _MAX_RAW_READ:
            # The sentinel stands for the first code point past the cap:
            # truncate_text at the decoded length then extends or drops
            # exactly as it judges the cluster the cap ended inside (a
            # lone Regional Indicator is dropped; a character the cap
            # halved never decoded, so its base alone is kept).  Without
            # it the call is a no-op whenever the decoded text fits the
            # cap in code points, which every multi-byte prefix does.
            text = codecs.getincrementaldecoder("utf-8")(errors="replace").decode(
                raw[:_MAX_RAW_READ]
            )
            text = truncate_text(text + "a", len(text)) + "\n... (truncated)"
        else:
            text = raw.decode("utf-8", errors="replace")
    except (OSError, UnicodeError) as exc:
        # UnicodeError covers a path the filesystem encoding cannot encode
        # (a lone surrogate out of a foreign DB), which open() raises before
        # it ever reaches the read.  DEBUG keeps the panel-without-source
        # answer (a cell whose file was deleted is not a failure), but the line
        # carries the class and the message: a panel that renders empty because
        # the file is unreadable is otherwise indistinguishable from one whose
        # file is simply gone, and only the former is a permissions or encoding
        # problem somebody can fix.
        _log.debug(
            "Source file unreadable: %s: %s: %s",
            _log_safe(str(c_path)),
            type(exc).__name__,
            # The message is the OS's rendering of a path the DOCUMENT named,
            # so it carries the same untrusted bytes the path does.
            _log_safe(str(exc)),
        )
        return None
    return text


def _panel_function_detail(
    ctx: dict[str, Any],
    coverage: CoverageSnapshot,
    target: str,
    section: str,
    data: dict[str, Any],
    fn_name: str,
) -> bool:
    """Populate *ctx* from the functions table for *fn_name*.

    Returns False when no function matches, leaving *ctx* untouched so the
    caller can try the globals table.
    """
    # Cell function entries are VA strings ("0x10001000"), matching the SPA's
    # /functions/<va> route; the shared lookup resolves them and falls back to
    # the name for legacy/name-form cells.
    found_fn = lookup_function(coverage, fn_name)
    if not isinstance(found_fn, Function):
        return False

    fn_data = function_json(found_fn)
    _attach_row_documentation(
        fn_data, target=target, paths=data.get("paths"), project_dir=_project_dir()
    )
    ctx["fn_data"] = fn_data
    _panel_fn_attach_verify(coverage, fn_data)

    hex_fields = {"va", "fileOffset"}
    skip_fields = {"files", "sha256", "is_thunk", "is_export", "note"}
    if fn_data.get("vaStart"):
        skip_fields.add("va")
    if not fn_data.get("blocker"):
        skip_fields.add("blocker")
    if fn_data.get("blockerDelta") is None:
        skip_fields.add("blockerDelta")

    roles = " and ".join(
        word
        for word, held in (
            ("exported", fn_data.get("is_export")),
            ("import thunk", fn_data.get("is_thunk")),
        )
        if held
    )
    kind = fn_data.get("markerType") or ("Not recorded" if roles else "")
    rows = {**fn_data, "markerType": f"{kind} ({roles})" if roles else kind}

    def _fn_val(k: str, v: Any, val: str) -> str:
        if k == "vaStart" and v:
            # Same jump contract as the asm address links: carry the address
            # as ?search= so the grid highlights this function's chunk instead
            # of merely switching to .text.
            va_link = _build_url(target, ".text", search=str(v))
            return f'<a href="{va_link}">{val}</a>'
        # functions.similarity is stored as a 0-1 fraction (schema CHECK); the
        # SPA renders it scaled by 100 with a "%" (app.js), so Potato Mode must
        # too instead of showing the bare fraction.  It is floored through the
        # shared helper so the two surfaces cannot disagree about the same
        # figure: a "%.1f" here rounded 99.99% up to a "100.0%" the SPA shows as
        # 99.9.  A non-finite value keeps the generic rendering.
        if k == "similarity":
            rendered = _similarity_pct(v)
            if rendered is not None:
                return rendered
        if k in ("size", "blockerDelta") and type(v) is int:
            return _bytes_label(v)
        if k in ("updated_at", "last_verify_time"):
            return _stamp_label(v) or val
        if k == "status":
            return _STATE_WORD.get(val.casefold(), val)
        return val

    ctx["detail_rows_html"] = _detail_rows(rows, skip_fields, hex_fields, _fn_val)

    # Documentation comes from metadata even when the C file is unavailable.
    # ASCII edges only, like `server._row_note_blocker`: a note made of
    # NBSP/ideographic spaces is stored text, and `str.strip()` erased it
    # to "" here, dropping the annotation the SPA still showed.
    note = strip_ascii_whitespace(str(fn_data.get("note") or ""))
    ctx["annotations"] = [("NOTE", note)] if note else []
    files = fn_data.get("files", [])
    code_text = _panel_fn_source_text(data, target, fn_data)
    if code_text:
        ctx["c_heading"] = _section_heading(f"C source ({files[0]})")
        ctx["code_html"] = _code_block_raw(_highlight_c(code_text))
    elif files:
        # The SPA names this pane's absence; Potato omitted the section, so a panel
        # over a function whose source file was deleted read as a panel that
        # simply had less to say. Name the file and say it could not be read.
        ctx["c_heading"] = _section_heading(f"C source ({files[0]})")
        ctx["code_html"] = f'<font color="{MUTED_COLOR}">relumea could not read this file.</font>'
    else:
        ctx["c_heading"] = _section_heading("C source")
        ctx["code_html"] = f'<font color="{MUTED_COLOR}">No C source for this function.</font>'

    # Assembly (only meaningful for code cells)
    if section == ".text":
        asm_va = fn_data.get("va")
        asm_size = fn_data.get("size")
        asm_file_offset = fn_data.get("fileOffset")
        # isinstance, not is-not-None: these three are the document's own
        # columns, and a `size = "0x20"` reaches both the clamp below and
        # disasm's own length check as a str.  A cell whose document spells
        # its size as anything but an integer loses the pane, not the page.
        if (
            disassembly_available()
            and type(asm_va) is int
            and type(asm_size) is int
            and type(asm_file_offset) is int
            and asm_size > 0
        ):
            asm_text = get_disassembly(
                asm_va, min(asm_size, MAX_SLICE_SIZE), asm_file_offset, target
            )
            if asm_text:
                ctx["asm_heading"] = _section_heading("Assembly")
                ctx["asm_html"] = _code_block_raw(
                    _highlight_asm(_wrap_text(asm_text, 55), target=target)
                )
            else:
                # Same absence-naming as the C pane above: a .text panel
                # with no Assembly section read as a shorter panel, not as
                # a failed disassembly.
                binary = load_dll(target)
                reason = (
                    "No disassembly for this function."
                    if binary is None or machine_is_decodable(binary)
                    else "No disassembly: recoverage decodes x86 and x86-&#8288;64 only."
                )
                ctx["asm_heading"] = _section_heading("Assembly")
                ctx["asm_html"] = f'<font color="{MUTED_COLOR}">{reason}</font>'
        else:
            # Capstone missing (or the document's va/size/fileOffset are not
            # ints): the SPA names this absence, so Potato does too instead of
            # dropping the section.
            ctx["asm_heading"] = _section_heading("Assembly")
            ctx["asm_html"] = (
                f'<font color="{MUTED_COLOR}">No disassembly: capstone is not installed.</font>'
                if not disassembly_available()
                else f'<font color="{MUTED_COLOR}">No disassembly for this function.</font>'
            )

    # Original bytes (+ data inspector outside .text, where bytes are data)
    fn_file_offset = fn_data.get("fileOffset")
    fn_size = fn_data.get("size")
    if fn_file_offset is not None and fn_size is not None:
        raw_bytes = _get_raw_bytes(fn_file_offset, fn_size, target)
        if raw_bytes:
            ctx["bytes_heading"] = _section_heading("Original bytes")
            fn_va = fn_data.get("va")
            ctx["bytes_html"] = _render_original_bytes(
                raw_bytes, fn_va if type(fn_va) is int else fn_file_offset
            )
            if section != ".text":
                inspector = _format_data_inspector(raw_bytes)
                if inspector:
                    ctx["inspector_html"] = inspector
        else:
            ctx["bytes_heading"] = _section_heading("Original bytes")
            ctx["bytes_html"] = (
                f'<font color="{MUTED_COLOR}">These bytes are missing from the binary.</font>'
            )
    else:
        ctx["bytes_heading"] = _section_heading("Original bytes")
        ctx["bytes_html"] = (
            f'<font color="{MUTED_COLOR}">These bytes are missing from the binary.</font>'
        )
    return True


def _parent_url(
    parent_function: str,
    cells: Sequence[_GridCell],
    target: str,
    section: str,
    active_filters: set[str] | None,
    search_query: str,
    index: Mapping[str, int] | None = None,
) -> str:
    """Where the panel's Parent link goes: the parent's own block, selected.

    The name goes through _build_url, so a C++-mangled name (&, ?, #, spaces)
    cannot truncate the query string the way a hand-written href could.  A
    parent with no cell in this section (it lives elsewhere, or the section
    holds no cells) falls back to searching for it, which still gets the user
    to the function.

    *index* is the ``name -> first cell index`` map from :func:`_parent_index`,
    which replaces a walk of every cell in the section.  Callers with no memo
    to hand (and the fallback below) pass None and pay the walk.
    """
    if not parent_function:
        return ""
    if index is not None:
        i = index.get(parent_function)
    else:
        i = next(
            (
                pos
                for pos, candidate in enumerate(cells)
                if parent_function in (candidate.get("functions") or [])
            ),
            None,
        )
    if i is not None:
        return _build_url(target, section, active_filters, idx=i, search=search_query) + "#sel"
    return _build_url(target, section, active_filters, search=parent_function)


def _render_panel(
    coverage: CoverageSnapshot,
    cells: Sequence[_GridCell],
    idx_str: str,
    target: str,
    section: str,
    data: dict[str, Any],
    sec_data: dict[str, Any],
    active_filters: set[str],
    search_query: str,
    grid_key: _GridKey | None = None,
    has_sibling_sections: bool = False,
) -> str:
    """Render the detail panel HTML (the block below the map).

    *grid_key* is the memo key *cells* was filed under; it keys the parent-name
    index built for the Parent link (see :func:`_parent_index`).  The index is
    derived only when the selected cell actually names a parent, so a panel
    without one never builds it.
    """
    ctx = _panel_base_ctx()
    ctx["has_sibling_sections"] = has_sibling_sections
    if not cells:
        ctx["no_blocks"] = True

    # An absent, non-numeric or out-of-range idx all render the same empty
    # panel, so they leave through one guard: int("") and the whitespace-only
    # spellings raise, and a non-negative range is the only index that has a
    # cell behind it. A link that DID name a block (`?idx=42`) landing here
    # means a rebuild moved the blocks under it, so the panel names that
    # stale selection instead of reading as "nothing selected yet" beside a
    # grid the reader just clicked (or a bookmark they followed). An absent
    # idx keeps the plain prompt, so the ordinary first visit is unchanged.
    try:
        idx = parse_ascii_int(idx_str)
    except ValueError:
        idx = -1
        # A non-empty unparseable idx named a block the reader meant to
        # open; only the absent/empty spelling is "no selection yet".
        ctx["stale_selection"] = idx_str != ""
    if not 0 <= idx < len(cells):
        if idx >= 0:
            ctx["stale_selection"] = True
        return cast(str, _PANEL_TPL.render(**ctx))

    cell = cells[idx]
    state = cell.get("state", "none")
    funcs = cell.get("functions", [])
    parent_function = cell.get("parent_function", "")
    # NULL va (file-unbacked .bss) falls back to 0: same guard as the grid
    # builder, so the panel's range row renders relative offsets instead of
    # raising TypeError on None + int. Only a plain int is a VA (and a plain
    # int start/end): a bool added 1, a float raised in hex_addr, a str
    # raised TypeError -- each a page lost to a document spelling.
    _va_raw = sec_data.get("va")
    sec_va = _va_raw if type(_va_raw) is int else 0
    _start_raw = cell.get("start")
    _end_raw = cell.get("end")
    _start = _start_raw if type(_start_raw) is int else 0
    _end = _end_raw if type(_end_raw) is int else 0

    prev_url = (
        _build_url(target, section, active_filters, idx=max(0, idx - 1), search=search_query)
        + "#sel"
        if idx > 0
        else ""
    )
    next_url = (
        _build_url(target, section, active_filters, idx=idx + 1, search=search_query) + "#sel"
        if idx < len(cells) - 1
        else ""
    )

    ctx.update(
        {
            "has_cell": True,
            "idx": _grouped_count(idx),
            "cell_range": f"{hex_addr(sec_va + _start)} to {hex_addr(sec_va + _end)}",
            "state_label": _STATE_WORD.get(state.casefold(), state.upper()),
            "state_color": STATE_INK.get(state.casefold(), TEXT_COLOR),
            "funcs": funcs,
            "cell_label": cell.get("label", ""),
            "parent_function": parent_function,
            "parent_url": _parent_url(
                parent_function,
                cells,
                target,
                section,
                active_filters,
                search_query,
                _parent_index(grid_key, cells) if parent_function else None,
            ),
            "prev_url": prev_url,
            "next_url": next_url,
            "target": target,
            "section": section,
        }
    )

    if not funcs:
        _panel_empty_cell_bytes(ctx, cell, sec_data, target)
        return cast(str, _PANEL_TPL.render(**ctx))

    fn_name = funcs[0]
    ctx["fn_name"] = fn_name
    if not _panel_function_detail(ctx, coverage, target, section, data, fn_name):
        # Same resolution order as the functions lookup above and as
        # GET /functions/<va>: cell entries may name a global by its VA string,
        # so VA candidates first, then the exact name for legacy name-form
        # cells.
        found_gl = lookup_global(coverage, fn_name)
        if found_gl is not None:
            gl_data = global_json(found_gl)
            ctx["gl_data"] = gl_data
            # A global's `va` is an address, and the function panel one line
            # above renders the same field through _format_va; without it here
            # the same address reads as a decimal in the global panel and as
            # hex everywhere else on the page (the function list, the search
            # box, the functions detail table).
            storage_kind = gl_data["storage_kind"]
            # The label spellings live beside the vocabulary they spell
            # (``server.STORAGE_KIND_LABELS``): a kind rebrew validates
            # either earns a row there or deliberately reads as the
            # default below, so the two panels cannot disagree over one.
            gl_data["type"] = STORAGE_KIND_LABELS.get(storage_kind, "Global variable")
            owner_label = "Unknown"
            if storage_kind == "span":
                owner_label = "Layout span"
            elif gl_data["backing"]:
                owner_label = f"View of {gl_data['backing']}"
            gl_data["owner"] = ", ".join(gl_data["owners"]) or owner_label
            gl_data["users"] = ", ".join(gl_data["referenced_in"]) or "Not recorded"
            # ``files`` is declaration provenance, so it backs Declarations
            # when a producer left ``declared_in`` empty -- the SPA's global
            # panel spells the same fallback (CoveragePanel.tsx).
            gl_data["declarations"] = (
                ", ".join(gl_data["declared_in"]) or ", ".join(gl_data["files"]) or "Not recorded"
            )
            ctx["gl_detail_rows"] = _detail_rows(
                gl_data,
                skip_fields={
                    "files",
                    "owners",
                    "referenced_in",
                    "declared_in",
                    "storage_kind",
                    "isGlobal",
                },
                hex_fields={"va"},
            )
        else:
            # Neither a function nor a global row matches the name the cell
            # carries.  The panel used to stop at "Unknown: <name>" with no
            # bytes and no way onward except guessing [Prev]/[Next]; the
            # empty-cell arm already fills the same bytes/inspector context
            # for a cell with no names at all, so reuse it here — the reader
            # still gets the block's bytes, and the template's Unknown line
            # now says why there is no detail row and where to go next.
            _panel_empty_cell_bytes(ctx, cell, sec_data, target)

    return cast(str, _PANEL_TPL.render(**ctx))


_snapshot_db_mtime = snapshot_db_mtime
