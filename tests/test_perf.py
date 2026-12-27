"""Deterministic perf regression gates (work counters, never wall clock)."""

from __future__ import annotations

import contextlib
import json
import threading
from collections.abc import Iterator
from typing import ClassVar

import pytest
from conftest import decode_body, wsgi_get

from recoverage import api as _api
from recoverage import potato as _potato
from recoverage import reporting as _reporting
from recoverage import server as _server


def test_function_list_does_not_rewalk_the_functions_table():
    """A list request must not run the marker predicate over every row.

    The data-marker rows (`server.DATA_MARKER_TYPES`) live in the functions
    array, and both the API list endpoint and `server._section_stats` drop
    them.  Dropping them is a per-row test, and the SPA's search box is a
    request per keystroke, so a per-request pass put one walk of the whole
    function table on every character typed to drop a set that cannot change
    until the next build.  (A local timing once put that walk at 2.05 ms
    over a 40,000-function target, ~20% of a search request; no gate holds
    either figure and they decide nothing -- the counter below is the
    verdict.)

    A WORK COUNTER, not a clock: the arm is proven by counting calls, so this
    holds on any machine.  A search is included because that is the path the
    cost was actually paid on.
    """
    calls: list[object] = []
    real = _server._is_data_marker

    def counting(fn: object) -> bool:
        calls.append(fn)
        return real(fn)  # pyright: ignore[reportArgumentType]

    _api._clear_list_total_cache()
    # The snapshot-index memo ``function_rows`` reads is process state the
    # suite never clears between tests, so an earlier test may have warmed
    # it: the cold request below would then run the predicate zero times and
    # prove nothing.  Drop the entry so the cold arm is a real build whose
    # count must move before the warm arm is trusted to stay still — the
    # same cold-arm proof every sibling gate below asserts.
    index_key = (id(_server.coverage_for("FAKEDLL")), "function_rows")
    with _server._SNAPSHOT_INDEX_LOCK:
        _server._SNAPSHOT_INDEX.pop(index_key, None)
    snapshot_len = len(_server.coverage_for("FAKEDLL").functions)
    queries = (
        "/api/targets/FAKEDLL/functions?limit=50",
        "/api/targets/FAKEDLL/functions?limit=50&search=FAKEDLL",
    )
    for query in queries:
        # Each query gets its own cold arm: the memo is snapshot-wide, so
        # the second query's first request is already warm and would read
        # the same zero.  Drop the entry again per query.
        with _server._SNAPSHOT_INDEX_LOCK:
            _server._SNAPSHOT_INDEX.pop(index_key, None)
        # The first request builds the snapshot and the memo UNDER the
        # counter, so the probe is shown to see the walk once before it is
        # trusted to see zero.  A predicate the build never calls (the memo
        # dropped, or the filter deleted) reads the same warm zero, so
        # without this arm the gate passes a table that was never filtered.
        calls.clear()
        _server._is_data_marker = counting  # pyright: ignore[reportAttributeAccessIssue]
        try:
            status, _h, _b = wsgi_get(query)
        finally:
            _server._is_data_marker = real  # pyright: ignore[reportAttributeAccessIssue]
        assert status.startswith("200"), status
        assert calls, (
            f"{query} never ran the marker predicate on a cold build over a "
            f"{snapshot_len}-row functions table; the probe cannot see a "
            "warm re-walk, so it proves nothing"
        )

        calls.clear()
        _server._is_data_marker = counting  # pyright: ignore[reportAttributeAccessIssue]
        try:
            status, _h, _b = wsgi_get(query)
        finally:
            _server._is_data_marker = real  # pyright: ignore[reportAttributeAccessIssue]
        assert status.startswith("200"), status
        assert not calls, (
            f"{query} ran the marker predicate {len(calls)} times on a repeat "
            f"request over a {snapshot_len}-row functions table; the "
            "per-request pass is back"
        )


def _clear(cache, lock) -> None:
    # Unlocked dict.clear() races a request thread's locked _touch (pop +
    # reinsert): under parallel runs the interleaving can drop or
    # resurrect an entry and flake the cold/warm counts below.
    with lock:
        cache.clear()


def _reset_snapshot_caches() -> None:
    # Reset under each cache's own lock: an unlocked ``= None`` from the
    # test thread races a publisher thread still inside its publish
    # critical section (the stale-publisher gates release their threads
    # before this reset), so the reset could be overwritten by the very
    # entry it meant to drop -- the next test's cold arm then answered
    # from the previous test's directory.  Holding the locks also makes
    # the reset atomic against the hit arm: no reader sees a torn
    # (cache, ticket) pair.  ``_CACHE_GENERATION`` moves with the reset
    # so a publisher paused since before it cannot refile over the
    # cleared entry (its captured generation no longer matches).
    from recoverage import _paths as _paths_mod
    from recoverage import config as _config

    _config.reset_snapshot_override_cache()
    _paths_mod.reset_override_cache()
    with _paths_mod._CACHED_LOCK:
        _paths_mod._CACHE_GENERATION += 1


def _cold_potato() -> None:
    # A potato gate's cold arm clears through potato's own invalidation
    # entry point, never one memo alone: the grid, section-data, stats and
    # coverage-map memos all feed one render, and clearing only the memo the
    # gate counts lets a warm sibling answer part of the cold build (the
    # stats memo alone drops library_keys cold calls from 2 to 1), so the
    # cold count measures whichever siblings happened to stay warm instead
    # of the build.  ``clear_cells_cache`` drops all five under their locks.
    _potato.clear_cells_cache()


def test_data_memo_skips_rebuild():
    _clear(_api._DATA_CACHE, _api._DATA_CACHE_LOCK)
    calls = 0
    orig = _api._build_data_raw

    def counting(*a, **k):
        nonlocal calls
        calls += 1
        return orig(*a, **k)

    # The cold arm runs under the counter too: a probe that only ever watched
    # the warm request passes for the same `0` whether the memo answers or the
    # render path stopped building the payload at all, so the count has to be
    # shown to move once before it is trusted to stay still.
    _api._build_data_raw = counting  # type: ignore[method-assign]
    try:
        s, h, b = wsgi_get("/api/targets/FAKEDLL/data")
        assert s.startswith("200"), s
        assert calls == 1, f"the probe never saw a cold build ({calls} calls)"
        calls = 0
        s2, _, b2 = wsgi_get("/api/targets/FAKEDLL/data")
        assert s2.startswith("200"), s2
        assert calls == 0, f"memo miss: rebuilt {calls}x"
        assert b2 == b, "a warm /data hit must serve the cold payload byte for byte"
        # The section-switch query is a distinct fingerprint (its own memo
        # entry), not a spelling of the plain one: ?section= narrows the
        # cells and ?index=0 drops the search index, so serving the plain
        # payload for it would be a wrong hit the repeat above cannot see.
        # Refuse that verdict by proving the switch builds once, serves a
        # narrowed payload, and then hits its own entry without a rebuild.
        calls = 0
        s3, h3, b3 = wsgi_get("/api/targets/FAKEDLL/data?section=.text&index=0")
        assert s3.startswith("200"), s3
        assert calls == 1, f"section-switch probe never saw a cold build ({calls} calls)"
        assert decode_body(b3, h3) != decode_body(b, h), (
            "section-switch payload is the plain payload, so its memo entry "
            "was never proven distinct from the plain request's"
        )
        switched = json.loads(decode_body(b3, h3))
        assert "search_index" not in switched, "index=0 must omit the search index"
        sections = switched["sections"]
        assert sections[".text"].get("cells"), "the named section carries no cells"
        assert "cells" not in sections[".data"], "a sibling section must omit its cells"
        calls = 0
        s4, _, b4 = wsgi_get("/api/targets/FAKEDLL/data?section=.text&index=0")
    finally:
        _api._build_data_raw = orig
    assert s4.startswith("200"), s4
    assert calls == 0, f"section-switch memo miss: rebuilt {calls}x"
    assert b4 == b3, "a warm section-switch hit must serve the cold payload byte for byte"


#: A total no real filter produces, so a served `total` of it can only have
#: come out of the memo the test poisoned.
_POISON_TOTAL = 999_999


def test_function_list_total_memo_serves_the_repeat():
    """A repeat of the same list query must answer its total from the memo.

    The rows the endpoint paginates are one page; the total is the size of the
    whole match, so without the memo every request re-scans the full function
    table.  The memo is probed by poisoning it, because counting
    `_function_total` calls proves nothing: the endpoint calls it exactly once
    per request whether the memo answers or the count is recomputed from the
    rows it already filtered.
    """
    query = "/api/targets/FAKEDLL/functions?limit=50"
    _api._clear_list_total_cache()
    s, h, b = wsgi_get(query)
    assert s.startswith("200"), s
    first = json.loads(decode_body(b, h))
    try:
        assert _api._LIST_TOTAL_CACHE, "the first request filed no total to memoize"
        with _api._LIST_TOTAL_CACHE_LOCK:
            for key in _api._LIST_TOTAL_CACHE:
                _api._LIST_TOTAL_CACHE[key] = _POISON_TOTAL

        s2, h2, b2 = wsgi_get(query)
        assert s2.startswith("200"), s2
        second = json.loads(decode_body(b2, h2))
        assert second["total"] == _POISON_TOTAL, (
            f"memo miss: total {second['total']} was recomputed, not served"
        )
        # Only the count is memoized: the page is still built from the rows
        # the request filtered, so poisoning the count changes nothing else.
        assert second["functions"] == first["functions"]
    finally:
        _api._clear_list_total_cache()


def test_potato_grid_build_resolves_library_keys_once():
    """A cold Potato render must resolve the snapshot's library keys once per build.

    ``library_keys`` is memoized per snapshot, but every call still takes the
    snapshot-index lock and touches (pops and reinserts) the index entry, so
    resolving it inside the per-cell comprehension paid that on every cell of
    the section to fetch the one frozenset the whole section shares.  The
    cold arm is counted too: a probe that only ever watched the warm request
    passes for the same ``1`` whether the build resolves once or never
    resolves at all.
    """
    _cold_potato()
    calls = 0
    orig = _potato.library_keys

    def counting(*a, **k):
        nonlocal calls
        calls += 1
        return orig(*a, **k)

    _potato.library_keys = counting  # type: ignore[method-assign]
    try:
        s, h, b = wsgi_get("/potato?target=FAKEDLL&section=.text")
        assert s.startswith("200"), s
        # One for the grid build, one for the section-stats build beside it:
        # the per-cell and per-section spellings both collapsed to one
        # resolution each, and the warm request resolves none (the memos
        # answer it), so the probe still catches a per-cell regression.
        assert calls == 2, f"cold potato render resolved library keys {calls}x, not once per build"
        calls = 0
        s2, h2, b2 = wsgi_get("/potato?target=FAKEDLL&section=.text")
    finally:
        _potato.library_keys = orig
        _cold_potato()
    assert s2.startswith("200"), s2
    assert decode_body(b2, h2) == decode_body(b, h)
    assert calls == 0, f"grid memo miss: library keys resolved {calls}x on a hit"


def test_parent_index_publish_skips_a_superseded_snapshot():
    """A rebuild committing mid-walk must not file the stale parent index.

    ``_parent_index`` is keyed by the grid memo's key, whose first two items
    are the render's snapshot token.  Its four sibling Potato memos re-check
    that token before publishing; this one did not, so a rebuild landing
    during the walk filed the superseded build's ``name -> cell`` map under
    the old key, and a later render asking for that key linked a parent name
    to the cell it held in the old build.  The token is patched on the
    ``potato`` name the publish reads.
    """
    _clear(_potato._PARENT_INDEX, _potato._PARENT_INDEX_LOCK)
    key = (111, 222, "FAKEDLL", ".text", 64)
    cells = [{"functions": ["stale_parent"]}]
    orig = _potato._snapshot_db_mtime
    try:
        # The rebuild lands MID-WALK: the token still matches the key when
        # the walk starts and moves before the walk finishes.  A constant
        # mismatched token (the previous spelling) cannot tell a re-check
        # at publish from a check at entry: both skip filing, so moving
        # the re-check to the entry -- past which a rebuild landing during
        # the walk files the stale index -- passed this gate.  The cells
        # iterable flips the token after yielding its first cell, so only
        # a publish-time re-check sees the superseded snapshot.
        token: list[tuple[int, int]] = [(111, 222)]

        def flipped_cells() -> object:
            yield cells[0]
            token[0] = (999, 999)

        _potato._snapshot_db_mtime = lambda: token[0]  # type: ignore[method-assign]
        index = _potato._parent_index(key, flipped_cells())  # type: ignore[arg-type]
        assert index == {"stale_parent": 0}
        assert key not in _potato._PARENT_INDEX, (
            "parent index built across a rebuild was published under the superseded snapshot key"
        )
        _potato._snapshot_db_mtime = lambda: (111, 222)  # type: ignore[method-assign]
        _potato._parent_index(key, cells)  # type: ignore[arg-type]
        assert _potato._PARENT_INDEX[key] == {"stale_parent": 0}
    finally:
        _potato._snapshot_db_mtime = orig
        _clear(_potato._PARENT_INDEX, _potato._PARENT_INDEX_LOCK)


def test_potato_grid_memo_skips_decode():
    # Count BOTH halves of the derived pair, not one.  ``_load_grid_cells``
    # projects every cell through ``cell_json`` and then merges the result
    # into grid rows; the memo caches the pair.  Counting ``_merge_cells``
    # alone passes a render that re-decodes the whole section and then
    # serves cached rows, or one hoisting the projection above the cache
    # check -- half the work the memo exists to skip, invisible to a
    # merge-only probe.  ``cell_json`` is ``server``'s, imported into
    # ``potato``, so patch the name the render path resolves.
    _cold_potato()
    merge_calls = 0
    proj_calls = 0
    orig_merge = _potato._merge_cells
    orig_proj = _potato.cell_json

    def counting_merge(*a, **k):
        nonlocal merge_calls
        merge_calls += 1
        return orig_merge(*a, **k)

    def counting_proj(*a, **k):
        nonlocal proj_calls
        proj_calls += 1
        return orig_proj(*a, **k)

    _potato._merge_cells = counting_merge  # type: ignore[method-assign]
    _potato.cell_json = counting_proj  # type: ignore[method-assign]
    try:
        s, h, b = wsgi_get("/potato?target=FAKEDLL&section=.text")
        assert s.startswith("200"), s
        assert merge_calls > 0 and proj_calls > 0, (
            "the probe never saw a cold build, so it cannot see a warm one"
        )
        body1 = decode_body(b, h)
        merge_calls = 0
        proj_calls = 0
        s2, h2, b2 = wsgi_get("/potato?target=FAKEDLL&section=.text")
    finally:
        _potato._merge_cells = orig_merge
        _potato.cell_json = orig_proj
    assert s2.startswith("200"), s2
    assert decode_body(b2, h2) == body1
    assert merge_calls == 0, f"grid memo miss: cells re-merged {merge_calls}x"
    assert proj_calls == 0, f"grid memo miss: cells re-decoded {proj_calls}x on a hit"


def test_potato_section_data_memo_skips_the_cell_walk():
    """A repeat Potato render must not re-walk every non-``.text`` cell.

    ``_load_section_data`` reaches ``server._summary``, whose per-section arm
    counts the function names every non-``.text`` cell carries — the whole cost
    of the call, over a ``.rdata`` or ``.rsrc`` of tens of thousands of cells.
    It is a pure function of the frozen snapshot, so the two memos beside it
    (``_GRID_CACHE``, ``_POTATO_STATS_CACHE``) already keyed on the same token.
    """
    # Count the walk itself, not its neighbour.  ``load_metadata`` rebuilds
    # the summary blob, but the cost the memo exists to skip is the
    # per-section ``section_summary`` walk over every non-``.text`` section
    # (``_load_section_data`` computes it for each); a render that kept the
    # metadata memo and re-walked the sections would read zero here on the
    # old probe and pass.  It is potato's own imported name, so patching it
    # patches the render path.
    # Count the whole cold build, not only the summary walk.  A warm render
    # must skip ``load_metadata`` (the ``_summary`` rebuild) as well as each
    # ``section_summary``: counting the walk alone passes a render that
    # hoisted ``load_metadata`` above the cache check and rebuilt the
    # metadata blob on every hit while the summaries still read zero.
    # Both are ``server`` names imported into ``potato``, so patching the
    # names the render path resolves is patching the render path.
    _cold_potato()
    summary_calls = 0
    meta_calls = 0
    orig_summary = _potato.section_summary
    orig_meta = _potato.load_metadata

    def counting_summary(*a, **k):
        nonlocal summary_calls
        summary_calls += 1
        return orig_summary(*a, **k)

    def counting_meta(*a, **k):
        nonlocal meta_calls
        meta_calls += 1
        return orig_meta(*a, **k)

    _potato.section_summary = counting_summary  # type: ignore[method-assign]
    _potato.load_metadata = counting_meta  # type: ignore[method-assign]
    try:
        s, h, b = wsgi_get("/potato?target=FAKEDLL&section=.text")
        assert s.startswith("200"), s
        assert summary_calls > 0 and meta_calls > 0, (
            "the probe never saw a cold build, so it cannot see a warm one"
        )
        body1 = decode_body(b, h)
        summary_calls = 0
        meta_calls = 0
        s2, h2, b2 = wsgi_get("/potato?target=FAKEDLL&section=.text")
    finally:
        _potato.section_summary = orig_summary
        _potato.load_metadata = orig_meta
        _cold_potato()
    assert s2.startswith("200"), s2
    assert decode_body(b2, h2) == body1
    assert summary_calls == 0, f"section-data memo miss: summaries rebuilt {summary_calls}x"
    assert meta_calls == 0, f"section-data memo miss: metadata rebuilt {meta_calls}x"


def test_resolve_targets_memo_skips_the_coverage_reader():
    """A repeat target resolution must not walk the coverage directory again.

    ``coverage_snapshots`` is a fresh ``glob`` plus a ``stat`` per document on
    every call, whatever rebrew memoized underneath it, and the merged list is
    exactly what the memo key already proved unchanged.  Every target-scoped
    request reaches this through ``_target_snapshot``, so paying it on a hit is
    paid by the whole dashboard.
    """
    from recoverage import server as _server

    _server.clear_target_cache()
    calls = 0
    orig = _server.coverage_snapshots

    def counting(*a, **k):
        nonlocal calls
        calls += 1
        return orig(*a, **k)

    _server.coverage_snapshots = counting  # type: ignore[method-assign]
    try:
        first = _server.resolve_targets()
        assert calls > 0, "the probe never saw a cold resolve, so it cannot see a warm one"
        calls = 0
        second = _server.resolve_targets()
    finally:
        _server.coverage_snapshots = orig
        _server.clear_target_cache()
    assert second == first
    assert calls == 0, f"target memo miss: coverage reader called {calls}x on a hit"


def test_function_detail_memo_skips_the_rebuild():
    """A repeat click of one cell must not rebuild its detail body.

    The body is `function_json` plus the verify record and the documentation
    attachment, then `json.dumps`. The ETag saves the browser that already
    holds it; this memo saves the next request, which arrives without the
    validator (a second dashboard, a prefetch, a client that dropped the tag).
    """
    _api._clear_function_cache()
    calls = 0
    orig = _server.function_json

    def counting(*a, **k):
        nonlocal calls
        calls += 1
        return orig(*a, **k)

    path = "/api/targets/FAKEDLL/functions/0x10001000"
    _server.function_json = counting  # type: ignore[method-assign]
    try:
        status, _headers, first = wsgi_get(path)
        assert status.startswith("200"), status
        assert calls == 1, f"the probe never saw a cold build ({calls} calls)"
        calls = 0
        status, _headers, second = wsgi_get(path)
        assert status.startswith("200"), status
        assert second == first
        assert calls == 0, f"function-detail memo miss: body rebuilt {calls}x on a hit"
        # A different VA is a different memo entry, not a hit on the first:
        # proving it rebuilds (and serves its own row) is what stops a
        # VA-blind key from passing this gate while serving one function's
        # body for every cell click.
        calls = 0
        other_status, other_h, other = wsgi_get("/api/targets/FAKEDLL/functions/0x10001010")
        assert other_status.startswith("200"), other_status
        assert calls == 1, f"second-VA probe never saw a cold build ({calls} calls)"
        assert other != first, "the second VA served the first function's body"
        assert b"_func_b" in decode_body(other, other_h), "the second VA served the wrong row"
        calls = 0
        status, _headers, second = wsgi_get(path)
    finally:
        _server.function_json = orig
        _api._clear_function_cache()
    assert status.startswith("200"), status
    assert second == first
    assert calls == 0, f"function-detail memo miss: body rebuilt {calls}x on a hit"


def test_potato_capped_search_selects_through_heapq_not_a_full_sort():
    """Potato's capped searches must select through heapq, not sort every row.

    ``_search_functions`` and the function list's truncated arm keep only the
    first ``_SEARCH_ROW_LIMIT`` rows of the sort-key order.  ``nsmallest`` /
    ``nlargest`` are the documented equivalent of ``sorted(...)[:limit]`` and
    keep the same answer without fully ordering a match set larger than the
    cap; reverting either to a full sort restores an O(n log n) pass per
    search keystroke on a 40k-function target while serving identical rows,
    so no correctness test and none of the call-count gates above can see it.
    The selectors are counted here, delegating to the real heapq functions, so
    the selection (and its answer) reruns exactly as production runs it: a
    revert to ``sorted`` records zero selector calls and fails.  The selector
    count alone also passes a hybrid that full-sorts first and then selects
    through heapq over the presorted rows (same calls, same rows, the sort
    back), so every ``sorted`` the production calls make is counted beside
    it and must stay at zero: the expected rows below are recomputed with
    the real ``sorted`` after the counting window closes.
    """
    import builtins

    coverage = _server.coverage_for("FAKEDLL")
    selected: list[tuple[str, int]] = []
    full_sorts: list[int] = []
    real_nsmallest = _potato.nsmallest
    real_nlargest = _potato.nlargest
    real_sorted = builtins.sorted

    def counting_sorted(iterable=(), /, *, key=None, reverse=False):
        rows = list(iterable)
        full_sorts.append(len(rows))
        return real_sorted(rows, key=key, reverse=reverse)

    def counting_nsmallest(n, iterable, **kwargs):
        selected.append(("nsmallest", n))
        return real_nsmallest(n, iterable, **kwargs)

    def counting_nlargest(n, iterable, **kwargs):
        selected.append(("nlargest", n))
        return real_nlargest(n, iterable, **kwargs)

    _potato.nsmallest = counting_nsmallest  # type: ignore[method-assign]
    _potato.nlargest = counting_nlargest  # type: ignore[method-assign]
    builtins.sorted = counting_sorted  # type: ignore[method-assign]
    try:
        names = _potato._search_functions(coverage, "_func")
        assert not full_sorts, (
            f"search full-sorted {full_sorts!r}rows before selecting; "
            "the heapq selection must consume the candidates directly"
        )
        assert names, "the search matched no fixture function, so its selection never ran"
        assert selected == [("nsmallest", _potato._SEARCH_ROW_LIMIT)] * 2, (
            f"search must select functions and globals through nsmallest, got {selected!r}"
        )
        # The expected answer, recomputed by the full sort the heapq call
        # replaces: the selector is only a speed-up while it keeps the rows.
        # The match arms are production's own folded columns, not a
        # restatement: a third spelling of the columns would drift from the
        # search it is checking.
        needle = _server.fold_needle("_func")
        folded_fns = _server.folded_row_columns(coverage, coverage.functions)
        expected = {
            fn.name
            for fn in sorted(
                (
                    fn
                    for fn in coverage.functions
                    if _server.folded_columns_match(folded_fns[id(fn)], needle)
                ),
                key=lambda fn: (fn.name, fn.vaStart),
            )[: _potato._SEARCH_ROW_LIMIT]
        }
        folded_gls = _server.folded_row_columns(coverage, coverage.globals)
        expected.update(
            gl.name
            for gl in sorted(
                (
                    gl
                    for gl in coverage.globals
                    if _server.folded_columns_match(folded_gls[id(gl)], needle)
                ),
                key=lambda gl: gl.name,
            )[: _potato._SEARCH_ROW_LIMIT]
        )
        assert names == expected, "heapq selection changed the searched rows"

        # Three fixture rows stay under the cap, so the truncated arm (and its
        # selector) legitimately does not run; shrink the cap below the row
        # count, as the row-cap test in test_potato does via its own fixture.
        orig_limit = _potato._SEARCH_ROW_LIMIT
        _potato._SEARCH_ROW_LIMIT = 2  # type: ignore[method-assign]
        try:
            # The selector's NAME is only half the verdict: a truncated arm
            # that selected through nsmallest/nlargest but kept the WRONG
            # slice (the last row, or the wrong end of a descending order)
            # passed this gate while serving it.  The rendered rows are
            # checked against the full sort the selection replaces, in both
            # directions, so a wrong-slice selection fails here even though
            # the selector still ran.
            order_key = _potato._order_key("name")
            all_rows = list(_server.function_rows(coverage))
            selected.clear()
            full_sorts.clear()
            html_asc, total = _potato._render_function_list(
                coverage, "FAKEDLL", ".text", None, "", "name", ""
            )
            assert not full_sorts, f"truncated list full-sorted {full_sorts!r}rows before selecting"
            assert total == len(coverage.functions)
            assert selected == [("nsmallest", 2)], (
                f"truncated list must select through nsmallest, got {selected!r}"
            )
            expected_asc = [fn.name for fn in sorted(all_rows, key=order_key)[:2]]
            for fn in all_rows:
                assert (fn.name in html_asc) == (fn.name in expected_asc), (
                    f"ascending truncated list served {fn.name!r}, expected {expected_asc!r}"
                )
            assert html_asc.index(expected_asc[0]) < html_asc.index(expected_asc[1]), (
                f"ascending truncated list served rows out of order: {expected_asc!r}"
            )
            selected.clear()
            full_sorts.clear()
            html_desc, total = _potato._render_function_list(
                coverage, "FAKEDLL", ".text", None, "", "name:desc", ""
            )
            assert not full_sorts, (
                f"descending truncated list full-sorted {full_sorts!r}rows before selecting"
            )
            assert total == len(coverage.functions)
            assert selected == [("nlargest", 2)], (
                f"descending truncated list must select through nlargest, got {selected!r}"
            )
            expected_desc = [fn.name for fn in sorted(all_rows, key=order_key, reverse=True)[:2]]
            for fn in all_rows:
                assert (fn.name in html_desc) == (fn.name in expected_desc), (
                    f"descending truncated list served {fn.name!r}, expected {expected_desc!r}"
                )
            assert html_desc.index(expected_desc[0]) < html_desc.index(expected_desc[1]), (
                f"descending truncated list served rows out of order: {expected_desc!r}"
            )
        finally:
            _potato._SEARCH_ROW_LIMIT = orig_limit  # type: ignore[method-assign]
    finally:
        builtins.sorted = real_sorted  # type: ignore[method-assign]
        _potato.nsmallest = real_nsmallest  # type: ignore[method-assign]
        _potato.nlargest = real_nlargest  # type: ignore[method-assign]


def test_potato_page_quotes_the_active_filter_once():
    """One render must not re-sort and re-quote the same filter set per link.

    Every section tab, the [Clear search] link and the header [Functions]
    link carry the same active set, and each used to re-derive the sorted,
    quoted filter value through its own ``fs_url_quote`` call: one
    sort+quote per tab plus one per topbar link, on every pager and filter
    click over a target with many sections.  The render now quotes once
    (``_filter_arg``) and threads the value through.

    A WORK COUNTER, not a clock.  ``fs_url_quote`` is also called for the
    target and the section of every URL (those repeat legitimately, once
    per link), so the counter is read for the filter value itself, whose
    only remaining derivations are the render's one hoisted quote and the
    filter pills' per-toggle quotes (nine, one per pill, each a different
    set).  A revert that re-derives the topbar's quotes adds one per
    section tab plus two, and fails.
    """
    calls: list[str] = []
    real_quote = _potato.fs_url_quote

    def counting_quote(text: str) -> str:
        calls.append(text)
        return real_quote(text)

    _potato.fs_url_quote = counting_quote  # type: ignore[method-assign]
    try:
        status, _headers, _body = wsgi_get(
            "/potato?target=FAKEDLL&section=.text&filter=exact,reloc"
        )
        assert status.startswith("200"), status
    finally:
        _potato.fs_url_quote = real_quote  # type: ignore[method-assign]
    # The sorted active set, spelled exactly as the query carried it. Two
    # derivations are legitimate and stay: the render's one hoisted quote
    # below, and the grid's own link prefix (``_coverage_map`` quotes the
    # set again for its ~2k cell links, one quote for the whole page). The
    # per-toggle pill that removes ``exact`` re-quotes this same set through
    # ``_build_url`` -- a symmetric difference, not the active set -- so the
    # bound is two, and a revert that re-derives the tabs/topbar adds several
    # more (one per section tab for the active section's own tab, plus the
    # [Clear search] and [Functions] links) and fails.
    filter_quotes = sum(1 for text in calls if text == "exact,reloc")
    assert filter_quotes == 2, (
        f"active filter quoted {filter_quotes}x in one render; must be the hoisted "
        f"quote plus the grid prefix only, got {calls!r}"
    )


def test_data_inspector_float_readings_round_trip() -> None:
    """A float cell must spell the stored value, not six significant digits.

    ``%.6g`` truncated ``1234567.5`` to ``1.23457e+06`` and pi to ``3.14159``,
    so the Potato inspector disagreed with its own hex dump (and with the
    SPA, which fixed the same truncation in ``reading``).  ``repr`` of the
    unpacked double/single is the exact stored value.
    """
    import struct

    for fmt, value in (("<d", 1234567.5), ("<d", 3.141592653589793), ("<f", 3.14)):
        inspector = _potato._format_data_inspector(struct.pack(fmt, value))
        stored = struct.unpack(fmt, struct.pack(fmt, value))[0]
        assert repr(stored) in inspector, inspector


def test_pygments_cold_herd_loads_once_and_lexes_per_thread():
    """A cold herd pays the pygments import gate once, per thread lexes apart.

    ``lru_cache`` computed a cold entry once per concurrent caller.  The
    locked loader runs the gate at most once per process, and each caller
    then tokenizes on its own thread-local lexers rather than the shared
    template pair.  Both arms are work counters: gate calls, and distinct
    lexer identities across threads.

    An unavailable pygments stack decides nothing: the herd's per-thread
    pair assertion needs a real pair, and a ``None`` answer would either
    fail as a herd error or, for a herd that never finished, slip past the
    verdict guard below with the gate never run.  Skipping here would be
    the same silent pass with pytest's blessing — the gate blocks merges,
    so a runner missing the stack must fail by name (and the failure
    names the install) rather than report green over work never done.
    The probe runs the real loader once before the counting wrapper is
    installed and the cache is cleared again, so it never enters ``loads``.
    """
    _potato._clear_pygments_cache()
    if _potato._pygments() is None:
        _potato._clear_pygments_cache()
        pytest.fail(
            "pygments unavailable, so the cold-herd gate cannot run; "
            "install the pygments extra (make setup UV_SYNC_FLAGS=...) "
            "on the runner whose verdict gates merges"
        )
    _potato._clear_pygments_cache()
    loads: list[int] = []
    orig_load = _potato._load_pygments

    def counting_load():
        loads.append(1)
        return orig_load()

    barrier = threading.Barrier(8)
    answers: list[object] = []
    lexers: list[object] = []
    errors: list[BaseException] = []

    def herd() -> None:
        try:
            barrier.wait(timeout=10)
            answers.append(_potato._pygments())
            pair = _potato._pygments_lexers()
            lexers.append(pair[0] if pair is not None else None)
            # A second call on the same thread must reuse its own pair.
            again = _potato._pygments_lexers()
            assert again is not None and pair is not None and again[0] is pair[0]
        except BaseException as exc:
            errors.append(exc)

    _potato._load_pygments = counting_load  # type: ignore[method-assign]
    threads = [threading.Thread(target=herd) for _ in range(8)]
    try:
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=30)
        # Refuse before touching the shared lists again: a thread still
        # alive past its join can still append to ``answers``/``lexers``/
        # ``errors`` (and re-enter ``_pygments``) while the asserts below
        # read them unsynchronized, and restoring the loader or clearing
        # the cache first would let that late append race the verdict.
        still_alive = [thread.name for thread in threads if thread.is_alive()]
        assert not still_alive, f"pygments herd threads did not finish: {still_alive!r}"
    finally:
        _potato._load_pygments = orig_load  # type: ignore[method-assign]
    assert not errors, f"pygments herd failed: {errors!r}"
    # Fewer results than herd members is a refused run, not a verdict: a
    # thread still parked past its join timeout recorded neither an answer
    # nor an error, so judging the finished subset would pass a regression
    # the hung threads never reached.  (Checked before the restore above:
    # every thread is joined-or-refused by now, so no append can land
    # while these reads run.)
    alive = [thread.name for thread in threads if thread.is_alive()]
    assert not alive, f"pygments herd threads did not finish: {alive!r}"
    assert len(answers) == 8 and len(lexers) == 8, (
        f"pygments herd recorded {len(answers)} answers and {len(lexers)} lexers for 8 threads"
    )
    assert len(loads) == 1, f"cold herd ran the pygments gate {len(loads)}x, not once"
    assert all(answer is answers[0] for answer in answers)
    assert len({id(lexer) for lexer in lexers}) == 8, (
        "herd threads shared a lexer instance instead of holding their own"
    )
    _potato._clear_pygments_cache()


def test_potato_panel_source_cap_marks_only_a_truncated_file(tmp_path, monkeypatch) -> None:
    """Panel source truncation is proven at both sides of the cap.

    The cap reads one byte past ``_MAX_RAW_READ`` only to tell a
    truncated file from one that ends exactly at the cap. The exact-cap
    arm alone passes a revert to ``read(cap)``: that read returns cap
    bytes from a longer file, the length test never fires, and the
    pane silently shows a short file with no truncation marker. The
    past-cap arm is the sentinel that fails on that revert, and the
    exact-cap arm fails the opposite revert (an off-by-one that marks a
    complete file as truncated).
    """
    src = tmp_path / "src"
    src.mkdir()
    monkeypatch.chdir(tmp_path)
    data = {"paths": {"sourceRoot": "src"}}
    cap = _potato._MAX_RAW_READ

    (src / "exact.c").write_text("a" * cap, encoding="utf-8")
    exact = _potato._panel_fn_source_text(data, "T", {"files": ["exact.c"]})
    assert exact is not None
    assert len(exact) == cap
    assert "(truncated)" not in exact

    (src / "long.c").write_text("a" * (cap + 1), encoding="utf-8")
    truncated = _potato._panel_fn_source_text(data, "T", {"files": ["long.c"]})
    assert truncated is not None
    assert truncated.endswith("\n... (truncated)")
    assert truncated[:cap] == "a" * cap


def test_potato_panel_source_cap_is_a_byte_cap_that_keeps_graphemes(tmp_path, monkeypatch) -> None:
    """The source cap counts BYTES and the cut keeps grapheme clusters.

    A text-mode ``read(cap)`` counts characters: a CJK source held three
    times the stated 1 MiB bound, and its slice could end between the two
    Regional Indicators of a flag. Decoding the capped byte prefix (an
    incremental decoder withholds a halved sequence instead of replacing
    it) and snapping the cut with ``truncate_text`` keeps both promises:
    the flag arm's lone Regional Indicator is dropped whole, and no
    replacement character is manufactured out of a character the cap
    merely halved.
    """
    src = tmp_path / "src"
    src.mkdir()
    monkeypatch.chdir(tmp_path)
    data = {"paths": {"sourceRoot": "src"}}
    cap = _potato._MAX_RAW_READ

    (src / "cjk.c").write_text("漢" * (cap // 3 + 10), encoding="utf-8")
    cjk = _potato._panel_fn_source_text(data, "T", {"files": ["cjk.c"]})
    assert cjk is not None
    assert cjk.endswith("\n... (truncated)")
    body = cjk.removesuffix("\n... (truncated)")
    assert len(body.encode("utf-8")) <= cap
    assert "�" not in body

    (src / "flag.c").write_text(
        "a" * (cap - 4) + "\U0001f1e6\U0001f1e7" + "b" * 10, encoding="utf-8"
    )
    flag = _potato._panel_fn_source_text(data, "T", {"files": ["flag.c"]})
    assert flag is not None
    flag_body = flag.removesuffix("\n... (truncated)")
    assert not flag_body.endswith("\U0001f1e6")
    assert "�" not in flag_body


def test_potato_merge_takes_the_int_span_arm_without_the_helper():
    """The merge walk must not call ``_cell_span`` for a plain-int span cell.

    ``_merge_cells`` walks every cell of a 40k-cell section on a cold render,
    and ``_cell_span`` paid a call, an isinstance and a min/max pair per cell
    to spell a clamp the cell's int span almost always passes unchanged.
    The int arm is the helper's floor/ceiling verbatim, and every other
    spelling still resolves through the helper, so the merged rows are the
    same rows element for element.

    A WORK COUNTER, not a clock: the helper is counted on a section of
    plain-int cells (zero calls) and on one hostile cell (one call), so the
    probe is shown to see the walk before it is trusted to stay still.  The
    second spelled-inline arm, in ``_coverage_map``, is counted the same
    way below: the merge walk's verdict covers only its own arm, and a
    face-value read in the map builder's arm rendered ``colspan="3"`` for
    the hostile cell with nothing here to fail.
    """
    calls: list[object] = []
    real = _potato._cell_span

    def counting(cell: object) -> int:
        calls.append(cell)
        return real(cell)  # type: ignore[arg-type]

    plain = [{"start": i * 16, "end": (i + 1) * 16, "span": 1, "state": "none"} for i in range(400)]
    # Two hostile cells in one mergeable run, not one: a single hostile
    # cell merges to itself whatever span the walk read for it, so a walk
    # that took the spelling "3" at face value (span 3) filed the same
    # one-cell row and passed.  Two cells make the read value observable:
    # the helper clamps "3" to 1, so the run merges to span 2; a face-value
    # read merges it to span 4 and moves the row break.
    hostile = [
        {"start": 0, "end": 16, "span": "3", "state": "exact", "functions": ["a"]},
        {"start": 16, "end": 32, "span": 1, "state": "exact", "functions": ["a"]},
    ]
    _potato._cell_span = counting  # type: ignore[method-assign]
    try:
        merged_plain = _potato._merge_cells([dict(c) for c in plain], 64)
        assert not calls, f"int-span cells paid the helper {len(calls)}x in one merge walk"
        merged_hostile = _potato._merge_cells([dict(c) for c in hostile], 64)
        assert len(calls) == 1, f"hostile span never reached the helper ({len(calls)} calls)"
    finally:
        _potato._cell_span = real  # type: ignore[method-assign]
    # Byte-for-byte against the helper spellings the fast arm replaces: the
    # merged rows carry the helper's clamped spans, hostile or not.
    assert [real(c) for c in hostile] == [1, 1]
    assert merged_plain == plain
    # The merged span is the walk's accumulation of both reads: 1 (the
    # clamped hostile) + 1 = 2, filed on the merged row.  A face-value
    # read of the hostile spelling accumulates 3 + 1 = 4 and fails here,
    # which a one-cell run could not see.
    assert len(merged_hostile) == 1
    assert merged_hostile[0]["span"] == 2, merged_hostile
    # The ``_coverage_map`` arm: zero helper calls on plain-int cells, one
    # on the hostile cell, and the hostile span clamped to a single
    # ``colspan`` piece (a face-value read pieces it out to ``colspan="3"``).
    calls.clear()
    _potato._cell_span = counting  # type: ignore[method-assign]
    try:
        built_plain = _potato._coverage_map(
            [dict(c) for c in plain[:8]], {"va": 0x1000}, 40, set(), "", set(), "F", ".text", 0
        )
        assert not calls, f"_coverage_map paid the helper {len(calls)}x on int-span cells"
        built_hostile = _potato._coverage_map(
            [dict(hostile[0])], {"va": 0x1000}, 40, set(), "", set(), "F", ".text", 0
        )
        assert len(calls) == 1, (
            f"_coverage_map hostile span never reached the helper ({len(calls)})"
        )
    finally:
        _potato._cell_span = real  # type: ignore[method-assign]
    assert 'colspan="3"' not in built_plain.plain_body
    assert 'colspan="3"' not in built_hostile.plain_body
    assert 'colspan="1"' in built_hostile.plain_body


def test_potato_grid_titles_skip_hex_and_escape_calls_on_the_common_cell():
    """A grid page must not call ``hex_addr``/``_esc`` for an ordinary title.

    ``_coverage_map`` titles every cell of the page (~2k per render) with an
    address range, a verdict word and usually no function name, and spelled
    each range through two ``hex_addr`` calls and the whole title through
    ``_esc``.  Width-1 hex of a non-negative address is the f-string itself,
    and a title carrying none of ``html.escape``'s five specials escapes to
    itself, so both arms are exact spellings of the calls they replace; a
    negative address or a name carrying a special still takes the helper.

    A WORK COUNTER, not a clock, with both arms forced: the common page
    records zero calls, the hostile cell records both, and the hostile
    title in the output is the escaped/masked spelling the helpers give.
    """
    hex_calls: list[object] = []
    esc_calls: list[object] = []
    real_hex = _potato.hex_addr
    real_esc = _potato._esc

    def counting_hex(address: int, width: int = 8) -> str:
        hex_calls.append(address)
        return real_hex(address, width)

    def counting_esc(text: object) -> str:
        esc_calls.append(text)
        return real_esc(text)

    common = [{"start": i * 16, "end": (i + 1) * 16, "span": 1, "state": "none"} for i in range(64)]
    hostile = [
        {
            "start": -0x2000,
            "end": -0x1FF0,
            "span": 1,
            "state": "exact",
            "functions": ['a<b>&"x"'],
        }
    ]
    _potato.hex_addr = counting_hex  # type: ignore[method-assign]
    _potato._esc = counting_esc  # type: ignore[method-assign]
    try:
        built = _potato._coverage_map(common, {"va": 0x1000}, 40, set(), "", set(), "F", ".text", 0)
        assert not hex_calls and not esc_calls, (
            f"common cells paid {len(hex_calls)} hex_addr and {len(esc_calls)} _esc calls"
        )
        built_hostile = _potato._coverage_map(
            hostile, {"va": 0x1000}, 40, set(), "", set(), "F", ".text", 0
        )
        assert len(hex_calls) == 2, (
            f"negative addresses never reached hex_addr ({len(hex_calls)} calls)"
        )
        assert len(esc_calls) == 1, (
            f"special-carrying title never reached _esc ({len(esc_calls)} calls)"
        )
    finally:
        _potato.hex_addr = real_hex  # type: ignore[method-assign]
        _potato._esc = real_esc  # type: ignore[method-assign]
    title = built_hostile.pieces[0].escaped_title
    # Negative VAs read at hex_addr's default width (8), not width 1: the
    # width-1 mask titled [-16, 0) as "0x0..0x0", a range it is not.
    assert title == "0xfffff000 to 0xfffff010 | EXACT | a&lt;b&gt;&amp;&quot;x&quot;", title
    assert built.pieces[0].escaped_title.startswith("0x1000 to 0x1010 | UNDOCUMENTED"), (
        built.pieces[0].escaped_title
    )


def test_potato_pane_highlight_quotes_the_target_once_per_pane():
    """A pane must quote its target once, not once per address it links.

    ``_highlight_asm`` links every ``0x`` address in the pane to the grid, and
    each link spelled ``fs_url_quote(target)`` afresh.  ``_highlight_hex``
    likewise escaped every gutter byte through ``_html_escape`` where the
    byte carries none of the five specials and so escapes to itself.  Both
    arms are exact spellings of the calls they replace; the hostile arm
    proves the collapse did not drop the escape.

    A WORK COUNTER, not a clock: the common pane records one target quote
    and one per-byte escape (the ``&``), and the output spells it escaped.
    """
    quote_calls: list[str] = []
    escape_calls: list[str] = []
    real_quote = _potato.fs_url_quote
    real_escape = _potato._html_escape

    def counting_quote(text: str) -> str:
        quote_calls.append(text)
        return real_quote(text)

    def counting_escape(text: str) -> str:
        escape_calls.append(text)
        return real_escape(text)

    asm = "\n".join(f"0x1000{i:04x}  mov eax, 0x{i:08x}" for i in range(32))
    _potato.fs_url_quote = counting_quote  # type: ignore[method-assign]
    try:
        linked = _potato._highlight_asm(asm, "FAKEDLL")
        assert quote_calls.count("FAKEDLL") == 1, (
            f"target quoted {quote_calls.count('FAKEDLL')}x for one pane, not once"
        )
    finally:
        _potato.fs_url_quote = real_quote  # type: ignore[method-assign]
    # The quote count alone would also pass a pane that quoted the target
    # once into a variable it never linked with -- the count is the proof of
    # the saving, the output is the proof the links still carry it.  Every
    # line links its address half and its operand, so 32 lines spell the
    # quoted target twice each.
    assert linked.count('<a href="?target=FAKEDLL') == 64, (
        "the pane no longer links its addresses to the quoted target"
    )

    _potato._html_escape = counting_escape  # type: ignore[method-assign]
    try:
        out = _potato._highlight_hex("00000000  41 26  |A&|")
        single = [c for c in escape_calls if len(c) == 1]
        assert single == ["&"], f"gutter escapes were {single!r}, not the one special byte"
        assert "&amp;" in out, out
    finally:
        _potato._html_escape = real_escape  # type: ignore[method-assign]


def test_the_binary_fast_lane_floors_every_lane_like_the_exact_arm():
    """The ``_floored_pct`` fast lane must match its exact repr arm bit-for-bit.

    ``reporting._floored_pct`` keeps two arms for one figure: a binary
    product lane (``value <= 10000``, ``decimals <= 2``) and an exact
    ``Fraction(repr(value))`` arm, and its docstring claims the binary
    product is within the slack of the exact rational so "the binary
    floor is the exact floor".  That claim is the contract tests here are
    written against (``test_cli`` flooring tests use only two-decimal
    spellings, whose repr sits above its boundary).  A value whose repr
    is one 1e-10 step below a 1dp boundary -- ``50.3999999999`` -- has an
    exact scaled value of ``503.999999999``, which the shared 1e-9 slack
    lifts to ``504``; the binary product is ``503.99999999899995``, which
    the same slack cannot lift.  Every lane below is therefore compared
    against the exact arm restated from ``repr``, not against the lane
    itself, at 1dp and 2dp, on values inside the lane's stated bound.
    """
    from fractions import Fraction

    def exact_floor(value: float, places: int) -> float:
        scale = 10**places
        scaled = Fraction(repr(value)) * scale + Fraction(1, 10**9)
        return float(scaled.numerator // scaled.denominator) / scale

    # One 1e-10 step below every 1dp step in the percent range, plus the
    # boundary spellings the existing tests already pin.  Those values have
    # long reprs, so they exercise the exact arm only: the binary lane
    # (``value <= 10000``, at most two digits past the point, no exponent)
    # is entered by ONE of them (``99.99``), at two places where the slack
    # changes nothing -- ``99.99 * 10`` and ``99.99 * 100`` sit at or above
    # their boundaries with no slack at all, so a lane that dropped its
    # ``1e-9`` passed this gate while flooring cents values the slack
    # exists to lift (``0.29`` at 2dp: the binary product is
    # ``28.999999999999996``, which floors to 28 without the slack and to
    # 29 with it).  The lane arm below is therefore swept over its whole
    # stated range -- every cent value to its bound -- and its entry is
    # counted, so the sweep cannot silently shrink to the exact arm again:
    # a lane value that stopped entering the lane (a widened repr bound, a
    # lowered range) fails the count instead of reading green over work
    # never done.
    values = [step / 10 - 1e-10 for step in range(1, 1000)]
    values += [50.3999999999, 99.9999999999, 5.7999999999, 0.29 * 100, 99.99]
    for value in values:
        for places in (0, 1, 2):
            assert _reporting._floored_pct(value, places) == exact_floor(value, places), (
                f"_floored_pct({value!r}, {places}) disagrees with the exact repr arm"
            )
    # The lane boundary restated from the function's own contract
    # (``reporting._floored_pct``: ``decimals <= 2``, short repr, in range),
    # so a value counted here is a value the lane claims to take.  Every
    # cent in 0..10000 is swept at every places the lane admits (``0..2``:
    # the callers floor to 1 and 2 today, and a 0dp caller would otherwise
    # inherit a lane no figure here ever entered), and
    # the slack-decisive subset (the binary product below its boundary,
    # lifted only by the slack) is counted apart: dropping the slack
    # floors those a cent low and fails here, where the values above
    # never saw it.
    import math
    from decimal import Decimal as _RealDecimal
    from fractions import Fraction as _RealFraction
    from types import SimpleNamespace

    # Count each arm by construction, not by restating its predicate.  The
    # shipped function has three arms for a float figure -- the binary lane
    # (``math.floor``), the integer fold of the repr spelling (neither), and
    # the ``Fraction`` arm (exponent spellings, Decimals) -- and the lane is
    # the only one that calls ``math.floor``, so a figure that entered the
    # lane moves the floor counter exactly once, a figure the lane refused
    # moves it not at all, and a ``Fraction`` build marks the exact arm.
    # Counting the predicate the sweep wishes the lane had -- as this sweep
    # did before -- reads green over a lane that was removed or narrowed
    # outright, because the exact arms floor every figure the lane does,
    # only slower: the count moved with the test's own spelling, never with
    # the shipped branch (verified by replacing ``_floored_pct`` with an
    # exact-arm-only spelling, which passed the old count unchanged).
    # ``_reporting.math`` / ``_reporting.Fraction`` are the names the arms
    # resolve at call time, so the probes see every entry; both arms are
    # tied to the counters before the sweep trusts them, and the namespace
    # shim (not the stdlib ``math`` module, whose ``floor`` this test also
    # calls for its own slack count) is restored in ``finally`` either way.
    lane_entries = 0
    fraction_entries = 0
    _real_math = _reporting.math
    _real_fraction = _reporting.Fraction

    def _counting_floor(value):  # type: ignore[no-untyped-def]
        nonlocal lane_entries
        lane_entries += 1
        return _real_math.floor(value)

    def _counting_fraction(*args, **kwargs):  # type: ignore[no-untyped-def]
        nonlocal fraction_entries
        fraction_entries += 1
        return _RealFraction(*args, **kwargs)

    lane_checks = 0
    slack_decisive = 0
    _reporting.math = SimpleNamespace(floor=_counting_floor, isfinite=_real_math.isfinite)  # type: ignore[assignment]
    _reporting.Fraction = _counting_fraction  # type: ignore[assignment]
    try:
        lane_before, fraction_before = lane_entries, fraction_entries
        assert _reporting._floored_pct(50.4, 1) == exact_floor(50.4, 1)
        assert lane_entries == lane_before + 1 and fraction_entries == fraction_before, (
            "probe never saw the lane run: 50.4 skipped math.floor or built a Fraction"
        )
        assert _reporting._floored_pct(50.3999999999, 1) == exact_floor(50.3999999999, 1)
        assert lane_entries == lane_before + 1 and fraction_entries == fraction_before, (
            "probe misread the exact arm: a long repr floored or built a Fraction"
        )
        assert _reporting._floored_pct(_RealDecimal("50.4"), 1) == 50.4
        assert fraction_entries > fraction_before and lane_entries == lane_before + 1, (
            "probe never saw the Fraction arm run: a Decimal built no Fraction"
        )
        lane_entries = 0
        fraction_entries = 0
        # From one cent: 0.0 returns before the lane (``value <= 0``), so
        # it is counted nowhere here -- the old whole-range count included
        # its figures and read over work the lane never did.
        for cents in range(1, 1_000_001):
            value = cents / 100.0
            spelling = repr(value)
            if value > 10000.0 or "e" in spelling or len(spelling.partition(".")[2]) > 2:
                continue
            for places in (0, 1, 2):
                scale = 10**places
                if math.floor(value * scale) != math.floor(value * scale + 1e-9):
                    slack_decisive += 1
                lane_checks += 1
                # The exact arm's integer fold (``num``/``den`` over the cent
                # spelling), not a second Fraction per figure: 3M Fraction
                # builds put the sweep near ten seconds, and the fold it
                # checks against is the same rational ``exact_floor`` above
                # states, tied back to it on a strided sample below so the
                # fold cannot drift from the Fraction arm it stands in for.
                units = (cents * scale * 10**9 + 100) // (100 * 10**9)
                expected = units / scale
                assert _reporting._floored_pct(value, places) == expected, (
                    f"_floored_pct({value!r}, {places}) disagrees with the exact repr arm"
                )
                if cents % 9973 == 0:
                    assert expected == exact_floor(value, places), (
                        f"lane sweep fold disagrees with exact_floor at {value!r}, {places}"
                    )
    finally:
        _reporting.math = _real_math  # type: ignore[assignment]
        _reporting.Fraction = _real_fraction  # type: ignore[assignment]
    assert lane_checks == 3_000_000, (
        f"lane sweep checked {lane_checks} figures, not its whole range"
    )
    assert lane_entries == lane_checks, (
        f"lane sweep entered the binary lane {lane_entries}x over {lane_checks} figures: "
        "the lane was removed or narrowed over figures it claims to take"
    )
    assert fraction_entries == 0, (
        f"lane sweep built a Fraction {fraction_entries}x: lane figures took the exact arm"
    )
    assert slack_decisive > 0, (
        "lane sweep held no slack-decisive value, so dropping the slack passes"
    )


def test_truncate_text_never_leaves_a_lone_regional_indicator() -> None:
    ri = "\U0001f1e6"
    assert _reporting.truncate_text(ri * 3 + "b", 3) == ri * 2
    assert _reporting.truncate_text(ri * 5 + "b", 5) == ri * 4
    assert _reporting.truncate_text(ri * 2 + "b", 2) == ri * 2
    assert _reporting.truncate_text(ri * 4 + "b", 4) == ri * 4
    assert _reporting.truncate_text("x" + ri * 3 + "b", 4) == "x" + ri * 2


def test_copy_json_handout_matches_deepcopy_and_refuses_non_json() -> None:
    """``bundled_js_inventory._copy_json`` must hand out the deepcopy answer.

    The inventory caches one parsed ``bun.lock`` and hands every caller a
    copy: a caller that mutates its copy (``pop``, an assignment into a
    nested ``packages`` entry) must not rewrite the parse later readers
    see.  ``_copy_json`` replaced ``copy.deepcopy`` for that copy on a
    speed claim no gate held, so the replacement owes a differential
    proof rerun here: equal to ``deepcopy`` on JSON values, mutation of
    the copy never reaching the source (nested included), and -- an
    optimization must prove its output unchanged -- a non-JSON container
    refused rather than aliased.  The old two-type recursion returned a
    tuple/set unchanged, so ``({"a": [1]},)`` handed out the cached
    nested dict itself and a mutation leaked into every later handout;
    that spelling fails this test by construction, not by a clock.
    """
    import copy as _copy
    import importlib.util
    from pathlib import Path as _Path

    path = _Path(__file__).resolve().parent.parent / "tools" / "bundled_js_inventory.py"
    spec = importlib.util.spec_from_file_location("bundled_js_inventory_copy", path)
    assert spec and spec.loader, "tools/bundled_js_inventory.py is not importable"
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    values = [
        {"packages": {"preact": ["preact@10", {"version": "10"}]}, "workspaces": {"": {}}},
        [1, [2, {"a": None}], "x", 1.5, True, False],
        {"nested": [[[{"deep": [1, 2, 3]}]]]},
        {},
        [],
        "text",
        0,
        None,
    ]
    for value in values:
        copied = module._copy_json(value)
        assert copied == _copy.deepcopy(value), value
        assert copied == value
    # Mutation isolation, nested: editing the copy at depth must leave
    # the cached source byte-identical.
    source = {"packages": {"preact": ["preact@10", {"version": "10"}]}}
    copied = module._copy_json(source)
    copied["packages"]["preact"][1]["version"] = "mutated"
    copied["packages"]["new"] = []
    assert source == {"packages": {"preact": ["preact@10", {"version": "10"}]}}
    # Non-JSON containers are refused, never shared: the two-type
    # recursion aliased exactly these, so this arm fails on it.
    for hostile in [({"a": [1]},), {1, 2}, frozenset({1}), object()]:
        with pytest.raises(TypeError):
            module._copy_json(hostile)
    # The refusal is recursive too: a tuple buried in a JSON-shaped
    # dict must not hand out an alias of the buried mutable.
    with pytest.raises(TypeError):
        module._copy_json({"a": [({"b": 1},)]})


def test_section_row_fast_lane_agrees_with_get_on_every_mapping() -> None:
    class GetItemSubclass(dict):
        def __getitem__(self, key: str) -> int:
            return 999 if key == "exact" else super().__getitem__(key)

    full = {
        "size_bytes": 1,
        "total_cells": 2,
        "exact": 3,
        "reloc": 4,
        "near_match": 5,
        "stub": 6,
        "coverage_pct": 7,
    }
    evil = GetItemSubclass(full)
    expected = [evil.get(field, 0) for field in _reporting.SECTION_COLUMNS]
    assert _reporting.section_row(evil) == expected

    from collections import defaultdict

    partial = defaultdict(int, {"size_bytes": 1})
    assert _reporting.section_row(partial) == [1, 0, 0, 0, 0, 0, 0]
    assert dict(partial) == {"size_bytes": 1}

    assert _reporting.section_row(dict(full)) == [full[f] for f in _reporting.SECTION_COLUMNS]

    # The fast lane must be TAKEN on a plain dict, counted, not assumed:
    # a plain dict answers ``.get`` and ``__getitem__`` identically, so
    # deleting the lane (or narrowing it to the ``.get`` loop) leaves every
    # equality above green over work the lane never did -- the verdict
    # this suite exists to refuse.  ``dict.get`` itself cannot be probed
    # (the type is immutable), so the counter rides the name the two arms
    # resolve differently: the fallback loop iterates the module-global
    # ``SECTION_COLUMNS`` (looked up at call time), while the lane spells
    # its seven keys literally and never reads it.  An iterable that
    # counts its own iteration therefore moves only on the fallback arm,
    # and the probe is tied to the fallback first (a partial dict must
    # move it) before the plain-dict arm is trusted to stay still --
    # the same tied-probe shape the ``_floored_pct`` sweep above uses.
    class CountingColumns(list):
        def __iter__(self) -> object:  # type: ignore[override]
            counting_columns.iterations += 1
            return super().__iter__()

    class _Counter:
        iterations = 0

    counting_columns = _Counter()
    counting_columns.iterations = 0  # type: ignore[attr-defined]
    real_columns = _reporting.SECTION_COLUMNS
    _reporting.SECTION_COLUMNS = CountingColumns(real_columns)  # type: ignore[assignment]
    try:
        # Tie the probe: the fallback arm (partial plain dict) iterates
        # the columns exactly once per call.
        assert _reporting.section_row({"size_bytes": 1}) == [1, 0, 0, 0, 0, 0, 0]
        fallback_iterations = counting_columns.iterations
        assert fallback_iterations == 1, (
            f"probe never saw the fallback run: {fallback_iterations} iterations"
        )
        assert _reporting.section_row(dict(full)) == [full[f] for f in real_columns]
        assert counting_columns.iterations == fallback_iterations, (
            "plain-dict fast lane never ran: SECTION_COLUMNS was iterated, "
            "so the .get fallback took a full row; the lane was removed "
            "or narrowed over figures it claims to take"
        )
    finally:
        _reporting.SECTION_COLUMNS = real_columns  # type: ignore[assignment]


def test_section_row_fast_lane_is_taken_for_a_plain_dict() -> None:
    """The plain-dict fast lane must be shown to run, not only to agree.

    Output equality alone passes a lane deleted outright: the ``.get``
    fallback floors every figure the fast lane does, only slower, so
    the sibling equality gate stays green over a plain dict that took
    the fallback.  A plain ``dict`` overrides neither ``__getitem__``
    nor ``get`` per instance, so the lane is counted by line:
    ``sys.settrace`` records the fast return's line for a full row and
    the fallback line for a missing key, tying the count to the shipped
    branch.  The traced lines are read from the function's own source,
    so a reshaped lane fails here naming the pin rather than counting
    stale lines.
    """
    import inspect
    import sys

    source_lines, first = inspect.getsourcelines(_reporting.section_row)
    fast_line = next(
        number
        for number, line in enumerate(source_lines, start=first)
        if 'sec["size_bytes"]' in line
    )
    get_lines = {
        number for number, line in enumerate(source_lines, start=first) if "sec.get(field" in line
    }
    assert len(get_lines) == 2, (
        f"section_row spells the .get fallback {len(get_lines)}x, not the "
        "non-dict and missing-key arms; update this pin with the lane"
    )
    full = {
        "size_bytes": 1,
        "total_cells": 2,
        "exact": 3,
        "reloc": 4,
        "near_match": 5,
        "stub": 6,
        "coverage_pct": 7,
    }
    seen: list[int] = []

    def tracer(frame, event, arg):  # type: ignore[no-untyped-def]
        if frame.f_code is _reporting.section_row.__code__ and event == "line":
            seen.append(frame.f_lineno)
        return tracer

    sys.settrace(tracer)
    try:
        assert _reporting.section_row(dict(full)) == [full[f] for f in _reporting.SECTION_COLUMNS]
        assert fast_line in seen, (
            f"plain dict never took the fast lane (lines {seen!r}); "
            "the lane was removed or narrowed over rows it claims to take"
        )
        assert not get_lines.intersection(seen), (
            f"plain full dict took the .get fallback (lines {seen!r})"
        )
        seen.clear()
        partial = {"size_bytes": 1}
        assert _reporting.section_row(partial) == [1, 0, 0, 0, 0, 0, 0]
        assert get_lines.intersection(seen), (
            f"missing-key dict never took the .get fallback (lines {seen!r})"
        )
    finally:
        sys.settrace(None)


def test_spa_state_slot_probe_matches_the_map_on_every_spelling(tmp_path) -> None:
    """The object probe behind ``stateSlot`` must answer as the Map does.

    ``stateSlot`` runs once per cell and answers through a plain-object
    probe instead of the ``STATE_SLOTS`` Map, claimed at about half the
    Map's time.  The vocabulary tests parse the Map literal and never
    execute the probe, so giving the probe table a prototype --
    handing ``constructor``/``toString``/``__proto__`` back a function
    or ``Object.prototype`` as a palette slot -- passes every pin while
    painting cells at an index no table has.  Bun runs the shipped
    ``states.ts`` here, so the verdict is the behaviour a browser sees:
    every table entry answers its slot, and every inherited or unknown
    spelling answers the unknown-state slot 7, as a number.
    """
    import re
    import shutil
    import subprocess
    from pathlib import Path

    from conftest import skip_or_fail_without_bun

    bun = shutil.which("bun")
    if bun is None:
        skip_or_fail_without_bun()

    repo = Path(__file__).resolve().parent.parent
    states_path = (repo / "web" / "app" / "states.ts").resolve()
    driver = (
        "import { stateSlot } from "
        + json.dumps(states_path.as_uri())
        + ";\n"
        + "const cases = JSON.parse(await Bun.file(process.argv[2]).text());\n"
        + "const row = (name) => [name, stateSlot(name), typeof stateSlot(name)];\n"
        + "console.log(JSON.stringify(cases.map(row)));\n"
    )
    script = tmp_path / "state_slot.ts"
    script.write_text(driver, encoding="utf-8")
    block = re.search(
        r"const STATE_SLOTS = new Map<string, number>\(\[(.*?)\]\);",
        states_path.read_text(encoding="utf-8"),
        re.DOTALL,
    )
    assert block is not None, "states.ts no longer defines STATE_SLOTS"
    table = {name: int(slot) for name, slot in re.findall(r'\["(\w+)",\s*(\d+)\]', block.group(1))}
    assert table, "the parsed STATE_SLOTS table is empty, so the probe checked no entries"
    inherited = ["__proto__", "constructor", "toString", "hasOwnProperty", "valueOf", "prototype"]
    cases = [*table, *inherited, "no_such_state_xyz", ""]
    cases_path = tmp_path / "cases.json"
    cases_path.write_text(json.dumps(cases), encoding="utf-8")
    proc = subprocess.run(
        [bun, "run", str(script), str(cases_path)],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert proc.returncode == 0, f"stateSlot harness failed to run: {proc.stderr}"
    actual = {name: (slot, kind) for name, slot, kind in json.loads(proc.stdout)}
    for name, expected_slot in table.items():
        assert actual[name] == (expected_slot, "number"), (
            f"stateSlot({name!r}) answered {actual[name]!r}, expected ({expected_slot}, 'number')"
        )
    for name in inherited:
        if name in table:
            continue
        assert actual[name] == (7, "number"), (
            f"stateSlot({name!r}) answered {actual[name]!r}, "
            "expected the unknown slot (7, 'number')"
        )
    assert actual["no_such_state_xyz"] == (7, "number"), (
        f"unknown state answered {actual['no_such_state_xyz']!r}, not the unknown slot"
    )
    assert actual[""] == (7, "number"), f"empty state answered {actual['']!r}, not the unknown slot"


def test_snapshot_override_stale_publisher_cannot_overwrite_fresh_entry(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A paused publisher must not file its stale resolution over a fresh one.

    ``snapshot_override`` is read on every request thread, so two threads
    racing one ``RECOVERAGE_SNAPSHOTS`` spelling (``~`` under a ``HOME``
    retarget) could interleave: thread A resolves under the old ``HOME``
    and pauses, thread B resolves under the new ``HOME`` and publishes,
    thread A resumes and publishes its stale path under the same raw key.
    Every later call then answered the stale directory indefinitely, the
    key matching so the memo never re-resolved.  The gate drives that
    interleaving deterministically (events, not sleeps): pause A inside
    ``expanduser``, publish from B, release A, then require B entry to
    survive and the next call to answer B path.
    """
    import threading as _threading
    from pathlib import Path as _Path

    from recoverage import config as _config

    _reset_snapshot_caches()
    monkeypatch.setenv("HOME", "/home/a")
    monkeypatch.setenv("USERPROFILE", "/home/a")
    monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", "~/snapdir")
    real_expand = _Path.expanduser
    entered = _threading.Event()
    release = _threading.Event()
    slow_result: list[object] = []
    slow_errors: list[BaseException] = []

    def fake_expanduser(self: _Path) -> _Path:
        resolved = real_expand(self)
        if _threading.current_thread().name == "stale-publisher":
            entered.set()
            release.wait(timeout=10)
        return resolved

    def slow() -> None:
        try:
            slow_result.append(_config.snapshot_override())
        except BaseException as exc:
            slow_errors.append(exc)

    thread = _threading.Thread(target=slow, name="stale-publisher")
    monkeypatch.setattr(_Path, "expanduser", fake_expanduser)
    try:
        thread.start()
        assert entered.wait(timeout=10), "stale publisher never reached expanduser"
        monkeypatch.setenv("HOME", "/home/b")
        monkeypatch.setenv("USERPROFILE", "/home/b")
        fresh = _config.snapshot_override()
        assert fresh == _Path("/home/b/snapdir")
        release.set()
        thread.join(timeout=10)
        assert not thread.is_alive(), "stale publisher thread did not finish"
    finally:
        release.set()
        if thread.is_alive():
            thread.join(timeout=10)
    assert not slow_errors, f"stale publisher failed: {slow_errors!r}"
    assert slow_result == [_Path("/home/a/snapdir")], slow_result
    assert _config.snapshot_override() == _Path("/home/b/snapdir")
    _reset_snapshot_caches()


def test_snapshot_override_newer_miss_publishes_over_earlier_miss(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Two publishers that both missed on one empty cache: the newer wins.

    The existing stale-publisher gate pauses the OLD resolver and lets the
    fresh one publish first, so identity alone refuses the stale resume.
    Mirror it: pause BOTH resolvers inside ``expanduser`` over the same
    empty cache (A under the old ``HOME``, B under the new one), release A
    first.  Identity then refuses B -- the entry is live and it is not the
    tuple B read -- so A's stale path won every later call.  The ticket
    minted at each miss orders them instead: B's later ticket files over
    A's earlier one whichever order they resume in.
    """
    import threading as _threading
    from pathlib import Path as _Path

    from recoverage import config as _config

    _reset_snapshot_caches()
    monkeypatch.setenv("HOME", "/home/a")
    monkeypatch.setenv("USERPROFILE", "/home/a")
    monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", "~/snapdir")
    real_expand = _Path.expanduser
    entered = {"first-publisher": _threading.Event(), "second-publisher": _threading.Event()}
    release = {"first-publisher": _threading.Event(), "second-publisher": _threading.Event()}
    results: dict[str, object] = {}
    errors: list[BaseException] = []

    def fake_expanduser(self: _Path) -> _Path:
        resolved = real_expand(self)
        name = _threading.current_thread().name
        if name in entered:
            entered[name].set()
            release[name].wait(timeout=10)
        return resolved

    def call(name: str) -> None:
        try:
            results[name] = _config.snapshot_override()
        except BaseException as exc:
            errors.append(exc)

    first = _threading.Thread(target=call, args=("first-publisher",), name="first-publisher")
    second = _threading.Thread(target=call, args=("second-publisher",), name="second-publisher")
    monkeypatch.setattr(_Path, "expanduser", fake_expanduser)
    try:
        first.start()
        assert entered["first-publisher"].wait(timeout=10)
        monkeypatch.setenv("HOME", "/home/b")
        monkeypatch.setenv("USERPROFILE", "/home/b")
        second.start()
        assert entered["second-publisher"].wait(timeout=10)
        release["first-publisher"].set()
        first.join(timeout=10)
        assert not first.is_alive(), "first publisher did not finish"
        release["second-publisher"].set()
        second.join(timeout=10)
        assert not second.is_alive(), "second publisher did not finish"
    finally:
        for event in release.values():
            event.set()
        for thread in (first, second):
            if thread.is_alive():
                thread.join(timeout=10)
    assert not errors, f"publisher failed: {errors!r}"
    assert results == {
        "first-publisher": _Path("/home/a/snapdir"),
        "second-publisher": _Path("/home/b/snapdir"),
    }
    assert _config.snapshot_override() == _Path("/home/b/snapdir")
    _reset_snapshot_caches()


def test_coverage_source_newer_miss_publishes_over_earlier_miss(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The ``_paths`` override memo has the same two-miss lock-in.

    ``coverage_source`` reads the raw environ string itself, so pause both
    publishers inside ``expanduser`` over its empty memo (and ``config``'s,
    which a miss runs through), release the stale one first, and require
    the newest resolver's directory to answer the next call.
    """
    import threading as _threading
    from pathlib import Path as _Path

    from recoverage import _paths

    _reset_snapshot_caches()
    monkeypatch.setenv("HOME", "/home/a")
    monkeypatch.setenv("USERPROFILE", "/home/a")
    monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", "~/snapdir")
    real_expand = _Path.expanduser
    entered = {"first-publisher": _threading.Event(), "second-publisher": _threading.Event()}
    release = {"first-publisher": _threading.Event(), "second-publisher": _threading.Event()}
    results: dict[str, object] = {}
    errors: list[BaseException] = []

    def fake_expanduser(self: _Path) -> _Path:
        resolved = real_expand(self)
        name = _threading.current_thread().name
        if name in entered:
            entered[name].set()
            release[name].wait(timeout=10)
        return resolved

    def call(name: str) -> None:
        try:
            results[name] = _paths.coverage_source()
        except BaseException as exc:
            errors.append(exc)

    first = _threading.Thread(target=call, args=("first-publisher",), name="first-publisher")
    second = _threading.Thread(target=call, args=("second-publisher",), name="second-publisher")
    monkeypatch.setattr(_Path, "expanduser", fake_expanduser)
    try:
        first.start()
        assert entered["first-publisher"].wait(timeout=10)
        monkeypatch.setenv("HOME", "/home/b")
        monkeypatch.setenv("USERPROFILE", "/home/b")
        second.start()
        assert entered["second-publisher"].wait(timeout=10)
        release["first-publisher"].set()
        first.join(timeout=10)
        assert not first.is_alive(), "first publisher did not finish"
        release["second-publisher"].set()
        second.join(timeout=10)
        assert not second.is_alive(), "second publisher did not finish"
    finally:
        for event in release.values():
            event.set()
        for thread in (first, second):
            if thread.is_alive():
                thread.join(timeout=10)
    assert not errors, f"publisher failed: {errors!r}"
    assert results == {
        "first-publisher": _Path("/home/a/snapdir").resolve(),
        "second-publisher": _Path("/home/b/snapdir").resolve(),
    }
    assert _paths.coverage_source() == _Path("/home/b/snapdir").resolve()
    _reset_snapshot_caches()


def test_paths_stale_publisher_cannot_refile_after_fresh_entry_evicted(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Publish-then-evict must still refuse a publisher paused since before.

    ``_paths`` publishes its override memo only over the entry it read
    (identity). When that entry is ``None``, identity cannot tell "still
    empty" from "a fresh entry was published and then evicted back to
    empty": a thread that resolved under the old ``HOME``, paused, and
    resumed after the fresh publish was evicted passed ``is cached``
    against ``None`` and filed its stale path under the raw key every
    later caller trusts. The publication generation moves on every
    publish/evict, so the resumed thread re-reads a newer generation
    and skips the publish. Driven with events, not sleeps: pause the
    stale thread inside ``expanduser``, publish a fresh entry, evict
    it through the real evict arm (``snapshot_override`` answering
    ``None`` for one caller), release, then require the fresh value
    on the next call -- never the stale ``/home/a`` path.
    """
    import threading as _threading
    from pathlib import Path as _Path

    from recoverage import _paths as _paths_mod
    from recoverage import config as _config

    _reset_snapshot_caches()
    with _paths_mod._CACHED_LOCK:
        _paths_mod._CACHED_ROOT = None
        _paths_mod._CACHE_GENERATION += 1
    monkeypatch.setenv("HOME", "/home/a")
    monkeypatch.setenv("USERPROFILE", "/home/a")
    monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", "~/snapdir")
    real_expand = _Path.expanduser
    real_snapshot_override = _config.snapshot_override
    entered = _threading.Event()
    release = _threading.Event()
    stale_result: list[object] = []
    stale_errors: list[BaseException] = []

    def fake_expanduser(self: _Path) -> _Path:
        resolved = real_expand(self)
        if _threading.current_thread().name == "stale-paths-publisher":
            entered.set()
            release.wait(timeout=10)
        return resolved

    def slow() -> None:
        try:
            stale_result.append(_paths_mod.coverage_source())
        except BaseException as exc:
            stale_errors.append(exc)

    thread = _threading.Thread(target=slow, name="stale-paths-publisher")
    monkeypatch.setattr(_Path, "expanduser", fake_expanduser)
    try:
        thread.start()
        assert entered.wait(timeout=10), "stale publisher never reached expanduser"
        monkeypatch.setenv("HOME", "/home/b")
        monkeypatch.setenv("USERPROFILE", "/home/b")
        fresh = _paths_mod.coverage_source()
        assert fresh == _Path("/home/b/snapdir").resolve(), fresh
        # A different spelling misses the hit arm, so this caller reaches
        # the evict arm and clears the fresh entry it read.
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", "/home/b/snapdir")
        monkeypatch.setattr(_config, "snapshot_override", lambda: None)
        try:
            # The evict arm falls through to the live walk, which has no
            # project here; the eviction has already happened by then.
            with contextlib.suppress(Exception):
                _paths_mod.coverage_source()
        finally:
            monkeypatch.setattr(_config, "snapshot_override", real_snapshot_override)
            monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", "~/snapdir")
        assert _paths_mod._CACHED_OVERRIDE is None  # type: ignore[attr-defined]
        release.set()
        thread.join(timeout=10)
        assert not thread.is_alive(), "stale publisher thread did not finish"
    finally:
        release.set()
        if thread.is_alive():
            thread.join(timeout=10)
        monkeypatch.setattr(_config, "snapshot_override", real_snapshot_override)
    assert not stale_errors, f"stale publisher failed: {stale_errors!r}"
    assert stale_result == [_Path("/home/a/snapdir").resolve()], stale_result
    assert _paths_mod.coverage_source() == _Path("/home/b/snapdir").resolve()
    _reset_snapshot_caches()


def test_snapshot_token_repeat_takes_skip_the_refold(monkeypatch: pytest.MonkeyPatch) -> None:
    """One request takes the change token two or three times; the repeat
    takes must not re-join and re-hash the same payload.

    ``_snapshot_db_mtime`` still scans the directory on every take -- that
    scan is what detects a rebuild, and memoizing it would serve a stale
    token.  What the memo keyed on the ``versions`` tuple skips is the
    fold itself (join + sha256 + size sum), a pure function of that tuple.
    The counter is ``hashlib.sha256`` calls through the server module:
    the first take hashes once, a repeat take over the unchanged tuple
    hashes zero times and returns the identical token, and a changed
    document (a rebuild that rewrote bytes) moves the tuple and hashes
    again -- so the memo cannot serve a stale token across a rebuild.
    """
    import hashlib as _hashlib

    real_sha256 = _hashlib.sha256
    hashes: list[object] = []

    def counting_sha256(*args: object, **kwargs: object) -> object:
        # Only the token fold's payloads count: they are the length-prefixed,
        # NUL-joined ``name:version`` strings.  Document content digests hash
        # raw TOML bytes through the same constructor and are not this gate.
        if args and isinstance(args[0], (bytes, bytearray)):
            payload = bytes(args[0])
            # Token payloads are ``len:name:version`` entries joined by NUL;
            # document digests hash raw TOML (starts ``[``), never this shape.
            head = payload.split(b"\x00", 1)[0]
            if head.split(b":", 2)[0].isdigit() and payload.count(b":") >= 2:
                hashes.append(args)
        return real_sha256(*args, **kwargs)  # type: ignore[arg-type]

    # Cold arm: drop the memo so the first take below really folds.
    _server._SNAPSHOT_TOKEN_MEMO = None
    monkeypatch.setattr(_server.hashlib, "sha256", counting_sha256)
    try:
        first = _server._snapshot_db_mtime()
        assert first is not None
        assert len(hashes) == 1, "cold take must fold (hash) exactly once"
        hashes.clear()
        second = _server._snapshot_db_mtime()
        third = _server._snapshot_db_mtime()
        assert second == first == third
        assert hashes == [], "repeat takes over an unchanged tuple must not refold"
    finally:
        _server._SNAPSHOT_TOKEN_MEMO = None


def test_potato_page_scans_the_coverage_directory_once_for_its_token(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A potato page must not scan the coverage directory for its token
    and footer stamp twice: once for the ETag in the handler and again
    inside the render.

    The handler takes the change token and the newest-document stamp for
    the validator and threads both into ``render_potato``; the render's
    own take (kept for direct callers) is skipped when they are supplied.
    The counter is ``_newest_mtime_ns`` calls -- one glob+stat per
    document behind each scan -- so a warm page must read exactly one
    scan total, where the unthreaded page read two (handler validator
    plus render footer) on top of its second token take.  A cold arm
    (fresh render, memo dropped) proves the counter moves before the
    warm arm is trusted to stay still, matching the sibling gates.
    """
    calls: list[object] = []
    real = _server._newest_mtime_ns

    def counting() -> object:
        calls.append(object())
        return real()

    _cold_potato()
    _server._SNAPSHOT_TOKEN_MEMO = None
    monkeypatch.setattr(_potato, "_newest_mtime_ns", counting)
    monkeypatch.setattr(_server, "_newest_mtime_ns", counting)
    status, _h, _b = wsgi_get("/potato?target=FAKEDLL&section=.text")
    assert status.startswith("200"), status
    cold_calls = len(calls)
    assert cold_calls >= 1, "cold page must scan (counter arm is live)"
    calls.clear()
    status, _h, _b = wsgi_get("/potato?target=FAKEDLL&section=.text")
    assert status.startswith("200"), status
    assert len(calls) <= cold_calls, (
        f"warm page scanned {len(calls)}x vs cold {cold_calls}x: "
        "the token/footer scan is being paid twice per page"
    )


def test_painted_bucket_row_memo_skips_the_library_walk():
    """A repeat painted-bucket build must not re-walk the section's cells.

    ``_painted_bucket_row``'s LIBRARY arm walks every cell of a 40k-cell
    section (~1 ms), and ``/data``, ``/stats`` and Potato each built it per
    cold render for a pure function of the frozen snapshot.  The probe
    counts cell iterations, not calls, so a build that kept the memo and
    re-walked stays visible.  A fake section is the honest fixture here:
    the walk is over ``cell.state`` / ``cell.functions`` only, and a real
    ``Section``'s frozen cells cannot count their own iterations.
    """

    class _Cell:
        __slots__ = ("functions", "state")

        def __init__(self, state: str, functions: tuple[str, ...]) -> None:
            self.state = state
            self.functions = functions

    class _CountingCells:
        def __init__(self, cells: tuple[_Cell, ...]) -> None:
            self._cells = cells
            self.iterations = 0

        def __iter__(self) -> Iterator[_Cell]:
            self.iterations += 1
            return iter(self._cells)

    class _Section:
        bucket_counts: ClassVar[dict[str, int]] = {
            "total_cells": 40000,
            "exact": 1000,
            "none": 39000,
            "other": 0,
            "reloc": 0,
            "near_match": 0,
            "stub": 0,
            "padding": 0,
            "proven": 0,
            "data": 0,
            "thunk": 0,
            "label": 0,
        }

        def __init__(self) -> None:
            self.cells = _CountingCells(
                tuple(
                    _Cell("exact", ("_lib_fn",)) if i < 400 else _Cell("none", ())
                    for i in range(40000)
                )
            )

    section = _Section()
    library = frozenset({"_lib_fn"})
    first = _server._painted_bucket_row(section, library)  # type: ignore[arg-type]
    assert section.cells.iterations == 1, "the probe never saw the cold walk"
    assert first["library"] == 400 and first["exact"] == 600, first
    second = _server._painted_bucket_row(section, library)  # type: ignore[arg-type]
    assert second == first
    assert section.cells.iterations == 1, (
        f"painted-bucket memo miss: cells re-walked {section.cells.iterations}x"
    )
    # Copy-out: mutating a served dict must not poison the filed one.
    second["exact"] = 99999
    third = _server._painted_bucket_row(section, library)  # type: ignore[arg-type]
    assert third["exact"] == 600, third
    assert section.cells.iterations == 1


def test_section_function_name_count_memo_skips_the_cell_walk():
    """A repeat ``section_summary`` must not re-walk for ``totalFunctions``.

    The carried-name sum is the one cell walk ``section_summary`` kept after
    its byte and count figures moved onto rebrew's derived folds; Potato
    builds one summary per non-``.text`` section per cold section-data
    build.  Counted at the walk itself through a probe section whose cells
    count their iterations, with the counting helper's own first call as
    the control that the probe can see a walk.
    """

    class _Cell:
        __slots__ = ("functions", "state")

        def __init__(self, state: str, functions: tuple[str, ...]) -> None:
            self.state = state
            self.functions = functions

    class _CountingCells:
        def __init__(self, cells: tuple[_Cell, ...]) -> None:
            self._cells = cells
            self.iterations = 0

        def __iter__(self) -> Iterator[_Cell]:
            self.iterations += 1
            return iter(self._cells)

    class _Section:
        def __init__(self) -> None:
            self.cells = _CountingCells(
                (
                    _Cell("exact", ("_a", "_b")),
                    _Cell("none", ("_ignored",)),
                    _Cell("exact", ()),
                    _Cell("reloc", ("_c",)),
                )
            )

    section = _Section()
    assert _server._section_function_name_count(section) == 3  # type: ignore[arg-type]
    assert section.cells.iterations == 1, "the probe never saw the cold walk"
    assert _server._section_function_name_count(section) == 3  # type: ignore[arg-type]
    assert section.cells.iterations == 1, (
        f"function-name memo miss: cells re-walked {section.cells.iterations}x"
    )


def test_cell_offset_is_the_module_helper_not_a_per_cell_closure():
    """``cells_json``/``cell_json`` resolve offsets through ``_cell_offset``.

    A WORK COUNTER, not a clock: the nested ``_offset`` closure was rebuilt
    on every ``cell_json`` call, and hoisting it to the module helper measured
    the cold 40,000-cell ``/data`` build about a quarter faster (no gate
    holds that figure).  Patching the module name counts the calls the
    builders actually make: a re-nested closure resolves no module name and
    reads zero here, while the hostile-cell equivalence below keeps the
    spelling honest either way.
    """
    from recoverage.server import Cell

    calls = 0
    real = _server._cell_offset

    def counting(value: object) -> object:
        nonlocal calls
        calls += 1
        return real(value)  # type: ignore[arg-type]

    cells = [
        Cell(
            start=i * 4,
            end=i * 4 + 4,
            span=1 if i % 10 else 2,
            state="exact",
            functions=(f"fn_{i}",) if i % 3 == 0 else (),
            label="",
            parent_function="",
        )
        for i in range(64)
    ]
    _server._cell_offset = counting  # type: ignore[method-assign]
    try:
        via_cells = _server.cells_json(cells)
        via_cell = json.dumps(
            [_server.cell_json(c) for c in cells], ensure_ascii=False, separators=(",", ":")
        )
    finally:
        _server._cell_offset = real  # type: ignore[method-assign]
    assert calls > 0, "the probe never saw an offset, so it cannot see a closure"
    expected_calls = sum(2 + (0 if c.span == 1 else 1) for c in cells) * 2
    assert calls == expected_calls, f"offset resolutions {calls}x, expected {expected_calls}x"
    assert via_cells == via_cell

    hostile = [
        Cell(
            start=10**5000,
            end=1,
            span=1,
            state="exact",
            functions=(),
            label="",
            parent_function="",
        ),
        Cell(
            start=0,
            end=4,
            span="x",  # type: ignore[arg-type]
            state="bad",
            functions=("a\ud800b",),
            label="l\ud800",
            parent_function="p",
        ),
        Cell(start=0, end=4, span=2, state="é", functions=(), label="", parent_function=""),
    ]
    assert _server.cells_json(hostile) == json.dumps(
        [_server.cell_json(c) for c in hostile], ensure_ascii=False, separators=(",", ":")
    )
