"""Deterministic perf regression gates (work counters, never wall clock)."""

from __future__ import annotations

import json

from conftest import decode_body, wsgi_get

from recoverage import api as _api
from recoverage import potato as _potato
from recoverage import server as _server


def test_function_list_does_not_rewalk_the_functions_table():
    """A list request must not run the marker predicate over every row.

    The data-marker rows (`server.DATA_MARKER_TYPES`) live in the functions
    array, and both the API list endpoint and `server._section_stats` drop
    them.  Dropping them is a per-row test, and the SPA's search box is a
    request per keystroke, so a per-request pass put one walk of the whole
    function table on every character typed to drop a set that cannot change
    until the next build — measured at 2.05 ms over a 40,000-function target,
    and ~20% of a search request on top of the search itself.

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
        s, _, b = wsgi_get("/api/targets/FAKEDLL/data")
        assert s.startswith("200"), s
        assert calls == 1, f"the probe never saw a cold build ({calls} calls)"
        calls = 0
        s2, _, b2 = wsgi_get("/api/targets/FAKEDLL/data")
    finally:
        _api._build_data_raw = orig
    assert s2.startswith("200"), s2
    assert calls == 0, f"memo miss: rebuilt {calls}x"
    assert b2 == b, "a warm /data hit must serve the cold payload byte for byte"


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
    _clear(_potato._GRID_CACHE, _potato._GRID_CACHE_LOCK)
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
        _clear(_potato._GRID_CACHE, _potato._GRID_CACHE_LOCK)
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
        _potato._snapshot_db_mtime = lambda: (999, 999)  # type: ignore[method-assign]
        index = _potato._parent_index(key, cells)  # type: ignore[arg-type]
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
    # projects every cell through ``_cell_json`` and then merges the result
    # into grid rows; the memo caches the pair.  Counting ``_merge_cells``
    # alone passes a render that re-decodes the whole section and then
    # serves cached rows, or one hoisting the projection above the cache
    # check -- half the work the memo exists to skip, invisible to a
    # merge-only probe.  ``_cell_json`` is ``server``'s, imported into
    # ``potato``, so patch the name the render path resolves.
    _clear(_potato._GRID_CACHE, _potato._GRID_CACHE_LOCK)
    merge_calls = 0
    proj_calls = 0
    orig_merge = _potato._merge_cells
    orig_proj = _potato._cell_json

    def counting_merge(*a, **k):
        nonlocal merge_calls
        merge_calls += 1
        return orig_merge(*a, **k)

    def counting_proj(*a, **k):
        nonlocal proj_calls
        proj_calls += 1
        return orig_proj(*a, **k)

    _potato._merge_cells = counting_merge  # type: ignore[method-assign]
    _potato._cell_json = counting_proj  # type: ignore[method-assign]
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
        _potato._cell_json = orig_proj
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
    # per-section ``_section_summary`` walk over every non-``.text`` section
    # (``_load_section_data`` computes it for each); a render that kept the
    # metadata memo and re-walked the sections would read zero here on the
    # old probe and pass.  It is potato's own imported name, so patching it
    # patches the render path.
    # Count the whole cold build, not only the summary walk.  A warm render
    # must skip ``load_metadata`` (the ``_summary`` rebuild) as well as each
    # ``_section_summary``: counting the walk alone passes a render that
    # hoisted ``load_metadata`` above the cache check and rebuilt the
    # metadata blob on every hit while the summaries still read zero.
    # Both are ``server`` names imported into ``potato``, so patching the
    # names the render path resolves is patching the render path.
    _clear(_potato._SECTION_DATA_CACHE, _potato._SECTION_DATA_CACHE_LOCK)
    summary_calls = 0
    meta_calls = 0
    orig_summary = _potato._section_summary
    orig_meta = _potato.load_metadata

    def counting_summary(*a, **k):
        nonlocal summary_calls
        summary_calls += 1
        return orig_summary(*a, **k)

    def counting_meta(*a, **k):
        nonlocal meta_calls
        meta_calls += 1
        return orig_meta(*a, **k)

    _potato._section_summary = counting_summary  # type: ignore[method-assign]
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
        _potato._section_summary = orig_summary
        _potato.load_metadata = orig_meta
        _clear(_potato._SECTION_DATA_CACHE, _potato._SECTION_DATA_CACHE_LOCK)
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
    finally:
        _server.function_json = orig
        _api._clear_function_cache()
    assert status.startswith("200"), status
    assert second == first
    assert calls == 0, f"function-detail memo miss: body rebuilt {calls}x on a hit"
