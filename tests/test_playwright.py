import json
import math
import os
import re
import subprocess
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest

BASE_URL = os.environ.get("BASE_URL", "http://localhost:8787")


def _skip_or_fail(message: str) -> None:
    """Fail where this file is the verdict, skip where it is a probe.

    `make test-browser` sets ``RECOVERAGE_REQUIRE_PLAYWRIGHT=1``: that target
    syncs the playwright extra and installs chromium itself, so a missing
    browser there is a broken gate and must fail, not skip green. A bare
    collection (``pytest tests/``) keeps the skip, which is what lets a clean
    clone collect without the extra or a server running.

    Naming the file on the command line must NOT decide this: pytest's
    ``addopts`` carries ``--ignore=tests/test_playwright.py``, and an ignored
    but explicitly named file fails collection with an error instead of
    collecting-or-skipping, so every direct ``pytest tests/test_playwright.py``
    errored before a single test ran. The verdict is now the env var the
    gate target sets, not argv spelling.
    """
    if os.environ.get("RECOVERAGE_REQUIRE_PLAYWRIGHT") == "1":
        raise RuntimeError(message)
    # A module-level skip is one skipped item; say what was skipped and
    # why on the run's own output, where a reader greps for it.
    print(  # noqa: T201 -- this file's stdout is the browser-probe verdict line
        f"SKIPPED (module): tests/test_playwright.py: {message}", flush=True
    )
    pytest.skip(message, allow_module_level=True)


# The playwright extra is not in the dev extra `make setup` installs, so a
# clean clone reaches this file with no playwright at all. A bare import would
# turn that into a ModuleNotFoundError traceback, which names the missing
# package but not the command that provides it; skip with the command instead.
try:
    from playwright.sync_api import expect, sync_playwright
except ModuleNotFoundError:
    _skip_or_fail(
        "playwright is not installed — run 'make test-browser'"
        " (syncs the playwright extra and installs the tree-pinned chromium)"
    )

# Skip cleanly (not error) when the pinned playwright browser is not
# installed by `make test-browser` (which pins PLAYWRIGHT_BROWSERS_PATH to
# the tree), or a version mismatch between that tree and the installed
# playwright package.
try:
    with sync_playwright() as _p:
        _p.chromium.launch(headless=True)
    _HAS_BROWSER = True
except Exception:
    _HAS_BROWSER = False
if not _HAS_BROWSER:
    _skip_or_fail(
        "playwright browser not installed — run 'make test-browser'"
        " (installs chromium under .playwright-browsers/, not $HOME)"
    )

# The tests also need a live server at BASE_URL; skip (not fail) when it
# is not running — e.g. CI that builds but does not launch the dashboard.
try:
    import urllib.request

    urllib.request.urlopen(f"{BASE_URL}/api/health", timeout=2).close()
except Exception:
    _skip_or_fail(
        f"no recoverage server at {BASE_URL} — start one with "
        f"'uv run --frozen --extra dev recoverage serve --port {urlsplit(BASE_URL).port or 8000}'"
        f" (serve defaults to 8001, BASE_URL to {BASE_URL}), or point BASE_URL at it"
    )


@pytest.fixture(scope="session")
def base_url() -> str:
    """The server under test, for pytest-playwright's browser context.

    The plugin's own fixture is an instance method with session scope, which
    pytest 9.2 deprecates and this suite's `filterwarnings = ["error"]` turns
    into a setup error for every test.
    """
    return BASE_URL


def test_titles(page: Any):
    # Original UI: the tab names the binary and section the map is showing, so
    # two open tabs on two sections are distinguishable. The map is what says
    # the target resolved, and the target is part of the title.
    page.goto(f"{BASE_URL}/")
    page.wait_for_selector(".grid")
    # The parts are a list in the reader's locale, English here.
    expect(page).to_have_title(re.compile(r"^recoverage, .+, and \S+$"))

    # Potato UI
    page.goto(f"{BASE_URL}/potato")
    expect(page).to_have_title("recoverage · Potato Mode")


def test_sections_present(page: Any):
    # Original UI
    page.goto(f"{BASE_URL}/")
    page.wait_for_selector(".tab-btn")
    og_tabs = page.locator(".tab-btn").all_inner_texts()
    assert og_tabs, "the SPA drew no section tabs, so the comparison below checked nothing"

    # Potato UI
    page.goto(f"{BASE_URL}/potato")
    pt_tabs_text = page.locator("#section-tabs").inner_text()
    assert pt_tabs_text.strip(), "Potato drew no section tabs, so the comparison checked nothing"

    # Both should have the same sections
    for tab in og_tabs:
        assert tab in pt_tabs_text


def test_text_section_cells(page: Any):
    # Original UI — the map is one canvas, not one DOM node per cell.
    page.goto(f"{BASE_URL}/")
    page.wait_for_selector(".grid-canvas")
    page.locator(".tab-btn", has_text=".text").click()
    # Wait for the canvas to be painted, not a fixed 500ms: a sleeping
    # wait passed on a fast machine and failed on a loaded one, and the
    # paint check below is the real assertion either way.
    expect(page.locator(".grid-canvas")).to_be_visible(timeout=15000)
    page.wait_for_function(
        """() => {
          const c = document.querySelector('.grid-canvas');
          if (!c) return false;
          const { data } = c.getContext('2d').getImageData(0, 0, c.width, c.height);
          for (let i = 3; i < data.length; i += 4) if (data[i] !== 0) return true;
          return false;
        }""",
        timeout=15000,
    )
    canvas = page.locator(".grid-canvas")
    box = canvas.bounding_box()
    assert box is not None and box["width"] > 50 and box["height"] > 5
    # Laid out and painted, not merely sized: a section with a handful of cells
    # is one short row, so height alone would read as a sliver either way. The
    # painted alpha channel is what says the map drew something.
    lit = page.evaluate(
        """() => {
          const c = document.querySelector('.grid-canvas');
          const { data } = c.getContext('2d').getImageData(0, 0, c.width, c.height);
          let lit = 0;
          for (let i = 3; i < data.length; i += 4) if (data[i] !== 0) lit += 1;
          return lit;
        }"""
    )
    assert lit > 0, "the coverage map painted nothing"

    # Potato UI still paints one <td> per merged cell.  The count is the
    # section's merged cell count read back from the API, not a magic
    # number: the synthetic sample database carries a handful of cells, so
    # a hard-coded threshold asserted a scale this fixture never had and
    # failed on every run.  The API serves the unmerged cells, so the
    # expected count is the unmerged total folded by the merge rule
    # (adjacent cells with identical state+functions in the same row
    # collapse to one `td`); `>=` let a doubling regression pass, and the
    # count itself is the invariant the test names.
    page.goto(f"{BASE_URL}/potato?section=.text")
    # The grid carries a sizing row of `grid_columns` background `td`s
    # plus a trailing filler `td` when the last row is short, so the data
    # cells are the `td`s that hold a link.
    pt_cells = page.locator("#grid td a").count()
    expected_cells = page.evaluate(
        """async (base) => {
            const targets = await (await fetch(`${base}/api/targets`)).json();
            const target = targets.targets?.[0]?.id;
            if (!target) return null;
            const slice = await (await fetch(
                `${base}/api/targets/${encodeURIComponent(target)}/data?section=.text`
            )).json();
            const cells = slice.sections?.[".text"]?.cells ?? null;
            if (!cells) return null;
            const section = slice.sections[".text"];
            // Potato's lattice, not a paraphrase of it: a declared count
            // that is not a positive int (0, negative, or absent -- all
            // three a section row can carry) falls back to potato's
            // default of 64, then caps at the 40 it renders. The old
            // `columns || 1` read 0 as width 1 (and -3 as width -3,
            // where nothing ever merged), so the oracle counted a
            // one-wide lattice against the 40-wide page it was checking.
            const rawCols = section.columns;
            const cols = Math.min(
                Number.isInteger(rawCols) && rawCols > 0 ? rawCols : 64, 40);
            // Potato's `_cell_span`: 1..256, and a span that is not an
            // int (a float a document spelled, or NaN, where
            // Math.max(1, NaN) is NaN and poisoned accCol for every cell
            // after it) reads as 1 there too.
            const spanOf = (c) => Number.isInteger(c.span)
                ? Math.min(256, Math.max(1, c.span)) : 1;
            let merged = 0, accCol = 0, accState = null, accFns = null;
            for (const c of cells) {
                const span = spanOf(c);
                const state = c.state ?? "none";
                const fns = c.functions ?? [];
                if (merged > 0 && state !== "none" && state === accState
                    && JSON.stringify(fns) === JSON.stringify(accFns)
                    && accCol + span <= cols) {
                    accCol += span;
                    continue;
                }
                merged += 1;
                accState = state;
                accFns = fns;
                // Potato's `_merge_cells` cursor: it ACCUMULATES across
                // a run change (a wide cell leaves the cursor past the
                // row end, so its same-state follower still cannot
                // merge onto it), and a cursor past the row end falls
                // back to `span` -- which for a wide cell wrapping onto
                // its own row is still past the end, so the NEXT cell
                // starts a row of its own and the one after merges
                // with it. The old oracle reset the cursor to `span`
                // on every new run, merging same-state neighbours
                // across a row break the page paints separately (and,
                // by the same reset, missing the merge that follows).
                accCol += span;
                if (accCol > cols) accCol = span;
            }
            return merged;
        }""",
        BASE_URL,
    )
    assert expected_cells is not None and expected_cells > 0, (
        "the sample database has no .text cells to compare against"
    )
    assert pt_cells == expected_cells, (
        f"potato painted {pt_cells} cells for a section holding {expected_cells} merged cells"
    )


def test_filters_present(page: Any):
    # Original UI
    page.goto(f"{BASE_URL}/")
    page.wait_for_selector(".filter-btn")
    expect(page.locator(".filter-btn", has_text="EXACT")).to_contain_text(re.compile(r"\d"))
    og_filters = [" ".join(text.split()) for text in page.locator(".filter-btn").all_inner_texts()]

    # Potato UI
    page.goto(f"{BASE_URL}/potato")
    pt_filters = [
        " ".join(text.split()) for text in page.locator("#filters a.key").all_inner_texts()
    ]

    # One key per state, in one order, with one word and one count. The sample
    # section has a data block, a thunk and padding, and no library function.
    assert [text.rsplit(" ", 1)[0] for text in og_filters[1:]] == [
        "EXACT", "RELOC", "PROVEN", "NEAR", "STUB",
        "SIZE_MISMATCH", "PROBLEM", "DATA", "THUNK", "PADDING",
    ]  # fmt: skip
    assert pt_filters == og_filters


def test_cell_selection_panel(page: Any):
    # Potato UI cell selection. .text idx=0 is _func_a's cell in the
    # synthetic fixture (EXACT, 0x10001000..0x10001010): pin those facts,
    # not a disjunction that "range" alone satisfies for any block.
    page.goto(f"{BASE_URL}/potato?section=.text&idx=0")
    panel_text = page.locator("#panel").inner_text()

    assert "Block details" in panel_text
    assert "State\nEXACT" in panel_text
    assert "0x10001000" in panel_text
    assert "_func_a" in panel_text
    for pane in ("C source", "Assembly", "Original bytes"):
        expect(page.locator("#panel h3", has_text=pane)).to_have_count(1)


def test_asm_pane_renders_disassembly(page: Any):
    """Selecting a function must fill the Assembly section, text first and then
    the highlight pass. The sample ships no original binary to disassemble, so
    the listing is served here."""
    page.route(
        "**/api/targets/*/asm?*",
        lambda route: route.fulfill(
            json={"asm": "0x10001000  push     ebp\n0x10001001  mov      ebp, esp\n"}
        ),
    )
    page.goto(f"{BASE_URL}/?section=.text")
    page.wait_for_selector(".grid-canvas")
    page.locator(".tab-btn", has_text=".text").click()
    expect(page.locator(".grid-canvas")).to_be_visible(timeout=15000)
    page.wait_for_function(
        """() => {
          const c = document.querySelector('.grid-canvas');
          if (!c) return false;
          const { data } = c.getContext('2d').getImageData(0, 0, c.width, c.height);
          for (let i = 3; i < data.length; i += 4) if (data[i] !== 0) return true;
          return false;
        }""",
        timeout=15000,
    )

    canvas = page.locator(".grid-canvas")
    box = canvas.bounding_box()
    assert box is not None, "coverage map canvas did not layout"
    # Any point inside the first cell selects it.
    canvas.click(position={"x": min(12, box["width"] / 2), "y": min(12, box["height"] / 2)})

    # By its heading: the C source pane's placeholder says "assembly" too.
    asm = page.locator("#panel .section", has=page.locator("h3", has_text="Assembly"))
    expect(asm).to_contain_text(
        re.compile(r"\bpush\b"),
        timeout=15000,
    )
    # highlightInto() adds hljs's class; unhighlighted plain text would not.
    expect(asm.locator("code.hljs")).to_have_count(1, timeout=15000)
    expect(page.locator("#panel dt", has_text=re.compile(r"^Kind$"))).to_be_visible()
    expect(page.locator("#panel dt", has_text=re.compile(r"^Marker$"))).to_have_count(0)


def test_search_lists_its_matches(page: Any):
    """A search that counts its matches must be able to reach them.

    Enter jumped to the first one and nothing else did, so a term matching
    hundreds of functions was only reachable by narrowing the spelling until
    one match survived. The list under the box is that answer, and a row has
    to jump: the point of the list is reaching a match that is not the first.
    """
    page.goto(f"{BASE_URL}/?section=.text")
    page.wait_for_selector(".grid-canvas")

    term = page.evaluate(
        """async (base) => {
            const targets = await (await fetch(`${base}/api/targets`)).json();
            const target = targets.targets?.[0]?.id;
            if (!target) return null;
            const data = await (await fetch(
                `${base}/api/targets/${encodeURIComponent(target)}/data?section=.text`
            )).json();
            const names = Object.keys(data.search_index ?? {});
            // A prefix shared by more than one name, so "first match" and
            // "any match" are different rows.
            const counts = new Map();
            for (const name of names) {
                const head = name.slice(0, 3).toLowerCase();
                counts.set(head, (counts.get(head) ?? 0) + 1);
            }
            for (const [head, n] of counts) {
                if (n > 1) return head;
            }
            return null;
        }""",
        BASE_URL,
    )
    if term is None:
        # A case that never reaches the search work is not a pass.  Under
        # the gate (``make test-browser``) the shared fixture guarantees a
        # shared prefix, so its absence is a broken gate, not an empty
        # sample; a foreign ``BASE_URL`` keeps the skip.
        _skip_or_fail("no shared name prefix in the sample database to search for")

    page.fill("#search-input", term)
    results = page.locator(".search-results .search-result")
    expect(results.first).to_be_visible(timeout=15000)
    assert results.count() > 1, f"a term matching {results.count()} rows listed one"

    # A row selects a block: an actual detail title must replace the placeholder.
    results.nth(1).click()
    expect(page.locator("#panel-title")).to_be_visible(timeout=15000)

    # Escape clears the query, the list and the map's dimming together.
    page.focus("#search-input")
    page.keyboard.press("Escape")
    expect(page.locator("#search-input")).to_have_value("")
    expect(page.locator(".search-results")).to_have_count(0)


def test_a_selected_block_can_be_closed(page: Any):
    """Selecting a block has to be undoable from the map.

    Once a block was open the detail panel had no way out: Escape cleared the
    search box and did nothing here, clicking the open block selected it
    again, and clicking off the lattice did nothing at all. The only escapes
    were a section or target switch, which a reader who mis-clicked a block or
    finished reading one would not think to try, so the panel stayed open over
    the map for the rest of the session.
    """
    page.goto(f"{BASE_URL}/?section=.text")
    page.wait_for_selector(".grid-canvas")

    canvas = page.locator(".grid-canvas")
    box = canvas.bounding_box()
    assert box is not None, "coverage map canvas did not layout"
    corner = {"x": min(12, box["width"] / 2), "y": min(12, box["height"] / 2)}

    def panel_is_open() -> bool:
        return "Select a block to see" not in page.locator("#panel").inner_text()

    # The same block again closes it, rather than re-selecting it.
    canvas.click(position=corner)
    expect(page.locator("#panel")).not_to_contain_text("Select a block to see", timeout=15000)
    canvas.click(position=corner)
    expect(page.locator("#panel")).to_contain_text("Select a block to see", timeout=15000)

    # And so does Escape from the map, the way every other panel on this page
    # leaves.
    canvas.click(position=corner)
    assert panel_is_open()
    page.locator(".grid[role=region]").focus()
    page.keyboard.press("Escape")
    expect(page.locator("#panel")).to_contain_text("Select a block to see", timeout=15000)


def test_a_block_panel_states_its_length_in_bytes(page: Any):
    """The block panel's Size is the block's byte length, `end - start`.

    It printed `span`, the cell's width in lattice units, so a 16-byte block
    read "1 bytes" beside a range and a byte dump that both said 16. The
    sample's fourth `.text` block is 16 bytes of padding with no function.
    """
    page.goto(f"{BASE_URL}/?section=.text")
    page.wait_for_selector(".grid-canvas")
    page.locator(".grid[role=region]").focus()
    for _ in range(3):
        page.keyboard.press("ArrowRight")
    page.keyboard.press("Enter")
    panel = page.locator("#panel")
    expect(panel).to_contain_text("Block 3", timeout=15000)
    expect(panel).to_contain_text("16 bytes")
    expect(panel).not_to_contain_text("1 bytes")


def test_the_whole_download_leaves_a_blocks_bytes_alone(page: Any):
    """The bytes of an undocumented block are read by range first. When the
    whole file arrived behind them, the pane was sliced again at offset 0 and
    showed the file's header under the address of the block."""
    offset = 0x200 + 96  # .text's fileOffset, and the sample's seventh block
    binary = b"\x7fELF".ljust(offset, b"\x00") + bytes(range(0xA0, 0xB0)) + bytes(64)
    whole: list[Any] = []

    def serve(route: Any) -> None:
        wanted = route.request.headers.get("range")
        if wanted is None:
            whole.append(route)
            return
        start, end = (int(part) for part in wanted.removeprefix("bytes=").split("-"))
        route.fulfill(
            status=206,
            body=binary[start : end + 1],
            headers={"Content-Range": f"bytes {start}-{end}/{len(binary)}"},
        )

    page.route("**/files/*/binary", serve)
    page.goto(f"{BASE_URL}/?section=.text")
    page.wait_for_selector(".grid-canvas")
    page.locator(".grid[role=region]").focus()
    for _ in range(6):
        page.keyboard.press("ArrowRight")
    page.keyboard.press("Enter")
    raw = page.locator("#panel .section", has=page.locator("h3", has_text="Original bytes"))
    expect(raw).to_contain_text("a0 a1 a2 a3", timeout=15000)
    assert len(whole) == 1, "the whole file was not asked for"
    with page.expect_response(lambda reply: reply.url.endswith("/binary") and reply.status == 200):
        whole[0].fulfill(body=binary)
    page.wait_for_timeout(250)
    expect(raw).to_contain_text("a0 a1 a2 a3")
    expect(raw).not_to_contain_text("7f 45 4c 46")


@pytest.mark.parametrize("width", [390, 1440])
def test_the_data_inspector_keeps_each_reading_on_a_line(page: Any, width: int):
    """The string row took the first column's width: `49` stood as 4 over 9 and
    `int16uint16` was one word. 0x80 in every byte gives the longest readings."""

    def longer(route: Any) -> None:
        reply = route.fetch()
        route.fulfill(response=reply, json={**reply.json(), "size": 64})

    page.route("**/files/*/binary", lambda route: route.fulfill(body=b"\x80" * 0x1600))
    page.route("**/api/targets/*/functions/*", longer)
    page.set_viewport_size({"width": width, "height": 900})
    page.goto(f"{BASE_URL}/?section=.data")
    page.wait_for_selector(".grid-canvas")
    page.locator(".grid[role=region]").focus()
    page.keyboard.press("Enter")
    pane = page.locator("#panel .section", has=page.locator("h3", has_text="Data inspector"))
    expect(pane).to_contain_text("2,155,905,152 (0x80808080)", timeout=15000)
    expect(pane).to_contain_text("." * 64)
    rows = pane.locator(".meta-item").evaluate_all(
        """(items) => items.map((item) => [...item.children].map((cell) => {
          const range = document.createRange();
          range.selectNodeContents(cell);
          const boxes = [...range.getClientRects()].filter((box) => box.width > 0);
          return { text: cell.textContent, left: Math.min(...boxes.map((box) => box.left)),
                   right: Math.max(...boxes.map((box) => box.right)), top: boxes[0].top,
                   lines: new Set(boxes.map((box) => Math.round(box.top))).size };
        }))"""
    )
    readings = [row for row in rows if not row[0]["text"].startswith("string")]
    assert len(readings) == 8, rows
    assert all(cell["lines"] == 1 for row in readings for cell in row), readings
    for left, right in zip(readings[::2], readings[1::2], strict=True):
        assert left[0]["top"] == right[0]["top"], (left, right)
        assert max(cell["right"] for cell in left) + 8 <= right[0]["left"], (left, right)


def test_an_address_link_keeps_its_column(page: Any):
    """A linked operand stood 2px left of an unlinked one and touched the
    bracket after it."""
    listing = (
        "0x10001000  je       0x7c08\n"
        "0x10001002  mov      eax, dword ptr [rsp + 0x5]\n"
        "0x10001006  test     rax, rax\n"
    )
    page.route("**/api/targets/*/asm?*", lambda route: route.fulfill(json={"asm": listing}))
    page.goto(f"{BASE_URL}/?section=.text")
    page.wait_for_selector(".grid-canvas")
    page.locator(".grid[role=region]").focus()
    page.keyboard.press("Enter")
    code = page.locator("#panel .section", has=page.locator("h3", has_text="Assembly"))
    expect(code.locator(".asm-link")).to_have_count(5, timeout=15000)
    for box in (link.bounding_box() for link in code.locator(".asm-link").all()):
        assert box is not None and min(box["width"], box["height"]) >= 24, box
    lines = code.locator("code").evaluate(
        """(code) => {
          const walk = document.createTreeWalker(code, NodeFilter.SHOW_TEXT);
          const range = document.createRange();
          const lines = [[]];
          while (walk.nextNode()) {
            const { data } = walk.currentNode;
            for (let at = 0; at < data.length; at += 1) {
              if (data[at] === '\\n') { lines.push([]); continue; }
              range.setStart(walk.currentNode, at);
              range.setEnd(walk.currentNode, at + 1);
              const box = range.getBoundingClientRect();
              lines.at(-1).push([box.left, box.bottom]);
            }
          }
          return lines;
        }"""
    )
    left = lines[0][0][0]
    step = (lines[2][-1][0] - left) / (len(lines[2]) - 1)  # the line that ends unlinked
    for line in filter(None, lines):
        off = [round(x - left - at * step, 1) for at, (x, _) in enumerate(line)]
        assert max(map(abs, off)) <= 0.5, off
        assert max(y for _, y in line) - min(y for _, y in line) <= 0.5, line


def test_a_block_without_its_record_keeps_its_bytes_and_disassembly(page: Any):
    """The address and size of a block are known without the function's record.
    When that read failed, the pane of the bytes said "Loading…" for good and the
    one of the disassembly said there is none."""
    page.route("**/files/*/binary", lambda route: route.fulfill(body=b"\x90" * 0x1600))
    page.route(
        "**/api/targets/*/functions/*",
        lambda route: route.fulfill(status=404, json={"error": "Not found", "detail": "gone"}),
    )
    page.route(
        "**/api/targets/*/asm?*", lambda route: route.fulfill(json={"asm": "0x10001000  nop\n"})
    )
    page.goto(f"{BASE_URL}/?section=.text")
    page.wait_for_selector(".grid-canvas")
    page.locator(".grid[role=region]").focus()
    page.keyboard.press("Enter")
    panel = page.locator("#panel")
    expect(panel).to_contain_text("relumea could not find", timeout=15000)
    expect(panel).to_contain_text("90 90 90 90")
    expect(panel).to_contain_text("nop")
    expect(panel).not_to_contain_text("Loading")


def test_the_panes_start_their_first_lines_on_one_height(page: Any):
    """C source opened at its function lost the space over its first line, so it
    stood 12px above the listing beside it."""
    page.route("**/files/*/binary", lambda route: route.fulfill(body=b"\x90" * 0x1600))
    page.route(
        "**/api/targets/*/asm?*",
        lambda route: route.fulfill(json={"asm": "0x10001000  jmp      0x7c08\n" * 40}),
    )
    page.set_viewport_size({"width": 1440, "height": 900})
    page.goto(f"{BASE_URL}/?section=.text")
    page.wait_for_selector(".grid-canvas")
    page.locator(".grid[role=region]").focus()
    page.keyboard.press("Enter")
    code = page.locator("#panel .section", has=page.locator("h3", has_text="Assembly"))
    expect(code.locator(".asm-link").first).to_be_visible(timeout=15000)
    heights = page.locator("#panel pre").evaluate_all(
        """(panes) => panes.filter((pane) => pane.querySelector('code')).map((pane) => {
          const text = document.createTreeWalker(pane, NodeFilter.SHOW_TEXT).nextNode();
          const range = document.createRange();
          range.setStart(text, 0);
          range.setEnd(text, 1);
          return [range.getBoundingClientRect().bottom + pane.scrollTop, pane.clientTop];
        })"""
    )
    assert len(heights) >= 2, heights
    assert max(y for y, _ in heights) - min(y for y, _ in heights) <= 1, heights
    # The space is a border, which a scrolled pane keeps.
    assert all(top in (10, 12) for _, top in heights), heights


@pytest.mark.parametrize("bar", [0, 130])
def test_the_docked_panel_leaves_its_block_in_view(page: Any, bar: int):
    """The panel grows when the function's details arrive. It covered the map it
    was opened from, and a topbar with three rows of sections covered the block
    from the other side. The readout is 44px high."""

    def slow(route: Any) -> None:
        reply = route.fetch()
        page.wait_for_timeout(400)
        route.fulfill(response=reply, json={**reply.json(), "blocker": "one line " * 40})

    page.route("**/api/targets/*/functions/*", slow)
    page.set_viewport_size({"width": 1440, "height": 900})
    page.goto(f"{BASE_URL}/?section=.text")
    page.wait_for_selector(".grid-canvas")
    page.locator(".topbar").evaluate(
        """(topbar, px) => {
          const rows = topbar.appendChild(document.createElement('div'));
          Object.assign(rows.style, { flex: '0 0 100%', height: `${px}px` });
        }""",
        bar,
    )
    page.locator(".grid[role=region]").focus()
    page.keyboard.press("Enter")
    expect(page.locator("#panel")).to_contain_text("one line one line", timeout=15000)
    page.wait_for_timeout(700)
    places = page.evaluate(
        """() => ['.topbar', '.grid-canvas', '#panel'].map((name) => {
          const box = document.querySelector(name).getBoundingClientRect();
          return [box.top, box.bottom];
        })"""
    )
    (_, bar_bottom), (map_top, _), (panel_top, _) = places
    assert bar_bottom <= map_top + 1, places
    assert map_top + 16 <= panel_top - 44, places
    # The map showed through the readout's round corners.
    corner = "getComputedStyle(document.querySelector('.above-dock'), '::before').height"
    assert page.evaluate(corner) == "12px"


def test_a_section_the_target_lacks_opens_its_first_one(page: Any):
    """A first visit asks for `.text`. A target without one showed "Coverage data
    unavailable" and the server's refusal instead of the sections it has."""
    page.goto(f"{BASE_URL}/?section=.nope")
    page.wait_for_selector(".grid-canvas", timeout=15000)
    expect(page.locator(".tab-btn[aria-selected=true]")).to_have_text(".text")


def test_a_target_without_sections_says_so(page: Any):
    def answer(route: Any) -> None:
        if "section=" in route.request.url:
            route.fulfill(status=404, json={"error": "Section not found", "detail": "no '.text'"})
        else:
            route.fulfill(json={"sections": {}, "search_index": {}, "paths": {}})

    page.route("**/api/targets/*/data*", answer)
    page.goto(f"{BASE_URL}/")
    expect(page.locator("main")).to_contain_text("No coverage data for", timeout=15000)
    expect(page.locator("main")).not_to_contain_text("unavailable")


@pytest.mark.parametrize("width", [1280, 1440])
def test_typing_a_search_does_not_move_the_page(page: Any, width: int):
    """The search status is not a row of the topbar.

    It sat under the field and grew the sticky topbar by a wrapped line on
    the first keystroke, pushing the map down under the reader. The topbar
    keeps its height while a term is typed and the matches are listed.
    """
    page.set_viewport_size({"width": width, "height": 900})
    page.goto(f"{BASE_URL}/?section=.text")
    page.wait_for_selector(".grid-canvas")
    header = page.locator("header")
    before = header.bounding_box()
    assert before is not None
    page.fill("#search-input", "_func")
    expect(page.locator(".search-results")).to_be_visible(timeout=15000)
    expect(page.locator(".search-results")).to_contain_text("matches")
    after = header.bounding_box()
    assert after is not None
    assert after["height"] == before["height"], (
        f"the topbar grew from {before['height']}px to {after['height']}px on a keystroke"
    )


def test_code_modal_names_one_scroll_region(page: Any):
    """The modal's body is the pane's scroll container, so it carries the
    focusable region and its name. The <pre> inside used to declare a second
    region under the same name over the same content: two tab stops where one
    scrolls, and a screen reader reading the same line twice.

    The pane has to hold real text, because Open (like Copy) is deliberately
    off for every placeholder a pane shows. The sample document's `.text`
    functions carry no `files`, so their C source pane holds "No C
    implementation for this function yet)" and the button is correctly
    disabled; the `.data` block's global carries a `decl`, which is the pane's
    text. A test that clicks a block and waits 15s for a source the fixture
    never had is asserting the fixture, not the modal."""
    page.goto(f"{BASE_URL}/?section=.data")
    page.wait_for_selector(".grid-canvas")

    canvas = page.locator(".grid-canvas")
    box = canvas.bounding_box()
    assert box is not None, "coverage map canvas did not layout"
    canvas.click(position={"x": min(12, box["width"] / 2), "y": min(12, box["height"] / 2)})

    opener = page.locator("#panel .section", has_text="C source").locator("button", has_text="Open")
    expect(opener).to_be_enabled(timeout=15000)
    opener.click()

    body = page.locator(".modal-body")
    expect(body).to_have_attribute("role", "region")
    expect(body).to_have_attribute("tabindex", "0")
    # Exactly one focusable region, and it is the one that scrolls.
    expect(page.locator('.modal-body [role="region"]')).to_have_count(0)
    expect(page.locator('.modal-body[role="region"]')).to_have_count(1)


def test_a_pane_message_is_not_reported_as_unhighlighted_code(page: Any):
    """With the highlighter unreachable, only panes holding code say so.

    Every pane, the "No disassembly ..." placeholders and the error lines
    included, carried that note under it, which
    turned one fact into a note per pane about text that is never coloured.
    """
    page.route("**/highlight.js", lambda route: route.abort())
    page.goto(f"{BASE_URL}/?section=.data")
    page.wait_for_selector(".grid-canvas")
    canvas = page.locator(".grid-canvas")
    box = canvas.bounding_box()
    assert box is not None, "coverage map canvas did not layout"
    canvas.click(position={"x": min(12, box["width"] / 2), "y": min(12, box["height"] / 2)})
    source = page.locator("#panel .section", has_text="C source")
    expect(source.locator("button", has_text="Open")).to_be_enabled(timeout=15000)
    note = "The syntax colors did not load."
    expect(source).to_contain_text(note)
    # The sample ships no original binary, so this pane holds a message.
    raw = page.locator("#panel .section", has_text="Original bytes")
    expect(raw.locator("button", has_text="Open")).to_be_disabled()
    expect(raw).not_to_contain_text(note)


@pytest.mark.parametrize("width", [360, 1280])
def test_a_recovered_highlighter_clears_its_failure_notice(
    page: Any, tmp_path: Path, width: int
) -> None:
    """Render the real pane and loader through a failed request and a successful retry."""
    root = Path(__file__).resolve().parents[1]
    entry = tmp_path / "probe.tsx"
    component = json.dumps(str(root / "web/app/components/HighlightedCode"))
    entry.write_text(
        'import { render } from "preact";\n'
        'import { useState } from "preact/compat";\n'
        f"import {{ HighlightedCode }} from {component};\n"
        "function Probe() { const [n, next] = useState(0); return <>\n"
        "<button onClick={() => next(n + 1)}>Next code</button>\n"
        '<HighlightedCode text={"int value" + n + ";"} language="c" label="C source" /></>; }\n'
        'render(<Probe />, document.getElementById("root"));\n',
        encoding="utf-8",
    )
    bundle = tmp_path / "probe.js"
    subprocess.run(
        [
            "bun",
            "build",
            "--tsconfig-override",
            str(root / "web/tsconfig.json"),
            "--target",
            "browser",
            "--format",
            "iife",
            "--outfile",
            str(bundle),
            str(entry),
        ],
        cwd=root,
        check=True,
    )
    page.route(
        "**/__highlight_probe.js",
        lambda route: route.fulfill(
            body=bundle.read_text(encoding="utf-8"), content_type="application/javascript"
        ),
    )
    page.route(
        "**/__highlight_probe",
        lambda route: route.fulfill(
            body='<!doctype html><html lang="en"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width,initial-scale=1">'
            '<link rel="stylesheet" href="/style.css">'
            "<title>Highlight recovery</title></head><body>"
            '<div id="root"></div><script src="/__highlight_probe.js"></script>'
            "</body></html>",
            content_type="text/html",
        ),
    )
    page.route("**/highlight.js", lambda route: route.abort())
    page.set_viewport_size({"width": width, "height": 400})
    page.goto(f"{BASE_URL}/__highlight_probe")
    notice = page.get_by_text("The syntax colors did not load.")
    expect(notice).to_be_visible()
    page.unroute("**/highlight.js")
    page.get_by_role("button", name="Next code").click()
    expect(page.locator("code .hljs-type")).to_have_text("int")
    expect(page.locator("code")).to_have_text("int value1;")
    expect(notice).to_have_count(0)


def test_a_preprocessor_directive_has_one_color(page: Any):
    """`#` was blue and `else` in the orange of C's own `else`."""
    page.goto(f"{BASE_URL}/")
    page.add_script_tag(url="/highlight.js")
    words = ("if A", "elif B", "ifdef C", "ifndef D", "else", "endif", "define E", "undef E")
    code = "".join(f"#{word}\n" for word in words) + "if (a) b(); else c();\n"
    colors = page.evaluate(
        """(code) => {
          const box = document.createElement('code');
          box.className = 'hljs';
          box.innerHTML = window.__recoverageHljs.highlight(code, { language: 'c' }).value;
          document.body.append(box);
          const walk = document.createTreeWalker(box, NodeFilter.SHOW_TEXT);
          const lines = [new Set()];
          while (walk.nextNode()) {
            const color = getComputedStyle(walk.currentNode.parentElement).color;
            walk.currentNode.data.split('\\n').forEach((part, at) => {
              if (at > 0) lines.push(new Set());
              if (part.trim() !== '') lines.at(-1).add(color);
            });
          }
          return lines.map((line) => [...line]);
        }""",
        code,
    )
    directives = {tuple(line) for line in colors[: len(words)]}
    assert len(directives) == 1 and len(next(iter(directives))) == 1, colors
    assert next(iter(directives))[0] not in colors[len(words)][:1], "a directive looks like `if`"


def test_the_code_modal_takes_focus_and_gives_it_back(page: Any):
    """Opening the modal moves focus to its Close button; closing returns it.

    The page behind the dialog is inert, so a dialog that does not take focus
    leaves the keyboard on nothing. The Close button's ref reached the Button
    component rather than its `<button>`, and the open threw a TypeError
    (`focus is not a function`) instead.
    """
    errors: list[str] = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.goto(f"{BASE_URL}/?section=.data")
    page.wait_for_selector(".grid-canvas")
    canvas = page.locator(".grid-canvas")
    box = canvas.bounding_box()
    assert box is not None, "coverage map canvas did not layout"
    canvas.click(position={"x": min(12, box["width"] / 2), "y": min(12, box["height"] / 2)})

    opener = page.locator("#panel .section", has_text="C source").locator("button", has_text="Open")
    expect(opener).to_be_enabled(timeout=15000)
    opener.click()
    expect(page.locator(".modal-close")).to_be_focused()
    # A browser gives a dialog its own text color.
    title, body = (
        page.locator(at).evaluate("e => getComputedStyle(e).color") for at in (".modal h2", "body")
    )
    assert title == body
    page.keyboard.press("Escape")
    expect(page.locator(".modal")).to_have_count(0)
    expect(opener).to_be_focused()
    assert errors == []


# Web Vitals' "good" ceiling for cumulative layout shift; Lighthouse scores
# the load against it. The ceiling is for the SESSION-WINDOW value (the
# largest sum over windows spanning under five seconds with under one
# second between shifts), not a lifetime sum: shifts spread over a
# multi-second load sum past 0.1 while every window stays good, and a
# lifetime sum then fails an unchanged build for work no reader sees as
# instability. The two constants are transposed easily and the swap
# passes a load that drifts indefinitely (each gap under a second, the
# span split every second) while Lighthouse fails it, so the unit test
# below pins a continuous-drift stream against the web-vitals rule.
GOOD_CLS = 0.1
PHONE_VIEWPORT = {"width": 412, "height": 823}

# Sums the load's layout shifts and notes whether the empty state ever painted.
# __clsReady is set only once the observer is installed, so a probe that
# never ran (unsupported entry type, script error) reads as not-ready
# rather than as a passing 0. __clsShifts keeps every counted shift's
# startTime and value, so the verdict below recomputes the session-window
# value in Python instead of trusting a running total the page chose.
_LOAD_PROBE = """
window.__clsReady = false;
window.__clsShifts = [];
window.__emptyStateSeen = false;
window.__clsObserver = new PerformanceObserver((list) => {
  for (const entry of list.getEntries()) {
    if (!entry.hadRecentInput) window.__clsShifts.push([entry.startTime, entry.value]);
  }
});
window.__clsObserver.observe({ type: "layout-shift", buffered: true });
window.__clsReady = true;
new MutationObserver(() => {
  const map = document.getElementById("section-panel");
  if (map?.textContent.includes("No coverage data for")) window.__emptyStateSeen = true;
}).observe(document, { childList: true, subtree: true, characterData: true });
"""


def _session_window_cls(shifts: list[list[float]]) -> float:
    """Web Vitals' session-window CLS over ``[startTime, value]`` shifts.

    A window starts at a shift, extends while the next shift lands under
    one second after the previous shift and under five seconds after the
    window's first, and the metric is the largest window sum. Public
    shifts arrive in startTime order; sorting here keeps a reordered
    delivery from deciding the verdict.

    A shift that is not a finite, non-negative number poisons the
    verdict instead of vanishing from it: ``max(best, NaN)`` is ``best``
    in Python (every NaN comparison is false), so a NaN value -- which
    a page can't produce from a real entry, but a probe bug or a
    hand-built list can -- read as a clean 0.0 and passed vacuously,
    and a negative value subtracted from its window the same way. Both
    fail the caller's bound by returning infinity, so the failure
    names the probe rather than a layout that never shifted.
    """
    import math

    best = 0.0
    current = 0.0
    window_start: float | None = None
    previous: float | None = None
    # Validate shape before sorting: ``sorted`` compares row elements on a
    # start-Time tie, so a hand-built row carrying a string value raised
    # TypeError out of the sort -- before the poison arm below could
    # return inf -- and a row of the wrong length raised on unpack.
    # Both must poison the verdict, not crash the gate.
    rows: list[tuple[float, float]] = []
    for shift in shifts:
        try:
            start, value = shift
        except TypeError, ValueError:
            return math.inf
        if (
            isinstance(start, bool)
            or isinstance(value, bool)
            or not isinstance(start, (int, float))
            or not isinstance(value, (int, float))
        ):
            return math.inf
        rows.append((start, value))
    for start, value in sorted(rows):
        # ``math.isfinite`` alone does not hold the docstring's promise:
        # it raises ``OverflowError`` on an int too large to convert to
        # float (``10**400``, reachable from a hand-built list -- the
        # drift stream below is ints), it passes booleans (``True`` is
        # a finite 1), and it says nothing about a negative start, so
        # ``[[-400, 0.06], [0, 0.06]]`` summed two impossible-time
        # shifts into one window and read 0.12 instead of poisoning.
        # Reject in the order that cannot raise: type, then range,
        # then finiteness.
        if (
            isinstance(start, bool)
            or isinstance(value, bool)
            or not isinstance(start, (int, float))
            or not isinstance(value, (int, float))
            or start < 0
            or value < 0
        ):
            return math.inf
        try:
            finite = math.isfinite(start) and math.isfinite(value)
        except OverflowError:
            # An int past float range (``10**400``): no JS number --
            # the only honest source of a start or a value -- is one.
            return math.inf
        if not finite:
            return math.inf
        # Normalise to float: integral JS numbers arrive as ints, and
        # int sums stay unbounded (two 10**308 shifts summed to an exact
        # 309-digit int) where the float arm overflowed to inf, so the
        # same overflow read two ways depending on spelling. float()
        # cannot raise here: isfinite above already converted both.
        start_f = float(start)
        value_f = float(value)
        if (
            window_start is None
            or start_f - window_start >= 5000
            or (previous is not None and start_f - previous >= 1000)
        ):
            current = value_f
            window_start = start_f
        else:
            current += value_f
        previous = start_f
        best = max(best, current)
    return best


def test_the_session_window_cls_follows_the_web_vitals_rule() -> None:
    """Pin the window constants against the rule the ceiling names.

    Continuous drift -- a small shift every 900 ms for five seconds -- is
    one session window under web-vitals (gaps under a second, span capped
    at five) and sums to 0.12, over the good ceiling. The transposed
    reading (span capped at one second, gap at five) splits it every
    second and reports 0.04, passing a build Lighthouse fails. These
    streams are the planted cases: each asserts the exact window sum, so
    swapping the constants back fails here, not on a phone.
    """
    # Continuous drift: one window until the five-second span caps it.
    drift = [[i * 900, 0.02] for i in range(6)]
    assert _session_window_cls(drift) == pytest.approx(0.12)
    # A gap of a second or more starts a new window.
    assert _session_window_cls([[0, 0.09], [2000, 0.09]]) == 0.09
    # Two shifts inside a second share a window.
    assert _session_window_cls([[0, 0.06], [500, 0.06]]) == pytest.approx(0.12)
    # An empty run measured nothing and shifted nothing.
    assert _session_window_cls([]) == 0.0
    # The poison arm holds for every operand, not only the value: a
    # negative start is a time no entry carries, a boolean is not a
    # number these records hold, and an int past float range raised
    # OverflowError out of ``isfinite`` instead of poisoning.
    assert _session_window_cls([[-400, 0.06], [0, 0.06]]) == math.inf
    assert _session_window_cls([[0, True]]) == math.inf
    assert _session_window_cls([[True, 0.06]]) == math.inf
    assert _session_window_cls([[10**400, 0.09]]) == math.inf
    # A row of the wrong shape or with a non-numeric value at a tied start
    # poisoned the verdict rather than raising out of ``sorted``/unpack:
    # sorting compared the string against the float before validation ran.
    assert _session_window_cls([[0, "x"], [0, 0.1]]) == math.inf
    assert _session_window_cls([[0, 0.1, 0.2]]) == math.inf
    assert _session_window_cls([[0]]) == math.inf
    # Two integral shifts past float sum range overflow to inf like
    # their float spellings, not to an exact unbounded int sum: the
    # verdict is one number in one type whatever the probe spelled.
    assert _session_window_cls([[0, 10**308], [1, 10**308]]) == math.inf


def test_phone_load_holds_its_layout(page: Any):
    """On a phone the panel stacks under the map, and the summary, the key
    and the topbar sit above it, so a loading line or a control whose size
    changes when data arrives moved everything below it. The first frame that
    named a target also drew "No coverage data" before its load started."""
    page.set_viewport_size(PHONE_VIEWPORT)
    page.add_init_script(_LOAD_PROBE)
    page.goto(f"{BASE_URL}/")
    page.wait_for_selector(".grid-canvas")
    page.wait_for_selector(".stats b")
    # CLS is a load-time measure: once the map and the stats have painted
    # and one frame has settled, any shift that was going to happen has
    # happened.  A fixed 500ms sleep passed on a fast machine and flaked
    # on a loaded one; waiting for the load event plus a settled frame
    # is the deterministic version of the same wait.
    page.wait_for_load_state("load")
    page.evaluate(
        """() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)))"""
    )

    assert page.evaluate("window.__emptyStateSeen") is False
    # Refuse a run the probe never measured: a missing observer reads as
    # zero shifts, which passes vacuously. takeRecords() drains entries
    # queued but not yet delivered to the callback, so a shift from the
    # settled frame above is counted instead of landing after the read.
    assert page.evaluate("window.__clsReady") is True
    shifts = page.evaluate(
        """() => {
          window.__clsObserver.takeRecords().forEach((e) => {
            if (!e.hadRecentInput) window.__clsShifts.push([e.startTime, e.value]);
          });
          return window.__clsShifts;
        }"""
    )
    # ``<=`` at the ceiling, not ``<``: 0.1 is Web Vitals' *good* bound
    # (at or under it scores good), and a window summing to exactly the
    # ceiling in decimal -- 0.05 + 0.05 -- landed a hair over it in
    # binary and failed a build Lighthouse passes. The 1e-9 is the
    # binary-sum residue, not a layout allowance: a shift a reader could
    # see is orders of magnitude larger.
    assert _session_window_cls(shifts) <= GOOD_CLS + 1e-9


@pytest.mark.parametrize("summary_fails", [False, True])
def test_cells_wait_for_delayed_summary_without_hiding_summary_failures(
    page: Any, summary_fails: bool
):
    """A fast map cannot paint below a short summary that is about to grow."""
    held: list[Any] = []
    page.set_viewport_size(PHONE_VIEWPORT)
    page.route("**/api/targets/*/stats", held.append)
    page.goto(f"{BASE_URL}/")
    # Section tabs prove /data arrived while /stats remains held.
    expect(page.locator("[role=tab]", has_text=".text")).to_be_visible()
    expect(page.locator(".stats")).to_contain_text("Loading the coverage summary")
    expect(page.locator(".grid-canvas")).to_have_count(0)
    expect(page.locator(".grid[role=region]")).to_have_count(0)
    expect(page.locator("#panel")).to_be_hidden()
    assert len(held) == 1
    if summary_fails:
        held[0].fulfill(
            status=503, content_type="application/json", body='{"error":"summary unavailable"}'
        )
        expect(page.locator(".stats")).to_contain_text("Coverage summary unavailable")
    else:
        held[0].continue_()
        expect(page.locator(".stats b")).to_be_visible()
    expect(page.locator(".grid-canvas")).to_be_visible()
    expect(page.locator(".grid[role=region]")).to_be_visible()
    expect(page.locator("#panel")).to_be_visible()


@pytest.mark.parametrize("width", [390, 1024, 1440])
@pytest.mark.parametrize("path", ["/", "/potato?idx=0", "/potato?view=functions"])
def test_no_page_scrolls_sideways(page: Any, path: str, width: int):
    """A long name, a hex line or a wide lattice scrolls inside its own box.

    Potato Mode was 761px wide on a 390px phone, and the dashboard's map ran past
    its card with a line of text under it to say so (WCAG 1.4.10)."""
    page.set_viewport_size({"width": width, "height": 844})
    page.goto(f"{BASE_URL}{path}")
    page.wait_for_selector(".grid-canvas" if path == "/" else "#layout")
    if path == "/":
        page.locator(".grid[role=region]").focus()
        page.keyboard.press("Enter")
        expect(page.locator("#panel-title")).to_be_visible(timeout=15000)
    past = page.evaluate(
        "() => document.documentElement.scrollWidth - document.documentElement.clientWidth"
    )
    assert past <= 0, f"{path} is {past}px wider than a {width}px window"


def test_the_map_is_laid_out_once_per_load(page: Any):
    """The address column and the search index both arrive after the cells. The
    first narrowed the map and the second replaced its section, and each laid
    out and painted every block again, which also cut the lamps' strike short."""
    page.add_init_script(
        """(() => {
          window.__layouts = 0;
          const set = Object.getOwnPropertyDescriptor(HTMLCanvasElement.prototype, 'width');
          Object.defineProperty(HTMLCanvasElement.prototype, 'width', {
            ...set,
            set(value) {
              if (this.classList.contains('grid-canvas')) window.__layouts += 1;
              set.set.call(this, value);
            },
          });
        })()"""
    )
    with page.expect_response(lambda reply: "cells=0" in reply.url):
        page.goto(f"{BASE_URL}/?section=.text")
    page.wait_for_function("() => document.querySelector('.grid-canvas')?.width > 300")
    page.fill("#search-input", "func")
    expect(page.locator(".search-result").first).to_be_visible(timeout=15000)
    assert page.evaluate("window.__layouts") == 1


def test_paper_is_light_whatever_the_theme(page: Any):
    """The print sheet asks for the light tokens. The built stylesheet switches
    them on the reader's theme, so a dark page printed dark, and the map, drawn
    for the window, ran off the paper."""
    page.emulate_media(color_scheme="dark", reduced_motion="reduce")
    page.goto(f"{BASE_URL}/?section=.text")
    page.wait_for_selector(".grid-canvas")
    page.wait_for_load_state("load")
    advice = page.get_by_text("No block selected.")
    assert advice.is_visible()
    page.set_viewport_size({"width": 700, "height": 990})
    page.emulate_media(media="print", color_scheme="dark")
    ground = page.wait_for_function(
        """() => {
          const color = getComputedStyle(document.body).backgroundColor.match(/\\d+/g).map(Number);
          return color.every((part) => part > 200) ? color : null;
        }""",
        timeout=5000,
    )
    assert ground is not None
    past = page.evaluate(
        """() => document.querySelector('.grid-canvas').getBoundingClientRect().right
             - document.querySelector('.well').getBoundingClientRect().right"""
    )
    assert past <= 0
    # Paper has no pointer.
    assert not advice.is_visible()
    # The topbar with the target's name is not printed; this line is.
    assert page.get_by_text("recoverage: ").is_visible()


def test_twice_the_text_on_a_phone_keeps_the_term_and_the_address_range(page: Any):
    """The match count left a typed term no room, and the list of matches and the
    address range over the map ran past the window, where nothing scrolls to them."""
    page.set_viewport_size({"width": 390, "height": 844})
    page.goto(f"{BASE_URL}/?section=.text")
    page.wait_for_selector(".grid-canvas")
    page.add_style_tag(content="html { font-size: 200%; }")
    # Beside the button the list of targets was as wide as two letters.
    targets = page.get_by_label("Target binary").bounding_box()
    assert targets is not None
    assert targets["width"] >= 300, targets
    page.fill("#search-input", "_func")
    expect(page.locator(".search-results")).to_contain_text("matches", timeout=15000)
    expect(page.locator(".search-count")).to_be_hidden()
    room = page.locator("#search-input").evaluate(
        """(field) => {
          const style = getComputedStyle(field);
          const outer = field.getBoundingClientRect().width;
          return outer - parseFloat(style.paddingLeft) - parseFloat(style.paddingRight);
        }"""
    )
    assert room >= 150, room
    results = page.locator(".search-results").bounding_box()
    assert results is not None
    assert results["x"] + results["width"] <= 390, results
    assert page.evaluate("document.documentElement.scrollWidth") <= 390


def test_a_name_in_a_title_matches_the_words_beside_it(page: Any):
    """The target's name is in the mono face, whose capitals are taller and
    whose stems are thinner than the title's, so at one size and weight it read
    as larger and lighter than the title."""
    page.route(
        "**/api/targets/*/data*",
        lambda route: route.fulfill(
            json={
                "db_version": "1",
                "paths": {},
                "search_index": {},
                "known_schema": ["1"],
                "section_cell_stats": {},
                "sections": {},
            }
        ),
    )
    page.goto(BASE_URL)
    page.wait_for_selector("h2 .title-name")
    page.evaluate("document.fonts.ready.then(() => true)")
    cap, stem = page.evaluate(
        """() => {
          const canvas = document.createElement('canvas');
          canvas.width = canvas.height = 1200;
          const draw = canvas.getContext('2d', { willReadFrequently: true });
          const name = document.querySelector('h2 .title-name');
          const title = name.closest('h2');
          const measure = (element) => {
            const style = getComputedStyle(element);
            // 40 times the size on the page, so a stem is wide enough to count.
            draw.clearRect(0, 0, 1200, 1200);
            const size = parseFloat(style.fontSize) * 40;
            draw.font = `${style.fontWeight} ${size}px ${style.fontFamily}`;
            draw.fillText('H', 20, 1100);
            const row = draw.getImageData(0, 950, 1200, 1).data;
            let from = 0;
            while (from < 1199 && row[from * 4 + 3] < 128) from += 1;
            let to = from;
            while (to < 1199 && row[to * 4 + 3] >= 128) to += 1;
            return [draw.measureText('H').actualBoundingBoxAscent, to - from];
          };
          const [nameCap, nameStem] = measure(name);
          const [titleCap, titleStem] = measure(title);
          return [nameCap / titleCap, nameStem / titleStem];
        }"""
    )
    assert 0.95 <= cap <= 1.05
    assert 0.85 <= stem <= 1.15


def test_forced_colors_leave_the_map_its_data(page: Any):
    """A forced palette repaints the page's own colors. The map's are its data,
    and its lamps read back as the text color, so the map was one black block."""
    page.emulate_media(forced_colors="active", reduced_motion="reduce")
    page.goto(f"{BASE_URL}/?section=.text")
    page.wait_for_selector(".grid-canvas")
    lamp = page.evaluate(
        """() => {
          const canvas = document.querySelector('.grid-canvas');
          const [r, g, b] = canvas.getContext('2d')
            .getImageData(canvas.width * 0.01 + 6, 12, 1, 1).data;
          return { r, g, b };
        }"""
    )
    assert lamp["g"] > lamp["r"] + 60, f"the first EXACT block is painted {lamp}"


@pytest.mark.parametrize(("scheme", "paper", "ink"), [("light", 255, 0), ("dark", 0, 255)])
def test_forced_colors_give_every_block_an_edge(page: Any, scheme: str, paper: int, ink: int):
    """An unclaimed block is 1.7:1 on the glass. Under a forced palette it lies on the
    reader's own ground with a line around it in the reader's text color."""
    page.emulate_media(forced_colors="active", color_scheme=scheme, reduced_motion="reduce")
    page.goto(f"{BASE_URL}/?section=.text")
    page.wait_for_selector(".grid-canvas")
    ground, edge = page.evaluate(
        """(ink) => {
          const canvas = document.querySelector('.grid-canvas');
          const { data } = canvas.getContext('2d').getImageData(0, 0, canvas.width, canvas.height);
          let edge = 0;
          for (let at = 0; at < data.length; at += 4)
            if (data[at] === ink && data[at + 1] === ink && data[at + 2] === ink) edge += 1;
          return [data[0], edge];
        }""",
        ink,
    )
    assert ground == paper
    assert edge > 100, f"{edge} pixels in the color of the text"
    key = page.locator(".filter-btn .lamp").first
    assert key.evaluate("e => getComputedStyle(e).outlineStyle") == "solid"
    page.emulate_media(forced_colors="none")
    # The glass again, `panel` with the light of the first lamp on it.
    page.wait_for_function(
        """() => {
          const at = document.querySelector('.grid-canvas').getContext('2d');
          const [r, g, b] = at.getImageData(0, 0, 1, 1).data;
          return Math.abs(r - 7) + Math.abs(g - 13) + Math.abs(b - 11) < 8;
        }""",
        timeout=5000,
    )


def test_forced_colors_leave_potato_mode_its_data(page: Any):
    """A forced palette takes the color of every cell away, and the map says nothing."""
    page.emulate_media(forced_colors="active")
    page.goto(f"{BASE_URL}/potato?section=.text")
    cells = page.locator("#grid td[bgcolor]")
    assert cells.count() > 1
    drawn = cells.evaluate_all(
        """(all) => all.map((cell) => {
          const probe = document.createElement('i');
          probe.style.cssText = `forced-color-adjust:none;color:${cell.getAttribute('bgcolor')}`;
          document.body.append(probe);
          return getComputedStyle(cell).backgroundColor === getComputedStyle(probe).color;
        })"""
    )
    assert all(drawn), "a cell lost its color"


def test_no_two_states_in_the_key_are_drawn_alike(page: Any):
    """Every state in the key wears its own lamp or its own mark, in both views
    (WCAG 1.4.1)."""
    page.goto(f"{BASE_URL}/")
    page.wait_for_selector(".grid-canvas")
    keys = page.evaluate(
        """() => [...document.querySelectorAll('.filter-btn .lamp')].map((lamp) => {
          const glass = getComputedStyle(lamp), mark = getComputedStyle(lamp, '::after');
          return [glass.backgroundColor, mark.content, mark.backgroundImage].join(' ');
        })"""
    )
    assert len(keys) == 10
    assert len(set(keys)) == 10, "two states in the key are drawn alike"
    page.goto(f"{BASE_URL}/potato")
    potato_keys = page.evaluate(
        "() => [...document.querySelectorAll('#filters a.key img')].map((lamp) => lamp.src)"
    )
    assert len(potato_keys) == 10
    assert len(set(potato_keys)) == 10, "two states in Potato Mode's key are drawn alike"


def test_an_empty_project_shows_one_empty_state(page: Any):
    """A project with no coverage is one card, not a dashboard of dead parts.

    The empty state used to sit among the filter pills, a legend, an empty
    section-tab frame and a detail panel offering Copy VA and Copy symbol, all
    describing a map that did not exist.
    """
    page.route(
        "**/api/targets",
        lambda route: route.fulfill(
            status=200, content_type="application/json", body='{"targets": [], "unreadable": []}'
        ),
    )
    page.goto(f"{BASE_URL}/")
    expect(page.locator("#section-panel")).to_contain_text("No coverage available")
    expect(page.locator(".filter-btn")).to_have_count(0)
    expect(page.locator(".filters")).to_have_count(0)
    expect(page.locator(".tab-btn")).to_have_count(0)
    expect(page.locator("#panel")).to_have_count(0)
    expect(page.locator("#search-input")).to_be_hidden()


def test_a_corrupt_only_document_is_named_not_an_empty_project(page: Any):
    """A directory whose one document does not parse is not "no documents yet".

    `/api/targets` lists no target for it, and the dashboard used to read that
    as an empty project and ask for a build that had already run.
    """
    body = (
        '{"targets": [], "unreadable": [{"file": "coverage-GAME.toml", "target": "GAME",'
        ' "error": "malformed TOML (at line 3, column 11)"}]}'
    )
    page.route(
        "**/api/targets",
        lambda route: route.fulfill(status=200, content_type="application/json", body=body),
    )
    page.goto(f"{BASE_URL}/")
    card = page.locator("#section-panel [role=alert]")
    expect(card).to_contain_text("The coverage document could not be read")
    expect(card).to_contain_text("coverage-GAME.toml (GAME): malformed TOML (at line 3, column 11)")
    expect(page.locator("#section-panel")).not_to_contain_text("No coverage available")


def test_a_broken_document_beside_good_ones_is_named_over_the_map(page: Any):
    """The target the broken document carried is missing from the picker, and
    this line is the one place that says why."""

    def with_unreadable(route: Any) -> None:
        listed = route.fetch().json()
        listed["unreadable"] = [
            {"file": "coverage-ZZZ.toml", "target": "ZZZ", "error": "sections is not a table"}
        ]
        route.fulfill(json=listed)

    page.route("**/api/targets", with_unreadable)
    page.goto(f"{BASE_URL}/")
    page.wait_for_selector(".grid")
    notice = page.locator("#section-panel [role=status]", has_text="coverage-ZZZ.toml")
    expect(notice).to_contain_text("One coverage document could not be read")
    expect(notice).to_contain_text("sections is not a table")


def test_a_failed_target_list_is_reported_once(page: Any):
    """A refused target list is the failure, not an empty project.

    It drew the error line, then the "no coverage" empty state under it telling
    the reader to build documents, and a target picker stuck on "Loading
    targets" beside both.
    """
    page.route(
        "**/api/targets",
        lambda route: route.fulfill(
            status=503,
            content_type="application/json",
            body='{"error": "Database unavailable", "code": "db_unavailable", "detail": "x"}',
        ),
    )
    page.goto(f"{BASE_URL}/")
    alerts = page.locator("[role=alert]")
    expect(alerts).to_have_count(1)
    expect(alerts).to_contain_text("Database unavailable")
    expect(alerts.get_by_role("button", name="Retry")).to_have_count(1)
    # The empty state is the card that tells the reader to run the build.
    expect(page.locator("#section-panel code", has_text="rebrew coverage build")).to_have_count(0)
    expect(page.get_by_label("Target binary")).to_have_count(0)
    expect(page.locator("#search-input")).to_be_hidden()


def test_enter_on_a_search_closes_its_list(page: Any):
    """Enter jumps to a match, and the list that offered it goes with it.

    Left open, it lay over the head of the detail panel the jump had just
    filled, hiding the name of the function the reader asked for.
    """
    page.goto(f"{BASE_URL}/?section=.text")
    page.wait_for_selector(".grid-canvas")
    name = page.evaluate(
        """async (base) => {
            const targets = await (await fetch(`${base}/api/targets`)).json();
            const target = targets.targets?.[0]?.id;
            if (!target) return null;
            const data = await (await fetch(
                `${base}/api/targets/${encodeURIComponent(target)}/data?section=.text`
            )).json();
            return Object.keys(data.search_index ?? {})[0] ?? null;
        }""",
        BASE_URL,
    )
    if name is None:
        _skip_or_fail("the sample database has no function to search for")
    page.fill("#search-input", name)
    expect(page.locator(".search-results")).to_have_count(1, timeout=15000)
    page.keyboard.press("Enter")
    expect(page.locator(".search-results")).to_have_count(0)
    expect(page.locator("#panel-title")).to_be_visible(timeout=15000)


def test_the_match_list_closes_when_the_focus_leaves_the_search(page: Any):
    """Tab goes from the field to Clear search, which kept the list open for good:
    it then covered the filters that took the focus after it."""
    page.goto(f"{BASE_URL}/?section=.text")
    page.wait_for_selector(".grid-canvas")
    page.fill("#search-input", "func")
    expect(page.locator(".search-results")).to_have_count(1, timeout=15000)
    page.keyboard.press("Tab")
    expect(page.locator('.search button[aria-label="Clear search"]')).to_be_focused()
    expect(page.locator(".search-results")).to_have_count(1)
    # A list that scrolls is a stop of its own in some browsers.
    for _ in range(3):
        if page.evaluate("document.activeElement.closest('.search') === null"):
            break
        page.keyboard.press("Tab")
    assert page.evaluate("document.activeElement.closest('.search, body').matches('body')")
    expect(page.locator(".search-results")).to_have_count(0)


def test_the_panel_head_appears_with_a_selection(page: Any):
    """Before a selection the panel is its hint alone.

    Its head named the section the tabs already name, over Copy VA and Copy
    Symbol buttons with nothing to copy.
    """
    page.goto(f"{BASE_URL}/?section=.text")
    page.wait_for_selector(".grid-canvas")
    panel = page.locator("#panel")
    expect(panel).to_have_attribute("aria-label", "Block detail")
    expect(panel.locator(".panel-head")).to_have_count(0)
    expect(panel.get_by_role("button", name="Copy VA")).to_have_count(0)

    page.locator(".grid[role=region]").focus()
    page.keyboard.press("Enter")
    expect(panel.locator(".panel-head")).to_have_count(1, timeout=15000)
    expect(panel).to_have_attribute("aria-labelledby", "panel-title")


def test_every_panel_row_has_a_value(page: Any):
    """A row the panel draws says something.

    rebrew writes an unset text column as "" rather than leaving it out, and
    the panel treated "" as a value: a Ghidra and a Function list label over
    nothing, "Size source" over nothing, a SHA256 of "…", and "Updated by ()".
    """
    page.goto(f"{BASE_URL}/?section=.text")
    page.wait_for_selector(".grid-canvas")
    page.fill("#search-input", "_func_a")
    page.keyboard.press("Enter")
    # The function's own grid, not the block facts drawn while it loads.
    expect(page.locator("#panel dt", has_text="Status")).to_be_visible(timeout=15000)
    values = page.locator("#panel .panel-head dd").all_inner_texts()
    assert values, "the panel drew no metadata"
    blank = [value for value in values if value.strip() in ("", "…", "()")]
    assert not blank, f"rows with no value: {blank}"


def test_a_data_block_in_the_code_section_is_read_as_data(page: Any):
    """A jump table was disassembled: the pane listed instructions that are not there."""

    def jump_table(route: Any) -> None:
        response = route.fetch()
        payload = response.json()
        payload["sections"][".text"]["cells"] = [
            {"start": 0, "end": 16, "span": 1, "state": "data", "label": "jt_10001000"},
            {"start": 16, "end": 32, "span": 1, "state": "none"},
        ]
        route.fulfill(response=response, json=payload)

    asked: list[str] = []

    def listing(route: Any) -> None:
        asked.append(route.request.url)
        route.fulfill(json={"asm": "0x10001010  nop\n"})

    page.route("**/api/targets/*/data?*", jump_table)
    page.route("**/files/*/binary", lambda route: route.fulfill(body=b"\x90" * 0x1600))
    page.route("**/api/targets/*/asm?*", listing)
    page.goto(f"{BASE_URL}/?section=.text")
    page.wait_for_selector(".grid-canvas")
    page.locator(".grid[role=region]").focus()
    page.keyboard.press("Enter")
    heads = page.locator("#panel .section h3")
    expect(page.locator("#panel")).to_contain_text("90 90 90 90", timeout=15000)
    expect(heads).to_have_text(["C source", "Data inspector", "Original bytes"])
    expect(page.locator("#panel")).to_contain_text("int32")
    assert asked == []
    page.keyboard.press("ArrowRight")
    page.keyboard.press("Enter")
    expect(heads).to_have_text(["C source", "Assembly", "Original bytes"])
    expect(page.locator("#panel")).to_contain_text("nop", timeout=15000)


def test_paper_gets_the_open_function_alone(page: Any):
    """The pane scrolls to its function; the printed one began at the file's first line."""
    file = "".join(f"int other_{n}(void)\n{{\n    return {n};\n}}\n" for n in range(90))

    def with_file(route: Any) -> None:
        response = route.fetch()
        route.fulfill(response=response, json={**response.json(), "files": ["a.c"]})

    page.route("**/api/targets/*/functions/*", with_file)
    page.route(
        "**/files/*/source/**",
        lambda route: route.fulfill(
            body=f"{file}int _func_a(void)\n{{\n    return 7;\n}}\nint last;\n",
            content_type="text/plain",
        ),
    )
    page.goto(f"{BASE_URL}/?section=.text")
    page.wait_for_selector(".grid-canvas")
    page.fill("#search-input", "_func_a")
    page.keyboard.press("Enter")
    code = page.locator("#panel .section", has=page.locator("h3", has_text="C source"))
    expect(code.get_by_role("region")).to_contain_text("int other_89", timeout=15000)
    page.emulate_media(media="print")
    expect(code.get_by_role("region")).to_be_hidden()
    printed = code.locator("pre:visible")
    expect(printed).to_have_text("int _func_a(void)\n{\n    return 7;\n}")


@pytest.mark.parametrize("parent", ["_func_b", "0x10001010"])
def test_parent_links_accept_names_and_rebrew_addresses(page: Any, parent: str):
    def parent_cell(route: Any) -> None:
        response = route.fetch()
        payload = response.json()
        payload["sections"][".text"]["cells"] = [
            {"start": 0, "end": 16, "span": 1, "state": "data", "parent_function": parent},
            {"start": 16, "end": 32, "span": 1, "state": "reloc", "functions": ["0x10001010"]},
        ]
        payload["search_index"] = {"_func_b": {"va": "0x10001010"}}
        route.fulfill(response=response, json=payload)

    page.route("**/api/targets/*/data?*", parent_cell)
    page.goto(f"{BASE_URL}/?section=.text")
    page.wait_for_selector(".grid-canvas")
    page.locator(".grid[role=region]").focus()
    page.keyboard.press("Enter")
    link = page.locator("#panel").get_by_role(
        "button", name=f"Jump the map to {parent}", exact=True
    )
    expect(link).to_be_visible()
    link.click()
    expect(page.locator("#panel .panel-head")).to_contain_text("_func_b")
