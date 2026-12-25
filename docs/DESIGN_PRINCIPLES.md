# recoverage design principles

The rules the coverage dashboard follows. [DESIGN.md](DESIGN.md) says how the
dashboard is built, and [USER_STORIES.md](USER_STORIES.md) holds the
requirements these rules serve. Last verified against the code: 2026-12-25.

## 1. A small frontend and a small backend

The frontend is one built bundle: Preact (through `preact/compat`) with Tailwind CSS 4 over CSS-variable tokens, compiled by Vite into `assets/app.js` and `assets/style.css` and inlined into the shell. It uses Preact and not React because the bundle is smaller. The highlighter is a second bundle, `assets/highlight.js`, fetched when the first code pane renders, because the IIFE dashboard bundle cannot be split. The backend serves data with Bottle.

## 2. First draw without subresource requests

The page shell is one response: `index.html` with `style.css` and `app.js` inlined, minified and compressed (Brotli, Zstd or gzip, whichever is smallest). The first paint therefore waits for no other request.

The shell measured 45,037 B in Brotli on 2026-12-25, which does not fit RFC 6928's initial congestion window. `ui._TCP_CWND_BUDGET` is therefore a checked ceiling of 90,000 bytes, not the protocol constant. `ui._check_payload_budget` logs a shell over the ceiling when it builds one, and `tests/test_api.py` fails on it. `make payload-budget` measures the three compressed sizes again.

## 3. Recoverage only reads

The serving path never links the `rebrew` matching tools. It reads canonical project inputs through `rebrew.coverage.project.load_project_coverage`, or the portable coverage documents that `RECOVERAGE_SNAPSHOTS` selects, and writes neither. At runtime it uses `rebrew` for workspace resolution (`rebrew.workspace`), function metadata (`rebrew.metadata`), the live coverage model (`rebrew.coverage.project`) and the document reader (`rebrew.coverage.toml`). Because data flows one way, the dashboard cannot interfere with the decompilation work it reports on.

## 4. Compute before the browser

Coverage statistics, block states and the JSON grouping the API serves are computed before transmission, in the document reader (the derived fields of `rebrew.coverage.toml`) or in the backend, never in the browser. The interface stays responsive on binaries with tens of thousands of functions.

## 5. Draw the map cheaply

Sections such as `.text` and `.bss` hold thousands of blocks, so the map avoids work per block:

- Each section is one `<canvas>`, not thousands of DOM nodes. Each state is drawn once to a small sprite, and every block of that state is a copy of it.
- The block walk, row packing and hit map are computed once per section and reused by every repaint. Only the active section is painted.
- A search or a filter repaints the blocks it switches off at low opacity from the same layout. It does not walk the DOM.

## 6. Fetch on demand

Large responses are fetched only when the reader needs them:

- Function metadata (`/api/targets/<target>/functions/<va>`) and assembly (`/api/targets/<target>/asm`) are fetched when a block is clicked.
- A section's blocks are fetched when its tab is first opened. Every `/data` payload carries all section rows but only the requested section's blocks, so opening a tab is one request.
- The original binary is downloaded once per target. The byte slices for each selection come out of that buffer in the browser.
- highlight.js (its core, the two grammars the dashboard shows and the custom `hex` language) is the second bundle, `assets/highlight.js`, fetched from the dashboard's own origin when the first code pane renders.
- Capstone generates assembly on request. A bounded `functools.lru_cache` (128 entries) holds the results, keyed on the binary's stamp so that a replaced binary never serves stale text.

## 7. The dashboard without JavaScript (Potato Mode)

Potato Mode serves the same coverage as HTML tables with no JavaScript and no external stylesheet. Colors and spacing are HTML attributes (`bgcolor`, `cellpadding` and the rest), never `style=` attributes, so the map reads without CSS. One embedded stylesheet carries the layout, the marks that tell similar states apart, the focus ring, the 24px target floor, and the forced-colors and reduced-motion rules. Coverage stays readable on old machines, in restricted browsers and in terminal browsers.

## 8. A block never moves

Position on the map follows the virtual memory address. A filter such as `EXACT` dims the blocks that do not match and never removes them, because collapsing the map would hide where in memory the gaps are.
