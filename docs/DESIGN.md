# Dashboard design

How the dashboard is built. [USER_STORIES.md](USER_STORIES.md) has the
requirements it implements, [DESIGN_PRINCIPLES.md](DESIGN_PRINCIPLES.md) the
operating philosophies, and [THREAT_MODEL.md](THREAT_MODEL.md) the attack
surface. Last verified against the code: 2026-12-25.

## Overview

The dashboard shows how far the reverse engineering of a binary has come. It maps
compiled C functions and data (`.text`, `.rdata`, `.data`, `.bss`) to their
offsets in the original binary and draws every section as a map of blocks, each
colored by its match state.

## Architecture

First paint has to stay cheap while the page carries a canvas map and a
three-pane detail view.

* Frontend framework: [Preact](https://preactjs.com/) through `preact/compat` (hooks and `createPortal`, React-shaped so shadcn/ui primitives work), written in TypeScript under `web/app/` and built by Vite into the single `assets/app.js` bundle. Choosing Preact over React saves most of what keeps the inlined shell near 45 KB in brotli.
* Build: a [Vite](https://vite.dev) library build (`web/vite.config.ts`) into one IIFE, `assets/app.js`, with `process.env.NODE_ENV` pinned to production. The classic `<script>` in the inlined shell can run an IIFE and cannot run an ES module.
* Styling: Tailwind CSS 4 compiled into `assets/style.css`, over the relumea token layer in `web/app/system/tokens.css` (`--color-bg`, `--color-surface`, `--color-border`, the per-state `lamp-*` and `st-*` colors), which `web/app/index.css` imports. The enamel tokens declare both themes in one `light-dark()` value.
* Backend: the [Bottle](https://bottlepy.org/) web framework serves immutable live project views from Rebrew. Portable snapshots are an explicit offline mode.
* Syntax highlighting: Highlight.js (C, x86 assembly and a custom hex language) from the npm package, built as a second bundle, `assets/highlight.js`. `web/app/lib/highlight.ts` loads it from the dashboard's own origin on the first code pane (see *Lazy Highlight.js*), so highlighting needs no CDN and works air-gapped.

## Data pipeline

1. `rebrew.coverage.project.load_project_coverage` derives an immutable view from
   canonical project metadata, sources, inventory, binary and link evidence. It
   reuses the catalog and the shared `rebrew.coverage.toml` normalization and
   generates no files. Per-target input fingerprints and a final project
   validation prevent it from publishing across concurrent edits, and failed
   targets are reported. Portable exports from
   `coverage export --output <directory>` are read only through
   `RECOVERAGE_SNAPSHOTS`. The project needs no `db_dir` and no export first.
2. The Bottle app serves it. `webapp.py` wires `server.py`, `api.py`, `ui.py` and `potato.py` into the routed application; importing `recoverage.server` alone gives an app without routes.
   * `/` answers `index.html` with the built `app.js` and `style.css` inlined, compressed into one response, so the first draw needs no render-blocking subresource request.
   * `/api/targets` lists the targets in the coverage source plus any target declared under `[targets.*]` in `rebrew-project.toml`, so a configured target that has not been built stays addressable. It also lists every document that exists and does not parse, by file name and parse error, so a corrupt document does not look like an empty project.
   * `/api/targets/<target>/stats` has per-section byte coverage. The `recoverage stats` command uses the same implementation.
   * `/api/targets/<target>/data` has a target's metadata and section layouts from one snapshot, compressed with zstd, brotli or gzip.
   * `/api/targets/<target>/functions/<va>` has one function's or global's details. `GET /api/targets/<target>/functions` is the paginated list (`?status=&search=&sort=&limit=&offset=`) and `POST` looks up a list of VAs. The POST takes `application/json` (or any `application/*+json`); a declared non-JSON `Content-Type` is a 415 `unsupported_media_type`, and an absent one is accepted.
   * `/api/targets/<target>/sections/<section>/bytes` serves byte slices of the original binary as hex (`?offset=&size=`).
   * `/api/targets/<target>/asm?va=...&size=...` disassembles a slice of the binary with Capstone, with an LRU cache of the text and the binary held in memory.
   * `/api/events` is a Server-Sent Events stream that sends `db-updated` when the live view or the selected portable exports change, so the SPA refreshes itself. It needs the threaded WSGI server, which gives each connection its own thread.
   * `/api/regen` refreshes the shared live view without writing coverage files. It checks for a loopback, same-origin caller and applies in-process admission, a cooldown and a bounded idempotency ledger. The run takes the cross-process regen lock, so independent processes take turns. Portable snapshot mode refuses the refresh.
   * With `--token`, an unauthenticated request is answered by content type. A browser asking for `text/html` gets a short page saying to append `?token=`, which never repeats the token. An API client gets the usual `{error, code, detail}` JSON. Repeated failed tokens inside `_AUTH_FAIL_WINDOW_SECONDS` are throttled to `429` with `Retry-After`, which limits online guessing on a network bind. The window is per peer. With a shared window, any unauthenticated client could lock the operator out by never stopping, and the operator's own successful requests would refill a guesser's allowance; a verified request therefore clears only its own peer's window. A share link (`?token=`) authenticates once, and `server.set_auth_cookie` writes the HttpOnly cookie both page routes need, because every link on `/` and `/potato` is relative and carries no token.
   * `/files/<target>/source/*` resolves beneath the target's configured source root and `/files/<target>/binary` resolves its configured binary; both must lie within the project. The fixed `/src/*` and `/original/*` routes remain. All project file routes answer files under a `sandbox`ed `default-src 'none'` policy of their own. A missing file is a page with a link to the dashboard in a browser and JSON for every other client. Their content type is guessed from the file's suffix, so under the dashboard's policy, which allows inline script, an `.html` or `.svg` in the project tree would be a document at the dashboard's origin.

## Frontend layering

`web/app/` has four levels, and every import runs downward. `lib/`, `grid/` and
`api.ts` are the leaves: formatting and search folding, cell geometry, and the
fetch functions. `hooks/` sits above them and is the only level that fetches.
`components/` sits above that. `App.tsx` composes and `main.tsx` mounts. A
component takes what it needs from a hook as a prop or a type and never calls the
hook, and nothing under `lib/` knows a hook exists. The bundler would accept any
of these directions, so `tests/test_frontend_import_graph.py` checks the order and
that there are no cycles, as `tests/test_import_graph.py` does for the Python
package.

## State management

`web/app/App.tsx` is the shell and owns the state the topbar and its controls
need. The rest lives in hooks under `web/app/hooks/`. The state is Preact
`useState`, `useMemo` and `useRef` with no global store, because the shell is the
only subscriber and the four data hooks are the only things that fetch.

* `useCoverage(target, section)` (`hooks/useCoverage.ts`) holds the fetched snapshot as `sections`, `searchIndex` and `paths`, plus `loading`, `loadError`, a per-section `cellError` with an `ensureCells` lazy fetch, and `reload`. Every payload carries all section rows but only the requested one's cells, so another tab fetches its cells on first visit. A failed fetch is remembered with its reason, so the tab can say why it has no map.
* `useOriginalBinary(path, enabled, reloadToken)` (`hooks/useOriginalBinary.ts`) holds the original DLL's raw ArrayBuffer, keyed on the resolved path and build token, so a target switch during the download cannot install the previous target's bytes. Discarding the buffer also clears its loaded marker, so returning to a target after a failed or cancelled download fetches its bytes again. A render exposes bytes only when that marker matches the requested path and build, including the frame before passive effects clear the old state. The bytes come from `/files/<target>/binary`, which the server resolves from the project configuration; when there is no binary the hex pane says so. `enabled` turns true on the first selection, because this is the page's largest download and only the byte pane reads it (see *Original DLL byte slicing*).
* `useSelection(...)` (`hooks/useSelection.ts`) holds the selected cell, its panes' fetch state, and the dialog's `showModal`, `title`, `content` and `lang`.
* `useLiveReload(...)` (`hooks/useLiveReload.ts`) holds the `/api/events` subscription, the Reload/Regenerate action and its 5 s cooldown (`busy` while a run is in flight). The stream opens once the target list has answered, even with no target chosen, and a `db-updated` event re-reads the target list as well as the map. The first successful live read, or Regenerate pressed on the empty state, therefore opens the map without a page reload, and a newly built target joins the picker. A reconnect clears only the disconnect notice the stream set, so a newer regeneration notice stays visible.
* `App.tsx` holds the rest:
  * `targets` and the current `target`, kept in the URL (`?target=XXX`) and `localStorage`
  * `section`
  * the search `query`, set on every keystroke and round-tripped through `?q=`. The only debounce on this path is `EVENTS_DEBOUNCE_MS` in `useLiveReload.ts`, over `db-updated`
  * the `filters` `Set`, round-tripped through `?filter=`. A key outside the known list is dropped, since it would dim every painted cell and light no button
  * the selected cell index
  * the `theme` (`recoverage_theme` in `localStorage`, falling back to `prefers-color-scheme`)
  * the nav `notice` and the `loadError` banner

`foldedIndex`, `matchedNames` and `matchedFns` are `useMemo` derivations. The rows
of `searchIndex` are folded once per index (`foldedIndex`, keyed on the index
alone) and the query only substring-tests them. Folding on every keystroke would
rerun `normalize`, `toLowerCase` and the full-fold replacement over every function
in the target, on the main thread, inside the render the keystroke triggered.

The first paint does not wait for the target list. `target` is seeded from
`?target=` or from the id remembered in `localStorage` before the shell mounts, so
`/data` and `/stats` leave in parallel with `/api/targets`. `targetReady` then
validates the seed and replaces a remembered id the server no longer serves. With
neither, the shell cannot know the target id, and only then does the first paint
wait for the list.

Section dictionaries have no prototype, so a binary section named `__proto__`
stays an ordinary key through merge and reload.

A reload retires the coverage read token before it schedules a render. Both cell
readers and the stats reader check cancellation and the token before publishing
data, errors or load completion, so a reply that was already decoded cannot fill
the map or the summary with a retired build.

### When there is no map

With no coverage documents, no sections, an unreadable format version or a failed
fetch, `useCoverage` reports `loadError` or `cellError` and the map area shows that
message in place of the map. The search box, the filter pills, the empty tab row
and the detail panel are left out, because they describe a map that is not there.
The empty state (`NoMap`) is one heading, one line of guidance and one action. It
draws no lenses: a lens stands for a block. A target list that failed to load is reported
as that failure. An empty list drops a remembered or linked target, so its 404
does not stand in for the empty state. Every load path clears `loading`, including
the early return when no target is selected; a path that left it set would show a
loading line forever.

### A failed read offers the read again

A successful API read must contain a JSON object. Malformed JSON or a top-level
null, scalar or array reports the operation, HTTP status and request ID. A null
refusal body uses the status line and request ID.

Dashboard API reads have a 30-second deadline, combined with component
cancellation. Switching targets or closing a pane cancels its request, and a
stalled server still reaches the deadline while the pane stays open.

With no map on screen, the map area shows the failure and its Retry. When a reload
fails over a map that is still drawn, the line above the map shows them, so one
failure is reported once. Retry runs the read that failed: the target list when
the server refused that, the whole snapshot otherwise. If `/api/targets` is
refused, no target was resolved and `/data` was never requested. Retrying in place
keeps the target, the section and the search, which reloading the page by hand
would lose.

### Bringing the panel into view

In a small window the panel is below the map, and the map can be taller than the
window, so a tap could select a block whose detail is thousands of pixels away. A
selection brings the panel into view when it is not already on screen, instantly
under `prefers-reduced-motion`. Walking the map with the arrow keys does not: that
scrolls the map on every move, and its `scrollCell` runs whether or not the panel
is visible.

### Guarding async writes

`useCoverage.load` has four independent triggers (first paint, target switch,
`db-updated`, regen) and fetches a multi-megabyte payload, so two calls often
overlap, and they can finish in either order. Unguarded, a slow response for the
previous target could land after the new one and show one target's data under
another's name.

Each call takes its own `AbortController`, and every state write after an `await`
sits behind that controller's `signal.aborted` check. A superseded call writes
nothing and leaves the outcome to the call that replaced it. `useSelection`
follows the same rule with one controller per selection. Every state write after
an `await` in `web/app/` belongs behind one of these two checks.

## Components

`web/app/App.tsx` is the shell: the topbar, search, filters and actions, and the
containers for the map, the panel and the dialog. Each section below names the
`web/app/components/` module it is mounted from.

### 1. Topbar (`header.topbar`)

* Logo and title: the relumea mark (nine cells set in glass, one lit, the same drawing in both themes) and the lowercase `recoverage` wordmark in Archivo Display.
* Background: opaque `surface` with a 1px bottom border and no `backdrop-filter`. A blur here would repaint on every scroll frame and show nothing over the dark ground.
* Tabs: one per section of the active target, by ascending VA, so they follow PE load order (`.text`, `.rdata`, `.data`, `.bss`) and the section with most of the work comes first.
* Target selector: a dropdown of targets (for example `SERVER`, `GOLD`, `GOLDTL`). The choice is kept in the URL (`?target=XXX`) and `localStorage`.
* Search: the matches are a list under the box (`components/SearchResults.tsx`) in address order, the order of the map, capped at `SEARCH_RESULT_LIMIT` with a count of the rest. The list makes every match of a broad term (`Init`, 400 names) reachable; Enter alone reaches only the first. It is absolutely positioned, because the topbar is sticky and measured into `--topbar-h`, and a list in its flow would move the map on every keystroke. `Escape` in the box clears the query, the list and the map's dimming together. A jump (Enter or a picked row) closes the list so it does not cover the panel head.
* Actions: a "Dark theme" / "Light theme" text button, and Regenerate with a 5-second cooldown. Regenerate is named for what it runs, rebrew's catalog analysis, which can take minutes; "Reload" would read as a page refresh. The empty states name the same button.

### 2. Summary and key (`components/StatsStrip.tsx`)

* The line above the map reads `<coverage %> of .text covered, <matched> of <total> functions matched (EXACT or RELOC, library functions included)`. `summary.coveragePercent` is `.text`'s byte figure, so the line names that section. The figure for the section on screen follows, scoped by its name, and is left out on `.text` when it repeats the headline.
* Under it is one pill per cell state with its lamp and its count. The pills are the map's key and its filter (`STATE_FILTERS` in `web/app/states.ts`, in verdict order), each reachable by keyboard and carrying `aria-pressed`. Undocumented bytes follow as a plain label (`GROUND_KEY`), because a filter never dims them. Every other state the map paints has a pill. `LIBRARY`, `DATA`, `THUNK` and `PADDING` are no verdict (`NO_VERDICT`), so the key leaves one out of a section that holds none of it, unless the reader filters by it; a verdict is listed with its 0.
* The headline counts functions of the target by verdict and the pills count blocks of the section on screen, with a library function's blocks under `LIBRARY`, so `EXACT` plus `RELOC` in the pills differs from the matched figure. The headline therefore says which verdicts it counts, and the pill that clears the filter reads `All blocks`.
* Every toggle writes the set to the URL as `?filter=`, the parameter Potato Mode uses, so a filtered map survives a reload and can be shared.
* Verdict words (`EXACT`, `RELOC`, `NEAR`, `STUB`, `PROVEN`) are code tokens, set in the mono face in the pills and the readout (`verdictFace` in `web/app/states.ts`). `UNDOCUMENTED`, `PADDING` and `PROBLEM` use the same uppercase format and face.
* `/stats` serves every figure already computed, so the summary cannot disagree with the map and nothing here divides, measures or lays out from JavaScript.
* A pending summary holds the map and the detail panel even if cells arrive first, so the larger headline cannot shift them after paint. A summary error releases the map and stays visible above it.

### 3. Map (`.map`, mounted by `components/CoverageMap.tsx`)

The map is one glass well (`well` in `tokens.css`), the same in both themes, and
each block is a lens in it. `EXACT`, `RELOC` and `PROVEN` (`LIT_SLOTS` in
`web/app/states.ts`) give off light, because only they record proof. Every other
verdict is tinted glass without a halo, and bytes nobody has claimed are unlit.

Along the top of the well the section's name, address range, size, block count and
bytes per lens are engraved (`Plate`). Down its left edge the address of every few
rows is printed (`AddressMarks`, dropped below `sm`). Along its foot a readout
(`Readout`) prints the state, range, length and function of the block under the
pointer, else the one the arrow keys are on, else the open one.

#### Fitting the section

`layoutSection` in `web/app/grid/pack.ts` picks the largest whole-pixel lens, up to
a 24px pitch and down to a 3px one, that keeps the whole section inside 58% of the
window's height. The column count follows from the width and that pitch. One
`Geometry` carries it to the painter, the hit map and the arrow-key row step, so
they cannot drift. The section's declared `columns` value stays on the element as
`data-cols`; Potato Mode still draws by it.

When that fit takes the pitch below 12px (14px under 700px, for a finger) two
buttons in the plate switch between `Whole section` and `Single blocks`, which
holds that size and lets the map grow down the page. A lens under 8px
(`HALO_CELL_PX` in `web/app/grid/lens.ts`) is drawn without a halo or a rounded
corner and one under 6px without a mark. At those sizes two rules that cross on
the open block show where it is. The fill never changes with size, so a region
reads the same at both.

#### States and lamps

Cells take the relumea lamps (`lamp-*` tokens in `web/app/system/tokens.css`), one
value for both themes:

| State | Lamp | Meaning |
|---|---|---|
| `EXACT` | `lamp-exact`, green, lit | Byte-for-byte match |
| `RELOC` | `lamp-reloc`, cyan, lit, dotted | Match after masking relocations |
| `PROVEN` | `lamp-proven`, pale mint, lit, hatched | Semantic equivalence proven after verify (`proven`) |
| `NEAR` | `lamp-near`, steel blue, dotted | The compiled body has the original's length and its bytes differ, however few match (stored as `near_match`; `near_matching` renders the same, and the API's status is `NEAR_MATCHING`) |
| `STUB` | `lamp-stub`, gray | Not implemented yet. Red is kept for failure |
| `SIZE_MISMATCH` | `lamp-fail`, red, hatched | Compiled size differs from the original (`size_mismatch`) |
| Problem | `lamp-fail`, red | Tooling failures and unclassified annotations (`compile_error`, `extract_error`, `invalid_va`, `missing_file`, `missing_size`, `skip`, `unknown`) and the data verdicts `drift`, `displaced` and `unchecked` |
| `LIBRARY` | `lamp-library`, mulberry | Library origin, which is separate from byte verification |
| `DATA` | `lamp-live`, blue | Data inside a code section |
| `THUNK` | `lamp-thunk`, copper | A jump to another function |
| Padding | `lamp-unlit`, with a line in `panel-muted` | Alignment padding |
| Undocumented | `lamp-unlit` | No claim on the block |

Rebrew writes no `library` cell state. The server serves a cell whose `functions`
name a `markerType = "LIBRARY"` row as `library` (`server.painted_state`) on
`/data` and in Potato Mode, and `/stats` and `/data` count it under `library`
instead of its verdict. The ops replies keep rebrew's state.

The lamps differ mostly by hue: `EXACT`, `RELOC` and `PROVEN` run from green to
cyan, and `SIZE_MISMATCH` and Problem are both red. Those slots also carry a mark
(`MARK_CLASS` in `web/app/states.ts`, the `mark-*` utilities in
`web/app/index.css` for the key, the same marks in `web/app/grid/lens.ts` for the
canvas). `TestLensesReadOnTheGlass` in `tests/test_server.py` holds every lamp at
3:1 on the glass (WCAG 1.4.11), and fails when two lamps closer than ΔE 20 share a
mark or a mark's ink is under 3:1 on its lamp. The state is also printed as a word
in the key, the readout and the panel.

Every state the shared coverage model can represent has a slot. `covered_bytes`
covers every state but `none`, and `verified` is folded into `exact_count`, so a
state without a slot would be counted as covered and drawn as a gap. `verified`
packs as an exact match, and the problem states share one red.

#### Painting

* Each section's map is one `<canvas>`. Its layout (cell walk, row packing, hit map, canvas size) is computed once and cached, and only the section on screen is painted, so a tab switch needs no layout even with 6,000 blocks or more. Filter, search, selection and focus changes repaint from the cached rectangles.
* A state gets one lens body and, when lit, one halo, rendered to a small sprite. A block is that sprite's two ends with the middle stretched between them, so no block is blurred on its own. Under 8px the blocks of a state are one batched path of plain rectangles.
* The outlines of the open, focused and hovered blocks are an SVG over the canvas (`Outlines`), so moving the pointer or the cursor repaints no lens.
* A click is hit-tested against the packed row and column map, so the map has one click listener per section.
* The first map a page draws comes on once in address order: the sweep takes 640ms and each patch of it strikes over 420ms (`strikeMap`). No later paint replays it, and `prefers-reduced-motion: reduce` draws the map lit.

#### Filtering

A lens that a filter or a search switches off keeps 17% of its lamp (`DIM_ALPHA`)
and loses its halo. It is a second alpha pass over the same rectangles, with no CSS
class toggling and no per-cell DOM walk. The map keeps its shape, because position
is address.

`survivesFilter(slot, ground, active)` in `states.ts` is the map's whole status
filter, and Potato Mode's `_state_survives_filter` is the same rule over the raw
state. `TestSpaStateVocabulary` in `tests/test_server.py` compares the two cell for
cell. A status filter never dims an undocumented cell, which the pack marks in a
per-cell `ground` column. Every other state has a pill that isolates it.

The caption under a filtered map counts the lit ground apart from the blocks that
match, so a filter that matches nothing in the section says so. A search dims
undocumented blocks too, because they are not matches; exempting them would leave
most of the map lit.

#### Keyboard and semantics

The canvas wrapper is a `role="region"` with a single `tabindex="0"`, named by
`aria-label` and described by the hidden key map, so the map is one tab stop however
many blocks it has. `role="application"` would suspend a screen reader's
browse-mode keys (WCAG 2.1.2 and 4.1.2), and `listbox` promises `option`
descendants a canvas cannot have. The wrapper handles the keys: left and right move
the selection by one, up and down by a full row, Home and End jump to the ends, and
Enter or Space select. The cells are painted, so the selection is an outline over
the canvas and a hidden `role="status"` paragraph announces the cursor.

### 4. Detail panel (`.panel`, mounted by `components/CoveragePanel.tsx`)

* In a window at least 84rem wide and 54rem tall the panel is held at the foot of the window (`dock` in `web/app/index.css`), so clicking along the map keeps the code in view. Its panes have a fixed height there, so it does not grow under the pointer as they load. `--dock-h` carries its height to the map, which keeps its cursor and readout above it. In a smaller window the panel follows the map and a selection scrolls to it.
* The header has an opaque background and sticks at `top: var(--topbar-h)`. `App.tsx` keeps that property in step with the measured topbar height through a `ResizeObserver`, because the topbar wraps. `.panel` uses `overflow: clip`, so the sticky offset resolves against the viewport; `hidden` would resolve it against a box that never scrolls.
* The metadata grid has VA (a link that jumps to the address in the map), size, offset, symbol, status, module, compiler flags and kind (`FUNCTION (exported)`, `FUNCTION (exported and import thunk)`), and where they apply the Ghidra and radare2 names that differ from the primary name, the SHA-256 of a matched function, the last check, one similarity (two when the metadata and the last check disagree), and for a data or thunk block a link to the function that owns it. A block painted `LIBRARY` keeps the status of its own function: the kind says `LIBRARY`. A value the document left empty (rebrew writes an unset text column as `""`) reads `Not recorded`. A row whose value is optional (Updated by, Blocker) is left out when empty.
* Source links open the original `.c` files.
* "Copy VA" is in the panel header, with "Copy symbol" and "Copy SHA" when the function has a symbol and a digest. They wrap under the title when it would get narrower than 10rem. With no block open there is no header, and the panel is only its hint, named "Block detail".
* The code panes are the C source, the assembly (or the data inspector) and the original bytes: three columns from 84rem, two over one from 64rem, and stacked below that (`panes` in `web/app/index.css`). Each has an icon from the shared relumea set (`braces`, `cpu` or `list`, `file-binary`), a Copy button and an Open button that shows the pane in a dialog. While a pane holds an empty-state message, Copy and Open are `disabled` with that message as the tooltip.
* A pane that failed to load reads `relumea could not ...`, with the request id in small print and a Retry. A binary that is not x86 or x86-64 has no disassembly, and the pane says why.
* Outside `.text` the bytes pane shows the first 256 bytes of the block and the number left.
* The data inspector replaces the assembly for `.rdata`, `.data` and `.bss` and reads the raw bytes as `int8`, `uint8`, `int16`, `uint16`, `int32`, `uint32`, `float32`, `float64` and `string (ascii)`.
* The documentation section shows the note and blocker stored on the function's `MODULE.0xVA` metadata row, even when its C source is unavailable. Source comments are source text and never supply documentation.

### 5. Dialog (`modal`, mounted by `components/CodeModal.tsx`)

* It is a native `<dialog>` opened with `showModal()`, so the browser makes the page behind it inert and cycles Tab inside it. `createPortal` renders it into `document.body`.
* Focus moves to the Close button on open and back to the button that opened it on close.
* Escape fires the dialog's `cancel` event. Its handler stops the native close from racing the React state change and keeps the key from reaching the map or search behind it. One effect cleanup closes the dialog and returns the focus.
* It is centered over a dimmed page and shows the C source, assembly or hex bytes with a Copy and a Close button (the shadcn/ui `Button` in `components/ui/button.tsx`). It keeps 24px from every edge of the window and fills a phone's screen (`code-window` in `web/app/index.css`). C source opens at the function, on a whole line.

### 6. Hint

With no block open the panel is one sentence that says how to open one with the
pointer, the keyboard or the search. A state with no map to draw (no targets, an
unreadable document, an empty target or section, a failed read) is `NoMap` in
`components/MapArea.tsx`, with the reason and the control that resolves it. A
failure adds the red lamp and `role="alert"`.

## Styling and theming

* Tokens: `web/app/system/tokens.css` is a verbatim copy of ai.relumea.brand's `src/system/tokens.css`, the brand's single source of color, type, radius, shadow and motion. `web/app/index.css` imports it after Tailwind and adds only the font faces, base element rules and the highlight.js mapping onto the `syn-*` listing tokens. Components use token utilities (`bg-surface`, `text-text-muted`, `rounded-panel`) and never a hex, an arbitrary value or a stock Tailwind palette class; `@shadcn/lint` in `oxlint.config.ts` enforces that. A value the system lacks is proposed in ai.relumea.brand first, then the file is copied again.
* Themes: the page around the map is enamel, whose tokens are `light-dark(light, dark)`. The well and its lamps (`panel-*`, `lamp-*`) are glass, one value in both themes. With no stored choice the page follows `prefers-color-scheme`. The topbar button writes `data-theme` on `<html>` and `recoverage_theme` in `localStorage` at once, and the shell's inline script applies that before first paint. No component branches on the theme.
* Fonts: Archivo for prose and controls, Archivo Display for the wordmark, headings and the headline figure, National Park for the legends engraved in the well, JetBrains Mono for data (addresses, symbols, code, verdict words). All four are served from the wheel (`archivo.woff2`, `archivo-display.woff2`, `national-park.woff2`, `jetbrains-mono.woff2`) with `font-display: swap`; nothing loads from a third-party host.
* Corners: the well 12px, a card or a floating box 8px, a field or button 6px, a small part inside one 4px. `TestSpaCornerLadderIsPinned` in `tests/test_server.py` counts every use.
* Potato Mode and the token page use the same values: Potato Mode the dark set (`BG_COLOR`, `PANEL_COLOR`, `BORDER_COLOR` in `potato.py`), the token and error pages both (`_STANDALONE_HEAD` in `server.py`). `TestUnauthorizedPageMatchesTheTokenLayer` holds the token page against `tokens.css`.
* Motion: transitions take 150ms on `ease-standard`, the token default. Besides them only the map's first strike and a changed figure animate. `prefers-reduced-motion: reduce` turns every transition and animation off.
* Changed figures: when a live reload changes a figure in the summary (the `.text` coverage headline or a pill's block count), that figure takes one `accent-soft` tint that fades over 1.1 s (`count-changed` in `web/app/index.css`, counted by `useMoves` in `StatsStrip.tsx`). A first load, the empty gap while a reload refetches and a switch of target or section do not tint.
* Scrollbars: every scrolling region gets the standard thin scrollbar in `--color-border-strong` (`scrollbar-width` and `scrollbar-color` in `web/app/index.css`), so both browser families follow the palette.
* Loading: while data is on its way the map area is an empty well with a line at its head that says what is loading (`pending` in `components/MapArea.tsx`). It holds the room the map is fitted into, so the map appears without a shift.
* Print: `assets/print.css`. The shell adds its link once the page is idle, or when the reader prints, so it does not delay first paint. Paper names the target above the figures, drops the controls, the advice about pointing at a block and the copy, open and close buttons, keeps the status colors (`print-color-adjust: exact`), and unclamps the code panes. The C source pane prints the open function alone, through the brace at the margin that closes it, or the whole file when it finds none.
* Favicon: `assets/favicon.svg`, the relumea mark, one drawing on every color scheme. It is a served file, which keeps it out of the shell's size.
* Responsive layout: the topbar is a row that wraps, the map takes the width it is given, and the panel is under it at every width. The panes go from one column to two at 64rem and three at 84rem, where a window 54rem tall also docks the panel. There are no `pointer` media queries, and no width scrolls the page sideways.
* Contrast: text tokens clear 4.5:1 on the surface they sit on, in both themes, and the focus ring is the accent. The map's lamps are graphics and have to clear 3:1 on the glass.

## Implementation details

### Request observability

#### Request ids

`server._start_request`, a `before_request` hook registered ahead of the auth hook,
mints an id or takes the caller's `X-Request-ID`. `server._finish_request`, an
`after_request` hook, echoes it on the response, times the handler and records the
outcome. A logging filter on the `recoverage` logger stamps the id onto every record
as `[rid=...]`, and the CLI format prints `-` for records from loggers the app does
not own (bottle, rebrew). The id stays on the thread-local after the hook returns,
because bottle runs the 500 handler after `after_request` and its traceback line
needs the id too. A caller's id is capped at 64 characters and has its control
characters escaped, so it cannot forge log lines or bloat the log.

`server._RequestIdFilter` is installed on the package's `recoverage` logger.
`Logger.handle` runs only the filters of the logger a record was logged on, never an
ancestor's, so a module that calls `getLogger(__name__)` writes lines without a
`rid`. Every module therefore logs on the one logger, and `TestRequestId` in
`tests/test_metrics.py` fails when one does not.

#### Status counts

The counters record the status the client got. Bottle hands an escaped exception to
the error handler only after `after_request` has run, when the response still says
200, so `_handle_unexpected_error` calls `_reclassify_request` with the status it is
about to answer. Without that call the error rate would stay at zero while a
coverage document is unreadable or being rebuilt.

#### Request counters

`metrics.RequestStats` keeps totals, the 5xx, slow and in-flight counts, the latency
extremes, a bounded window of recent durations, and breakdowns by status class and by
route. `/api/health` reads the snapshot, and it resets with the process; there is no
metrics backend to configure.

Routes are keyed by the bottle rule that matched
(`/api/targets/<target>/data`), never by the raw path, so a caller cannot grow the map
by inventing target names. A request that matched no rule falls back to its first path
segment, which the caller chose. `ROUTE_LABEL_MAX` caps the map, and a full map drops
a fallback. Plain oldest-first eviction would let 64 invented segments push out the
real routes. A dropped fallback still counts in the totals and the status buckets.
`/api/events` is excluded from the latency figures, because its response is held open
and its duration is the connection's lifetime.

`p50_ms` and `p95_ms` are quantiles of the most recent `LATENCY_WINDOW` (512) timed
requests, and `latency_window` reports how many samples they came from. A mean over a
mostly fast window and a lifetime `max_ms` cannot tell one slow request from every
request getting slower. The window costs one deque append per request and a sort when
health is polled. Each `by_route` row has the same figures over its own window, so a
p95 near `SLOW_REQUEST_MS` names the endpoint. The per-route windows have the same
bounds (`ROUTE_LABEL_MAX` rows of `LATENCY_WINDOW` samples).

#### Regen counters

A regen can run for minutes, so the per-request figures are one sample after it ends
and none while it runs. `metrics.RegenStats` tracks runs, failures, refusals, the
in-flight count and the last duration, in the same `/api/health` snapshot. A refused
POST (`_REGEN_LOCK` held, or inside `_REGEN_COOLDOWN_SECONDS`) counts under
`rejected`. The SPA throttles clicks, so refusals are routine, and counting them as
failures would report a broken pipeline for a double-clicked button. Every
`_do_regen` outcome closes the counters in one place, so the log line and the snapshot
report the same elapsed time. An interrupted run (Ctrl+C at the terminal running
`serve`) closes them on its own arm and re-raises. `in_flight` is a gauge, and
otherwise health would report a running rebuild until the process stopped.

#### Streams

`/api/events` holds a server thread per connected client for the life of the stream
and answers 503 to the connection after `_SSE_MAX_CLIENTS`. The refusal is logged with
the count that caused it, because a health snapshot says the cap is full but not since
when. `/api/health` reports `streams.clients` against `max_clients`. A registered
client whose watcher thread has died makes the status `degraded`, because every page
still renders and none of them will refresh again.

The peer is held beside its queue, so the queue-full warning, the cap refusal and the
disconnect can name it. `_SSEStream._release` logs the peer and the stream's length at
DEBUG when a stream ends. The peer goes through `server._log_safe`, because behind a
proxy it is `REMOTE_ADDR` and as untrusted as any other request value. A disconnect is
ordinary and the gauge already counts it; the line records the length, since a stream
that lived 40 minutes and one that lived 4 seconds are the same `-1` on the gauge.
`_release` is idempotent, so a second `close()` logs nothing. `TestSseEvents` in
`tests/test_api.py` checks both (`test_a_closed_stream_is_named_and_aged` and
`test_a_stream_peer_cannot_forge_the_close_line`).

#### When health is degraded

* A 5xx that finished, or was re-bucketed into 5xx by the error handler, inside the health window makes the status `degraded`, because the documents, the watcher and the caps can all be fine while the API fails. The lifetime error rate cannot judge the current state: it never falls after a recovery, and one startup failure reads as a total failure on a quiet server. Past the window the probe recovers, and the lifetime counters keep the record.
* `devserver._MAX_CONNECTIONS` caps all connections. A server at the cap answers 503 to every new request while the open connections keep rendering. `metrics.CONNECTIONS` is the one counter: the accept path takes and releases slots through it and `/api/health` reads it, so the admission decision and the published gauge agree. `connections.refused` is a lifetime count, and a refusal keeps the status `degraded` for `metrics.REFUSAL_WINDOW_SECONDS` (60 s). `connections.max` is 0 until the first admission, so a mounted WSGI app that never ran `serve` reports no cap.

#### Log lines

* `http.server` can refuse a request before a Bottle route exists: an over-long request line, a malformed one, an unsupported version, or headers past the limit. It reports accesses and errors through one `log_message`, which the handler overrides. The access half is dropped, because the app writes its own per-request line. The error half goes to the `recoverage` logger at WARNING with the peer address, the only thing that tells one misbehaving client from a scanner. These lines have no request id, because `before_request` never ran.
* The per-request line is DEBUG: one line on completion with status and duration. Past `metrics.SLOW_REQUEST_MS` (1 s, above the slowest cold read the dashboard makes) it is one WARNING line, the only per-request line at the default INFO threshold.
* `asctime` is formatted `%Y-%m-%d %H:%M:%S%z`. A bare `HH:MM:SS` cannot be placed on a timeline, and it prints the repeated hour of a fall-back transition twice with nothing to tell the two apart. Elapsed times come only from `clock.monotonic()`.
* `server.request_log_fields` builds the `extra=` for the request records (the per-request line, the 500, the 503 `db_unavailable`, the two security rejections) and `metrics.regen_log_fields` for the regen lifecycle. `logfmt.StructuredFormatter` renders them after the message as sorted `key=JSON` pairs, so a field value cannot forge a second field. An operator can filter on them to turn a figure in `/api/health` into the list of requests behind it. A record without fields renders as plain text, which is every record from a logger this package does not own.

### Clocks and instants

#### One module reads the clock

`clock.py` has two reads: `monotonic()` for elapsed time (request durations, the regen
cooldown, the idempotency-key TTL, the auth-failure window, SSE heartbeats, the
poller's wait) and `wall_time()` for a stamp a person reads. Blocking waits use the
same module (`sleep`, `wait_event`, `Timer`), so a patched clock drives a poll or a
deadline without a real wait. No decision under `src/recoverage/` calls `time`
directly. An NTP step or a manual clock change therefore cannot make a duration
negative or end a cooldown early, and a monotonic reading is never stored or shown.

`logging` fills `record.created` from `time.time()`, which would bypass that module.
`logfmt.ClockStampedFilter` re-stamps each record from `clock.wall_time()` as the
handler takes it, so a run driven from one patched clock writes the same stamps every
time and can be compared with a replay. It touches only the records that reach this
process's stderr, and `%(asctime)s` still renders `record.created`. For the unqueued
`StreamHandler` the difference from the time the caller built the record is only the
time to emit it, and nothing in the package orders, expires or rate-limits on
`created`. `TestClockStampedFilter` in `tests/test_cli.py` also checks that
`_configure_logging` attaches the filter.

Nothing is scheduled against a wall clock: the package has no cron job, no daily rollup
and no "tomorrow", so a DST change or a year boundary moves nothing. The one
wall-clock instant the server publishes is the coverage freshness stamp, which is the
documents' own mtime.

#### String hash seed

CPython seeds `hash()` of a `str` once, at startup, so a `set` or `frozenset` iterates
in a different order in every process. A value that reaches an assertion, a served
payload or a log line through an unsorted collection then changes between runs.
Pinning the seed makes the order a function of the values alone, so such a leak
reproduces. A fixture cannot do this, because the seed is read before any import this
tree controls. Two places declare it: the Makefile's `PYTHON_HASH_SEED`, exported to
every local recipe, and the CI test job's `env:`, which writes out its pytest command
because the Windows runner has no make. `tests/test_supply_chain.py` fails when they
disagree.

#### Showing stamps in the reader's zone

`format.dateTime` renders a coverage document's `updated_at` and
`last_verify.verified_at` in the reader's time zone. It accepts a naive ISO string only
when the reader's zone contains the wall time the string names. `Date` parses leniently:
it carries a day the calendar does not have (`2026-02-30`) into the next month, and
moves an hour a spring-forward transition skipped (`2026-03-29T02:30:00` in
`Europe/Warsaw`, whose clocks jump from 02:00 to 03:00 that day) past the gap to 03:30.
`dateTime` compares the string with the parsed value's fields in the reader's zone and
returns the raw string when they differ, so the same stamp still renders for a reader
whose zone has that hour. A stamp with an offset names an instant and always renders.
The repeated hour of a fall-back transition is ambiguous but possible, so it is
rendered. `TestSpaRefusesAWallTimeTheReadersZoneCannotPlace` in `tests/test_server.py`
checks this under a real `TZ`.

#### File modification times

`server.mtime_ns_to_utc` converts a nanosecond mtime for both freshness displays
(`/api/health`'s `mtime_utc` and Potato Mode's footer) with integer arithmetic. A float
second holds about 15 significant digits, so
`datetime.fromtimestamp(mtime_ns / 1e9)` would round a file stamped
`12:34:59.999999999` up to `12:35:00` and announce a rebuild before it happened.
Whole seconds plus a microsecond remainder truncate, so the stamp is never later than
the file. The epoch float and the ISO string come from the same conversion.

An mtime is filesystem input: a restored tree, a bad RTC, a `touch -d` or a FAT volume
can carry a value outside the years `datetime` spans (`os.utime` writes a year-10000
stamp on any Linux host), and `fromtimestamp` raises `ValueError` on one. The seconds
are clamped to `datetime`'s range first, so a readable coverage directory still answers.
`TestHealthDbMtime` in `tests/test_api.py` and `TestDbUpdatedLabel` in
`tests/test_potato.py` check this.

`mtime_utc` always ends in `+00:00`, whatever the host's `TZ`. The log stamp is local
time with its numeric offset (`%z`), so an operator can compare it with their own clock.

#### Socket deadline

`config.client_timeout` applies to one `recv` or `send`. It decides how slow a client
may be before a write is cut. An idle `/api/events` stream blocks on its event queue,
not on the socket, so a deadline shorter than the SSE heartbeat does not close it.
`TestClientConnectionDeadline::test_a_deadline_under_the_heartbeat_does_not_close_a_healthy_stream`
in `tests/test_lifecycle.py` drives the real handler stack with the deadline at a third
of the heartbeat.

### Performance

#### First draw without a render-blocking request

`ui.py` answers `/` with `index.html`, the built `style.css` and the built `app.js`
inlined into one response. `rcssmin` minifies the stylesheet. Vite has already minified
the bundle, which goes in unchanged, since `rjsmin` does not parse template literals.

The response is 45,307 B in brotli, 48,381 B in zstd and 52,438 B in gzip. `make
payload-budget` measures all three against the committed bundle. That is more than the
shell of about 14 KB it replaced and more than RFC 6928's initial congestion window, so `ui._TCP_CWND_BUDGET` is a 90,000-byte ceiling
over the measurement. Past it, `ui._check_payload_budget` logs the overage and
`tests/test_api.py` fails.

#### Smallest static encoding

For the shell and the packaged assets, the server produces every encoding the client
accepts at maximum effort and sends the smallest. The bytes are compressed once per
accepted set and then served from a dict, so the extra passes cost nothing per request.
On the current shell brotli q11 beats zstd by 3,074 B, which a fixed `zstd`-first
preference would send to every zstd-capable browser. Static zstd runs at level 19,
where it stops returning a smaller frame on these bodies, and static gzip at 9. Every
browser that has zstd also has brotli, so no current browser is served the larger pair.

Dynamic responses keep a fixed order and cheap settings, so one multi-megabyte body is
not compressed two or three ways per request. They use brotli at quality 5: on a 5.6 MB
coverage payload, q=11 costs 5.9 s of CPU for 334 KB and q=5 costs 68 ms for 444 KB, and
API responses pay that on every request. At q=11, clients without zstd (Safari) would
wait about six seconds on every load and every live reload.

#### Revalidation

* The shell is built from the package's own assets and memoized under their stat generation (`ui._INDEX_GENERATION`, keyed as `_STATIC_CACHE` is), so `/` picks up a `make web-build` under a running server, and a degraded build made while a sibling was unreadable recovers when the file lands. It carries a strong `ETag` from the source bytes and the chosen encoding and answers `If-None-Match` with a 304.
* `/api/targets` is the one request the SPA cannot avoid: the shell preloads it and `web/app/api.ts` fetches it with `cache: "no-cache"`. Its strong `ETag` covers both inputs `resolve_targets` merges, the coverage snapshot and `_paths.config_fingerprint`. The config-only fallback path reads no document, so a key over the snapshot alone would answer 304 after a target was added to `rebrew-project.toml`. `max-age` stays at zero, because the list changes under a running server.
* The packaged assets (`app.js`, `style.css`, `print.css`, `favicon.svg`, `highlight.js` and the eight `.woff2` files) carry a strong `ETag` from the file's bytes and the negotiated encoding, and answer `If-None-Match` with a 304. On a repeat visit the static half (`style.css`, `print.css`, `favicon.svg`: about 6 KB in brotli) drops to 0 B. The encoding is part of the tag because brotli and zstd bodies are different representations. `max-age` is not raised, because the URLs carry no content hash and a package upgrade changes the bytes under the same name.
* `/api/targets/<target>/data` takes its `ETag` from a snapshot of the coverage documents (`server._snapshot_db_mtime`: every `coverage-*.toml`'s name and content digest folded into one token, plus their total size). A rebuild writes one document per target, so a target added, removed or rewritten anywhere in the directory has to change the token. Unchanged documents answer `304 Not Modified`.
* The release is a part of every coverage-derived tag (`server.etag_or_304`), so a browser asks again after an upgrade.
* Every other coverage-derived read uses the same `server._etag_or_304` over its own identity: `/stats` (snapshot and target), `/asm` (snapshot, target, section, raw VA spelling, size, format) and `/sections/<s>/bytes` (snapshot, target, section, offset, size). The two places that show the freshness time (`/api/health`'s `db.mtime` and `db.mtime_utc`, and Potato Mode's footer) read the newest document mtime through `server._newest_mtime_ns`, so a rebuild of any one target moves them too.
* Every coverage-derived memo (`/data` payloads, `/stats`, Potato's map and section stats) is keyed on the snapshot taken before the documents are read. A rebuild landing during a build could otherwise store an old payload under the new key after the `db-updated` broadcast had cleared the memo. Each publish therefore stats the documents again and drops the write when they moved. The disassembly memo's source is the original binary, so its key has a generation counter that `clear_disassembly_cache()` raises; a build already in flight writes its text under the old generation and is never served again.

#### A first frame before the bundle runs

The app cannot mount until the inline bundle has been parsed and run, and then waits for
`/api/targets` and `/data`. The shell's `#root` therefore ships the mark, the wordmark
and a `Loading coverage…` line, so that time is not a blank screen. `web/app/main.tsx`
clears the host before `render`, because Preact mounts beside whatever is there. The
rules for this block are in the shell, because the injected Tailwind output has no class
for markup the bundler never saw. They read the type scale, the lamp color and the
display face from the token layer, with literal fallbacks for the time before that sheet
has loaded. The 401 page (`server._UNAUTHORIZED_HTML`) likewise has its own few rules,
the brand faces and the token layer's colors, checked against
`web/app/system/tokens.css` by `TestUnauthorizedPageMatchesTheTokenLayer`.

#### Connections

The server is wsgiref on a `ThreadingMixIn` server class, so each connection gets its
own daemon thread and a long-lived `/api/events` stream does not stall other requests.
wsgiref is HTTP/1.0 and serves one request per connection, so
`devserver._KeepAliveRequestHandler` restores the stock `BaseHTTPRequestHandler` request
loop and `devserver._KeepAliveServerHandler` announces 1.1. `/`, `favicon.svg`,
`/api/targets` and `/potato` then share one socket.

Only the streamed `/api/events` response has neither `Content-Length` nor
`Transfer-Encoding`, since bottle sets `Content-Length` on every body it returns. It is
sent with `Connection: close`, because under 1.1 a client would otherwise read into the
next response. A connection idle between requests falls back to a 15 s deadline from
the 120 s per-request one, so an open tab does not hold a handler thread.

`AbortController` cancels in-flight requests when a reader clicks through several blocks
quickly.

#### Lazy Highlight.js

`highlight.js` (the core, the `c` and `x86asm` grammars and the dashboard's own `hex`
language) is a second Vite library build (`web/app/highlight-entry.ts` to
`assets/highlight.js`) that registers itself on `window.__recoverageHljs`.
`web/app/lib/highlight.ts` loads it with a `<script src>` the first time a code pane
renders. Only `CoveragePanel` and `CodeModal` use `HighlightedCode`, so a reader who
never opens a block never downloads it. Its theme stays in `web/app/index.css`, so a
palette change moves the code panes too. When it was split out, the shell went from
53,767 B to 40,527 B in brotli, 24.6% less; the shell has grown since, and
`make payload-budget` gives today's figures.

A dynamic `import()` would not split the bundle. `app.js` is a library build in `iife`
format, which the shell's classic `<script>` needs, and `iife` has no module loader, so
Vite turns `codeSplitting` off and flattens the `import()` back into the entry (measured:
with `codeSplitting: true` set, the import was still emitted as
`Promise.resolve().then(...)` inside `app.js`). An ES build would make the entry an ES
module, which that `<script>` cannot run. The loader is a `<script src>` because the
shell's CSP is `script-src 'self'` plus the hashes of its own inline scripts, with no
`unsafe-eval` and no script `'unsafe-inline'`. `bun run build:web` runs `web/build.ts`,
which passes both configs to Vite's `builder` API, because Vite 8 no longer accepts an
array in a config file.

A pane shows its text escaped and unhighlighted at once, then repaints in color when the
module lands. A load that fails (a 404, a blocked request, or a script that registers
nothing, such as a stale `highlight.js` beside a newer `app.js`) says so on the pane
through `MSG.HIGHLIGHT_FAILED`. `loadHighlighter` memoizes the load in flight, so a second
pane costs a resolved promise. A failed load is not memoized: the next selection tries
again, and a success clears the notice.

#### One bundle

The map, the panel's three code panes, the hex dump, the data inspector, the metadata
grid and documentation formatter, the live-reload subscription, the regen handler, the
clipboard helper and the code dialog all live in `web/app/` and compile into the single
inlined bundle. The shell preloads `/api/targets` (`as="fetch" crossorigin`, which
matches the preload to `fetch()`'s credentials mode), so the target list arrives while
the bundle is parsed. `App.tsx` seeds the selection from `?target=`, which every reload
writes to the URL, so `/api/targets/<target>/data` runs in parallel with the list. The
name is validated when the list lands. One the server no longer serves falls back to the
remembered target or the first in the list, at the cost of one 404.

#### Search index

`search_index` is target-wide, so it is the part of `/data` that grows with the function
count. The page fetches it once per build and off the critical path:

* The first `/data` request asks for cells only (62 KB compressed at 40,000 functions, against 260 KB for the index alone on the server's measurement), and a `?section=` request adds one section's cells to a map the SPA already holds. `?index=0` omits the index (about 29 KB in brotli at 8,000 functions, which every tab click would otherwise send again), and is part of both the ETag and the memo key, so the two shapes never share a validator or a cached body.
* `ensureSearchIndex` fetches the index on its own `?cells=0` request when the search box gains focus or a term, or once on `requestIdleCallback` after the first frame. `?cells=0` omits every `cells` key, which `merge` reads as "keep the cells you have", and is part of the ETag and memo key too. Without it the request would send every section's cells again, the multi-megabyte part of `/data`.
* `useCoverage` tracks which target and build its index belongs to, so only a target change or a `reload()` fetches a new one. A failed index fetch is a named status with a retry (`searchIndexState`).

An entry omits `symbol` when it repeats the key it is filed under. Rebrew stores that for
a function whose symbol is its name, and an empty string for every global. The SPA labels
a result row with the key and draws the symbol beside it only when the two differ
(`SearchResults`), and `foldedIndex` folds `key + symbol` into one string, so the copy
could match nothing the key does not. On a 40,000-function target of mangled C++ names
the omission took the response from 180,576 B to 149,921 B compressed (raw index 3.90 MB
to 1.92 MB), and on a fixture whose symbols all equal their names from 396,684 B to
323,866 B, 18% of the whole response. `_cell_json`'s optional cell keys follow the same
rule: an absent key, never an empty one.

#### Data on demand

`/data` returns the layouts and metadata. `/api/targets/<target>/functions/<va>` returns a
function's details when the reader opens its block.

Each section's cells are inline tables in one `cells` array in the document, one row per
line, so the file stays diffable and the reader hands the section over as one tuple. A
row has no surrogate id: no consumer reads one, and it was the only high-entropy column,
costing 4.3x on the wire (322 KB with it and 74 KB without, for a 39k-cell `.text`). The
normalizers that shape a row are `rebrew.coverage.db`'s, imported by the writer.

#### Derived at load

The document stores no aggregates. `rebrew.coverage.toml` derives them in
`Section.__post_init__` and `_derive_function_stats` when it loads, so each figure has one
answer and nothing to invalidate. The former SQLite build (`rebrew build-db`, later
`rebrew coverage build`) stored the per-section cell JSON (`section_cells_json`, zstd
level 3) and the coverage buckets (`section_cell_stats`). Reading them cost about 0.3 ms,
where the group-by cost 10.7 ms and the stats view 17.3 ms, together 92% of a cold `/data`
build (24.8 ms against 3.4 ms for one section, 38.9 ms against 6.8 ms for all). A stored
aggregate is correct only while nobody derives it differently and nothing writes it
without the rows beside it, so the document format has neither.

`documents.load_all` memoizes each document on its own stat, so one parse serves every
request until a file moves. The change token behind every memo and ETag folds each
document's content digest, so a rebuild that wrote the same bytes invalidates nothing. The
original binary is outside that token and has its own: `server.binary_stamp(target)`
(`mtime_ns`, size, inode) keys the `/asm` and `/bytes` validators, Potato's validator, the
disassembly memo and `server.DLL_DATA`, which reloads an entry whose stamp moved. A binary
that cannot be read for its stamp (a build holding it) keeps serving the cached bytes.

Live reads validate their input identities before publication, and portable exports replace
files atomically. Every response reads one immutable snapshot. Readers never compile or
write metadata.

#### Memory caches

`/api/targets/<target>/asm` keeps disassembled slices in an `@functools.lru_cache` of 128
entries (`_DISASSEMBLY_MEMO_MAX`). The target binary is read into memory once, under a
lock. That memo is keyed by target, so it also carries the `rebrew-project.toml` stat:
pointing a target's `binary` at another file reaches no server code and moves no coverage
document. The same token keys the parsed config and the resolved target list, so the
three always agree on whether the file changed.

### Assembly and address links

* Capstone disassembles a `.text` block when the reader opens it. A `DATA` block there, such as a jump table, has the data inspector instead.
* The frontend turns hex addresses in the highlighted assembly (`0x10003da0`) into `<a class="asm-link">` links. The VA in the metadata grid is a link too.
* A click switches to the address's section, opens its block, updates the panel and scrolls the map to it.

### Data inspector

For `.rdata`, `.data`, `.bss` and a `DATA` block in `.text`, a `DataView` over the ArrayBuffer the page already holds
reads the first bytes as integers and floats and scans 64 bytes for an ASCII string,
without a request.

### Hex dump

`formatBytes()` prints 16 bytes per line: an 8-digit hex offset, two groups of 8 hex bytes,
and the ASCII characters (`.` for a byte that does not print). A custom `hex` Highlight.js
language colors the offset (`^[0-9A-Fa-f]{8}`), the ASCII column (`\|.*\|$`) and the hex
bytes (`\b[0-9A-Fa-f]{2}\b`).

### Original DLL byte slicing

When a block is opened, the page:

1. Fetches the original binary as an ArrayBuffer (`/files/<target>/binary`). This is the largest response the page requests, so it waits for the first selection, and the pane says `Loading...` until the bytes arrive. The buffer is kept for the rest of the (path, build) pair, so a second selection costs nothing.
2. Calculates the file offset from the VA and the section.
3. Slices the bytes and formats them as a hex dump.

### Documentation

`extractDocs()` formats the note and blocker from the function's metadata row and accepts no
C source. Potato Mode uses the same fields, so an unavailable source file does not hide
stored documentation. Inline `NOTE`, `BLOCKER`, `ORIGIN` and `SOURCE` comments are ordinary
source text and are not a fallback.

## Coverage documents

Normal mode uses Rebrew's shared live reader. Explicit offline mode reads [portable coverage documents](https://github.com/maci0/rebrew/blob/main/docs/COVERAGE_DOCUMENT.md) through the same immutable schema. Unsupported versions and malformed documents are refused; existing unimported history blocks export overwrite.

### Derived values

`rebrew.coverage.toml` computes each of these once, at load, and recoverage reads the
result:

| Derived value | Computed in | From |
|---|---|---|
| `Section.buckets` (bytes per state), `covered_bytes`, `coverage_pct`, `cell_count` | `rebrew.coverage.toml.Section.__post_init__` | the section's cells |
| `Section.bucket_counts`, the served cell counts, `total_cells` and the `other` catch-all included | `rebrew.coverage.toml.Section.__post_init__` | the section's cells |
| `CoverageSnapshot.function_stats` (`total`, `covered_bytes`, `matched_bytes`, `total_bytes`, `by_status`, `by_module_counts`) | `rebrew.coverage.toml._derive_function_stats` | the stored code rows and the `.text` size |
| `CoverageSnapshot.functions_by_va`, the index every lookup and the search read | `CoverageSnapshot.__post_init__` | the `functions` array |

Recoverage defines two served values itself:

* `server._bucket_row` serves the bucket dict that `/stats`, `/data` and Potato Mode's map header read, as a copy of `Section.bucket_counts`. `other` is the producer's catch-all, so the buckets still add up to `total_cells`.
* `server._summary` rebuilds the catalog `summary`, which the writer does not store. `/stats` and `/data` serve it, so a change there changes a served payload. Its counts and byte sums come from the derived `Section` fields; only `totalFunctions`, which counts the function names the covered cells carry, still walks them.

Deriving these again per request would cost a pass over the largest section: 2-6 ms on a
40k-cell `.text`, once per `/stats`, `/data` and Potato render. `TestBucketReconciliation`
in `tests/test_server.py` checks the served rows against an independent per-cell walk.

### One response, one snapshot

`documents.load_all` returns the same snapshot objects for an unchanged directory and
re-reads only the documents a rebuild rewrote. The TOML parse persists across restarts as
JSON keyed by each document's sha256, and a cached parse goes through rebrew's schema
validation like a fresh one. A snapshot is frozen: every collection is a tuple or a
`MappingProxyType`. A handler that builds its answer from several collections therefore
reads them all from one build.

The readers are `api._target_snapshot` (`/stats`, `/data`, the function list, both lookup
routes, `/asm`, `/bytes`), `cli._open_targets` (`recoverage stats`, `export` and `check`)
and the whole `potato.render_potato` render, which takes longest. The lookup classes in
`tests/test_api.py` and `TestRenderIsPinnedToOneSnapshot` in `tests/test_potato.py` start a
rebuild from inside the read and require the answer to stay the first build's. The reader
skips an unreadable document with a warning that names the file, and the other targets keep
serving.

### Target failures

A configured target whose inputs cannot produce a valid view is unavailable,
with its failure reported beside healthy siblings. Target requests return a
structured 503 and never a zero coverage figure. Default CLI checks fail on
any unavailable target in scope. Explicit offline mode lists only its snapshot
targets and ignores unrelated project target declarations.

## Future ideas / TODOs

Planned:

* Minimap: the whole PE file at the side of the page.
* XREFs: cross-references for a VA (which functions call it, and which VAs it calls) and for data segments (which functions read or write this `.data` block).
* Diff view: the `rebrew diff` output for `NEAR` and `SIZE_MISMATCH` blocks.

Done:

* Jump table absorption: switch and jump table bytes next to a function count toward that function's size (rebrew `catalog/grid.py`).
* Parent function links: a data or thunk gap cell that starts where a function ends carries that function as `parent_function` (rebrew `catalog/grid.py`). Potato Mode's detail panel shows it.
* Ghidra label export: `rebrew coverage catalog --export-ghidra-labels` generates `ghidra_data_labels.json` from detected tables for round-trip sync.

# Potato Mode

Potato Mode is a plain HTML version of the dashboard for restricted or slow
clients. It works without JavaScript and without a stylesheet request, and it draws
the same lamp panel as the SPA in the dark set.

## Constraints

- The page makes no further request. It names the brand faces first and system stacks after them, declares no `@font-face`, and draws with whatever of them the machine has. Its icon and its lamps are data URIs.
- It has no JavaScript. Every control is a plain HTML form or link.
- It has one small embedded `<style>` and no `style=` attributes. `_PAGE_CSS` carries the layout that attributes cannot (the topbar row, the well, the key, the panes, the phone reflow) and `_lens_rules()` lights the cells. Every cell's color is still its `bgcolor`, so the map reads with the stylesheet ignored. The rules key on that `bgcolor`, because a page holds up to about 1,300 cells and a class on each would add to it.
- It has no halos. A shadow on every lit cell doubled the page's raster time on slow clients.
- It is HTML 5: `<!DOCTYPE html>`, `lang="en"`, `<meta charset="utf-8">`, and a viewport meta so phones render at device width instead of zooming out from a 980px canvas.
- `<h1>`, `<h2>` and `<h3>` carry the document outline. `tests/test_potato.py` checks that no `style=` attribute appears. Each cell's name includes its address range, so thousands of links are not all named "none".

## Features

- The full coverage map, with adjacent cells of one state merged into larger blocks
- Pages of 32 map rows. A real `.text` section is about 25k cells, which on one page is about 7.7 MB of table markup and 74k DOM nodes. `?page=N` navigates, and a selected `?idx=` opens its own page
- Section tabs (`.text`, `.data`, `.rdata`, `.bss`) and a target selector
- Several filters at once, and a search over function name, VA and symbol
- A segmented progress bar with coverage by status
- A color and a key entry for every cell state `rebrew.coverage.db` can write, shared with the SPA's `STATE_SLOTS` in `web/app/states.ts`. States that share an entry share its color and filter
- A detail panel for the selected cell, with the hex dump of the original bytes, the assembly from Capstone for `.text` cells, the data inspector for `.data`, `.rdata` and `.bss`, and global variables
- The note and blocker from the `MODULE.0xVA` metadata row, whether or not the source is available
- Markup that passes the W3C Nu HTML Checker

## URL parameters

| Parameter | Description | Example |
|----------|-------------|---------|
| `target` | Target binary | `?target=SERVER` |
| `section` | PE section | `?section=.text` |
| `filter` | Comma-separated filters; both renderers read and write it | `?filter=exact,reloc` |
| `idx` | Cell index | `?idx=42` |
| `search` | Search query | `?search=adler32` |
| `view` | `functions` renders the function list instead of the map | `?view=functions` |
| `sort` | Function list sort key (`name`, `va`, `size`, `status`) | `?sort=name` |
| `status` | Function list status filter | `?status=exact` |
| `page` | Map page (32 rows per page) | `?page=2` |

## Filters

Each filter link toggles its filter and keeps the others:

- `EXACT` shows only exact matches
- `RELOC` with `EXACT` on shows both
- `EXACT` again leaves only `RELOC`
- `All blocks` (`All functions` in the function list) removes every filter, and `Clear search` clears the search box

The keys are `exact`, `reloc`, `proven`, `near_match`, `stub`, `size_mismatch`,
`problem`, `library` and `padding`. A key stands for every cell state that shares
its entry: `exact` also keeps `verified` cells lit, `near_match` also keeps
`near_matching`, and `problem` stands for the ten failure states. The SPA packs
those states onto one cell state before painting, so the two renderers dim the
same cells. A status filter never dims an undocumented cell.

## Color scheme and styling

Cell states are the keys of `potato.COLORS`, spelled as `cells.state` spells them.

| Cell state | Role | Lamp | Mark |
| --- | --- | --- | --- |
| `exact`, `verified` | EXACT, lit | `#46d98c` | |
| `reloc` | RELOC, lit | `#4fc4c6` | dots |
| `proven` | PROVEN, lit | `#c9f5cf` | hatch |
| `near_match`, `near_matching` | NEAR steel blue | `#6377b3` | dots |
| `stub` | STUB gray | `#6f7d75` | |
| `size_mismatch` | Failure red | `#bd5a4d` | hatch |
| `drift`, `displaced`, `unchecked`, `compile_error`, `extract_error`, `invalid_va`, `missing_file`, `missing_size`, `skip`, `unknown` | Problem red | `#bd5a4d` | |
| `library` | LIBRARY mulberry | `#a1637a` | |
| `data` | Data blue | `#4f86a8` | |
| `thunk` | Thunk copper | `#a87348` | |
| `padding` | Panel line | `#24352d` | rule |
| `none` | Unlit glass | `#2b3e35` | |

Potato Mode spells the `lamp-*`, `panel-*` and dark `st-*` tokens as constants.
Cells use lamps; words use inks. Only a lit state has a gradient over its lamp. A
cell a filter or a search switches off keeps 17% of its lamp over the glass
(`_DIM_COLORS`), as on the dashboard. SIZE_MISMATCH and the problem states share one
red, and the hatch tells them apart. SIZE_MISMATCH has its own labeled filter in
both renderers and never renders as NEAR. LIBRARY identifies origin, and
verification remains separate. LIVE is activity only and is not a
verification-result entry in the key.

Page grounds, code backgrounds, borders and controls also follow the dark brand
tokens. Pane headings are type alone, with no status hue. The exact values live in
`potato.py` and the synchronized web token file, with parity tests guarding the
copies.

CLI color roles come from the synchronized `status_colors.py` export. Rich
and Click share the approved success, warning, failure and activity hues;
`--no-color`, `NO_COLOR`, `TERM=dumb`, pipes and JSON retain their opt-outs.
See the canonical brand standard in the sibling `ai.relumea.brand` checkout (`docs/brand/BRAND.md`, `cli-standard` section).

### Typography

- Body text: `Archivo, Arial, Helvetica Neue, Liberation Sans, sans-serif` (`SANS_FONT` in `potato.py`) for labels, headings and controls, matching the SPA's `--font-sans`. It takes the SPA's `--word-spacing-text` too; `pre` and every `<font>` in the code face reset it.
- Code and metadata values: `JetBrains Mono, Consolas, Liberation Mono, Courier New, monospace` (`MONO_FONT` in `potato.py`) for section tabs, filter labels, code blocks, hex values and VA addresses. Every value cell reads that one stack; a literal `Courier New` would paint a different face on the detail panel than on the tabs.

### Layout compared with the SPA

- Topbar: the logo, section tabs, search, target and the links to the function list and the dashboard share one row, which wraps in a narrow window.
- Summary: the coverage figure and the SPA's sentence, then the progress bar in a glass housing. The bar's figures are the image's alt text.
- Key: one lamp, word and count per state (`#filters`), each the link that toggles that state's filter, then the states no filter isolates as plain text.
- Well: the section name, address range, size and block count are engraved over the map, and paging and the caption are under it. Pointing at or focusing a cell prints its range and state at the foot of the window, in CSS alone.
- Map cells: a 26px lattice, from `_CELL_SIZE`, which feeds `cell_w` and `cell_h` in `_render_coverage_map`. Every cell is a link, so the constant comes from WCAG 2.2 SC 2.5.8's 24x24 pointer target. With a 2px gap a column is 28px, so `_MAX_RENDERED_COLUMNS` (40) columns are 1122px and fit a 1280px window; at 40 columns the lattice is stretched to the well. Under 75rem the cells flow and wrap to the width there is, so a phone shows the same blocks in more rows and the page never scrolls sideways.
- Selected cell: `#sel` on the `<td>` draws a ring around the cell. Prev, Next and the Parent link land on it; a click on a cell lands on the panel.
- Detail panel: the block's facts as one table in columns, then source, assembly and bytes side by side where there is room for them and stacked where there is not.
- Code panes: `bgcolor="{CODE_BG_COLOR}"` (`#0c1713`, the `code` token) on their `<td>`s.

## Implementation

Potato Mode uses [Bottle](https://bottlepy.org/) for both the dev server and HTML templating:

- `server.py`: the shared Bottle application (`app`: hooks, auth, error handlers, CORS preflight catch-all), compression (brotli, zstd, gzip), coverage snapshot helpers, DLL loading, target resolution and response utilities. An opened source file's ETag is hashed from the file once (`_opened_file_etag`) and reused until that file's bytes change.
- `disasm.py`: the optional capstone capability, with the probe, the thread-local `Cs` handle, the per-slice memo and its invalidation hook. The probe imports capstone once and memoizes the result, because `find_spec` finds a distribution on the path without loading it, and a wrong-architecture wheel or a missing `libcapstone.so` fails only on load. Both renderers use that result: a broken extra answers 501 with the reason (`/asm`) or omits the panel (Potato Mode), and `/api/health` lists the extra only when it works. The module reads target bytes through `server.load_dll`.
- `regen.py`: `load_project_coverage(refresh=True)`, shared by the CLI and API refresh. It reports per-target errors and refuses explicit offline mode. The only file it writes is the cross-process regen lock beside `rebrew-project.toml`.
- `api.py`: the REST API routes (`/api/*`), with `@app.get` and `@app.post` decorators and `request` globals.
- `ui.py`: `/` and the static files. The inlined shell is compressed once per accepted-encoding set under `INDEX_LOCK` and served from `CACHED_INDEX_COMPRESSED` as `(body, encoding, etag)`. The standalone assets (`app.js`, `style.css`, `print.css`, `favicon.svg`, `highlight.js`) take the same smallest-wins compression, memoized per `(filename, accepted-encoding set)` in `_STATIC_CACHE`. They fall through to `static_file()` only when the client advertises no supported encoding, so Range and `If-Modified-Since` work there. The four `.woff2` faces are always served as they are, because a woff2 is already brotli inside and a second pass makes it larger.
- `webapp.py`: the composition root. It imports `api`, `ui` and `potato` so their routes mount on the shared `app`, and the CLI serves this module.
- `potato.py`: the `/potato` route and its renderer. The markup uses Bottle's `SimpleTemplate` engine; only the route handler touches the Bottle web server.

`_UNGATED_ASSETS` in `server.py` lists the five static files served without the token:
`archivo.woff2`, `archivo-display.woff2`, `jetbrains-mono.woff2`, `favicon.svg` and
`og-image.svg`. The 401 page and the browser error page (`server._html_error`) draw
with them before any credential arrives.

### Templates

Two compiled `SimpleTemplate` instances hold the HTML layout:

| Template | Purpose |
|----------|---------|
| `_PAGE_TPL` | Full page: topbar, section tabs, summary, key, well and map, panel container |
| `_PANEL_TPL` | Detail panel: block and function details, annotations, source code, assembly, hex dump, data inspector, globals |

Templates use `% for`, `% if` and `% end` for control flow and `{{!expr}}` for raw HTML
output. Snapshot reads, cell merging, statistics and syntax highlighting stay in Python.
Merging adjacent same-state cells within a row, dimming and selection are too complex for
template loops, and Pygments' `<font color>` tags come from iterating over lexer output.

A filter dims cells and removes none, because position in the map is address.

## Testing

```bash
uv run --frozen --extra dev python -m pytest tests/test_potato.py -v
```

This suite covers every section (`.text`, `.data`, `.rdata`, `.bss`), single and combined
filters, cell selection at various indices, and invalid or unknown parameters.

`bun run lint:html` (`tools/lint_html.py`) validates the HTML: the static assets, the
served SPA shell and Potato Mode page, the 401 page, and three Potato fallback documents
(the 503 for an unreadable coverage directory, the 500 for a failed render, and the "no
data for target" page). A fetch does not reach those three, so the linter writes them out
from their module constants. They have no retro markup, so they are checked strictly,
without the obsolete-element filter the served Potato page gets.

The Playwright tests compare both renderers in a browser:

```bash
uv run --frozen --extra dev python -m pytest tests/test_playwright.py
```
