# User stories and workflow diagrams

One story per workflow, each with the acceptance criteria the shipped code
meets. [DESIGN.md](DESIGN.md) describes how the dashboard is built and
[THREAT_MODEL.md](THREAT_MODEL.md) its attack surface. Last verified against the
code: 2026-12-25.

## Personas

| Persona | Description |
|---------|-------------|
| RE Dev | A reverse engineer who decompiles functions and inspects match results |
| AI Operator | Runs AI-assisted batch pipelines and checks coverage between runs |
| Project Lead | Sets up projects, reviews progress, manages targets across binaries |
| Contributor | New team member learning the workflow and the codebase |

## 1. Launching the dashboard

> **As an RE Dev**, I want to start the coverage dashboard from my project directory so that I can visually inspect progress without reading raw JSON.

### Acceptance criteria
- `recoverage serve` serves a local web dashboard on port 8001
- The dashboard opens in the default browser; `--no-open` turns that off
- The server finds the containing Rebrew project from the working directory and reads its live canonical inputs. A target that fails is listed with its error beside the healthy ones
- `--regen` refreshes at once without writing coverage files. Ordinary reads detect changed inputs on their own. Offline mode (`RECOVERAGE_SNAPSHOTS`) refuses a refresh

```mermaid
graph TD
    A["Rebrew project inputs"] --> B["recoverage serve"]
    B --> C["Shared live reader"]
    C --> D["Dashboard or explicit target errors"]
```

## 2. Exploring the coverage map

> **As an RE Dev**, I want a map where each block stands for a run of bytes in the binary so that I can see which areas are matched, partially matched, or still stubs.

### Acceptance criteria
- Blocks are colored by state: `EXACT` (green), `RELOC` (cyan, dotted), `PROVEN` (pale mint, hatched), `NEAR` (steel blue, dotted), `STUB` (gray), `SIZE_MISMATCH` (red, hatched), problem (red), library (mulberry), padding (dark, with a line across it), undocumented (dark). Data and thunk blocks are dark with a rim
- A `ResizeObserver` fits the lattice to the width again when it changes: the largest pitch up to 24px that keeps the whole section inside 58% of the window's height, down to 3px. When that takes the pitch below 12px (14px under 700px), a `Whole section` / `Single blocks` switch holds the larger size and lets the map grow down the page
- Section tabs (`.text`, `.rdata`, `.data`, `.bss`) switch without a new layout pass, because layouts are cached
- A section's cells are fetched on first visit; the map area says the cells are loading, and a failed fetch says what went wrong and offers a Retry
- The readout under the map names the state, range, length and function of the block under the pointer
- Each section is one canvas, and only the section on screen repaints

```mermaid
graph TD
    A["Dashboard loaded"] --> B["Fetch /api/targets/<target>/data"]
    B --> C["Parse sections<br/>.text, .rdata, .data, .bss"]
    C --> D["Build per-section layout<br/>(cell rects + hit-map, cached)"]
    D --> E["Paint the active section<br/>onto its canvas"]

    E --> F["Click section tab"]
    F --> G["Paint the cached layout<br/>of the new section"]
    G --> H["Tab switched<br/>(no re-layout, no per-cell DOM)"]

    E --> I["Container resize"]
    I --> J["Relayout: fit the pitch<br/>and column count to the well"]

    style A fill:#dbeafe,stroke:#3b82f6,color:#1e3a5f
    style H fill:#d1fae5,stroke:#059669,color:#065f46
    style J fill:#d1fae5,stroke:#059669,color:#065f46
```

## 3. Inspecting a function

> **As an RE Dev**, I want to click a block and see the function's metadata, C source, disassembly, and hex dump side by side so that I can judge the match without leaving the dashboard.

### Acceptance criteria
- The panel shows VA, size, offset, symbol, status, module, compiler flags and kind, and the date of the last check
- C source is fetched from the project files and syntax-highlighted
- Capstone disassembles the block on demand (`/api/targets/<target>/asm`). For a binary that is not x86 or x86-64 the pane says so
- Original bytes are a hex dump, 16 bytes per line. A data block shows its first 256 bytes and the number left
- "Copy VA" and "Copy symbol" are in the panel head, and each pane has its own Copy button
- Open shows a pane in a dialog

```mermaid
sequenceDiagram
    participant U as User
    participant Grid as Grid (canvas hit-test)
    participant Panel as Detail panel
    participant API as /api/targets/{target}/functions/{va}
    participant ASM as /api/targets/{target}/asm

    U->>Grid: Click cell
    Grid->>API: GET /api/targets/{target}/functions/{va}
    API-->>Panel: Metadata + C source
    Panel->>Panel: Render metadata grid
    Panel->>Panel: Highlight C source

    U->>Panel: Scroll to ASM section
    Panel->>ASM: GET /api/targets/{target}/asm?va=...&size=...
    ASM-->>Panel: Disassembly text
    Panel->>Panel: Highlight ASM + linkify addresses

    Panel->>Panel: Slice DLL ArrayBuffer → hex dump
    Panel->>Panel: Extract annotations (NOTE, BLOCKER)
```

## 4. Filtering by match status

> **As a Project Lead**, I want to filter the map by match status so that I can find the stubs that still need work.

### Acceptance criteria
- The row of pills above the map is the filter: `All blocks`, then `EXACT`, `RELOC`, `PROVEN`, `NEAR`, `STUB`, `SIZE_MISMATCH`, `PROBLEM`, `LIBRARY` and `PADDING`
- Several filters can be on at once
- Blocks that do not match stay in place at 17% of their color, without a halo
- Filtering is a second alpha pass over the same rectangles, with no per-cell DOM and no CSS class toggling
- Each pill is reachable by keyboard and carries `aria-pressed`. It is the only filter control for its state
- The set is written to the URL as `?filter=`

```mermaid
graph TD
    A["Click a state's pill"] --> B["Toggle the state in<br/>the filters Set"]
    B --> C["Repaint from cached cell rects<br/>with globalAlpha 0.17"]

    E["Click 'All blocks'"] --> F["Clear all filters"]
    F --> C

    C --> I["Blocks keep their place<br/>(dimmed, not removed)"]

    style A fill:#dbeafe,stroke:#3b82f6,color:#1e3a5f
    style E fill:#dbeafe,stroke:#3b82f6,color:#1e3a5f
    style I fill:#d1fae5,stroke:#059669,color:#065f46
```

## 5. Searching for functions

> **As a Contributor**, I want to search for a function by name, VA, or symbol so that I can find it without scrolling through thousands of blocks.

### Acceptance criteria
- Search matches against function name, VA (hex), and symbol (case-insensitive)
- Matching is derived on each render from the payload's `search_index`, so a keystroke updates the map without a request
- Blocks that do not match are dimmed
- The field shows the live match count at its end. The match list opens with a
  line that names the query and, when nothing matched, says what to do. Neither
  grows the topbar. A Clear button inside the field empties it, and `Escape` does
  the same from inside the box. A screen reader hears the same line through a
  live region
- The matches are listed under the box in address order, capped at 20 with a
  count of the rest. Picking a row jumps to its block
- Enter jumps to the first match, selecting the block or jumping to its VA when the match is in another section
- Clearing the search lights every block again

```mermaid
graph TD
    A["Type in search box"] --> B["Derive the matching name set<br/>(name, VA, symbol)"]
    B --> C{"Any matches?"}
    C -->|Yes| D["Dim unmatched blocks"]
    C -->|Yes| E["List the matches under the box<br/>(address order, capped)"]
    C -->|No| F["Status line: no matches,<br/>search by VA"]

    E --> I["Click a row: jump to its block"]

    G["Click Clear, or press Escape"] --> H["Empty the query<br/>restore all cells"]

    style A fill:#dbeafe,stroke:#3b82f6,color:#1e3a5f
    style E fill:#d1fae5,stroke:#059669,color:#065f46
    style H fill:#d1fae5,stroke:#059669,color:#065f46
    style I fill:#d1fae5,stroke:#059669,color:#065f46
    style C fill:#fef3c7,stroke:#d97706,color:#92400e
```

## 6. Following addresses

> **As an RE Dev**, I want to click a hex address in the disassembly to jump to the block it names so that I can walk a call chain without a second lookup. (There is no cross-reference view for data segments yet; see [DESIGN.md](DESIGN.md#future-ideas--todos).)

### Acceptance criteria
- Hex addresses in ASM (e.g. `0x10003DA0`) are rendered as clickable `<a>` links
- VA field in the metadata grid is also a clickable link
- Clicking an address switches to the correct section tab
- The block is selected, the detail panel updates, and the map scrolls it into view

```mermaid
graph TD
    A["View ASM for<br/>function at 0x10001000"] --> B["ASM contains call to<br/>0x10003DA0"]
    B --> C["Click linked address<br/>0x10003DA0"]
    C --> D["Resolve VA to<br/>section + cell index"]
    D --> E["Switch to correct<br/>section tab"]
    E --> F["Select target cell<br/>in grid"]
    F --> G["Update the panel<br/>with the new function"]
    G --> H["Smooth scroll grid<br/>to bring cell into view"]

    style A fill:#dbeafe,stroke:#3b82f6,color:#1e3a5f
    style H fill:#d1fae5,stroke:#059669,color:#065f46
```

## 7. Switching between targets

> **As a Project Lead**, I want to switch between targets (e.g. server.dll, client.exe) in a single dashboard session so that I can compare coverage across binaries.

### Acceptance criteria
- The target selector lists what `/api/targets` returns
- The choice is kept in the URL (`?target=XXX`) and `localStorage`
- Switching targets fetches the new data, rebuilds the maps and resets the panel
- The page shows a loading state on first paint only; a target switch rebuilds in place

```mermaid
graph TD
    A["Open dashboard"] --> B["GET /api/targets"]
    B --> C["Populate target<br/>dropdown selector"]
    C --> D["Load default target<br/>(from URL or localStorage)"]
    D --> E["Fetch /api/targets/<target>/data"]
    E --> F["Build the map + summary"]

    G["Select different target<br/>from dropdown"] --> I["Fetch new target data"]
    I --> J["Rebuild the map<br/>+ update the summary"]
    J --> K["Persist selection to<br/>URL + localStorage"]

    style A fill:#dbeafe,stroke:#3b82f6,color:#1e3a5f
    style F fill:#d1fae5,stroke:#059669,color:#065f46
    style K fill:#d1fae5,stroke:#059669,color:#065f46
```

## 8. Reading the coverage summary

> **As a Project Lead**, I want the coverage figures and the per-status breakdown above the map so that I can track decompilation progress without counting blocks.

### Acceptance criteria
- The line above the map reads `<coverage %> of .text covered, <matched> of <total> functions matched (EXACT or RELOC, library functions included)`, then gives the figure for the section on screen (left out on `.text` when it repeats the headline). Under it is one pill per block state with its count
- Every figure is the one `/stats` serves, so the summary and the map cannot disagree. Potato Mode prints the same two lines from the same payload
- "Matched" counts `EXACT` and `RELOC` functions only. `PROVEN` counts as covered but not as byte-matched, because it records semantic equivalence. A library function with either verdict is matched
- The pills count blocks of the section on screen, with a library function's blocks under `LIBRARY`, so `EXACT` plus `RELOC` there differs from the matched figure. The pill that clears the filter is named "All blocks" for that reason
- Each pill is also the filter for its state (see story 4)
- The figures are derived at load from the stored cells and functions. During a rebuild the line says the numbers are on their way

```mermaid
graph LR
    subgraph "Pills above the map"
        E["EXACT 42"]
        R["RELOC 18"]
        M["NEAR 15"]
        S["STUB 25"]
    end

    E -->|Click| FE["Toggle filter: exact"]
    R -->|Click| FR["Toggle filter: reloc"]
    M -->|Click| FM["Toggle filter: near_match"]
    S -->|Click| FS["Toggle filter: stub"]
```

> The diagram shows four example counts. The row has a pill for every state a filter can isolate. Potato Mode also draws a segmented bar from the same `/stats` payload.

## 9. Switching themes

> **As a Contributor**, I want to switch between dark and light themes so that I can read the dashboard in a dark or a bright room.

### Acceptance criteria
- Both themes are the relumea light and dark tokens; no component branches on the theme
- With no stored choice, the theme follows `prefers-color-scheme`
- The topbar's "Dark theme" / "Light theme" button sets `data-theme` on `<html>`
- The choice is persisted to `localStorage` (`recoverage_theme`)

```mermaid
graph TD
    A["Dashboard loads"] --> B{"localStorage<br/>has theme?"}
    B -->|Yes| C["Apply saved theme"]
    B -->|No| D{"prefers-color-scheme<br/>= dark?"}
    D -->|Yes| E["Apply dark mode"]
    D -->|No| F["Apply light mode"]

    G["Click Dark theme /<br/>Light theme"] --> H["Set data-theme<br/>on html"]
    H --> I["light-dark() tokens<br/>switch every color"]
    I --> J["Save to localStorage"]

    style A fill:#dbeafe,stroke:#3b82f6,color:#1e3a5f
    style J fill:#d1fae5,stroke:#059669,color:#065f46
    style B fill:#fef3c7,stroke:#d97706,color:#92400e
    style D fill:#fef3c7,stroke:#d97706,color:#92400e
```

## 10. Using Potato Mode

> **As a Contributor**, I want a plain HTML page without JavaScript so that I can read coverage in a restricted browser, or over SSH in a text browser.

### Acceptance criteria
- Served at `/potato`
- No JavaScript and no external stylesheet. HTML attributes give most colors and borders, and one embedded stylesheet holds the brand tokens and the focus indicators
- It has the SPA's map, filters, search, section tabs, detail panel, data inspector, hex dump, assembly, globals and target selector
- The grid is paginated (32 rows per page, `?page=N`); a real `.text` section is ~25k cells, which unpaginated is ~7.7 MB of table markup
- `?view=functions` renders the function list (`?sort=name|va|size|status`, `?status=`) instead of the grid
- Several filters can be on at once, through URL parameters
- The markup passes the W3C Nu HTML Checker
- Pygments highlights the source on the server, as `<font>` tags

```mermaid
graph TD
    A["Navigate to /potato"] --> B["Server renders full<br/>HTML page (no JS)"]
    B --> C["Grid, tabs, filters<br/>all server-rendered"]

    D["Click filter button"] --> E["Server builds new URL<br/>with toggled filter params"]
    E --> F["Full page reload<br/>with updated grid"]

    G["Click grid cell"] --> H["Server re-renders page<br/>with detail panel"]
    H --> I["C source highlighted<br/>by Pygments (server-side)"]
    I --> J["Assembly via Capstone<br/>(server-side)"]

    style A fill:#dbeafe,stroke:#3b82f6,color:#1e3a5f
    style C fill:#d1fae5,stroke:#059669,color:#065f46
    style J fill:#d1fae5,stroke:#059669,color:#065f46
```

## 11. Live regeneration

> **As an AI Operator**, I want to rebuild the data from the dashboard so that I can refresh coverage after an overnight batch run without restarting the server.

### Acceptance criteria
- The Regenerate button in the topbar has a 5-second cooldown
- It reads *Regenerating...* and is disabled while the run lasts
- The server has its own 5-second cooldown and one lock around regen, so a second caller gets `429`
- `POST /api/regen` refreshes the shared live view without writing coverage files; the cross-process regen lock is the only file written
- The button sends a fresh `Idempotency-Key` per click. A key whose run already completed is answered from a bounded ledger (`{"ok": true}`, `Idempotent-Replay: true`), and a failed run is not recorded
- Only a loopback client can start a run
- The dashboard reloads its data when the run ends
- An unchanged view answers `304 Not Modified` to a request with its `ETag`

```mermaid
sequenceDiagram
    participant U as User
    participant UI as Dashboard
    participant Server as recoverage server
    participant Rebrew as rebrew (in-process)

    U->>UI: Click Regenerate button
    UI->>UI: Disable button, show Regenerating...
    UI->>Server: POST /api/regen
    Server->>Server: Verify localhost origin

    Server->>Rebrew: load_project_coverage(refresh=True)
    Rebrew-->>Server: Immutable view or target failures
    Note over Server: Read-only; no generated files

    Server-->>UI: 200 OK
    UI->>Server: GET /api/targets/<target>/data
    Note over Server: ETag follows project inputs
    Server-->>UI: Fresh JSON payload
    UI->>UI: Rebuild the map + summary
```

## 12. Inspecting data sections

> **As an RE Dev**, I want a data inspector for `.rdata`, `.data`, and `.bss` blocks so that I can read raw bytes as integers, floats, and strings without a separate hex editor.

### Acceptance criteria
- The data inspector replaces the assembly pane outside code sections
- It reads the bytes as int8, uint8, int16, uint16, int32, uint32, float32, float64 and an ASCII string
- It reads the original binary the page already holds, so it makes no request of its own
- The hex dump stays beside it
- Global variables show their declaration and linked source files

```mermaid
graph TD
    A["Click cell in<br/>.rdata / .data / .bss"] --> B["Fetch function/global<br/>details from API"]
    B --> C{"Is it a<br/>global variable?"}
    C -->|Yes| D["Show declaration<br/>and source files"]
    C -->|No| E["Show function metadata"]

    D --> F["Data inspector"]
    E --> F

    F --> G["Slice DLL ArrayBuffer<br/>at file offset"]
    G --> H["DataView interprets bytes"]
    H --> I["int8 / uint8<br/>int16 / uint16<br/>int32 / uint32<br/>float32 / float64<br/>ASCII string"]

    G --> J["Format hex dump<br/>(16 bytes/line)"]

    style A fill:#dbeafe,stroke:#3b82f6,color:#1e3a5f
    style I fill:#d1fae5,stroke:#059669,color:#065f46
    style J fill:#d1fae5,stroke:#059669,color:#065f46
    style C fill:#fef3c7,stroke:#d97706,color:#92400e
```

## 13. Opening code in a dialog

> **As an RE Dev**, I want to open the C source, assembly, or hex dump in a large dialog so that I can read long functions.

### Acceptance criteria
- Each pane has an "Open" button
- The dialog is centered over a dimmed page, without a `backdrop-filter`
- It has its own Copy button
- The Close button, Escape and a click outside close it, and focus returns to the button that opened it
- It is a native `<dialog>` opened with `showModal()` and portaled into `document.body`, so the browser makes the page behind it inert and keeps Tab inside it

```mermaid
graph TD
    A["Viewing a function<br/>in the panel"] --> B["Click 'Open' on<br/>the C source pane"]
    B --> C["Dialog opens"]
    C --> D["Full code displayed<br/>with syntax highlighting"]
    D --> E{"User action?"}
    E -->|"Copy"| F["Copy to clipboard"]
    E -->|"Close / Esc"| G["Dialog closes"]
    E -->|"Click backdrop"| G

    style A fill:#dbeafe,stroke:#3b82f6,color:#1e3a5f
    style F fill:#d1fae5,stroke:#059669,color:#065f46
    style G fill:#d1fae5,stroke:#059669,color:#065f46
    style E fill:#fef3c7,stroke:#d97706,color:#92400e
```

## 14. Responsive layout

> **As a Contributor**, I want the dashboard to adapt to narrow screens so that I can use it on a laptop without horizontal scrolling.

### Acceptance criteria
- The map takes the full width and the detail panel is under it at every width
- The panel's panes are one column, two from 64rem and three from 84rem. In a window at least 84rem wide and 54rem tall the panel is held at the foot of the window
- Blocks stay whole-pixel squares at every width; under 700px the `Single blocks` pitch rises from 12px to 14px
- Every scrolling region gets the thin scrollbar in `--color-border-strong`, so it follows the theme

```mermaid
graph TD
    A["Browser viewport"] --> B{"Width?"}
    B -->|Under 64rem| C["Panes in one column"]
    B -->|64rem to 84rem| D["Panes in two columns"]
    B -->|84rem and up| E["Panes in three columns"]
    E --> F["Panel docked when the window<br/>is also 54rem tall"]
    A --> G["ResizeObserver fits<br/>the map to the width"]

    style A fill:#dbeafe,stroke:#3b82f6,color:#1e3a5f
    style C fill:#d1fae5,stroke:#059669,color:#065f46
    style D fill:#d1fae5,stroke:#059669,color:#065f46
    style E fill:#d1fae5,stroke:#059669,color:#065f46
    style F fill:#d1fae5,stroke:#059669,color:#065f46
    style G fill:#d1fae5,stroke:#059669,color:#065f46
    style B fill:#fef3c7,stroke:#d97706,color:#92400e
```

## 15. Viewing source files

> **As an RE Dev**, I want to click source links in the detail panel to open the `.c` files so that I can compare the dashboard with the decompiled code.

### Acceptance criteria
- Source links and source fetches use `/files/<target>/source/<file>`; the server resolves the target's source root and rejects paths outside it
- The server serves configured target files only within the project; the fixed `/src/*` and `/original/*` routes are also contained
- The original binary comes from `/files/<target>/binary`, as an ArrayBuffer cached by `useOriginalBinary` against the resolved path
- A section with no file backing (or a `.bss` block) has no bytes to slice, and the hex pane says so
- The file offset is calculated from the VA and the section metadata

```mermaid
graph TD
    A["Click source link<br/>in detail panel"] --> B["GET /files/server.dll/source/<br/>func_00401000.c"]
    B --> C["Server resolves path<br/>(path-traversal safe)"]
    C --> D["Serve file from<br/>project directory"]

    E["Panel needs hex dump"] --> F["GET /files/server.dll/<br/>binary"]
    F --> G["DLL loaded as<br/>ArrayBuffer (cached)"]
    G --> H["Calculate file offset<br/>from VA + section info"]
    H --> I["Slice bytes<br/>format hex dump"]

    style A fill:#dbeafe,stroke:#3b82f6,color:#1e3a5f
    style D fill:#d1fae5,stroke:#059669,color:#065f46
    style I fill:#d1fae5,stroke:#059669,color:#065f46
```

## 16. First load in one response

> **As an AI Operator**, I want the dashboard shell to arrive in one response so that the page appears over a high-latency connection without waiting for a render-blocking subresource.

### Acceptance criteria
- One response holds the HTML, the built stylesheet and the built bundle
- `rcssmin` minifies the CSS. Vite has already minified the bundle, which is inlined unchanged
- The response is 45,205 B in brotli, 48,252 B in zstd and 52,248 B in gzip. `make payload-budget` measures all three from the committed bundle. This is larger than RFC 6928's initial congestion window
- The limit is 90,000 bytes (`ui._TCP_CWND_BUDGET`). Past it, `ui._check_payload_budget` logs the overage and `tests/test_api.py` fails
- The server sends the smallest encoding the request's `Accept-Encoding` allows
- Highlight.js is a second bundle, `/highlight.js`, served by the dashboard and loaded the first time a code pane renders. No CDN is involved
- `AbortController` cancels the requests of a block the reader has already left
- An unchanged shell or coverage view answers `304 Not Modified`

```mermaid
graph TD
    A["Browser requests /"] --> B["Server reads<br/>index.html + style.css<br/>+ app.js (built bundle)"]
    B --> C["Inline all into<br/>single HTML document"]
    C --> D["Minify CSS (rcssmin)"]
    D --> E{"Which encodings does<br/>Accept-Encoding accept?"}
    E -->|zstd| F["Zstandard compress"]
    E -->|br| G["Brotli compress"]
    E -->|gzip| H["Gzip compress"]
    F --> I["Smallest accepted body wins<br/>(45,205 B brotli)"]
    G --> I
    H --> I
    I --> J["Browser parses + renders<br/>UI shell in first paint"]

    style A fill:#dbeafe,stroke:#3b82f6,color:#1e3a5f
    style J fill:#d1fae5,stroke:#059669,color:#065f46
    style E fill:#fef3c7,stroke:#d97706,color:#92400e
```

## 17. Serving beyond the loopback interface

> **As a Project Lead**, I want the dashboard to refuse unauthenticated access when I expose it beyond my own machine, so that a shared network cannot read the decompilation data.

### Acceptance criteria
- `serve` binds `127.0.0.1` by default. A non-loopback `--bind` needs both `--allow-remote` and a token, or the server refuses to start
- With `--token <secret>`, requests must carry the secret as `Authorization: Bearer`, as `?token=`, or as the `recoverage_token` cookie the index route sets when the browser opens `/?token=<secret>` once. CORS preflights and the five static files the token page names are exempt
- An unauthenticated browser gets a 401 HTML page saying to append `?token=`, which never repeats the token. An unauthenticated API client gets the normal `{error, code, detail}` JSON envelope. Repeated failed tokens are throttled to `429` with `Retry-After`
- `--cors` is allowlist-only through repeatable `--cors-origin` flags; the wildcard is never emitted
- Each of `RECOVERAGE_BIND`, `RECOVERAGE_ALLOW_REMOTE`, `RECOVERAGE_CORS`, `RECOVERAGE_CORS_ORIGIN` and `RECOVERAGE_TOKEN` supplies the default for its flag, and the flag still wins; a malformed value exits 2 naming the variable

```mermaid
graph TD
    A["serve --bind 0.0.0.0 --token SECRET"] --> B{"--allow-remote given?"}
    B -->|No| C["Refuse to start"]
    B -->|Yes| D["Serve on every interface"]
    D --> E{"Request carries<br/>the token?"}
    E -->|Bearer / ?token= / cookie| F["Served"]
    E -->|No, browser asks HTML| G["401 page:<br/>append ?token="]
    E -->|No, API client| H["401 JSON envelope<br/>(429 once throttled)"]

    style C fill:#fee2e2,stroke:#ef4444,color:#7f1d1d
    style F fill:#d1fae5,stroke:#059669,color:#065f46
    style A fill:#dbeafe,stroke:#3b82f6,color:#1e3a5f
    style B fill:#fef3c7,stroke:#d97706,color:#92400e
```

## End-to-End Dashboard Workflow

> **As an RE Dev**, I want to go from project setup to visual coverage tracking in a single workflow.
## Planned

[DESIGN.md](DESIGN.md#future-ideas--todos) lists the planned work: a minimap, data-segment XREFs and a diff view.

## From project setup to coverage

> **As an RE Dev**, I want to go from project setup to a coverage map in one workflow.

## End-to-End Dashboard Workflow

> **As an RE Dev**, I want to go from project setup to visual coverage tracking in a single workflow.

```mermaid
graph LR
    subgraph "Phase 1: Project inputs"
        A["Canonical metadata and source"] --> B["Binary, inventory and link evidence"]
        B --> C["Shared live view"]
    end

    subgraph "Phase 2: Dashboard launch"
        C --> E["recoverage serve"]
        E --> F["SPA dashboard<br/>or /potato"]
    end

    subgraph "Phase 3: Exploration"
        F --> G["Browse the map"]
        G --> H["Click a block"]
        H --> I["Inspect function"]
        I --> J["Follow an address link<br/>in the disassembly"]
        J --> H
    end

    subgraph "Phase 4: Iteration"
        K["Fix a function<br/>in src/"] --> L["Click Regenerate"]
        L --> M["Refresh the live view"]
        M --> G
    end

    style A fill:#dbeafe,stroke:#3b82f6,color:#1e3a5f
    style F fill:#d1fae5,stroke:#059669,color:#065f46
    style J fill:#fef3c7,stroke:#d97706,color:#92400e
```
