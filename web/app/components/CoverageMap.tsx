import type { TargetedKeyboardEvent } from "preact";
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "preact/compat";

import type { Section } from "@/api";
import { Button } from "@/components/ui/button";
import {
  DEFAULT_GRID_COLUMNS,
  MAX_GRID_COLUMNS,
  hitTest,
  layoutSection,
  packSection,
  type Geometry,
  type Packed,
} from "@/grid/pack";
import { count, foldCellName, hex, isolate, isRtl, listJoin } from "@/lib/format";
import { MARK_CLASS, PALETTE_VARS, STATE_LABEL, dimSummary, isDimmed, type Mark } from "@/states";

/** Rows PageUp/PageDown walk at once: a screenful of the lattice, so crossing
 * a tall section takes page presses rather than one cell at a time. */
const PAGE_ROWS = 10;

/** The roving tab stop's next cell for a key, or null when the key is not a
 * navigation key. Home and End are the lattice's own ends; PageUp/PageDown
 * move by screenfuls of rows, the pace the arrow keys cannot reach on a
 * section with tens of thousands of cells. */
function stepFor(key: string, index: number, cols: number, last: number, rtl = false): number | null {
  switch (key) {
    case "ArrowRight": {
      return rtl ? index - 1 : index + 1;
    }
    case "ArrowLeft": {
      return rtl ? index + 1 : index - 1;
    }
    case "ArrowDown": {
      return index + cols;
    }
    case "ArrowUp": {
      return index - cols;
    }
    case "PageDown": {
      return index + cols * PAGE_ROWS;
    }
    case "PageUp": {
      return index - cols * PAGE_ROWS;
    }
    case "Home": {
      return 0;
    }
    case "End": {
      return last;
    }
    default: {
      return null;
    }
  }
}

/** A colour token as the canvas can use it. The tokens are `light-dark()`
 * pairs, and the build may rewrite those into variables that only resolve on
 * a property, so the raw custom property is not a colour a 2D context parses.
 * Set on the probe's `color`, the browser resolves it for the current theme
 * and hands back `rgb()`. */
function resolveColour(probe: HTMLElement, token: string): string {
  probe.style.color = `var(${token})`;
  return getComputedStyle(probe).color;
}

/** Device pixels per CSS pixel the canvas is drawn at, capped so a 3x screen
 * does not triple the backing store of a 39k-cell map. */
const MAX_CANVAS_SCALE = 2;

/** The reduced-motion query, created once: `scrollCell` runs on every
 * arrow-key move. A cached MediaQueryList still reads live `.matches`, so
 * the answer is the same as a fresh query per move. */
let reducedMotionQuery: MediaQueryList | null | undefined = undefined;

function prefersReducedMotion(): boolean {
  if (reducedMotionQuery === undefined) {
    reducedMotionQuery = window.matchMedia?.("(prefers-reduced-motion: reduce)") ?? null;
  }
  return reducedMotionQuery?.matches === true;
}

function canvasScale(): number {
  const ratio = window.devicePixelRatio || 1;
  // `devicePixelRatio` is positive in every browser, but the result feeds a
  // canvas size and a `1 / scale` pattern transform: a zero, negative or
  // non-finite ratio (a stubbed or zoom-broken host) would size the backing
  // store at zero or negative pixels and flip the pattern, blanking the map
  // silently. Fall back to 1 rather than trusting the ratio's sign.
  return Number.isFinite(ratio) && ratio > 0 ? Math.min(MAX_CANVAS_SCALE, ratio) : 1;
}

/** The mark tile, in CSS px: the `mark-*` utilities in index.css draw the
 * same 1px ink on the same tile. */
const MARK_TILE_PX = 4;
const MARK_DOT_RADIUS_PX = 0.75;

/** A verdict mark as a repeating canvas pattern in `ink`, or null for a slot
 * with no mark. The tile is drawn at the canvas scale and mapped back, so the
 * 1px lines stay sharp on a 2x screen. */
function markPattern(
  ctx: CanvasRenderingContext2D,
  mark: Mark,
  ink: string,
  scale: number,
): CanvasPattern | null {
  if (mark === "") {
    return null;
  }
  const tile = document.createElement("canvas");
  // Low devicePixelRatio (deep zoom-out, e.g. 0.1) rounds 4*scale to 0, which
  // would make a zero-size tile and blank every mark; floor at 1px like the
  // main canvas sizing below.
  tile.width = Math.max(1, Math.round(MARK_TILE_PX * scale));
  tile.height = tile.width;
  const pen = tile.getContext("2d");
  if (pen === null) {
    return null;
  }
  pen.scale(scale, scale);
  pen.fillStyle = ink;
  pen.strokeStyle = ink;
  pen.lineWidth = 1;
  if (mark === "mark-dots") {
    pen.beginPath();
    pen.arc(MARK_TILE_PX / 2, MARK_TILE_PX / 2, MARK_DOT_RADIUS_PX, 0, Math.PI * 2);
    pen.fill();
  } else if (mark === "mark-rule") {
    pen.fillRect(0, 0, MARK_TILE_PX, 1);
  } else {
    pen.beginPath();
    for (const offset of [-MARK_TILE_PX, 0, MARK_TILE_PX]) {
      pen.moveTo(offset, MARK_TILE_PX);
      pen.lineTo(offset + MARK_TILE_PX, 0);
    }
    pen.stroke();
  }
  const pattern = ctx.createPattern(tile, "repeat");
  pattern?.setTransform(new DOMMatrix().scale(1 / scale));
  return pattern;
}

/** One section's coverage map.
 *
 * A canvas, not one element per cell: 39k cells is a page that cannot be
 * scrolled. The port keeps the VanJS code's shape — packed columns, a layout
 * memo keyed on the packed cells and the wrapper's width, one path per state
 * per alpha pass, and a hit test against the canvas — because every part of it
 * was measured against a real target. What React changes is where the state
 * lives: the roving focus, the selection and the filters arrive as props, and
 * the geometry lives in a ref because nothing renders from it. */

export type CoverageMapProps = {
  section: Section;
  filters: ReadonlySet<string>;
  /** The function names and VA spellings a live search matched, or null when
   * no search is active. */
  matchedFns: ReadonlySet<string | number> | null;
  selectedIndex: number | null;
  /** The selected cell's function, outlined on the map. */
  activeFn: string | number | null;
  theme: "dark" | "light";
  onSelect: (index: number) => void;
  /** Replaced by the component: jumps the roving tab stop and scrolls to a
   * cell (search Enter, an asm link, an arrow-key walk). */
  onGridReady?: (focusCell: (index: number) => void) => void;
  /** Clear the status filter, from the caption that says it hid the map. */
  onClearFilters?: (() => void) | undefined;
  /** Clear the search, from the caption that says it hid the map. Offered
   * when the search is the (or a) rule dimming the lattice: a caption naming
   * both rules but offering only one way back leaves the reader who armed
   * both with no button for the second. */
  onClearSearch?: (() => void) | undefined;
};

type GridState = {
  pack: Packed;
  geometry: Geometry | null;
  layWidth: number;
  layCols: number;
  palette: Array<string>;
  marks: Array<CanvasPattern | null>;
  accent: string;
  ink: string;
  focus: number;
  /** Placement buckets for the last paint, keyed on the geometry, the dimmed
   * column and the slot count that built them. */
  buckets: Array<Array<number>> | null;
  bucketGeo: Geometry | null;
  bucketDimmed: Uint8Array | null;
  bucketSlots: number;
};

export function CoverageMap({
  section,
  filters,
  matchedFns,
  selectedIndex,
  activeFn,
  theme,
  onSelect,
  onGridReady,
  onClearFilters,
  onClearSearch,
}: CoverageMapProps) {
  const wrapRef = useRef<HTMLDivElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const stateRef = useRef<GridState | null>(null);
  const probeRef = useRef<HTMLSpanElement | null>(null);
  const sectionSlug = section.name.replaceAll(".", "");
  const hintId = `grid-hint-${sectionSlug}`;
  // What the roving cursor is on, as text. A canvas has no accessible
  // children, so this is the only thing a screen reader can read about the
  // cell the arrow keys walked to (WCAG 4.1.2, 1.1.1).
  const [cursor, setCursor] = useState<string>("");
  // Whether the lattice is wider than its card. A section never draws fewer
  // columns than it declares, so on a phone most of the map sits past the
  // right edge of a card that shows no scrollbar until it is touched, and a
  // reader took the visible third for the whole section.
  const [overflows, setOverflows] = useState(false);

  // The pack is keyed on the section object, exactly like the VanJS memo: a
  // rebuild hands a fresh section object, and lazy cell loads replace it, so
  // identity is "the cells changed" and a stale hit map cannot survive it.
  const pack = useMemo(() => packSection(section), [section]);

  // The packed names folded once per pack, into the form `matchedFns`
  // holds. Keyed on `pack` alone, NOT on `matchedFns`: a cell's
  // `functions[0]` is the RAW document spelling, the match set is the FOLDED
  // one the search produced, and the two spellings of one name are different
  // strings (an NFD symbol against an NFC row, or two rows of one build that
  // disagree). Folding per cell per frame would put `normalize` on the hot
  // path of every repaint, and folding inside the `isMatched` memo re-ran it
  // on every search keystroke (a new `matchedFns` each character over a
  // 40k-cell section rebuilt 40k folded strings to re-ask the same question).
  // Folded here, once per pack: a keystroke's memo below is one `Set.has`
  // per cell against strings that already exist.
  const foldedFns = useMemo(() => {
    const folded: Array<string> = Array.from({ length: pack.n }, (): string => "");
    const { fns } = pack;
    for (let i = 0; i < pack.n; i += 1) {
      const name = fns[i] ?? "";
      folded[i] = foldCellName(name);
    }
    return folded;
  }, [pack]);

  const isMatched = useMemo(() => {
    if (matchedFns === null) {
      return null;
    }
    const hit = new Uint8Array(pack.n);
    for (let i = 0; i < pack.n; i += 1) {
      if (matchedFns.has(foldedFns[i] ?? "")) {
        hit[i] = 1;
      }
    }
    return hit;
  }, [foldedFns, matchedFns, pack]);

  // First cell per function name, built once per pack. The paint's
  // `activeFn` arm outlined the FIRST cell whose `functions[0]` equalled the
  // open function by scanning `fns` from 0 on every repaint (hover, cursor,
  // click) while no cell was selected — O(n) per frame for a function that
  // sits near the end of a 40k-cell section, re-asked on every paint. One
  // `Map` per pack answers it in one lookup; the first occurrence wins, which
  // is exactly the index the scan broke on, so the outline lands on the same
  // cell. Cells with no function (`""`) file under `""`, never read back:
  // `activeFn` is null when no function is open, and `""` is not a function
  // key `useSelection` hands over.
  const firstCellOf = useMemo(() => {
    const first = new Map<string | number, number>();
    for (let i = 0; i < pack.n; i += 1) {
      const name = pack.fns[i] ?? "";
      if (!first.has(name)) {
        first.set(name, i);
      }
    }
    return first;
  }, [pack]);

  /** How many blocks the lattice is still showing at full strength.
   *
   * A filter or a search that leaves nothing lit painted an empty map that read as
   * "this section is empty", and the only way back was finding the "All states"
   * pill or the search box's Clear by eye. Counting here rather than in the
   * caller is what makes the figure honest: it walks the same columns the paint
   * walks, through the same `isDimmed`, so the number and the picture cannot
   * disagree. */
  // One byte per cell, built when the filter or the search changes. `paint`
  // reads this column instead of asking `isDimmed` per placement per slot,
  // and the caption counts the same column, so the sentence and the lattice
  // still cannot disagree. The byte is the only claim kept here: a timing
  // figure over one machine's runs is not a gate, and none is quoted.
  const dimmed = useMemo(() => {
    const column = new Uint8Array(pack.n);
    const searching = isMatched !== null;
    for (let i = 0; i < pack.n; i += 1) {
      if (isDimmed(pack.states[i] ?? 0, pack.ground[i] ?? 0, isMatched?.[i] === 1, filters, searching)) {
        column[i] = 1;
      }
    }
    return column;
  }, [filters, isMatched, pack]);

  // `ground` counts the lit blocks that are undocumented, so the caption can
  // say which of them a status filter left lit without matching it.
  const visible = useMemo(() => {
    let lit = 0;
    let ground = 0;
    // An indexed walk, like every other pack walk in this component:
    // `dimmed.entries()` allocates an iterator and a fresh pair array per
    // cell, which measured ~17x the indexed loop over a 116k-cell section
    // (2.0 ms against 0.12 ms per pass under bun) on a memo that re-runs on
    // every filter or search change.
    for (let index = 0; index < dimmed.length; index += 1) {
      if (dimmed[index] === 0) {
        lit += 1;
        ground += pack.ground[index] ?? 0;
      }
    }
    return { lit, ground, total: dimmed.length };
  }, [dimmed, pack]);

  // The caption under the lattice, or null when nothing is dimming it. Derived
  // from the same count, so the sentence and the paint are one thing.
  const summary = useMemo(
    () => dimSummary(visible.lit, visible.total, visible.ground, filters, matchedFns !== null),
    [filters, matchedFns, visible],
  );
  const describe = useCallback(
    (index: number): string => {
      if (index < 0 || index >= pack.n) {
        return "";
      }
      const base = section.va ?? 0;
      const name = pack.fns[index];
      // Through `listJoin`, unisolated, with the name already isolated:
      // the list formatter owns the separators (and its pre-final
      // conjunction), so a reader's locale joins these four facts the
      // way it joins any list. Isolating the joined string instead
      // would wrap the whole sentence in one isolate pair and leave
      // the range punctuation to the bidi algorithm; isolating only
      // the name — the document's own value — keeps the page's words
      // and the locale's separators outside it, exactly as before.
      return listJoin([
        `Block ${count(index)}`,
        `${hex(base + (pack.starts[index] ?? 0), 8)} to ${hex(base + (pack.ends[index] ?? 0), 8)}`,
        STATE_LABEL[pack.states[index] ?? 0] ?? "",
        name === "" ? "NO_FUNCTION" : isolate(String(name)),
      ]);
    },
    [pack, section.va],
  );

  // The same upper bound Potato Mode applies (potato._MAX_GRID_COLUMNS), for
  // the same reason: `columns` reaches the reader as a plain int with no ceiling
  // (rebrew.coverage_toml._section), and `layoutSection` sizes a
  // `new Int32Array(rows * cols)` from it, so a document declaring 1e9 columns
  // asks the renderer for gigabytes and leaves the map blank. Potato rendered
  // the same document fine, so the two surfaces disagreed. `layoutSection`
  // re-narrows to an integer lattice internally, but this copy also seeds
  // `layCols` (the fallback arrow-key step before the first layout) and the
  // rendered `data-cols`, so it takes the same floor and lower bound here:
  // a fractional 2.9 stepped focus by 2.9, a negative stepped it backwards,
  // and a NaN disabled the arrows until the canvas measured — the layout
  // itself never saw those values, only the keyboard did.
  const declaredColumns = Math.max(
    1,
    Math.min(
      Number.isFinite(section.columns) && section.columns !== 0
        ? Math.floor(section.columns)
        : DEFAULT_GRID_COLUMNS,
      MAX_GRID_COLUMNS,
    ),
  );

  const geometry = useCallback(
    (force: boolean): Geometry | null => {
      const wrap = wrapRef.current;
      const state = stateRef.current;
      if (wrap === null || state === null) {
        return null;
      }
      const width = wrap.clientWidth;
      if (!force && state.geometry !== null && state.pack === pack && state.layWidth === width) {
        return state.geometry;
      }
      const next = layoutSection(pack, width, declaredColumns, window.innerWidth);
      state.geometry = next;
      state.pack = pack;
      state.layWidth = width;
      state.layCols = declaredColumns;
      const canvas = canvasRef.current;
      if (canvas !== null) {
        canvas.style.width = `${next.width}px`;
        canvas.style.height = `${next.height}px`;
        const dpr = canvasScale();
        canvas.width = Math.max(1, Math.round(next.width * dpr));
        canvas.height = Math.max(1, Math.round(next.height * dpr));
        canvas.getContext("2d")?.setTransform(dpr, 0, 0, dpr, 0, 0);
      }
      return next;
    },
    [declaredColumns, pack],
  );

  /** One paint: opaque cells first, dimmed ones in a second alpha pass, then
   * the selection and focus strokes. */
  const paint = useCallback(() => {
    const wrap = wrapRef.current;
    const canvas = canvasRef.current;
    const state = stateRef.current;
    if (wrap === null || canvas === null || state === null) {
      return;
    }
    const geo = geometry(false);
    if (geo === null) {
      return;
    }
    const ctx = canvas.getContext("2d");
    if (ctx === null) {
      return;
    }
    if (state.palette.length === 0) {
      const probe = probeRef.current;
      if (probe === null) {
        return;
      }
      state.palette = PALETTE_VARS.map((name) => resolveColour(probe, name));
      state.accent = resolveColour(probe, "--color-accent");
      state.ink = resolveColour(probe, "--color-text");
      // Padding is filler, so its rule is drawn in the muted ink, which still
      // clears 3:1 on the hairline fill; the verdict marks take the full ink.
      const muted = resolveColour(probe, "--color-text-muted");
      const { ink } = state;
      // `canvasScale()` once for the whole palette: it is a window read, and
      // it was re-read per mark slot — and again inside each of them — on
      // every theme switch, for the one scale this paint is drawn at.
      const scale = canvasScale();
      state.marks = MARK_CLASS.map((mark) =>
        markPattern(ctx, mark, mark === "mark-rule" ? muted : ink, scale),
      );
    }
    const { cell } = geo;
    const { states, n } = pack;
    const { pCell, pX, pY, pW, parts } = geo;
    // `dimmed` is the one answer `isDimmed` gave for this filter and search.
    // Reading it here keeps the paint and the caption on that one pass.
    //
    // Bucket the placements by (pass, slot) in one walk, in placement order
    // within each bucket — the same rects the slot loop below added, in the
    // same order, so the fills and marks are unchanged. The old form scanned
    // every placement once per slot per pass (20 walks of a 40k-cell map on
    // every repaint: hover, cursor move, click) to keep only one slot's.
    // The buckets are a pure function of the geometry, the packed states and
    // the dimmed column, so they are kept on the grid state and rebuilt only
    // when one of those changes: a hover, cursor move or selection repaint
    // with the same dimmed column replays the same rects in the same order
    // without re-walking every placement to re-bucket it.
    const slotCount = state.palette.length;
    if (state.bucketGeo !== geo || state.bucketDimmed !== dimmed || state.bucketSlots !== slotCount) {
      const buckets: Array<Array<number>> = Array.from({ length: slotCount * 2 }, () => []);
      for (let k = 0; k < parts; k += 1) {
        const index = pCell[k] ?? -1;
        const slot = states[index] ?? 0;
        if (slot < 0 || slot >= slotCount) {
          continue;
        }
        buckets[(dimmed[index] === 1 ? slotCount : 0) + slot]?.push(k);
      }
      state.buckets = buckets;
      state.bucketGeo = geo;
      state.bucketDimmed = dimmed;
      state.bucketSlots = slotCount;
    }
    const { buckets } = state;
    if (buckets === null) {
      return;
    }
    ctx.clearRect(0, 0, geo.width, geo.height);
    // The palette's slot-0 fallback, read once per paint rather than once per
    // slot per pass: it is invariant over the fill loop below, and the `||`
    // chain's answer is the same string whichever slot asks.
    const slotZeroInk = state.palette[0] || "";
    for (let pass = 0; pass < 2; pass += 1) {
      ctx.globalAlpha = pass === 0 ? 1 : 0.15;
      for (let slot = 0; slot < slotCount; slot += 1) {
        const bucket = buckets[(pass === 0 ? 0 : slotCount) + slot] ?? [];
        if (bucket.length === 0) {
          continue;
        }
        ctx.fillStyle = state.palette[slot] || slotZeroInk;
        ctx.beginPath();
        // oxlint-disable-next-line typescript/prefer-for-of -- indexed walk, like the other pack walks above: for-of allocates an iterator per bucket per paint over the placements
        for (let bi = 0; bi < bucket.length; bi += 1) {
          const k = bucket[bi] ?? 0;
          ctx.rect(pX[k] ?? 0, pY[k] ?? 0, pW[k] ?? 0, cell);
        }
        ctx.fill();
        const mark = state.marks[slot] ?? null;
        if (mark !== null) {
          ctx.fillStyle = mark;
          ctx.fill();
        }
      }
    }
    ctx.globalAlpha = 1;
    // The selection is drawn in ink, the roving focus in the accent: the
    // accent is the focus colour everywhere else on the page.
    const stroke = (index: number, dashed: boolean): void => {
      ctx.strokeStyle = dashed ? state.accent : state.ink;
      ctx.lineWidth = dashed ? 1 : 2;
      ctx.setLineDash(dashed ? [2, 2] : []);
      for (let k = geo.cellFirst[index] ?? -1; k >= 0 && k < parts && pCell[k] === index; k += 1) {
        ctx.strokeRect((pX[k] ?? 0) + 0.5, (pY[k] ?? 0) + 0.5, (pW[k] ?? 0) - 1, cell - 1);
      }
      ctx.setLineDash([]);
    };
    if (selectedIndex !== null && selectedIndex >= 0 && selectedIndex < n) {
      stroke(selectedIndex, false);
    } else if (activeFn !== null) {
      // The first cell naming the open function, from the per-pack index
      // above: the same cell the scan-from-0 broke on, without re-walking
      // the section on every repaint.
      const first = firstCellOf.get(activeFn);
      if (first !== undefined) {
        stroke(first, false);
      }
    }
    if (
      document.activeElement === wrap &&
      state.focus >= 0 &&
      state.focus < n &&
      state.focus !== selectedIndex
    ) {
      stroke(state.focus, true);
    }
  }, [activeFn, dimmed, firstCellOf, geometry, pack, selectedIndex]);

  // Rebuild the state on section change, then paint on every input change.
  //
  // The deps are `geometry` and `pack` alone, and both are section tokens
  // (`geometry` is keyed on exactly those two). `paint` is NOT one of them: it
  // is a function of the selection, the filters and the match set, so listing
  // it re-ran this teardown on every click and every search keystroke, and the
  // state it rebuilt starts at `focus: 0`. The roving cursor therefore jumped
  // back to the first block on the render the click that moved it caused, and
  // the arrow keys walked from there. Repainting on those changes is the
  // effect below's job, and it does not need the state rebuilt to do it.
  // The rebuild is the refresh path (a db-updated reload hands a new pack),
  // and the selected block survives it, so the cursor starts at that block
  // rather than at focus: 0: a reload does not drop a keyboard reader into a
  // place unrelated to the block they were on, where the next Enter would
  // open a different block than the one the panel is showing.
  useLayoutEffect(() => {
    stateRef.current = {
      pack,
      geometry: null,
      layWidth: -1,
      layCols: declaredColumns,
      palette: [],
      marks: [],
      accent: "",
      ink: "",
      focus: 0,
      buckets: null,
      bucketGeo: null,
      bucketDimmed: null,
      bucketSlots: -1,
    };
    geometry(true);
    paint();
    // `paint` is called for its side effect on the section that was just
    // rebuilt, and the effect below repaints on every change of its own.
    // After the rebuild the cursor lands on the block the panel is showing
    // when the rebuild kept the selection: the panel and the roving cursor
    // name the same block instead of diverging after a refresh.
    if (
      stateRef.current !== null &&
      selectedIndex !== null &&
      selectedIndex >= 0 &&
      selectedIndex < pack.n
    ) {
      stateRef.current.focus = selectedIndex;
      paint();
    }
  }, [declaredColumns, geometry, pack]);

  // A theme switch changes the tokens, not the geometry. `paint` is also a
  // function of the filters, the match set and the selection, so this is the
  // one effect that repaints on every change of those too. Only the theme
  // clears the resolved palette: clearing on every `paint` identity change
  // (click, filter, search) re-ran `getComputedStyle` and rebuilt the mark
  // tiles for unchanged tokens on every repaint.
  const paletteThemeRef = useRef<string | null>(null);
  useEffect(() => {
    if (stateRef.current !== null && paletteThemeRef.current !== theme) {
      stateRef.current.palette = [];
    }
    paletteThemeRef.current = theme;
    paint();
  }, [paint, theme]);

  const scrollCell = useCallback((index: number) => {
    const wrap = wrapRef.current;
    const state = stateRef.current;
    if (wrap === null || state?.geometry == null) {
      return;
    }
    // Every cursor move scrolls the page, so the animation is motion the user
    // did not ask for and cannot switch off per move: `prefers-reduced-motion`
    // is the one place that answers it (WCAG 2.3.3).
    const smooth = !prefersReducedMotion();
    const geo = state.geometry;
    const y = geo.pad + (geo.cellRow[index] ?? 0) * (geo.cell + geo.gap);
    const top = wrap.getBoundingClientRect().top + window.scrollY + y;
    window.scrollTo({
      top: Math.max(0, top - window.innerHeight / 3),
      behavior: smooth ? "smooth" : "auto",
    });
    // Vertically the lattice is as tall as the page, so the window is the
    // scrollport; horizontally it is the wrapper, which on a narrow viewport is
    // narrower than the lattice.
    const x = geo.cellX[index] ?? 0;
    const right = x + (geo.cellW[index] ?? 0);
    // `scrollLeft` is physical: under RTL it runs 0 at the right edge to
    // -(scrollWidth - clientWidth) at the left (the negative model every
    // current engine uses), so the LTR window test below read every cell as
    // off-screen right and pinned the wrapper to its start. Normalise the
    // visible window into content coordinates either way round.
    const rtl = isRtl(wrap);
    const maxScroll = Math.max(0, wrap.scrollWidth - wrap.clientWidth);
    const viewLeft = rtl ? maxScroll + wrap.scrollLeft : wrap.scrollLeft;
    if (x < viewLeft || right > viewLeft + wrap.clientWidth) {
      const targetLeft = Math.max(0, Math.min(maxScroll, x - wrap.clientWidth / 3));
      wrap.scrollTo({
        left: rtl ? targetLeft - maxScroll : targetLeft,
        behavior: smooth ? "smooth" : "auto",
      });
    }
  }, []);

  useEffect(() => {
    onGridReady?.((index) => {
      const state = stateRef.current;
      if (state === null) {
        return;
      }
      state.focus = index;
      const wrap = wrapRef.current;
      if (wrap !== null && wrap.contains(document.activeElement)) {
        wrap.focus();
      }
      setCursor(describe(index));
      paint();
      scrollCell(index);
    });
  }, [describe, onGridReady, paint, scrollCell]);

  useEffect(() => {
    const wrap = wrapRef.current;
    if (wrap === null) {
      return;
    }
    // Coalesce a size-change burst into one repaint per frame: geometry(true)
    // re-lays-out the lattice and paint() walks every cell, so a drag that
    // fires the observer per frame otherwise pays that full walk per event
    // instead of once per painted frame. The pending flag also keeps the
    // overflow read after the canvas is sized, in the same frame.
    let frame = 0;
    const observer = new ResizeObserver(() => {
      if (frame !== 0) {
        return;
      }
      frame = requestAnimationFrame(() => {
        frame = 0;
        geometry(true);
        paint();
        setOverflows(wrap.scrollWidth > wrap.clientWidth);
      });
    });
    observer.observe(wrap);
    return () => {
      if (frame !== 0) {
        cancelAnimationFrame(frame);
      }
      observer.disconnect();
    };
  }, [geometry, paint]);

  const onPointer = (clientX: number, clientY: number, select: boolean): void => {
    const canvas = canvasRef.current;
    const wrap = wrapRef.current;
    const state = stateRef.current;
    if (canvas === null || wrap === null || state === null) {
      return;
    }
    const rect = canvas.getBoundingClientRect();
    // The dim caption lives inside this same region so it travels with the map
    // it describes, which makes a click on it a click on the region. Its box is
    // outside the canvas' own, so hit-testing it as canvas coordinates is what
    // would select whatever block happened to sit under the text; the same test
    // covers the horizontal scroll the wrapper allows.
    if (
      clientY < rect.top ||
      clientY > rect.bottom ||
      clientX < rect.left ||
      clientX > rect.right
    ) {
      wrap.removeAttribute("title");
      wrap.style.cursor = "default";
      return;
    }
    const index = hitTest(state.geometry, clientX - rect.left, clientY - rect.top);
    if (index < 0) {
      wrap.removeAttribute("title");
      wrap.style.cursor = "default";
      return;
    }
    if (!select) {
      wrap.style.cursor = "pointer";
      wrap.title = describe(index);
      return;
    }
    state.focus = index;
    onSelect(index);
    wrap.focus();
    setCursor(`${describe(index)}, selected`);
    paint();
  };

  const onKeyDown = (event: TargetedKeyboardEvent<HTMLDivElement>): void => {
    if (event.ctrlKey || event.metaKey || event.altKey) {
      return;
    }
    const state = stateRef.current;
    if (state === null) {
      return;
    }
    const last = pack.n - 1;
    if (last < 0) {
      return;
    }
    const cols = state.geometry?.cols ?? state.layCols;
    const index = state.focus;
    if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      onSelect(index);
      setCursor(`${describe(index)}, selected`);
      paint();
      return;
    }
    if (event.key === "Escape") {
      // The way out of everything else on this page: the search box clears on
      // it, and so does a block that is open. Escape did nothing here, so the
      // detail panel could only be left by switching section or target.
      if (selectedIndex === null) {
        return;
      }
      event.preventDefault();
      // `onSelect` is the toggle the click path uses, so this closes the block
      // that is open rather than selecting the cursor's, which an arrow-key
      // walk may have moved off. The status names the block that closed, not
      // the one the cursor is resting on, which is not that block.
      onSelect(selectedIndex);
      setCursor(`${describe(selectedIndex)}, selection cleared`);
      paint();
      return;
    }
    const target = stepFor(event.key, index, cols, last, isRtl(wrapRef.current));
    if (target === null) {
      return;
    }
    event.preventDefault();
    state.focus = Math.max(0, Math.min(last, target));
    wrapRef.current?.focus();
    setCursor(describe(state.focus));
    paint();
    scrollCell(state.focus);
  };

  return (
    <>
      <div
        ref={wrapRef}
        // The `.grid` hook and `data-cols` are what the map and the browser
        // specs query; `id` is what a jump to an address scrolls.
        // The map and the detail panel beside it share the hairline corner
        // and the hairline; two boxes in one row with different corners
        // read as two layouts.
        className="grid max-w-full overflow-x-auto rounded-hair border border-border bg-surface"
        id={`grid-${sectionSlug}`}
        data-cols={declaredColumns}
        // The canvas carries no accessible children, so this is a labelled
        // region with a roving cursor rather than the listbox it used to
        // claim: a listbox with no options announces an empty widget and
        // nothing about the cell the arrow keys are on. The application
        // role is not used either: it suspends the screen reader's
        // browse-mode keys (WCAG 2.1.2 / 4.1.2), so the hints and the
        // status paragraph below are what carry the contract, and they are
        // reachable without it. The status paragraph below is the value,
        // the hint paragraph is how to move it.
        role="region"
        aria-label={`${isolate(section.name)} coverage map`}
        aria-describedby={hintId}
        tabIndex={0}
        onPointerMove={(event) => onPointer(event.clientX, event.clientY, false)}
        onPointerLeave={() => {
          const wrap = wrapRef.current;
          if (wrap !== null) {
            wrap.removeAttribute("title");
            wrap.style.cursor = "default";
          }
        }}
        onClick={(event) => onPointer(event.clientX, event.clientY, true)}
        onKeyDown={onKeyDown}
      >
        <span ref={probeRef} className="hidden" aria-hidden="true" />
        <canvas ref={canvasRef} className="grid-canvas block" aria-hidden="true" />
        {/* Shown only while something is dimming the lattice, so the ordinary
            read of a full map is unchanged. A filter or a search naming states
            this section does not hold leaves nothing lit, and the map then reads
            as "this section is empty" rather than as "your filter excludes
            everything here"; this line says which rule did it, what it left and
            what undoes it. */}
        {summary !== null && (
          <p className="m-0 flex flex-wrap items-center gap-2 border-t border-border px-3 py-2 text-micro text-text-muted">
            <span>{summary}</span>
            {filters.size > 0 && onClearFilters !== undefined && (
              <Button size="sm" onClick={onClearFilters}>
                Clear filter
              </Button>
            )}
            {matchedFns !== null && onClearSearch !== undefined && (
              <Button size="sm" onClick={onClearSearch}>
                Clear search
              </Button>
            )}
          </p>
        )}
        <p id={hintId} className="sr-only">
          Arrow keys move between blocks, Page Up and Page Down jump ten rows, Home and End jump to the first and last, Enter or Space
          selects the block under the cursor, Escape closes the block that is open.
        </p>
        {/* The pixel chunking is visual only; the block state is what a
            screen reader is asked to judge. Chunked numbers here would
            invent coverage no other view serves. */}
        <p className="sr-only" role="note">
          This map shows block states for the whole section.
        </p>
        <p className="sr-only" role="status" aria-live="polite">
          {cursor}
        </p>
        {/* The sighted half of that status: a keyboard walk moves a dashed
            stroke nobody can read at a glance, and the block it rests on is
            named only by the sr-only line above and the native tooltip,
            which a keyboard never triggers. One visible line, spelled by
            the same `describe`, so the two cannot drift; it renders only
            once a move has named a block, so the ordinary read of a full
            map is unchanged. */}
        {cursor !== "" && (
          <p className="m-0 border-t border-border px-3 py-2 text-micro text-text-muted">
            {cursor}
          </p>
        )}
      </div>
      {overflows && (
        <p className="m-0 mt-2 text-micro text-text-muted">
          The map is wider than the screen; swipe it sideways for the rest of the section.
        </p>
      )}
    </>
  );
}
