import type { ComponentChildren, TargetedKeyboardEvent } from "preact";
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "preact/hooks";

import type { Cell, Section } from "@/api";
import { Button } from "@/components/ui/button";
import {
  bucketPlacements,
  buildLenses,
  paintLattice,
  resolveGlass,
  strikeMap,
  type Buckets,
  type Glass,
  type LensSet,
} from "@/grid/lens";
import {
  DEFAULT_GRID_COLUMNS,
  MAX_GRID_COLUMNS,
  hitTest,
  layoutSection,
  lensPitch,
  packSection,
  rowOffset,
  type Geometry,
  type Packed,
  type View,
} from "@/grid/pack";
import { cn } from "@/lib/cn";
import { byteCount, count, foldCellName, hex, isolate, isRtl, listJoin } from "@/lib/format";
import { LAMP, MARK_CLASS, dimSummary, isDimmed, stateSlot, stateWord } from "@/states";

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

/** Device pixels per CSS pixel the canvas is drawn at, capped so a 3x screen
 * does not triple the backing store of a large map. */
const MAX_CANVAS_SCALE = 2;
/** The largest canvas every current browser will draw: 4096 by 4096 in area
 * (iOS Safari) and 16384 on a side. Past either, the canvas comes back blank,
 * so a very tall map is drawn at fewer pixels instead. */
const MAX_CANVAS_AREA = 16_777_216;
const MAX_CANVAS_SIDE = 16_384;

/** The share of the window a whole section is fitted into, which leaves the
 * figures above the map and the head of the detail panel in view. */
const WELL_SHARE = 0.58;
const MIN_WELL_PX = 220;
/** The room a cell keeps under the topbar, and over what the readout covers. */
const HEAD_PX = 22;
const FOOT_PX = 64;

/** A height the shell measures into a custom property, 0 while it is unset. */
function measuredHeight(name: "--topbar-h" | "--dock-h"): number {
  return Number.parseFloat(document.documentElement.style.getPropertyValue(name)) || 0;
}
/** Vertical room between two address marks beside the map. */
const ADDRESS_MARK_PX = 44;

/** The lamps strike once per page load, on the first map drawn. */
let struck = false;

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

function canvasScale(width: number, height: number): number {
  const ratio = window.devicePixelRatio || 1;
  // `devicePixelRatio` is positive in every browser, but a zero, negative or
  // non-finite ratio (a stubbed or zoom-broken host) would size the backing
  // store at nothing and blank the map silently.
  const wanted = Number.isFinite(ratio) && ratio > 0 ? Math.min(MAX_CANVAS_SCALE, ratio) : 1;
  const area = Math.max(1, width * height);
  return Math.min(wanted, Math.sqrt(MAX_CANVAS_AREA / area), MAX_CANVAS_SIDE / Math.max(1, width, height));
}

/** The rectangles a block covers: one per row it touches. */
function blockRects(geo: Geometry, index: number): Array<{ x: number; y: number; w: number }> {
  const rects: Array<{ x: number; y: number; w: number }> = [];
  for (let k = geo.cellFirst[index] ?? -1; k >= 0 && k < geo.parts && geo.pCell[k] === index; k += 1) {
    rects.push({ x: geo.pX[k] ?? 0, y: geo.pY[k] ?? 0, w: geo.pW[k] ?? 0 });
  }
  return rects;
}

/** One section's coverage map: a well of lamp glass with a lens per block.
 *
 * The lattice is one canvas, not one element per cell: 39k cells is a page that
 * cannot be scrolled. It is repainted when the cells, the filter or the width
 * change. The selection, the cursor and the block under the pointer are drawn
 * over it as a few SVG outlines, so moving any of them repaints no lens. */

export type CoverageMapProps = {
  section: Section;
  filters: ReadonlySet<string>;
  /** The function names and VA spellings a live search matched, or null when
   * no search is active. */
  matchedFns: ReadonlySet<string | number> | null;
  selectedIndex: number | null;
  /** The selected cell's function, outlined on the map. */
  activeFn: string | number | null;
  /** Whole section in one view, or lenses at a readable size. */
  view: View;
  onView: (view: View) => void;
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
  layView: View;
  layCols: number;
  scale: number;
  glass: Glass | null;
  lenses: LensSet | null;
  focus: number;
  /** Placement buckets for the last paint, keyed on the geometry and the dimmed
   * column that built them. */
  buckets: Buckets | null;
  bucketGeo: Geometry | null;
  bucketDimmed: Uint8Array | null;
};

export function CoverageMap({
  section,
  filters,
  matchedFns,
  selectedIndex,
  activeFn,
  view,
  onView,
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
  // What the overlay draws from: the geometry the canvas was last sized to, the
  // block under the pointer, and the block the arrow keys are on.
  const [laid, setLaid] = useState<Geometry | null>(null);
  const [hovered, setHovered] = useState(-1);
  const [focused, setFocused] = useState(-1);
  const strikeEnd = useRef<(() => void) | null>(null);

  // The pack is keyed on the cells: a rebuild and a lazy load both hand a new
  // array, so a stale hit map cannot survive one. Not on the section object,
  // which every payload replaces: the search index arrives a moment after the
  // first paint and carries no cells, and it repacked, laid out and painted the
  // whole map again.
  const { cells: loadedCells } = section;
  const pack = useMemo(() => packSection({ cells: loadedCells }), [loadedCells]);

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
   * "this section is empty", and the only way back was finding the "All blocks"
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
  const base = section.va ?? 0;
  const cells = section.cells ?? [];
  const wordAt = useCallback((index: number): string => stateWord(section.cells?.[index]?.state ?? "none"), [section]);
  const describe = useCallback(
    (index: number): string => {
      if (index < 0 || index >= pack.n) {
        return "";
      }
      const name = pack.fns[index];
      // Through `listJoin`, with only the name isolated: the list formatter owns
      // the separators, so the reader's locale joins these facts the way it
      // joins any list, and the bidi algorithm sees one foreign run at most.
      return listJoin([
        `Block ${count(index)}`,
        `${hex(base + (pack.starts[index] ?? 0), 8)} to ${hex(base + (pack.ends[index] ?? 0), 8)}`,
        wordAt(index),
        name === "" ? "NO_FUNCTION" : isolate(String(name)),
      ]);
    },
    [base, pack, wordAt],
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
      if (!force && state.geometry !== null && state.pack === pack && state.layWidth === width && state.layView === view) {
        return state.geometry;
      }
      const height = Math.max(MIN_WELL_PX, Math.round(window.innerHeight * WELL_SHARE));
      const next = layoutSection(pack, width, declaredColumns, window.innerWidth, { height, view });
      state.geometry = next;
      state.pack = pack;
      state.layWidth = width;
      state.layView = view;
      state.layCols = declaredColumns;
      state.lenses = null;
      const canvas = canvasRef.current;
      if (canvas !== null) {
        const scale = canvasScale(next.width, next.height);
        state.scale = scale;
        canvas.style.width = `${next.width}px`;
        canvas.style.height = `${next.height}px`;
        canvas.width = Math.max(1, Math.round(next.width * scale));
        canvas.height = Math.max(1, Math.round(next.height * scale));
        canvas.getContext("2d")?.setTransform(scale, 0, 0, scale, 0, 0);
      }
      setLaid(next);
      return next;
    },
    [declaredColumns, pack, view],
  );

  /** One paint of every lens. */
  const paint = useCallback(() => {
    const canvas = canvasRef.current;
    const state = stateRef.current;
    const probe = probeRef.current;
    if (canvas === null || state === null || probe === null) {
      return;
    }
    const geo = geometry(false);
    const ctx = canvas.getContext("2d");
    if (geo === null || ctx === null) {
      return;
    }
    strikeEnd.current?.();
    strikeEnd.current = null;
    state.glass ??= resolveGlass(probe);
    state.lenses ??= buildLenses(ctx, geo, state.glass, state.scale);
    const { glass, lenses, scale } = state;
    if (state.buckets === null || state.bucketGeo !== geo || state.bucketDimmed !== dimmed) {
      state.buckets = bucketPlacements(geo, pack, dimmed);
      state.bucketGeo = geo;
      state.bucketDimmed = dimmed;
    }
    paintLattice(ctx, geo, state.buckets, lenses, glass, scale);
    if (!struck && pack.n > 0 && geo.width > geo.pad * 4) {
      struck = true;
      if (!prefersReducedMotion() && document.visibilityState === "visible") {
        const off = document.createElement("canvas");
        off.width = canvas.width;
        off.height = canvas.height;
        const pen = off.getContext("2d");
        if (pen !== null) {
          pen.setTransform(scale, 0, 0, scale, 0, 0);
          const everyLampOff = new Uint8Array(pack.n).fill(1);
          paintLattice(pen, geo, bucketPlacements(geo, pack, everyLampOff), lenses, glass, scale);
          strikeEnd.current = strikeMap(ctx, geo, off);
        }
      }
    }
  }, [dimmed, geometry, pack]);

  // A contrast theme of the system turned on or off under an open page: the
  // lenses are drawn again in its colors.
  useEffect(() => {
    const control = new AbortController();
    window.matchMedia("(forced-colors: active)").addEventListener(
      "change",
      () => {
        const state = stateRef.current;
        if (state !== null) {
          state.glass = null;
          state.lenses = null;
          paint();
        }
      },
      { signal: control.signal },
    );
    return () => {
      control.abort();
    };
  }, [paint]);

  // A sweep still running when the map goes away would draw into a canvas
  // nobody holds.
  useEffect(
    () => () => {
      strikeEnd.current?.();
    },
    [],
  );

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
  // open a different block than the one the panel is showing. A change of lens
  // size keeps the pack, and with it the cursor.
  useLayoutEffect(() => {
    const chosenBlock = selectedIndex !== null && selectedIndex >= 0 && selectedIndex < pack.n ? selectedIndex : 0;
    const kept = stateRef.current?.pack === pack ? stateRef.current.focus : chosenBlock;
    stateRef.current = {
      pack,
      geometry: null,
      layWidth: -1,
      layView: view,
      layCols: declaredColumns,
      scale: 1,
      glass: null,
      lenses: null,
      focus: kept,
      buckets: null,
      bucketGeo: null,
      bucketDimmed: null,
    };
    setHovered(-1);
    setFocused(-1);
    geometry(true);
  }, [declaredColumns, geometry, pack]);

  // `paint` is a function of the filters, the match set and the geometry, so
  // this is the one effect that repaints on a change of any of them.
  useLayoutEffect(() => {
    paint();
  }, [paint]);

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
    const y = wrap.getBoundingClientRect().top + geo.pad + (geo.cellRow[index] ?? 0) * (geo.cell + geo.gap);
    // A block already in the clear stays where it is: on a section that fits
    // the window, a walk along the map would otherwise drag the page under it.
    // The docked detail panel covers the foot of the window.
    // The topbar covers the head of it from the width at which it sticks
    // (`lg:sticky`), and it is three rows tall in a target with many sections.
    const head = HEAD_PX + (window.matchMedia("(min-width: 64rem)").matches ? measuredHeight("--topbar-h") : 0);
    const clear = window.innerHeight - measuredHeight("--dock-h") - FOOT_PX;
    if (y < head || y + geo.cell > clear) {
      window.scrollTo({
        top: Math.max(0, window.scrollY + y - (head + clear) / 2),
        behavior: smooth ? "smooth" : "auto",
      });
    }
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
      scrollCell(index);
    });
  }, [describe, onGridReady, scrollCell]);

  useEffect(() => {
    const wrap = wrapRef.current;
    if (wrap === null) {
      return;
    }
    // Coalesce a size-change burst into one repaint per frame: geometry(true)
    // re-lays-out the lattice and paint() walks every cell, so a drag that
    // fires the observer per frame otherwise pays that full walk per event
    // instead of once per painted frame.
    let frame = 0;
    const observer = new ResizeObserver(() => {
      if (frame !== 0) {
        return;
      }
      frame = requestAnimationFrame(() => {
        frame = 0;
        if (wrap.clientWidth !== stateRef.current?.layWidth) {
          geometry(true);
          paint();
        }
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

  /** The block under a pointer, or -1 off the lattice. */
  const blockAt = (clientX: number, clientY: number): number => {
    const canvas = canvasRef.current;
    if (canvas === null) {
      return -1;
    }
    const rect = canvas.getBoundingClientRect();
    if (clientY < rect.top || clientY > rect.bottom || clientX < rect.left || clientX > rect.right) {
      return -1;
    }
    return hitTest(stateRef.current?.geometry ?? null, clientX - rect.left, clientY - rect.top);
  };

  const onPick = (clientX: number, clientY: number): void => {
    const index = blockAt(clientX, clientY);
    const state = stateRef.current;
    if (index < 0 || state === null) {
      return;
    }
    state.focus = index;
    onSelect(index);
    wrapRef.current?.focus();
    setFocused(-1);
    setCursor(`${describe(index)}, selected`);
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
      return;
    }
    const target = stepFor(event.key, index, cols, last, isRtl(wrapRef.current));
    if (target === null) {
      return;
    }
    event.preventDefault();
    state.focus = Math.max(0, Math.min(last, target));
    wrapRef.current?.focus();
    setFocused(state.focus);
    setCursor(describe(state.focus));
    scrollCell(state.focus);
  };

  // The outlined selection: the open block, or the first block of the open
  // function when a jump named the function and not a block.
  const chosen =
    selectedIndex !== null && selectedIndex >= 0 && selectedIndex < pack.n
      ? selectedIndex
      : ((activeFn === null ? undefined : firstCellOf.get(activeFn)) ?? -1);
  // A chosen block the panel would cover, or one a change of lens size moved,
  // comes back into what is left of the map.
  useEffect(() => {
    if (chosen < 0) {
      return;
    }
    scrollCell(chosen);
    const panel = document.querySelector("#panel");
    if (panel === null) {
      return;
    }
    // The docked panel grows over the map when the details of the function
    // arrive. One that follows the map in a small window covers nothing.
    const observer = new ResizeObserver(() => {
      if (measuredHeight("--dock-h") > 0) {
        scrollCell(chosen);
      }
    });
    observer.observe(panel);
    return () => observer.disconnect();
  }, [chosen, scrollCell, view]);
  const spoken = [hovered, focused, chosen].find((index) => index >= 0);
  const pitch = laid === null ? 0 : laid.cell + laid.gap;
  const zoomable = laid !== null && (view === "lens" ? laid.height > window.innerHeight * WELL_SHARE : pitch < lensPitch(window.innerWidth));

  return (
    <div className="well mx-1.25 overflow-clip">
      <Plate section={section} blocks={pack.n}>
        {zoomable && (
          <div className="flex flex-wrap gap-1" role="group" aria-label="Map scale">
            <Button size="sm" variant="glass" active={view === "whole"} aria-pressed={view === "whole"} title="Fit the whole section in one view" onClick={() => onView("whole")}>
              Whole section
            </Button>
            <Button size="sm" variant="glass" active={view === "lens"} aria-pressed={view === "lens"} title="Draw every block large enough to read" onClick={() => onView("lens")}>
              Single blocks
            </Button>
          </div>
        )}
      </Plate>
      <div className="flex px-px">
        {section.va !== null && (
          <AddressMarks geo={laid} pack={pack} base={base} unitBytes={section.unitBytes} />
        )}
        <div
          ref={wrapRef}
          // The `.grid` hook and `data-cols` are what the browser specs query;
          // `id` is what a jump to an address scrolls.
          className={cn("grid min-w-0 grow overflow-hidden rounded-well", hovered >= 0 && "cursor-pointer")}
          id={`grid-${sectionSlug}`}
          data-cols={declaredColumns}
          // The canvas carries no accessible children, so this is a labelled
          // region with a roving cursor rather than a listbox, which would
          // announce an empty widget. The application role is not used either:
          // it suspends the screen reader's browse-mode keys (WCAG 2.1.2 /
          // 4.1.2), so the hint and the status paragraph below carry the
          // contract and are reachable without it.
          role="region"
          aria-label={`${isolate(section.name)} coverage map`}
          aria-describedby={hintId}
          tabIndex={0}
          onPointerMove={(event) => setHovered(blockAt(event.clientX, event.clientY))}
          onPointerLeave={() => setHovered(-1)}
          onClick={(event) => onPick(event.clientX, event.clientY)}
          onBlur={() => setFocused(-1)}
          onKeyDown={onKeyDown}
        >
          {/* Out of forced colors, where every token would read back as the
              page's text color and paint the whole map with it. */}
          <span ref={probeRef} className="hidden forced-color-adjust-none" aria-hidden="true" />
          {/* Lenses are whole pixels wide, so the lattice rarely fills the well:
              the rest is split between its two sides. */}
          <div className="relative mx-auto w-fit">
            <canvas ref={canvasRef} className="grid-canvas block" aria-hidden="true" />
            {laid !== null && <Outlines geo={laid} chosen={chosen} focused={focused} hovered={hovered} />}
          </div>
          <p id={hintId} className="sr-only">
            Arrow keys move between blocks, Page Up and Page Down jump ten rows, Home and End jump to the first and last, Enter or Space
            selects the block under the cursor, Escape closes the block that is open.
          </p>
          <p className="sr-only" role="note">
            This map shows block states for the whole section.
          </p>
          <p className="sr-only" role="status" aria-live="polite">
            {cursor}
          </p>
        </div>
      </div>
      {/* Shown only while something is dimming the lattice. A filter naming
          states this section does not hold leaves no lamp on, and the map then
          reads as an empty section rather than as a filter that excludes
          everything in it; this line says which rule did it and undoes it. */}
      {summary !== null && (
        <p className="mx-px my-0 flex flex-wrap items-center gap-2 border-t border-panel-line px-3.75 py-2 text-micro text-panel-muted">
          <span>{summary}</span>
          {filters.size > 0 && onClearFilters !== undefined && (
            <Button size="sm" variant="glass" onClick={onClearFilters}>
              Clear filter
            </Button>
          )}
          {matchedFns !== null && onClearSearch !== undefined && (
            <Button size="sm" variant="glass" onClick={onClearSearch}>
              Clear search
            </Button>
          )}
        </p>
      )}
      <Readout
        cell={spoken === undefined ? undefined : cells[spoken]}
        base={base}
        name={spoken === undefined ? "" : String(pack.fns[spoken] ?? "")}
      />
    </div>
  );
}

/** The engraving along the top of the well: which section this is, the
 * addresses it runs between, and how many bytes one cell stands for. */
function Plate({ section, blocks, children }: { section: Section; blocks: number; children: ComponentChildren }): ComponentChildren {
  const { va } = section;
  return (
    <div className="flex flex-wrap items-center gap-x-6 gap-y-2 px-4 pt-3 pb-1">
      <span className="font-mono text-data text-panel-ink" dir="auto">
        {section.name}
      </span>
      {va !== null && (
        <Engraved label="Range">
          {hex(va, 8)} to {hex(va + section.size, 8)}
        </Engraved>
      )}
      <Engraved label="Size">{byteCount(section.size)}</Engraved>
      <Engraved label="Blocks">{count(blocks)}</Engraved>
      <Engraved label="1 cell">{byteCount(section.unitBytes)}</Engraved>
      <span className="sm:ms-auto">{children}</span>
    </div>
  );
}

function Engraved({ label, children }: { label: string; children: ComponentChildren }): ComponentChildren {
  return (
    <span className="flex min-w-0 flex-wrap items-baseline gap-x-2">
      <span className="legend text-panel-muted">{label}</span>
      <span className="font-mono text-micro tabular-nums text-panel-ink">{children}</span>
    </span>
  );
}

/** Addresses down the left edge of the map, one every few rows. The column holds
 * its width before there is a layout: the map is measured beside it, and one that
 * arrived later narrowed the map, which then laid out and painted twice. */
function AddressMarks({
  geo,
  pack,
  base,
  unitBytes,
}: {
  geo: Geometry | null;
  pack: Packed;
  base: number;
  unitBytes: number;
}): ComponentChildren {
  const marks: Array<{ y: number; address: string }> = [];
  if (geo !== null) {
    const pitch = geo.cell + geo.gap;
    const every = Math.max(1, Math.ceil(ADDRESS_MARK_PX / pitch));
    for (let row = 0; row < geo.rows; row += every) {
      const offset = rowOffset(geo, pack, row, unitBytes);
      if (offset >= 0) {
        marks.push({ y: geo.pad + row * pitch + geo.cell / 2, address: hex(base + offset, 8).slice(2) });
      }
    }
  }
  return (
    <svg className="shrink-0 max-sm:hidden print:hidden" width="88" height={geo?.height ?? 0} aria-hidden="true">
      {marks.map(({ y, address }) => (
        <g key={address}>
          <text x="72" y={y} text-anchor="end" dominant-baseline="central" className="fill-panel-muted font-mono text-chip">
            {address}
          </text>
          <path d={`M78 ${Math.round(y) + 0.5}h8`} className="stroke-panel-line" />
        </g>
      ))}
    </svg>
  );
}

/** The outlines over the lattice. The chosen block takes a solid ring, the
 * keyboard's block a dashed one, the block under the pointer a hairline. A lens
 * too small to carry a ring is found by the two rules that cross on it. */
function Outlines({
  geo,
  chosen,
  focused,
  hovered,
}: {
  geo: Geometry;
  chosen: number;
  focused: number;
  hovered: number;
}): ComponentChildren {
  const { cell, width, height } = geo;
  const small = cell < 8;
  const reach = small ? 4 : 2.5;
  const radius = small ? 2 : cell * 0.24 + reach;
  const ring = (index: number, className: string, dash: string | undefined): ComponentChildren =>
    index < 0
      ? null
      : blockRects(geo, index).map(({ x, y, w }) => (
          <g key={`${className}-${x}-${y}`}>
            <rect x={x - reach} y={y - reach} width={w + reach * 2} height={cell + reach * 2} rx={radius} className="fill-none stroke-panel" stroke-width="5" />
            <rect x={x - reach} y={y - reach} width={w + reach * 2} height={cell + reach * 2} rx={radius} className={className} stroke-width={dash === undefined ? 2 : 1.5} stroke-dasharray={dash} />
          </g>
        ));
  const [at] = small && chosen >= 0 ? blockRects(geo, chosen) : [];
  return (
    <svg className="pointer-events-none absolute start-0 top-0" width={width} height={height} viewBox={`0 0 ${width} ${height}`} aria-hidden="true">
      {at !== undefined && (
        <path
          d={`M0 ${at.y + cell / 2}H${width}M${at.x + at.w / 2} 0V${height}`}
          className="fill-none stroke-panel-ink opacity-40"
        />
      )}
      {hovered !== chosen && hovered >= 0 && blockRects(geo, hovered).map(({ x, y, w }) => (
        <rect key={`${x}-${y}`} x={x - 1} y={y - 1} width={w + 2} height={cell + 2} rx={cell * 0.24 + 1} className="fill-none stroke-panel-ink" stroke-width="1.5" />
      ))}
      {ring(chosen, "fill-none stroke-panel-ink", undefined)}
      {focused !== chosen && ring(focused, "fill-none stroke-panel-ink", "3 3")}
    </svg>
  );
}

/** The line along the foot of the well that reads out one block: the one under
 * the pointer, else the one the arrow keys are on, else the open one. It keeps
 * its height with nothing to say, and with a block to read it stays in view on
 * a map taller than the window. The live region in the map says the same thing to a screen reader. */
function Readout({ cell, base, name }: { cell: Cell | undefined; base: number; name: string }): ComponentChildren {
  if (cell === undefined) {
    return (
      <p className="hint mx-px mt-0 mb-px flex min-h-11 items-center border-t border-panel-line px-3.75 py-2 text-micro text-panel-muted" aria-hidden="true">
        No block selected.
      </p>
    );
  }
  const slot = stateSlot(cell.state);
  const label = name === "" ? (cell.label ?? "") : name;
  return (
    <p className="above-dock mx-px mt-0 mb-px flex min-h-11 flex-wrap items-center gap-x-5 gap-y-1 rounded-b-well border-t border-panel-line bg-panel px-3.75 py-2 font-mono text-micro tabular-nums text-panel-ink" aria-hidden="true">
      <span className="flex items-center gap-2 tracking-chip">
        <span className={cn("lamp", MARK_CLASS[slot])} data-lamp={LAMP[slot]} />
        {stateWord(cell.state)}
      </span>
      <span>
        {hex(base + cell.start, 8)} to {hex(base + cell.end, 8)}
      </span>
      <span>{byteCount(cell.end - cell.start)}</span>
      {label === "" ? null : (
        <span className="min-w-0 truncate" dir="auto">
          {label}
        </span>
      )}
    </p>
  );
}
