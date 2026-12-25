/** The coverage map's geometry: packing, layout and hit testing.
 *
 * Ported from `assets/app.js` (`STATE_ID`, `packSection`) and `assets/detail.js`
 * (`walk`, `layout`, `hit`).  The lattice is one canvas per section drawn from
 * parallel typed arrays: an array of `{start, span, state}` objects thrashes the
 * cache on every paint and hit test, and these columns stay hot.
 *
 * Nothing here touches the DOM.  `layoutSection` needs the wrapper's usable
 * width and declared column count, and returns the geometry plus the canvas
 * size in CSS pixels.  The cell-state vocabulary a slot indexes is `@/states`,
 * not here: the toolbar and the stats strip read it without touching the
 * canvas, and a packer that exported it made the algorithm directory the
 * package's state table. */

import type { Cell, Section } from "@/api";
import { stateSlot } from "@/states";

/** The largest span the lattice can lay out, and the `Uint16Array` ceiling the
 * document value is saturated to (see `packSection`). */
export const MAX_SPAN = 0xFF_FF;

/** Packed section: parallel columns, one slot per cell. */
export type Packed = {
  n: number;
  /** Cell byte offsets, section-relative. `Float64Array` rather than the
   * `Uint32Array` these were: a cell offset is read straight off the document
   * with no ceiling in the reader (rebrew.coverage_toml._cell), so one past
   * 2^32 wrapped to `offset % 2^32` and the map announced an address in a
   * different section. Every byte offset a PE file can hold is exact in a
   * double, so the wrap bought nothing. */
  starts: Float64Array;
  ends: Float64Array;
  spans: Uint16Array;
  states: Uint8Array;
  /** 1 for an undocumented cell, the ground a status filter never dims. Read
   * by `survivesFilter`, which cannot recover it from `states`: slot 0 also
   * holds the data and thunk states, which a filter DOES dim. */
  ground: Uint8Array;
  /** The first function per cell — its name, or a VA spelling — which is the
   * key both the search dimming and the selection outline compare against. */
  fns: Array<string | number>;
};

export function packSection(section: { cells?: Section["cells"] | undefined }): Packed {
  const cells: Array<Cell> = section.cells ?? [];
  const n = cells.length;
  const starts = new Float64Array(n);
  const ends = new Float64Array(n);
  const spans = new Uint16Array(n);
  const states = new Uint8Array(n);
  const ground = new Uint8Array(n);
  // One fill, not a callback per cell: the loop below overwrites every
  // defined cell, so the only slots the fill survives on are the holes it
  // skips — which is exactly the "" default they need.  No speedup
  // figure is claimed: no interleaved A/A samples are kept for this
  // lane, so the saving is structural (one fill, no per-cell callback),
  // not a measured render gain.
  // oxlint-disable-next-line unicorn/no-new-array -- the argument IS the length: every slot is filled below, so the ambiguity the rule guards against cannot arise, and the two spellings each refuse the other (no-new-array vs new-for-builtins)
  const fns: Array<string | number> = new Array<string | number>(n).fill("");
  for (let i = 0; i < n; i += 1) {
    const cell = cells[i];
    if (cell === undefined || cell === null) {
      continue;
    }
    // A non-finite offset is the NaN/Infinity twin of the span guard below:
    // a Float64Array holds both, `base + NaN` is NaN, and `hex` renders that
    // (and an infinite sum) as `0x00000000`, so the map announced address 0
    // for a cell whose document offset was unreadable. A finite offset,
    // however large, is stored exactly as before.
    const { start, end } = cell;
    starts[i] = Number.isFinite(start) ? start : 0;
    ends[i] = Number.isFinite(end) ? end : 0;
    // `spans` is a Uint16Array and `span` comes off the document as a plain int
    // (rebrew.coverage_toml._cell reads it with no ceiling, and a document may
    // spell it negative or fractional), so storing a span past 65535 wrapped it
    // to `span % 65536` and the cell was laid out over the wrong number of
    // dots, silently. Saturate instead: a span past the lattice width is
    // clamped by the walk below anyway. The lower bound is the same wrap from
    // the other side, and the ceiling alone does not catch it: a -1 stores as
    // 65535, so the one cell claimed the whole map. Both ends are the SAME
    // store, so a document value the walk must never see is clamped here,
    // beside the range, rather than after it in `layoutSection`.
    // A NaN is the one value neither bound catches: Math.max and Math.min both
    // hand it straight back, and a Uint16Array holds it as zero, so the cell
    // was laid out over no dots at all, missing from the map and from every hit
    // test over it. The reader's own default is what an unreadable span means
    // everywhere else here, and an infinite one still saturates through the
    // ceiling, which is the answer for a span no lattice can hold.
    const rawSpan = cell.span ?? 1;
    const flooredSpan = Math.floor(rawSpan);
    spans[i] = Number.isNaN(rawSpan) || Number.isNaN(flooredSpan)
      ? 1
      : Math.min(Math.max(flooredSpan, 1), MAX_SPAN);
    states[i] = stateSlot(cell.state);
    ground[i] = cell.state === "none" ? 1 : 0;
    fns[i] = cell.functions?.[0] ?? "";
  }
  return { n, starts, ends, spans, states, ground, fns };
}

/** What one walk of the lattice measures. */
type Lattice = {
  parts: number;
  rows: number;
  /** Total dots laid out, written contiguously from dot 0 by the filling
   * walk: the hit map's `-1` prefill need only cover the tail past this. */
  dots: number;
};

/** The lattice count pass. A block lays out like a line of text: it fills
 * the columns left on its row and continues on the next. One placement per
 * line a block touches, so the rect geometry is per placement while the hit
 * map answers every dot of the block with the same cell. A span never
 * occupies less than one dot.
 *
 * Only `parts` and `rows` come out of this pass, so the geometry arrays can
 * be sized before the single filling walk in `layoutSection` writes them.
 * `rows` is `ceil(totalDots / cols)`: dots are laid out consecutively with
 * no gaps, so that is the walk's `row + (col > 0)` without a second walk.
 * An empty section reports 0 lines and 0 placements rather than 1 line. */
function latticeCount(pack: Packed, cols: number): Lattice {
  const { spans, n } = pack;
  let col = 0;
  let parts = 0;
  let dots = 0;
  for (let i = 0; i < n; i += 1) {
    let left = spans[i] ?? 1;
    if (left < 1) {
      left = 1;
    }
    dots += left;
    const room = cols - col;
    if (left <= room) {
      parts += 1;
      col += left;
      if (col >= cols) {
        col = 0;
      }
    } else {
      // The first row takes `room` dots; the rest fill whole rows plus one
      // partial row (or stop exactly on a row boundary). Closed form, so the
      // pass is O(cells) rather than O(total dots): a span of 65535 at 64
      // columns was ~1024 iterations here before the filling walk, which
      // must visit every dot for the hit map anyway.
      const rest = left - room;
      parts += 1 + Math.ceil(rest / cols);
      col = rest % cols;
    }
  }
  return { parts, rows: parts === 0 ? 0 : Math.ceil(dots / cols), dots };
}

/** How the well shows a section: `whole` shrinks the lenses until the section
 * fits the height it was given, `lens` keeps each one large enough to read and
 * to touch, and lets the map run down the page. */
export type View = "whole" | "lens";

/** The room a well offers the lattice. With it, `layoutSection` picks the lens
 * size; without it the declared column count and a fixed cell do. */
export type Room = { height: number; view: View };

export type Geometry = {
  cols: number;
  gap: number;
  pad: number;
  cell: number;
  rows: number;
  parts: number;
  width: number;
  height: number;
  /** Row-major cell index per dot, -1 for an unpainted dot. */
  map: Int32Array;
  /** First placement of each cell, and the rest of its placements by
   * construction are consecutive from it. */
  cellFirst: Int32Array;
  cellRow: Int32Array;
  cellX: Float32Array;
  cellW: Float32Array;
  pCell: Int32Array;
  pX: Float32Array;
  pY: Float32Array;
  pW: Float32Array;
};

const GAP = 2;
const PAD = 8;
/** Columns per row when a section declares none, matching rebrew's
 * `rebrew.coverage.db.DEFAULT_GRID_GEOMETRY` (a 0 is "absent", not "no columns"). */
export const DEFAULT_GRID_COLUMNS = 64;
/** The ceiling Potato Mode clamps to (`potato._MAX_GRID_COLUMNS`), so both
 * surfaces draw the same document at the same lattice width. */
export const MAX_GRID_COLUMNS = 256;
/** Cell size the map aims for, in CSS px. The section's declared column count
 * is the floor, not the target: a 64-column section in a wide wrapper would
 * otherwise draw blocks too large to read a function's shape from. */
const TARGET_CELL_PX = 10;
/** Narrow viewports draw wider cells so a block is still tappable. */
const NARROW_VIEWPORT_PX = 700;
const NARROW_CELL_PX = 12;
const WIDE_CELL_PX = 6;
/** Lens pitch (lens and gap) in a well, in whole px so every edge is sharp.
 * Under `LENS_PITCH` a lens is too small to pick out; `MIN_PITCH` is two lit
 * pixels and a gap, where a section reads as a picture. */
const MAX_PITCH = 24;
const LENS_PITCH = TARGET_CELL_PX + GAP;
const NARROW_LENS_PITCH = NARROW_CELL_PX + GAP;
const MIN_PITCH = 3;
/** Under this pitch the gap is a single pixel, or it would outweigh the lens. */
const FINE_PITCH = 6;
/** The widest lattice a well draws, for a finite but absurd wrapper width. */
const MAX_WELL_COLUMNS = 2048;

function minCellPx(viewportWidth: number): number {
  // A non-finite viewport is not "wide": `NaN < 700` and `Infinity < 700`
  // are both false, so either spelled a narrow-readable map as a wide one
  // (Infinity did so while also enlarging the lattice below). Treat only a
  // finite, at-or-past-the-breakpoint width as wide.
  return Number.isFinite(viewportWidth) && viewportWidth >= NARROW_VIEWPORT_PX
    ? WIDE_CELL_PX
    : NARROW_CELL_PX;
}

/** The smallest pitch at which a reader can pick out one lens. */
export function lensPitch(viewportWidth: number): number {
  return minCellPx(viewportWidth) === NARROW_CELL_PX ? NARROW_LENS_PITCH : LENS_PITCH;
}

type Fit = { cols: number; cell: number; gap: number };

/** The largest whole-pixel lens that fits `dots` of them into the room, down
 * to the view's floor. */
function fitWell(
  pack: Packed,
  width: number,
  room: Room,
  viewportWidth: number,
): Fit {
  const { spans, n } = pack;
  let dots = 0;
  for (let i = 0; i < n; i += 1) {
    dots += Math.max(1, spans[i] ?? 1);
  }
  const floor = room.view === "lens" ? lensPitch(viewportWidth) : MIN_PITCH;
  const columnsAt = (pitch: number): number =>
    Math.min(MAX_WELL_COLUMNS, Math.max(1, Math.floor((width + GAP) / pitch)));
  let pitch = MAX_PITCH;
  while (pitch > floor && Math.ceil(dots / columnsAt(pitch)) * pitch > room.height) {
    pitch -= 1;
  }
  const gap = pitch < FINE_PITCH ? 1 : GAP;
  return { cols: columnsAt(pitch), cell: pitch - gap, gap };
}

export function layoutSection(
  pack: Packed,
  usable: number,
  declaredColumns: number,
  viewportWidth: number,
  room: Room | null = null,
): Geometry {
  // A non-finite usable width is the declared-column defect in the other
  // input: `Math.max(0, NaN)` is NaN, so `cols`/`cell`/`width` all became NaN
  // and `new Int32Array(rows * NaN)` sized the hit map to zero, while an
  // infinite width threw `RangeError` sizing it. The caller passes
  // `clientWidth`, finite in a browser, but this function owns the lattice
  // arithmetic (it already narrows `declaredColumns` below), so an unreadable
  // width answers as a wrapper too narrow for one cell — what a hidden tab's
  // 0 already means.
  const usableWidth = Number.isFinite(usable) ? Math.max(0, usable - PAD * 2) : 0;
  const min = minCellPx(viewportWidth);
  // A declared count that is not a finite number is the same document value as
  // none declared, and it has to be answered here rather than at the call site:
  // Math.max and Math.min both RETURN a NaN, so a NaN declared count replaced
  // the whole expression below with itself, and every later term was computed
  // from it: `new Int32Array(Math.max(1, rows) * NaN)` is a zero-length array
  // and the section renders as a blank canvas rather than a wrong one. An
  // infinite one saturates to the same ceiling the caller clamps to. The
  // finite arm floors: a fractional count (`2.9`) handed to the lattice made
  // `cols` itself fractional, `take = min(left, cols - col)` fractional, and
  // `map[row * cols + col]` a non-integer index (a silent no-op / read of
  // `undefined`) — the server truncates with `int()`, so the map truncates.
  const declared = Number.isFinite(declaredColumns)
    ? Math.min(Math.floor(declaredColumns), MAX_GRID_COLUMNS)
    : DEFAULT_GRID_COLUMNS;
  // Never render fewer columns than the section declares: shrinking the
  // lattice below that count re-wraps cells onto extra rows and leaves a blank
  // band under a short canvas. Narrow screens shrink the cells to `min`.
  // The floor of 1 is load-bearing, not a default: `declaredColumns` comes
  // from the coverage document, so a section declaring a negative count drops
  // the first term, and a wrapper narrower than one cell drops the second
  // (a hidden tab measures 0 wide). A zero-column lattice makes
  // latticeCount's `take = min(left, cols - col)` zero on every pass, so
  // `left` never reaches 0 and the walk spins forever in the render.
  // The width-derived term has no ceiling of its own: a finite but absurd
  // usable width (1e12 px) made `cols` 83 billion, and the hit map
  // `new Int32Array(rows * cols)` then threw `RangeError: Out of memory`
  // even for an empty section whose map is one zero-length row. The caller
  // passes a real `clientWidth`, but a layout that owns the declared-count
  // clamp owns this one too: cap the width-derived count so the map stays
  // allocatable, and let the cell size absorb the surplus width instead.
  const widthCols = Math.min(
    Math.floor((usableWidth + GAP) / (TARGET_CELL_PX + GAP)),
    MAX_GRID_COLUMNS,
  );
  const well = room === null ? null : fitWell(pack, usableWidth, room, viewportWidth);
  const gap = well?.gap ?? GAP;
  const cols = well?.cols ?? Math.max(1, declared, widthCols);
  const cell = well?.cell ?? Math.max(min, (usableWidth - GAP * (cols - 1)) / cols);
  const { parts, rows, dots } = latticeCount(pack, cols);
  const map = new Int32Array(Math.max(1, rows) * cols);
  // Dots are laid out consecutively from 0 and the filling walk writes
  // every one of them, so a whole-map `-1` prefill only rewrites the
  // `[0, dots)` range the placement fills overwrite immediately after.
  // Prefill just the unwritten tail: the partial last row's spare dots
  // (and, for an empty section, the one allocated zero-length row).
  map.fill(-1, dots);
  // No `-1` fill for `cellFirst`: every cell occupies at least one dot, so
  // the filling walk below writes `cellFirst[i]` on its first placement, and
  // the zero-filled array no reader can observe otherwise never holds -1.
  const cellFirst = new Int32Array(pack.n);
  const cellRow = new Int32Array(pack.n);
  const cellX = new Float32Array(pack.n);
  const cellW = new Float32Array(pack.n);
  const pCell = new Int32Array(parts);
  const pX = new Float32Array(parts);
  const pY = new Float32Array(parts);
  const pW = new Float32Array(parts);
  // The filling walk recomputes col/row from the same spans in the same
  // order as `latticeCount`, so every geometry field is written by this one
  // pass — the count pass that preceded it emitted no placement objects.
  let placed = 0;
  let col = 0;
  let row = 0;
  // Hoisted verbatim out of the per-placement walk: recomputing them inside
  // the inner while loop re-derived the same constants for every placement,
  // including every wrapped continuation of a wide cell. `rowStart` is
  // `row * cols` maintained across the wrap, never recomputed.
  const stride = cell + gap;
  let rowStart = 0;
  // `y` is PAD + row * stride, recomputed verbatim only where row changes
  // (the wrap below): the walk reads it per placement, but a row's value is
  // the same for every placement on it.
  let y = PAD;
  const { spans, n } = pack;
  for (let i = 0; i < n; i += 1) {
    let left = spans[i] ?? 1;
    if (left < 1) {
      left = 1;
    }
    let first = true;
    while (left > 0) {
      const span = Math.min(left, cols - col);
      // A one-dot placement is the common case (a span-1 cell): one indexed
      // store, the same dot `fill` would write, without its call. Wider
      // placements keep the `fill`, which writes the run in one pass.
      if (span === 1) {
        map[rowStart + col] = i;
      } else {
        map.fill(i, rowStart + col, rowStart + col + span);
      }
      const x = PAD + col * stride;
      const w = span * cell + (span - 1) * gap;
      if (first) {
        cellFirst[i] = placed;
        cellRow[i] = row;
        cellX[i] = x;
        cellW[i] = w;
        first = false;
      }
      pCell[placed] = i;
      pX[placed] = x;
      pY[placed] = y;
      pW[placed] = w;
      placed += 1;
      left -= span;
      col += span;
      if (col >= cols) {
        col = 0;
        row += 1;
        rowStart += cols;
        y = PAD + row * stride;
      }
    }
  }
  return {
    cols,
    gap,
    pad: PAD,
    cell,
    rows,
    parts,
    width: PAD * 2 + cols * cell + Math.max(0, cols - 1) * gap,
    height: PAD * 2 + rows * cell + Math.max(0, rows - 1) * gap,
    map,
    cellFirst,
    cellRow,
    cellX,
    cellW,
    pCell,
    pX,
    pY,
    pW,
  };
}

/** The section offset a lattice row starts at, for the address marks beside
 * the map, or -1 past the last block. */
export function rowOffset(geometry: Geometry, pack: Packed, row: number, unitBytes: number): number {
  const { cols, map, cellRow, cellX, cell, gap, pad } = geometry;
  const index = map[row * cols] ?? -1;
  if (index < 0) {
    return -1;
  }
  const firstDot = (cellRow[index] ?? 0) * cols + Math.round(((cellX[index] ?? pad) - pad) / (cell + gap));
  return (pack.starts[index] ?? 0) + (row * cols - firstDot) * unitBytes;
}

/** The cell under a canvas-relative point, or -1.
 *
 * Resolved against the canvas, which already carries the wrapper's scroll
 * offset: measured against the wrapper, a map scrolled sideways puts the click
 * on whichever cell sits under the same viewport coordinates. */
export function hitTest(geometry: Geometry | null, px: number, py: number): number {
  if (geometry === null) {
    return -1;
  }
  const { cols, gap, pad, cell, rows, map } = geometry;
  const gx = px - pad;
  const gy = py - pad;
  if (gx < 0 || gy < 0) {
    return -1;
  }
  const stride = cell + gap;
  const col = Math.floor(gx / stride);
  const row = Math.floor(gy / stride);
  if (col < 0 || row < 0 || col >= cols || row >= rows) {
    return -1;
  }
  if (gx - col * stride > cell || gy - row * stride > cell) {
    return -1;
  }
  const idx = map[row * cols + col] ?? -1;
  return idx < 0 ? -1 : idx;
}
