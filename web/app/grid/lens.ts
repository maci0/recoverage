/** Drawing the lamp panel: the lenses of one section on one canvas.
 *
 * Nothing is drawn per lens that can be drawn once. Each state gets one body
 * and, when it is lit, one halo, rendered to a small sprite; a block of any
 * length is that sprite's two ends with the middle stretched between them. Under
 * `HALO_CELL_PX` a halo is narrower than a pixel and a corner is not visible, so
 * a lens is a plain rectangle in its lamp's color. */

import type { Geometry, Packed } from "@/grid/pack";
import { LIT_SLOTS, MARK_CLASS, PALETTE_VARS, type Mark } from "@/states";

/** The smallest lens that gets a rounded body and a halo. */
const HALO_CELL_PX = 8;
/** The smallest lens a mark can be read in. */
const MARK_CELL_PX = 6;
/** The brand's `lamp` utility: corner, halo reach and halo strength. */
const CORNER = 0.24;
const HALO_REACH = 0.7;
const HALO_ALPHA = 0.42;
/** How much of a lens shows while a filter or a search has it switched off. */
const DIM_ALPHA = 0.17;
const MARK_ALPHA = 0.7;
const SLOTS = PALETTE_VARS.length;

export type Glass = {
  panel: string;
  muted: string;
  lamps: Array<string>;
  /** What the lenses lie on: the glass, or the reader's own ground under forced colors. */
  ground: string;
  /** The edge of every lens under forced colors, in the reader's text color. */
  edge: string | null;
};

/** Resolve the tokens the map draws with. Set on the probe's `color`, a token
 * comes back as the `rgb()` a 2D context parses, whatever the build turned the
 * custom property into. */
export function resolveGlass(probe: HTMLElement): Glass {
  const resolve = (color: string): string => {
    probe.style.color = color;
    return getComputedStyle(probe).color;
  };
  const read = (token: string): string => resolve(`var(${token})`);
  const forced = window.matchMedia("(forced-colors: active)").matches;
  return {
    panel: read("--color-panel"),
    muted: read("--color-panel-muted"),
    lamps: PALETTE_VARS.map((token) => read(token)),
    ground: forced ? resolve("Canvas") : read("--color-panel"),
    edge: forced ? resolve("CanvasText") : null,
  };
}

type Sprite = {
  image: HTMLCanvasElement;
  /** Room around the lens inside the sprite, in CSS px. */
  margin: number;
};

type Lens = { one: Sprite; long: Sprite };

export type LensSet = {
  cell: number;
  bodies: Array<Lens>;
  halos: Array<Lens | null>;
  marks: Array<CanvasPattern | null>;
};

type Sheet = { image: HTMLCanvasElement; pen: CanvasRenderingContext2D | null };

function sheet(width: number, height: number, scale: number): Sheet {
  const image = document.createElement("canvas");
  image.width = Math.max(1, Math.round(width * scale));
  image.height = Math.max(1, Math.round(height * scale));
  const pen = image.getContext("2d");
  pen?.scale(scale, scale);
  return { image, pen };
}

function bodySprite(color: string, edge: string | null, cell: number, width: number, scale: number, lit: boolean): Sprite {
  const { image, pen } = sheet(width, cell, scale);
  if (pen !== null) {
    pen.beginPath();
    pen.roundRect(0, 0, width, cell, cell * CORNER);
    pen.fillStyle = color;
    pen.fill();
    // A lit lens is brightest just above its middle, where the lamp sits, and
    // falls off into the glass around it; the others only catch the light of
    // the room along their top edge.
    const shade = pen.createLinearGradient(0, 0, 0, cell);
    if (lit) {
      shade.addColorStop(0, "rgb(0 0 0 / 26%)");
      shade.addColorStop(0.2, "rgb(255 255 255 / 4%)");
      shade.addColorStop(0.42, "rgb(255 255 255 / 34%)");
      shade.addColorStop(0.66, "rgb(255 255 255 / 4%)");
      shade.addColorStop(1, "rgb(0 0 0 / 30%)");
    } else {
      shade.addColorStop(0, "rgb(255 255 255 / 10%)");
      shade.addColorStop(1, "rgb(0 0 0 / 14%)");
    }
    pen.fillStyle = shade;
    pen.fill();
    pen.beginPath();
    pen.roundRect(0.5, 0.5, width - 1, cell - 1, Math.max(0, cell * CORNER - 0.5));
    pen.lineWidth = 1;
    pen.strokeStyle = edge ?? (lit ? "rgb(255 255 255 / 16%)" : "rgb(255 255 255 / 6%)");
    pen.stroke();
  }
  return { image, margin: 0 };
}

function haloSprite(color: string, cell: number, width: number, scale: number): Sprite {
  const reach = cell * HALO_REACH;
  const margin = Math.ceil(reach * 1.5);
  const { image, pen } = sheet(width + margin * 2, cell + margin * 2, scale);
  if (pen !== null) {
    // The lens itself is drawn off the sheet, so only its shadow lands here.
    // Shadow offsets and blur ignore the transform, hence the scale.
    const away = image.width * 2;
    pen.globalAlpha = HALO_ALPHA;
    pen.shadowColor = color;
    pen.shadowBlur = reach * scale;
    pen.shadowOffsetX = away;
    pen.fillStyle = color;
    pen.beginPath();
    pen.roundRect(margin - away / scale, margin, width, cell, cell * CORNER);
    pen.fill();
  }
  return { image, margin };
}

/** A mark as a repeating pattern, one tile per unit of the lattice, so every
 * lens is etched the same way whatever column it starts in. */
function markPattern(ctx: CanvasRenderingContext2D, mark: Mark, geo: Geometry, ink: string, scale: number): CanvasPattern | null {
  if (mark === "" || geo.cell < MARK_CELL_PX) {
    return null;
  }
  const pitch = geo.cell + geo.gap;
  const { image, pen } = sheet(pitch, pitch, scale);
  if (pen === null) {
    return null;
  }
  pen.globalAlpha = MARK_ALPHA;
  pen.fillStyle = ink;
  pen.strokeStyle = ink;
  const middle = geo.cell / 2;
  if (mark === "mark-dots") {
    pen.beginPath();
    pen.arc(middle, middle, Math.max(1, geo.cell * 0.14), 0, Math.PI * 2);
    pen.fill();
  } else if (mark === "mark-rule") {
    pen.fillRect(0, Math.round(middle - 0.5), pitch, 1);
  } else {
    const lines = Math.max(1, Math.round(pitch / 9));
    pen.lineWidth = Math.max(1, geo.cell / 13);
    pen.beginPath();
    for (let line = -lines; line <= lines; line += 1) {
      pen.moveTo(((line + 0.5) * pitch) / lines, pitch);
      pen.lineTo(((line + 0.5) * pitch) / lines + pitch, 0);
    }
    pen.stroke();
  }
  const pattern = ctx.createPattern(image, "repeat");
  pattern?.setTransform(new DOMMatrix().translate(geo.pad, geo.pad).scale(1 / scale));
  return pattern;
}

export function buildLenses(ctx: CanvasRenderingContext2D, geo: Geometry, glass: Glass, scale: number): LensSet {
  const { cell, gap } = geo;
  // Dark on every lamp; padding is an unlit lens, so its rule is the light one.
  const marks = MARK_CLASS.map((mark) =>
    markPattern(ctx, mark, geo, mark === "mark-rule" ? glass.muted : glass.panel, scale),
  );
  if (cell < HALO_CELL_PX) {
    return { cell, bodies: [], halos: [], marks };
  }
  // Long enough for two whole ends: the shortest block it stands in for is two
  // units and the gap between them.
  const long = cell * 2 + gap;
  return {
    cell,
    marks,
    bodies: glass.lamps.map((color, slot) => {
      const lit = LIT_SLOTS.has(slot);
      return {
        one: bodySprite(color, glass.edge, cell, cell, scale, lit),
        long: bodySprite(color, glass.edge, cell, long, scale, lit),
      };
    }),
    halos: glass.lamps.map((color, slot) =>
      LIT_SLOTS.has(slot) && glass.edge === null
        ? { one: haloSprite(color, cell, cell, scale), long: haloSprite(color, cell, long, scale) }
        : null,
    ),
  };
}

function drawLens(ctx: CanvasRenderingContext2D, lens: Lens, x: number, y: number, w: number, cell: number, scale: number): void {
  if (w <= cell) {
    const { image, margin } = lens.one;
    ctx.drawImage(image, x - margin, y - margin, w + margin * 2, cell + margin * 2);
    return;
  }
  const { image, margin } = lens.long;
  const end = cell + margin;
  // The device pixels of one end, rounded once so the two ends and the middle
  // meet on the same column.
  const cut = Math.round(end * scale);
  const height = cell + margin * 2;
  const middle = w - cell * 2;
  ctx.drawImage(image, 0, 0, cut, image.height, x - margin, y - margin, end, height);
  ctx.drawImage(image, image.width - cut, 0, cut, image.height, x + w - cell, y - margin, end, height);
  if (middle > 0) {
    ctx.drawImage(image, cut, 0, 1, image.height, x + cell, y - margin, middle, height);
  }
}

/** Which placements each state draws, lit ones first and switched-off ones
 * after them, in placement order. */
export type Buckets = Array<Array<number>>;

export function bucketPlacements(geo: Geometry, pack: Packed, dimmed: Uint8Array): Buckets {
  const buckets: Buckets = Array.from({ length: SLOTS * 2 }, () => []);
  const { pCell, parts } = geo;
  const { states } = pack;
  for (let k = 0; k < parts; k += 1) {
    const index = pCell[k] ?? 0;
    buckets[(dimmed[index] === 1 ? SLOTS : 0) + (states[index] ?? 0)]?.push(k);
  }
  return buckets;
}

/** Paint the whole lattice, back to front: the dark glass, the light falling on
 * it, then every lens with a color of its own, so a lamp lights the gaps around
 * it and never washes over a neighbor's verdict. */
export function paintLattice(
  ctx: CanvasRenderingContext2D,
  geo: Geometry,
  buckets: Buckets,
  lenses: LensSet,
  glass: Glass,
  scale: number,
): void {
  const { pX, pY, pW, cell, gap, width, height } = geo;
  ctx.globalAlpha = 1;
  ctx.fillStyle = glass.ground;
  ctx.fillRect(0, 0, width, height);
  const each = (bucket: Array<number> | undefined, draw: (x: number, y: number, w: number) => void): void => {
    if (bucket === undefined) {
      return;
    }
    // oxlint-disable-next-line typescript/prefer-for-of -- an indexed walk, like the other pack walks: for-of allocates an iterator per bucket over tens of thousands of placements
    for (let i = 0; i < bucket.length; i += 1) {
      const k = bucket[i] ?? 0;
      draw(pX[k] ?? 0, pY[k] ?? 0, pW[k] ?? 0);
    }
  };
  const drawSlot = (slot: number, off: boolean): void => {
    const bucket = buckets[(off ? SLOTS : 0) + slot];
    const body = lenses.bodies[slot];
    if (body === undefined) {
      // At one pixel of gap a row of short blocks loses a third of its light
      // to the gaps, so blocks on a row run together and only rows are parted.
      const bleed = gap === 1 ? 1 : 0;
      ctx.fillStyle = glass.lamps[slot] ?? glass.panel;
      if (bleed === 1 && LIT_SLOTS.has(slot)) {
        // The light a lens this small gives off: half its color over the gap
        // under it, so a proven region is one bright field from across a room.
        const { globalAlpha } = ctx;
        ctx.globalAlpha = globalAlpha / 2;
        each(bucket, (x, y, w) => {
          ctx.fillRect(x, y + cell, w + bleed, gap);
        });
        ctx.globalAlpha = globalAlpha;
      }
      each(bucket, (x, y, w) => {
        ctx.fillRect(x, y, w + bleed, cell);
      });
    } else {
      each(bucket, (x, y, w) => {
        drawLens(ctx, body, x, y, w, cell, scale);
      });
    }
    const mark = lenses.marks[slot] ?? null;
    if (mark !== null) {
      ctx.fillStyle = mark;
      each(bucket, (x, y, w) => {
        ctx.fillRect(x + 1, y, w - 2, cell);
      });
    }
  };
  const order = Array.from({ length: SLOTS }, (_, slot) => slot);
  const dark = order.filter((slot) => PALETTE_VARS[slot] === PALETTE_VARS[0]);
  for (const slot of dark) {
    drawSlot(slot, false);
  }
  ctx.globalAlpha = DIM_ALPHA;
  for (const slot of order) {
    drawSlot(slot, true);
  }
  ctx.globalAlpha = 1;
  for (const slot of order) {
    const halo = lenses.halos[slot] ?? null;
    if (halo !== null) {
      each(buckets[slot], (x, y, w) => {
        drawLens(ctx, halo, x, y, w, cell, scale);
      });
    }
  }
  for (const slot of order) {
    if (!dark.includes(slot)) {
      drawSlot(slot, false);
    }
  }
  ctx.globalAlpha = 1;
}

/** One lamp striking: it catches, sags and holds. */
function strikeLevel(t: number): number {
  if (t <= 0) return 0;
  if (t >= 1) return 1;
  if (t < 0.3) return (t / 0.3) * 0.85;
  if (t < 0.5) return 0.85 - ((t - 0.3) / 0.2) * 0.45;
  return 0.4 + ((t - 0.5) / 0.5) * 0.6;
}

const STRIKE_MS = 420;
const SWEEP_MS = 640;
const SWEEP_BANDS = 40;
const SWEEP_COLUMNS = 8;

/** Bring a painted map up in address order, once. The finished map is cut into
 * patches and each patch strikes in turn over the same map switched off, so a
 * frame costs a few hundred image copies whatever the section holds. Returns
 * the function that ends it with the finished map in place. */
export function strikeMap(ctx: CanvasRenderingContext2D, geo: Geometry, off: HTMLCanvasElement): () => void {
  const { canvas } = ctx;
  const lit = document.createElement("canvas");
  lit.width = canvas.width;
  lit.height = canvas.height;
  lit.getContext("2d")?.drawImage(canvas, 0, 0);
  const bands = Math.min(SWEEP_BANDS, Math.max(1, geo.rows));
  const patchW = canvas.width / SWEEP_COLUMNS;
  const patchH = canvas.height / bands;
  const patches = bands * SWEEP_COLUMNS;
  let frame = 0;
  let began = -1;
  const finish = (): void => {
    cancelAnimationFrame(frame);
    ctx.save();
    ctx.setTransform(1, 0, 0, 1, 0, 0);
    ctx.globalAlpha = 1;
    ctx.drawImage(lit, 0, 0);
    ctx.restore();
  };
  const step = (now: number): void => {
    if (began < 0) {
      began = now;
    }
    const t = now - began;
    if (t >= SWEEP_MS + STRIKE_MS) {
      finish();
      return;
    }
    ctx.save();
    ctx.setTransform(1, 0, 0, 1, 0, 0);
    ctx.drawImage(off, 0, 0);
    for (let patch = 0; patch < patches; patch += 1) {
      const level = strikeLevel((t - (patch / patches) * SWEEP_MS) / STRIKE_MS);
      if (level > 0) {
        const x = Math.round((patch % SWEEP_COLUMNS) * patchW);
        const y = Math.round(Math.floor(patch / SWEEP_COLUMNS) * patchH);
        const w = Math.round(((patch % SWEEP_COLUMNS) + 1) * patchW) - x;
        const h = Math.round((Math.floor(patch / SWEEP_COLUMNS) + 1) * patchH) - y;
        ctx.globalAlpha = level;
        ctx.drawImage(lit, x, y, w, h, x, y, w, h);
      }
    }
    ctx.restore();
    frame = requestAnimationFrame(step);
  };
  ctx.save();
  ctx.setTransform(1, 0, 0, 1, 0, 0);
  ctx.drawImage(off, 0, 0);
  ctx.restore();
  frame = requestAnimationFrame(step);
  return finish;
}
