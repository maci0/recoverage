/** The cell-state vocabulary every surface renders through.
 *
 * rebrew owns the vocabulary (`rebrew.coverage.db.KNOWN_CELL_STATES`); this is
 * the SPA's one spelling of it, and it is shared rather than per-surface
 * because a state the map paints but the toolbar cannot filter, or a figure the
 * strip prints beside a differently painted cell, reads as two dashboards. The
 * geometry that consumes a slot lives in `@/grid/pack`; nothing here touches
 * the DOM, and nothing here depends on the geometry.
 *
 * `@/lib/format` is the one import, and it is a leaf (it imports nothing), so
 * the dim caption below prints through `count` and `plural` the way every other
 * figure on the page does instead of formatting a number by hand.
 */

import { count, plural } from "@/lib/format";

/** Cells are packed into palette slots.
 *
 * Every state rebrew can write is listed: an unlisted one must not fall through
 * to 0, because `rebrew.coverage.db` counts `verified` as an exact match and covered
 * bytes cover every state except `none`, so painting one as an undocumented gap
 * contradicts the number beside it.  The tooling-failure states share slot 7
 * ("other"): distinguishable from a gap without spending a palette entry each. */
const STATE_SLOTS = new Map<string, number>([
  ["none", 0],
  ["data", 0],
  ["thunk", 0],
  ["exact", 1],
  ["verified", 1],
  ["reloc", 2],
  ["near_match", 3],
  ["near_matching", 3],
  ["size_mismatch", 9],
  ["stub", 4],
  ["library", 8],
  ["padding", 5],
  ["proven", 6],
  ["compile_error", 7],
  ["extract_error", 7],
  ["invalid_va", 7],
  ["missing_file", 7],
  ["missing_size", 7],
  ["skip", 7],
  ["unknown", 7],
  ["drift", 7],
  ["displaced", 7],
  ["unchecked", 7],
]);

/** The palette slot a raw cell state paints as, slot 7 for a state a newer
 * producer wrote. This runs once per cell in `packSection` (40k cells on a
 * large section), so it is a plain object probe rather than a Map get.
 * (A local bun timing once put the object probe at about half the Map's
 * time, 25 ms -> 12 ms at n=40k x25; no gate holds that figure and it
 * decides nothing -- the probe stands because it is the simpler spelling
 * for a fixed table, and its equality with the Map is pinned, not timed.)
 * The table is module-private and never mutated, so the probe cannot miss
 * a later set.  Its prototype is null, so an inherited name
 * (`constructor`, `toString`) probes as absent and takes the unknown-state
 * arm instead of handing back a function as a slot -- the same answer the
 * `hasOwnProperty` guard gave without a prototype-chain call per cell.
 * Pinned cell-for-cell against the Map (known states, unknown
 * states, and inherited names alike) in `tests/test_fuzz.py`
 * (`TestStateSlotProbe`), so a table edit that desyncs the two spellings
 * fails there rather than painting slot 7 for a known state. */
// SAFETY: Object.create(null) is an empty object; Object.assign fills it with
// STATE_SLOTS' string keys and number values before anything reads it.
const STATE_SLOTS_OBJECT: Readonly<Record<string, number>> = Object.assign(
  Object.create(null) as Record<string, number>,
  Object.fromEntries(STATE_SLOTS),
);

export function stateSlot(state: string): number {
  return STATE_SLOTS_OBJECT[state] ?? 7;
}

/** The words for each packed slot, in palette order. The grid tooltip shows
 * one, so hovering a cell says what the cell is instead of a raw index.
 * Verdicts keep their code casing (relumea brand guide, "Terminology"). */
export const STATE_LABEL = [
  "UNDOCUMENTED",
  "EXACT",
  "RELOC",
  "NEAR_MATCHING",
  "STUB",
  "PADDING",
  "PROVEN",
  "PROBLEM",
  "LIBRARY",
  "SIZE_MISMATCH",
];

/** The face a state word is set in. A verdict is a code token (relumea brand
 * guide, "Terminology"), so it takes the mono the status chip and the CLI
 * print it in. All status labels use uppercase code tokens, including the
 * aggregate labels. One rule for the pills and the legend, so
 * the two keys to one map cannot set one word two ways. */
const VERDICT_FACE = "font-mono tracking-chip";

/** Faces precomputed for the legend words in `STATE_LABEL` above — every
 * pill word in `STATE_FILTERS` below is one of them — so `verdictFace`
 * answers without allocating an uppercased copy of the label per pill per
 * render. A label outside the table takes the comparison itself, so the
 * helper keeps its contract for any caller. */
const VERDICT_FACES: ReadonlyMap<string, string> = new Map<string, string>(
  STATE_LABEL.map((label) => [label, label === label.toUpperCase() ? VERDICT_FACE : ""]),
);

export function verdictFace(label: string): string {
  return VERDICT_FACES.get(label) ?? (label === label.toUpperCase() ? VERDICT_FACE : "");
}

/** The verdict fill tokens, in slot order. The canvas resolves them on the map
 * element, so a theme switch is a token swap rather than a repaint from
 * literals. The brand has no padding verdict; padding is alignment filler, so
 * it takes the strong hairline, the quietest fill that is not the unlit cell. */
export const PALETTE_VARS = [
  "--color-cell-unlit",
  "--color-cell-exact",
  "--color-cell-reloc",
  "--color-cell-near",
  "--color-cell-stub",
  "--color-border-strong",
  "--color-cell-proven",
  "--color-cell-fail",
  "--color-cell-library",
  "--color-cell-fail",
];

/** The same fills as utility classes, in slot order, for the legend and the
 * filter swatches. Spelled out rather than built from `PALETTE_VARS`, because
 * Tailwind only generates a class it can read in the source. */
export const SWATCH_CLASS = [
  "bg-cell-unlit",
  "bg-cell-exact",
  "bg-cell-reloc",
  "bg-cell-near",
  "bg-cell-stub",
  "bg-border-strong",
  "bg-cell-proven",
  "bg-cell-fail",
  "bg-cell-library",
  "bg-cell-fail",
];

/** The mark each slot draws over its fill, in slot order, as the utility the
 * legend and filter swatches use (`index.css`); the map draws the same tile on
 * the canvas. The relumea fills separate verdicts mostly by hue; EXACT, RELOC
 * and PROVEN are one success family, and STUB and padding share its grey. Steel
 * blue NEAR is close to STUB in light mode, so a colour-blind reader or anyone
 * at a glance cannot tell those apart by fill alone (WCAG 1.4.1). Every pair of
 * fills closer than the ΔE floor in tests/test_server.py carries different marks. */
export type Mark = "" | "mark-dots" | "mark-hatch" | "mark-rule";
export const MARK_CLASS: ReadonlyArray<Mark> = ["", "", "mark-dots", "mark-dots", "", "mark-rule", "mark-hatch", "", "", "mark-hatch"];

/** A packed state's filter key. A state the grid can paint but no button can
 * isolate would be unreachable by filter. */
export const FILTER_KEY = ["", "exact", "reloc", "near_match", "stub", "padding", "proven", "problem", "library", "size_mismatch"];

/** Whether a cell survives the active status filter.
 *
 * `FILTER_KEY` is indexed by the PAINT slot, and slot 0 is a projection of
 * three different states: the undocumented ground and the two data/thunk
 * states. They cannot share a filter answer, so the exemption is carried per
 * cell as a fact of the cell's own state rather than inferred from the slot it
 * happens to paint into. Potato Mode reaches the same answer through
 * `potato._state_survives_filter`, which tests the raw state; the two rules
 * are pinned to each other by
 * `test_the_status_filter_agrees_with_potato_mode_cell_for_cell` in
 * tests/test_server.py, because the ground is the one cell a status filter
 * must not dim: it is the background the statuses are read against, and dimming
 * it makes a filtered map look like the cell does not exist. */
export function survivesFilter(slot: number, ground: number, active: ReadonlySet<string>): boolean {
  if (active.size === 0 || ground === 1) {
    return true;
  }
  return active.has(FILTER_KEY[slot] ?? "");
}

/** Whether a block is dimmed: either rule the reader armed excludes it.
 *
 * `CoverageMap.paint` was the only place either dimming rule was spelled out,
 * and nothing counted what survived them, so a filter naming states this
 * section does not hold painted an empty map that read as "this section is
 * empty", with the way back a hunt for the "All states" pill. One predicate
 * answers both the paint and the count the caption reports, so the sentence
 * under the lattice and the lattice itself cannot disagree.
 *
 * A block both rules dim is one the reader excluded twice; there is nothing for
 * the answer to disambiguate, which is why this is a boolean and `dimSummary`
 * names the armed rules from the two inputs instead of from this one.
 *
 * The search answer arrives already resolved (`searchHit`), not as a name to
 * look up: the paint walks every placement twice per palette slot, and a
 * `Set.has` of a freshly built string there allocated one string per part per
 * pass per slot. The caller builds the column once. */
export function isDimmed(
  slot: number,
  ground: number,
  searchHit: boolean,
  filters: ReadonlySet<string>,
  searching: boolean,
): boolean {
  // survivesFilter inlined verbatim: its first test repeats this guard, and
  // the paint calls this once per cell, so the call and the repeated size
  // read were paid per cell for a decision already made.
  if (filters.size > 0 && ground !== 1 && !filters.has(FILTER_KEY[slot] ?? "")) {
    return true;
  }
  return searching && !searchHit;
}

/** What `dimSummary` says about each combination of the two armed rules: the
 * clause naming what dimmed the lattice, and the clause naming what undoes it.
 * Indexed by the one key each combination has. The undo clause names the
 * control the reader presses ("All states" is the pill's own label, and a
 * prose "turn off the status filter" is a hunt through the pill row for the
 * one that unsets it); the caption's own "Clear filter" / "Clear search"
 * buttons beside the sentence answer the same two actions in one click. */
const DIM_CAUSE = {
  filter: ["the status filter", "press All states"],
  search: ["the search", "clear the search"],
  both: [
    "the status filter and the search",
    "press All states and clear the search",
  ],
} as const satisfies Record<string, readonly [string, string]>;

/** Which of the two armed rules the caption is describing. */
function dimCauseKey(filtering: boolean, searching: boolean): keyof typeof DIM_CAUSE {
  if (filtering) {
    return searching ? "both" : "filter";
  }
  return "search";
}

/** The caption a partially dimmed lattice shows under itself, or null when
 * nothing is dimming it.
 *
 * The moment this answers: a reader picks a status (or types a term) and the
 * map goes blank. Dimming alone reads as "this section has no blocks", and the
 * status strip's counts are per state over the whole target rather than over
 * the section on screen, so neither the map nor the strip said how much of
 * THIS section was still shown or which rule hid the rest.
 *
 * It names the rule and not its value: the search box above the map carries the
 * term and the pills carry the states, so repeating either here is one more
 * line that can fall out of step with the control it mirrors. The counts go
 * through `count` and `plural` like every other number on the page.
 *
 * `groundLit` is how many of the `lit` blocks are undocumented ground, which a
 * status filter never dims (`survivesFilter`). Under a filter those blocks are
 * lit without matching it — under a search too, where a lit ground block
 * matched the search rather than the filter — so a section holding none of
 * the chosen states read "Showing 268 of 821 blocks" beside a pill that
 * counted 0. */
export function dimSummary(
  lit: number,
  total: number,
  groundLit: number,
  filters: ReadonlySet<string>,
  searching: boolean,
): string | null {
  // A count that is not a finite, non-negative block count names no caption:
  // NaN fails both comparisons below (``NaN >= total`` is false, ``total ===
  // 0`` is false for NaN total), so without this arm `count(NaN)` rendered
  // "Showing 0 of 821 blocks" and a negative lit rendered "-3 of 821" --
  // numbers the walk never produced. `lit > total` / `groundLit > lit` are
  // the same class: the walk counts a subset, so a larger number is a walk
  // that disagreed with itself, and the honest caption for it is none.
  // A fractional count is the same class: the walk increments by one, so
  // `lit = 2.5` of `total = 10` would render "Showing 2.5 of 10 blocks" --
  // a block the walk never counted -- and `plural` on it picks `other`.
  if (
    !Number.isInteger(lit) ||
    !Number.isInteger(total) ||
    !Number.isInteger(groundLit) ||
    lit < 0 ||
    total < 0 ||
    groundLit < 0 ||
    lit > total ||
    groundLit > lit
  ) {
    return null;
  }
  if (total === 0 || lit >= total) {
    return null;
  }
  const cause = DIM_CAUSE[dimCauseKey(filters.size > 0, searching)];
  const blocks = plural(total, { one: "block", other: "blocks" });
  const shown = `Showing ${count(lit)} of ${count(total)} ${blocks}, dimmed by ${cause[0]}.`;
  if (lit === 0) {
    return `${shown} Every block here is dimmed; ${cause[1]} to see them again.`;
  }
  const exempt = filters.size > 0 ? groundLit : 0;
  if (exempt === 0) {
    return shown;
  }
  const verb = plural(exempt, { one: "is", other: "are" });
  if (exempt === lit) {
    return `No block here matches the status filter. The ${count(exempt)} lit ${plural(exempt, {
      one: "block",
      other: "blocks",
    })} ${verb} undocumented, which a status filter never dims; ${cause[1]} to see the rest.`;
  }
  return `${shown} ${count(exempt)} of them ${verb} undocumented, which a status filter never dims.`;
}
/** The state filters the stats strip offers, in palette order. A state the grid
 * can paint but no control can isolate is unreachable, so this list covers
 * every slot but the first (undocumented, which is the absence of a match and
 * has no filter). It is the one place the key, the pill's word and its
 * description are written. `label` is the word `STATE_LABEL` gives the same
 * slot, so the pill, the legend and the map tooltip say one thing. `swatch`
 * is `SWATCH_CLASS`/`MARK_CLASS` at that same slot, spelled once per row
 * rather than found through `FILTER_KEY.indexOf` on every pill on every
 * render: the strip already walks these rows, so the slot's own text rides
 * with the row it belongs to. */
export const STATE_FILTERS = [
  { key: "exact", label: "EXACT", title: "Recompiled bytes identical", swatch: "bg-cell-exact" },
  { key: "reloc", label: "RELOC", title: "Identical except linker-filled addresses", swatch: "bg-cell-reloc mark-dots" },
  { key: "near_match", label: "NEAR_MATCHING", title: "Close; the diff names the rest", swatch: "bg-cell-near mark-dots" },
  { key: "stub", label: "STUB", title: "Control flow still diverges", swatch: "bg-cell-stub" },
  { key: "padding", label: "PADDING", title: "Alignment filler between functions", swatch: "bg-border-strong mark-rule" },
  { key: "proven", label: "PROVEN", title: "Semantic equivalence proven", swatch: "bg-cell-proven mark-hatch" },
  { key: "problem", label: "PROBLEM", title: "Build or classification failure", swatch: "bg-cell-fail" },
  { key: "library", label: "LIBRARY", title: "Library attribution; verification is separate", swatch: "bg-cell-library" },
  { key: "size_mismatch", label: "SIZE_MISMATCH", title: "Compiled size differs from the original", swatch: "bg-cell-fail mark-hatch" },
] as const;

/** Filter key → swatch, built once from ``STATE_FILTERS`` above. The lookup
 * was a linear ``find`` over the nine rows per call; a map makes it one
 * probe, the same shape ``STATE_SLOTS`` uses for cell states. */
const FILTER_SWATCHES: ReadonlyMap<string, string> = new Map<string, string>(
  STATE_FILTERS.map((entry) => [entry.key, entry.swatch]),
);

export function swatchForFilter(key: string): string {
  return FILTER_SWATCHES.get(key) ?? "bg-cell-unlit";
}
