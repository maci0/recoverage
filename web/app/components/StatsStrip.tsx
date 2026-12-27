import type { ComponentChildren } from "preact";
import { useRef } from "preact/hooks";

import type { StatsPayload } from "@/api";
import { Button } from "@/components/ui/button";
import { count, percentLabel, plural } from "@/lib/format";
import { cn } from "@/lib/cn";
import { GROUND_KEY, NO_VERDICT, STATE_FILTERS, verdictFace } from "@/states";

/** The bucket `/stats` counts a state under. Only the tooling failures differ:
 * the server folds them into `other`, which is the state the map paints as slot
 * 7 and the filter calls "problem". */
const BUCKET_KEY = {
  exact: "exact",
  reloc: "reloc",
  near_match: "near_match",
  stub: "stub",
  padding: "padding",
  proven: "proven",
  problem: "other",
  library: "library",
  size_mismatch: "size_mismatch",
  data: "data",
  thunk: "thunk",
} as const satisfies Record<string, string>;

/** The section `summary.coveragePercent` measures (`server._summary` divides
 * `.text`'s covered bytes by its size), so the headline names it: "of the
 * target" claimed the data sections too, which the figure never counts. */
const TEXT_SECTION = ".text";

/** The noun forms the pill's accessible name selects between. Hoisted: the
 * object was spelled at the call site in the per-pill map, allocating one
 * per pill per render for no variation between calls. `plural` only reads
 * `forms`, so sharing the one object changes no output. */
const BLOCK_FORMS = { one: "block", other: "blocks" } satisfies Readonly<
  Partial<Record<Intl.LDMLPluralRule, string>>
>;

/** The matched-function count's noun forms, for the same reason. */
const FUNCTION_FORMS = { one: "function", other: "functions" } satisfies Readonly<
  Partial<Record<Intl.LDMLPluralRule, string>>
>;

/** A key's lamp, in the black housing that parts it from the enamel. */
const KEY_LAMP = "lamp lamp-housed";

/** The class of a count beside its word. */
const COUNT_PREFIX = "font-mono tabular-nums text-text-muted";

/** The headline figure's class, with and without the move tint. */
const SUMMARY_CLASS = "font-display text-figure leading-title tracking-title tabular-nums text-text";
const SUMMARY_CHANGED_CLASS = `${SUMMARY_CLASS} count-changed`;

export type StatsStripProps = {
  stats: StatsPayload | null;
  /** Why the numbers are missing, when they are. */
  error: string | null;
  /** Re-run the /stats read behind `error`, as the map's failure line does. */
  onRetry?: (() => void) | undefined;
  /** A load is in flight, which is also the state a regen puts the strip in
   * while it runs for minutes. */
  loading: boolean;
  /** The section the map is showing, or null before one is known. */
  section: string | null;
  filters: ReadonlySet<string>;
  onToggleFilter: (key: string) => void;
};

/** The numbers above the map and the map's key under them.
 *
 * Potato Mode prints the same two lines from the same `/stats` payload (its
 * progress bar and its map header), so the two views of one target cannot
 * disagree about the map below them. The key is the filter: each state is its
 * lamp, its word and, once `/stats` has answered, its block count in the section
 * on screen, and pressing it switches every other lamp off, so "where are the
 * stubs" is one click. UNDOCUMENTED closes the key as a plain label, because a
 * filter leaves it lit. The key renders before the counts arrive and
 * when they never do: a filter does not depend on the numbers. */
export function StatsStrip({
  stats,
  error,
  onRetry,
  loading,
  section,
  filters,
  onToggleFilter,
}: StatsStripProps): ComponentChildren {
  const row = stats === null || section === null ? undefined : stats.sections[section];
  // One values array per render, indexed by STATE_FILTERS position: the pill
  // map below reads the same figures by the same index, so the record
  // ``useMoves`` consumed is built once instead of being spelled twice
  // (a ``map`` + ``fromEntries`` allocation and a string-keyed lookup per pill).
  // One pass builds both arrays the strip reads: `blockValues` by pill
  // position and the `[key, value]` pairs `useMoves` walks, in the same
  // order from the same `blockCount` read, so the pairs cannot disagree
  // with the figures the pills print.
  const moveValues: Array<readonly [string, number | null]> = [];
  // The rendered count text rides beside the figure it formats: the pill
  // rendering formatted the same count twice (once for its accessible name,
  // once for the visible figure), two `Intl` formats for one string per pill
  // per render. Formatted once here, read by both, changes no output.
  const blockLabels: Array<string | null> = [];
  const blockValues = STATE_FILTERS.map((entry) => {
    const blocks = blockCount(row?.[BUCKET_KEY[entry.key]] ?? null);
    moveValues.push([entry.key, blocks] as const);
    blockLabels.push(blocks === null ? null : count(blocks));
    return blocks;
  });
  const moves = useMoves(
    stats === null || row === undefined ? null : `${stats.target}\n${section}`,
    moveValues,
  );
  const gaps = blockCount(row?.[GROUND_KEY.key] ?? null);
  return (
    <div className="stats flex flex-col gap-3">
      {/* Persistent live region for the summary failure (WCAG 4.1.3): the
          visible failure line in `Summary` swaps in with its text, and a
          status/alert element inserted together with its text is announced
          by some screen readers and dropped by others -- the same reason the
          map area's region stays mounted in App.tsx. This region lives in
          the always-mounted strip wrapper, empty until a stats read fails;
          the visible line's text span is `aria-hidden` so the failure is
          read once, from here, not twice. */}
      <p className="sr-only" role="status" aria-live="polite">
        {error === null ? "" : `Coverage summary unavailable: ${error}`}
      </p>
      <Summary
        stats={stats}
        error={error}
        onRetry={onRetry}
        loading={loading}
        section={row === undefined ? null : section}
        sectionPct={row?.coverage_pct ?? null}
      />
      {/* Pulled out by a pill's own padding, so the lamps of a wrapped row start
          on the page's margin. */}
      <div
        className="filters -ms-2.25 flex flex-wrap items-center gap-0.5"
        role="group"
        aria-label="Filter the map by state"
      >
        {/* The key counts blocks of one section and files a library function's
            blocks under LIBRARY; the line above counts functions of the whole
            target by verdict. Each names its unit, because EXACT plus RELOC
            here is not the matched figure there. */}
        <Button
          className="filter-btn ms-2.25"
          size="sm"
          variant="ghost"
          active={filters.size === 0}
          aria-pressed={filters.size === 0}
          title="Show the blocks of every state"
          onClick={() => onToggleFilter("all")}
        >
          All blocks
        </Button>
        {STATE_FILTERS.map((entry, index) => {
          const blocks = blockValues[index] ?? null;
          const blockLabel = blockLabels[index] ?? null;
          const on = filters.has(entry.key);
          return blocks === 0 && !on && NO_VERDICT.has(entry.key) ? null : (
            <Button
              key={entry.key}
              className="filter-btn max-w-full flex-wrap"
              size="sm"
              variant="ghost"
              active={on}
              aria-pressed={on}
              aria-label={
                blocks === null || blockLabel === null
                  ? entry.label
                  : `${entry.label}, ${blockLabel} ${plural(blocks, BLOCK_FORMS)}`
              }
              title={entry.title}
              onClick={() => onToggleFilter(entry.key)}
            >
              <span className={cn(KEY_LAMP, entry.mark)} data-lamp={entry.lamp} aria-hidden="true" />
              <span className={verdictFace(entry.label)}>{entry.label}</span>
              {blocks === null || blockLabel === null ? null : (
                <span
                  key={moves[entry.key] ?? 0}
                  className={moves[entry.key] === undefined ? COUNT_PREFIX : `${COUNT_PREFIX} count-changed`}
                >
                  {blockLabel}
                </span>
              )}
            </Button>
          );
        })}
        {gaps === null || gaps === 0 ? null : (
          <span className="flex min-h-6 items-center gap-1.5 px-2.25 text-micro text-text-muted" title={GROUND_KEY.title}>
            <span className={KEY_LAMP} aria-hidden="true" />
            <span className={verdictFace(GROUND_KEY.label)}>{GROUND_KEY.label}</span>
            <span className={COUNT_PREFIX}>{count(gaps)}</span>
          </span>
        )}
      </div>
    </div>
  );
}

/** A served block count as this strip renders it: a whole, finite figure.
 *
 * `_plain` only blanks a non-finite or digit-unsafe figure; a finite
 * fractional or negative count a document carried would otherwise render
 * verbatim ("2.5", "-3") through `count` beside whole sibling counts. A
 * non-whole count is not a count the bucket fold produced, so it renders as
 * no figure (null) rather than a fractional block count. The whole figure
 * must also survive as a JS number exactly: an integer past 2^53 is an
 * integer to `Number.isInteger` once JSON has rounded it to the nearest
 * double (9007199254740993 reads back as 9007199254740992), so rendering it
 * would print a block count the document never carried. */
function blockCount(served: number | null): number | null {
  return served !== null && Number.isSafeInteger(served) && served >= 0 ? served : null;
}

/** How many times each served figure has changed since its target and section
 * were first shown here: a live reload moved it. The first reading, the empty
 * gap while a reload refetches (scope null) and a switch of target or section
 * are not moves. Kept in a ref and updated during render, so a re-render with
 * the same figures counts nothing twice. A changed count remounts the figure
 * (its key), which replays the one-shot tint even inside a running one. */
function useMoves(
  scope: string | null,
  values: ReadonlyArray<readonly [string, number | null]>,
): Record<string, number> {
  const memory = useRef<{ scope: string | null; values: Record<string, number>; moves: Record<string, number> }>({
    scope: null,
    values: {},
    moves: {},
  });
  if (scope !== null) {
    if (memory.current.scope !== scope) {
      memory.current = { scope, values: {}, moves: {} };
    }
    const now = memory.current;
    for (const [key, value] of values) {
      if (value === null) continue;
      const previous = now.values[key];
      if (previous !== undefined && previous !== value) now.moves[key] = (now.moves[key] ?? 0) + 1;
      now.values[key] = value;
    }
  }
  return memory.current.moves;
}

/** The target's headline figure, or the line that stands in for it. The line
 * holds the place while a rebuild runs for minutes and says why when the read
 * failed, rather than leaving the reader to assume a target has no coverage.
 *
 * The headline is `.text`'s figure and says so. Another section's own figure
 * closes the line, scoped by its name: on a complete project both read
 * "100.0%", and a figure a reader cannot scope is a figure they cannot use. On
 * `.text` the second figure is left out when it would repeat the first; it
 * differs only when the cells do not span the declared section, since the
 * headline divides by the declared size and the section row by the bytes its
 * cells cover. */
function Summary({
  stats,
  error,
  onRetry,
  loading,
  section,
  sectionPct,
}: {
  stats: StatsPayload | null;
  error: string | null;
  onRetry?: (() => void) | undefined;
  loading: boolean;
  section: string | null;
  sectionPct: number | null;
}): ComponentChildren {
  const moves = useMoves(stats?.target ?? null, [["coverage", stats?.summary.coveragePercent ?? null]] as const);
  if (stats === null) {
    if (error !== null) {
      // The failure line names the reason and carries the way back: the
      // pills below still filter the map, but the figures stay missing
      // until the read is re-run, so a line with no control is a dead end
      // the reader has to leave for the map's own Retry to escape.
      return (
        <p className="m-0 flex flex-wrap items-center gap-3 text-data text-text-muted">
          {/* `aria-hidden`: the strip's persistent live region carries this
              sentence to assistive technology; the visible span is sighted
              only, so the failure reads once rather than twice. */}
          <span className="min-w-0" aria-hidden="true">
            Coverage summary unavailable: {error}
          </span>
          {onRetry === undefined ? null : (
            <Button size="sm" onClick={onRetry}>
              Retry
            </Button>
          )}
        </p>
      );
    }
    return loading ? (
      // `aria-busy` on the always-present `.stats` wrapper would be the
      // pattern, but `Summary` swaps its own line in place: without a live
      // region the arrival (and the failure above) is only a pixel change
      // for a screen-reader user, who hears neither that the summary
      // loaded nor what it says (WCAG 4.1.3). The region is this line
      // itself, so it exists before the text lands in it.
      // As tall as the headline it makes room for.
      <p className="m-0 flex min-h-8.5 items-center text-data text-text-muted" role="status" aria-live="polite" aria-busy="true">
        Loading the coverage summary…
      </p>
    ) : null;
  }
  const { summary } = stats;
  // One format for the headline figure per render: the section-duplicate
  // check below compares against this same label, so it is built once
  // here and reused there instead of formatting the figure twice.
  const coverageLabel = percentLabel(summary.coveragePercent);
  // The matched/total figures go through the same whole-count guard as the
  // pills below, not raw to `count`/`plural`: a fractional, negative or
  // past-2^53 served figure would otherwise truncate ("2.5" -> "2"), print
  // verbatim ("-3") or name a count the document never carried, beside
  // whole sibling counts the guard already refused. An unusable figure
  // decides nothing: falling back to 0 rendered "0 of 0 functions
  // matched" -- a fabricated empty target -- for a document whose counts
  // merely could not be read, so the matched clause is omitted instead
  // and only a genuine served 0 prints. The noun follows the guarded
  // value, so 1 stays "1 function".
  const matchedFunctions = blockCount(summary.matchedFunctions);
  const totalFunctions = blockCount(summary.totalFunctions);
  return (
    <p className="m-0 flex flex-wrap items-baseline gap-x-3 gap-y-1">
      <b
        key={moves["coverage"] ?? 0}
        className={moves["coverage"] === undefined ? SUMMARY_CLASS : SUMMARY_CHANGED_CLASS}
      >
        {coverageLabel}
      </b>
      <span className="text-data text-text-muted">
        of <span className="font-mono text-text">{TEXT_SECTION}</span> covered
        {matchedFunctions === null || totalFunctions === null ? null : (
          <>
            , {count(matchedFunctions)} of {count(totalFunctions)}{" "}
            {plural(matchedFunctions, FUNCTION_FORMS)} matched (EXACT or RELOC, library
            functions included)
          </>
        )}
        {section === null ||
        sectionPct === null ||
        (section === TEXT_SECTION && percentLabel(sectionPct) === coverageLabel) ? null : (
          <>
            {" · "}
            <span className="font-mono text-text">{section}</span> {percentLabel(sectionPct)}
          </>
        )}
      </span>
    </p>
  );
}
