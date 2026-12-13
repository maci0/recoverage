import { useEffect } from "preact/hooks";

import type { ComponentChildren } from "preact";

import type { SearchEntry } from "@/api";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/cn";
import { count, hex, isolate, plural, toVa } from "@/lib/format";

/** One match, as the result list draws it. */
export type SearchResult = {
  name: string;
  symbol: string | null;
  va: number;
  /** The section holding the address, or null when no section claims it. */
  section: string | null;
};

export type SearchResultsProps = {
  /** The search status sentence (count and guidance), shown as the list's
   * head. The shell's live region announces it, so the head is not re-read. */
  status: string;
  results: ReadonlyArray<SearchResult>;
  /** How many matched in all, so a capped list can say what it left out. */
  total: number;
  /** The section on screen, named beside the rows that are in it. */
  section: string | null;
  /** The row the arrow keys walked to, or null while none is. Named by the
   * search box's `aria-activedescendant` rather than by focus, because focus
   * stays in the field while the list is read from (ARIA 1.2 combobox). */
  activeIndex: number | null;
  /** The element id the listbox carries, the target of the field's
   * `aria-controls`. */
  listId: string;
  /** The row's own id, which `aria-activedescendant` points at. Derived from
   * the row's position so it is stable across a re-render. */
  optionId: (index: number) => string;
  onPick: (result: SearchResult) => void;
  /** Re-run the failed index read, shown beside the head while that read is
   * the failure being reported. The shell's failure line carries the same
   * retry, but it sits below the topbar under this list, so a reader with
   * the list open could not reach the control the head named. */
  onRetry?: (() => void) | undefined;
  /** Clear the typed term, shown beside the head while the list is open.
   * The head's guidance names this action ("…— press Escape or Clear
   * search to go back" on the zero-match arm), but the only Clear in the
   * topbar is the field's own `×`, hidden behind the open list it sits
   * under, and Escape is a keyboard habit a pointer reader has no reason
   * to reach for in a list with no visible way out: the guidance named an
   * action that was not where it was read. The shell routes it to the
   * same reset its Clear button and Escape run, so the three spellings of
   * "clear the search" cannot drift apart. */
  onClear?: (() => void) | undefined;
};

/** The matches a live search found, as a list the reader can pick from.
 *
 * The status line at the head of this list counts the matches and Enter jumps to
 * the first one, which left a target-wide term ("Init") matching 400 names with
 * no way to reach any but the first: the reader had to narrow the term until
 * one match survived, guessing a spelling. The list is that answer, ordered by
 * address so it reads in the same order the map does, and capped by
 * `SEARCH_RESULT_LIMIT` in the shell. */
export function SearchResults(props: SearchResultsProps): ComponentChildren {
  const { status, results, total, section, activeIndex, listId, optionId, onPick, onRetry, onClear } = props;
  // A count, read as one: `total` arrives from the shell as a set size, but
  // the subtraction itself claims nothing else — a non-finite total (NaN, or
  // Infinity from a caller that summed spellings) would spell "NaN/Infinity
  // more matches" through `count`, and a fractional one a fraction of a
  // match. Clamp to the whole matches the list could not show: at least
  // zero, never more than the matches there are.
  const hidden = Number.isFinite(total) ? Math.max(0, Math.trunc(total) - results.length) : 0;
  // The current section's label is fixed for this render, and every row in
  // it spelled ``in ${isolate(section)}`` anew: one isolation, computed
  // once, spells the same string on every such row.
  const currentSectionLabel = section === null ? null : `in ${isolate(section)}`;
  // The two class strings the row list alternates between, fixed for this
  // render: spelling them inside the map paid a `cn` (and its merge) per
  // row for a string that cannot change between rows. Verbatim: the same
  // two inputs, the same outputs. The active row wears the FIELD's focus
  // ring, not a fill (`surface-2` on `surface` is 1.05:1, WCAG 1.4.11);
  // the 3px inset in the stylesheet keeps it inside the row's padding.
  const rowClass = cn(
    "search-result flex min-h-8 w-full cursor-pointer items-baseline gap-2 rounded-chip px-2 py-1.5 text-start font-mono text-micro text-text",
  );
  const activeRowClass = cn(rowClass, "is-active");
  const currentSectionClass = "shrink-0 text-st-exact";
  const otherSectionClass = "shrink-0 text-text-muted";
  // The row the arrows walked to is announced through `aria-activedescendant`
  // and worn as a ring, but a row below the fold of the list's own scroll
  // area is neither seen nor announced: the ring is on a row the reader cannot
  // see, and Enter picks it blind. Scroll the active row into the list's
  // viewport whenever the arrows move it, keeping focus in the field.
  useEffect(() => {
    if (activeIndex === null || activeIndex < 0 || activeIndex >= results.length) {
      return;
    }
    // By id lookup rather than a `#…` selector: the id is the same string
    // `aria-activedescendant` names, and `getElementById` takes it verbatim
    // with no selector parse (and no escaping question if the prefix ever
    // grows a character a selector would read as syntax).
    // `results` is a dependency: a new term replaces the list under an
    // unchanged active index, and without it the ringed row would sit
    // unscrolled in the new list until the arrows moved again.
    // `behavior: "auto"` is the motion answer (WCAG 2.3.3): this runs on
    // every arrow press, so a smooth scroll would animate on a keystroke
    // loop the reader did not ask for, where the map's own cursor scroll
    // already honours `prefers-reduced-motion` explicitly.
    // oxlint-disable-next-line unicorn/prefer-query-selector -- by-id lookup takes the aria-activedescendant string verbatim, with no selector parse and no escaping question (perf-review)
    document.getElementById(optionId(activeIndex))?.scrollIntoView({ block: "nearest", behavior: "auto" });
  }, [activeIndex, optionId, results]);
  return (
    // Positioned under the box rather than in the topbar's flow: the topbar is
    // sticky and measured into `--topbar-h`, so a list that grew it would move
    // the map the reader is looking at every keystroke. Wider than the field
    // from `lg`, where the field is 20rem: a decompiled name and its symbol
    // were both truncated to a few letters at that width.
    <div className="search-results absolute top-full start-0 z-30 mt-1 w-full min-w-72 max-w-form overflow-hidden rounded-hair border border-border bg-surface shadow-lift lg:w-form">
      <p className="m-0 flex items-center gap-2 border-0 border-b border-border px-3 py-2 text-micro text-text-muted">
        {/* `aria-hidden`: the shell's persistent live region carries this
            sentence to assistive technology; the visible span is sighted
            only, so the status reads once rather than twice. It stays on
            this span alone: the Clear/Retry controls below are focusable,
            and `aria-hidden` on an ancestor hiding focusable content is a
            WCAG 4.1.2 barrier (the pattern StatsStrip already keeps). */}
        <span className="min-w-0" aria-hidden="true">
          {status}
        </span>
        {/* The way back out of the list the head's guidance names, in the head
            itself: beside Retry when the index failed (the status names the
            retry there too, so the two offered actions read as one pair),
            alone otherwise. Same focus rule as Retry: blurring the field
            would close this list before the click could clear it. */}
        {onClear === undefined ? null : (
          <Button
            size="sm"
            className={onRetry === undefined ? "ms-auto" : undefined}
            aria-label="Clear search"
            title="Clear search"
            onMouseDown={(event) => event.preventDefault()}
            onClick={onClear}
          >
            Clear search
          </Button>
        )}
        {onRetry === undefined ? null : (
          // The visible label leads the accessible name (WCAG 2.5.3):
          // "Retry" first, the reason after it, so a voice-control user
          // can say the word they see.
          <Button
            size="sm"
            className="ms-auto"
            aria-label="Retry loading the function index"
            title="Retry loading the function index"
            // Keep combobox focus, as a row pick does: taking focus blurs
            // the field and closes this list before the click lands.
            onMouseDown={(event) => event.preventDefault()}
            onClick={onRetry}
          >
            Retry
          </Button>
        )}
      </p>
      {/* A listbox, not an ordered list of buttons: the search box is the
          combobox that owns it, the arrow keys move the option through
          `aria-activedescendant` rather than through focus, and a list of
          buttons under a plain text field is announced as a list the reader has
          no relationship to (WCAG 4.1.2, 2.1.1). The rows are `<div>`s
          because an option is not a control and must not be in the tab order:
          a second set of tab stops behind the field the reader is typing in is
          the pattern ARIA 1.2 exists to avoid. With no match there is no
          listbox, only the head saying so. */}
      {results.length === 0 ? null : (
        <div
          className="max-h-72 overflow-y-auto p-1"
          id={listId}
          role="listbox"
          aria-label="Search matches"
        >
          {results.map((result, index) => {
            const isActive = index === activeIndex;
            return (
            <div
              key={`${result.name}-${result.va}`}
              id={optionId(index)}
              role="option"
              aria-selected={isActive}
              className={isActive ? activeRowClass : rowClass}
              data-active={isActive ? "" : undefined}
              // Keep combobox focus until the click selects this row. Moving
              // focus to a non-focusable option blurs the field and removes
              // the list before its click handler can run.
              onMouseDown={(event) => event.preventDefault()}
              onClick={() => onPick(result)}
            >
              <span
                className="min-w-0 grow truncate"
                dir="auto"
                title={result.name}
              >
                {isolate(result.name)}
              </span>
              {/* Below `sm` the symbol column truncated the name to a few
                  letters, and the symbol is usually the name with a linker
                  decoration, so a phone row keeps the name; the panel shows
                  the symbol once the row is picked. `title` carries the full
                  name on either width, for the same reason: a long undecorated
                  name truncates to its first letters just as surely. */}
              {result.symbol === null || result.symbol === result.name ? null : (
                <span
                  className="min-w-0 shrink truncate text-text-muted max-sm:hidden"
                  dir="auto"
                  title={result.symbol}
                >
                  {result.symbol}
                </span>
              )}
              <span className="shrink-0 text-text-muted">{hex(result.va, 8)}</span>
              {/* Which section each hit is in, on every row that has one. A
                  target-wide term matches `.rdata` and `.text` alike, and the
                  rows that were not in the section on screen carried nothing at
                  all, so two rows in different sections read identically and the
                  pick silently switched tabs. The current section is marked in
                  the accent and says "in", so a row that needs a tab switch is
                  the one that looks like it. */}
              {result.section === null ? null : (
                <span
                  className={
                    result.section === section ? currentSectionClass : otherSectionClass
                  }
                >
                  {result.section === section ? currentSectionLabel : isolate(result.section)}
                </span>
              )}
            </div>
            );
          })}
        </div>
      )}
      {/* Only with rows on screen: an empty list above means every match was
          left out for having no address to jump to (`searchResultRows` drops
          those), and "narrow the search to see them" would promise what
          narrowing cannot do — the same matches, still address-less. With
          rows shown, the hidden remainder is the cap's, and narrowing is
          the way through it. */}
      {hidden > 0 && results.length > 0 ? (
        <p className="m-0 border-0 border-t border-border px-3 py-2 text-micro text-text-muted">
          {count(hidden)} more {plural(hidden, { one: "match", other: "matches" })} not shown. Narrow
          the search to see them.
        </p>
      ) : null}
    </div>
  );
}

/** The rows a match set draws, in the order the list shows them: address
 * ascending, which is the order the lattice reads top to bottom, and the order
 * the search box's Enter already picked its first jump from. An entry the index
 * carries no address for is left out rather than listed as a row that cannot
 * be jumped to.
 *
 * Only the first `limit` rows return (section-resolved), and selection keeps
 * only those throughout: a broad term matches every function of a 40k-function
 * target on every keystroke, so collecting and fully sorting all hits to keep
 * 20 paid O(n log n) plus n row allocations per keystroke for a 20-row list.
 * `shown` holds the `limit` smallest rows seen so far, in order; a row that
 * cannot beat the current worst is tested once against it and discarded, so
 * the comparator runs O(n) times (plus O(log limit) per kept row) instead of
 * O(n log n), and no row objects are allocated for discarded hits. The order
 * is the same total order the full sort used — VA, then the `localeCompare`
 * tie-break — so the kept set and its reading order are byte-identical.
 * A reading of the returned rows as "all matches" is wrong whenever the hit
 * count exceeds `limit`; the full count is `names.size` at the caller. The
 * section lookup runs once per RETURNED row only, so its cost is bounded by
 * `limit` too. */
/** The base-sensitivity collator every search ranking shares.
 *
 * Constructing an `Intl.Collator` resolves the locale and its tailoring, so
 * building one per call paid that construction on every keystroke even when
 * the match set was empty or every VA was distinct and the name tie-break
 * never ran (a past one-off wall-clock pair put construction above a cached
 * collator's compare, with no A/A run, no interleaving and no saved
 * samples; it was never a gate, is not re-derived here, and decides
 * nothing -- the invariant kept is that construction is not paid when no
 * tie-break runs, not those figures).
 * A collator holds no per-call state, so one instance serves every call
 * identically.
 */
const BY_NAME_COLLATOR = new Intl.Collator(undefined, { sensitivity: "base" });

export function searchResultRows(
  names: ReadonlySet<string>,
  index: Record<string, SearchEntry>,
  sectionOf: (va: number) => string | null,
  limit: number,
): Array<SearchResult> {
  // Hoisted verbatim: `localeCompare` with these options constructs a
  // collator on every comparison, and a broad term compares ~n log n times
  // over hits the cap then discards. One collator, reused, compares
  // identically (a past one-off wall-clock pair over 40k tie-heavy hits was
  // never gated, no A/A spread was recorded for it, and it decides nothing —
  // the kept invariant is one collator per
  // process, not that ratio).
  const byName = BY_NAME_COLLATOR;
  // A three-way comparison, not ``left.va - right.va``: subtraction on the
  // doubles ``toVa`` returns collapses distinct VAs past 2**53 to a 0 diff
  // (neighbouring odd addresses round to the same double) and overflows to
  // Infinity -- and Infinity - Infinity to NaN, which a sort reads as
  // "equal" -- for the widest spellings, so the VA order the comment above
  // promises silently became a name order. `<`/`>` on the same doubles are
  // exact here: two different doubles compare in their true order.
  const compare = (left: SearchResult, right: SearchResult): number => {
    if (left.va !== right.va) {
      return left.va < right.va ? -1 : 1;
    }
    return byName.compare(left.name, right.name);
  };
  // `shown` is the `limit` smallest rows so far, ascending. Kept sorted by
  // binary-search insertion: `limit` is 20 in the shell, so the splice moves
  // at most 19 elements, and a discarded row pays one comparison against the
  // worst kept row rather than a place in a full sort. A hit count at or
  // under the cap never enters the discard arm and is just the sorted list.
  const shown: Array<SearchResult> = [];
  // `limit` is a row count, so it is read as one: truncating keeps a
  // fractional cap (2.5) from reaching the `shown.length = limit` below,
  // where assigning a non-integer length throws RangeError, and the
  // `!(cap > 0)` form fails closed on NaN -- which `limit <= 0` passes,
  // leaving the cap unbounded over every hit. Infinity truncates to
  // Infinity and stays the unbounded cap it spells.
  const cap = Math.trunc(limit);
  if (!(cap > 0)) {
    return shown;
  }
  for (const name of names) {
    const entry = index[name];
    if (entry === undefined) {
      continue;
    }
    const va = toVa(entry.va);
    if (!Number.isFinite(va)) {
      continue;
    }
    // oxlint-disable-next-line unicorn/prefer-at -- direct index of the last kept row, read once per hit
    const worst = shown[shown.length - 1];
    if (worst !== undefined && shown.length === cap) {
      // Compare the candidate's ordering keys directly, without allocating
      // the row this arm discards: `compare` reads only `va`, then `name`,
      // so the allocation bought nothing and every hit past the cap paid it.
      if (va === worst.va) {
        if (byName.compare(name, worst.name) >= 0) {
          continue;
        }
      } else if (va > worst.va) {
        continue;
      }
    }
    // The section is filled after selection, below. Resolving it here walked
    // every section per match, over all 40k hits of a broad term, to label the
    // shown rows only. (A past one-off bun micro-measurement over 21 runs
    // reported p50/p95 pairs for the avoided lookup; with no A/A run, no
    // interleaving and no saved samples beside them it was never a gate, is
    // not re-derived here, and decides nothing — the invariant kept is
    // cost-bounded-by-limit, not those figures.)
    const row: SearchResult = { name, symbol: entry.symbol ?? null, va, section: null };
    let lo = 0;
    let hi = shown.length;
    while (lo < hi) {
      const mid = Math.floor((lo + hi) / 2);
      // SAFETY: `lo <= mid < hi <= shown.length`, so `shown[mid]` is defined.
      const midRow = shown[mid];
      if (midRow !== undefined && compare(midRow, row) <= 0) {
        lo = mid + 1;
      } else {
        hi = mid;
      }
    }
    shown.splice(lo, 0, row);
    if (shown.length > cap) {
      shown.length = cap;
    }
  }
  for (const row of shown) {
    row.section = sectionOf(row.va);
  }
  return shown;
}
