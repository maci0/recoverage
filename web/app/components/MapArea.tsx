import type { ComponentChildren } from "preact";

import type { Section, UnreadableDocument } from "@/api";
import { CoverageMap, type CoverageMapProps } from "@/components/CoverageMap";
import { Button } from "@/components/ui/button";
import type { Coverage } from "@/hooks/useCoverage";
import { MSG, count, isolate, listJoin, plural } from "@/lib/format";

/** Locale collator for the announced filter list (see `describeMapArea`):
 * `localeCompare` without options builds a collator per comparison and
 * defaults to sensitivity "variant", where base sensitivity (SearchResults'
 * `BY_NAME_COLLATOR`) folds case/accents, so the same labels ordered two
 * ways in one announcement and one ranking. */
export const BY_LABEL_COLLATOR = new Intl.Collator(undefined, { sensitivity: "base" });

/** The relumea mark (brand guide, "The mark"): a lowercase r in coverage-map
 * cells, one of them lit. Ink cells follow the text colour. The nine cells
 * are a constant of the mark, so they live outside the component: rebuilding
 * the array and its tuples on every render was per-frame allocation for a
 * value that never changes. */
const MARK_CELLS: ReadonlyArray<readonly [number, number, string]> = [
  [1.5, 1.5, "fill-current"],
  [9, 1.5, "fill-current"],
  [16.5, 1.5, "fill-accent"],
  [1.5, 9, "fill-current"],
  [9, 9, "fill-border-strong"],
  [16.5, 9, "fill-border-strong"],
  [1.5, 16.5, "fill-current"],
  [9, 16.5, "fill-border-strong"],
  [16.5, 16.5, "fill-border-strong"],
];

export function Mark(): ComponentChildren {
  return (
    <svg className="shrink-0 text-text" viewBox="0 0 24 24" width="22" height="22" aria-hidden="true">
      {MARK_CELLS.map(([x, y, fill]) => (
        <rect key={`${x}-${y}`} className={fill} x={x} y={y} width="6" height="6" rx="1.5" />
      ))}
    </svg>
  );
}

/** What the map area shows: the lattice, a loading line, a failure with a
 * retry, or the empty state. A component rather than a chain of ternaries in
 * the shell's own JSX, which is where the reader has to look for the data flow.
 *
 * The grid's own props come from `CoverageMapProps` rather than a second copy of
 * the table: this component forwards them unchanged, so a field the map gains
 * reaches it through the type instead of through a spelling kept in step by
 * hand. `section` is narrowed to the row the map area resolved, and
 * `onGridReady` is required here because the shell always supplies it. */

/** The empty-state card's outer class, spelled once for the three cards
 * (no targets, empty target, empty section) that differ only in copy. */
const EMPTY_CARD_CLASS =
  "flex max-w-empty flex-col items-start gap-2 border-t-2 border-border-strong px-1 py-6 text-data text-text-muted";

export type MapAreaProps = Omit<CoverageMapProps, "section" | "onGridReady"> & {
  /** Every section the target names, in tab order. The empty-section state
   * offers the sibling tabs as buttons, so the next step is a click beside
   * the message rather than a trip back to the topbar row above it. */
  sectionNames: ReadonlyArray<string>;
  /** Switch to a sibling section, clearing any selection the dead section held. */
  onSelectSection: (name: string) => void;
  noTargets: boolean;
  /** Every document the server could not read. */
  unreadable: ReadonlyArray<UnreadableDocument>;
  /** The selected target's document, when it is one of those. */
  targetUnreadable: UnreadableDocument | null;
  target: string;
  coverage: Coverage;
  active: Section | null;
  sectionEmpty: boolean;
  portable: boolean;
  /** A read the shell could not recover from, or null. */
  loadError: string | null;
  /** Re-run the read behind `loadError`. */
  onRetry: () => void;
  /** Run the coverage analysis from an empty state, where the topbar button is not in reach. */
  onRegenerate: () => void;
  /** Whether a regen is in flight, which disables the empty state's button. */
  regenBusy: boolean;
  onGridReady: (focus: (index: number) => void) => void;
};

export function MapArea({
  sectionNames,
  onSelectSection,
  noTargets,
  unreadable,
  targetUnreadable,
  target,
  coverage,
  active,
  sectionEmpty,
  portable,
  loadError,
  onRetry,
  onRegenerate,
  regenBusy,
  filters,
  matchedFns,
  selectedIndex,
  activeFn,
  theme,
  onSelect,
  onGridReady,
  onClearFilters,
  onClearSearch,
}: MapAreaProps): ComponentChildren {
  if (noTargets && unreadable.length > 0) {
    const one = unreadable.length === 1;
    return (
      <div
        className="flex flex-col items-start gap-3 border-t-2 border-st-fail px-1 py-6 text-data text-text-muted"
        role="alert"
      >
        <p className="m-0 text-intro font-semibold text-text">
          {one
            ? "The coverage document could not be read"
            : `${count(unreadable.length)} ${plural(unreadable.length, {
                one: "coverage document",
                other: "coverage documents",
              })} could not be read`}
        </p>
        <UnreadableList documents={unreadable} />
        <p className="m-0 max-w-prose">
          Fix the reported project inputs or selected offline snapshots.
          The map opens when coverage can be read.
        </p>
        <Button size="sm" onClick={onRetry}>
          Retry
        </Button>
      </div>
    );
  }
  if (noTargets) {
    // The empty-project card names the same next action its sibling empty
    // states do: Retry only re-reads the same documents, so a reader whose
    // first build has not run had no path onward from this card except the
    // topbar Regenerate — beside a target picker that is not rendered here.
    // Portable mode cannot build from here, so it keeps Retry alone, as the
    // section-empty card below keeps its portable copy alone.
    return (
      <div className={EMPTY_CARD_CLASS}>
        <p className="m-0 text-intro font-semibold text-text">No coverage available</p>
        <p className="m-0 max-w-empty">
          {portable
            ? "Check the project configuration and target binaries, or the selected offline snapshots. Project input changes refresh the view automatically."
            : "Check the project configuration and target binaries, or the selected offline snapshots. Project input changes refresh the view automatically. Use Regenerate to run the analysis now."}
        </p>
        <div className="flex flex-wrap gap-1.5">
          <Button size="sm" onClick={onRetry}>
            Retry
          </Button>
          {!portable && (
            <Button size="sm" disabled={regenBusy} onClick={onRegenerate}>
              {regenBusy ? MSG.REGEN_IN_PROGRESS : <>Regenerate</>}
            </Button>
          )}
        </div>
      </div>
    );
  }
  // A target the project config declares but no build has written yet lands
  // here rather than in the case above: it is in the dropdown, so the reader
  // chose it deliberately, and "no sections" on its own names neither the
  // missing document nor the command that writes it. A declared target whose
  // document exists and does not parse is neither: its read answers empty or
  // 503, and the card names the file and the parse error instead.
  if (targetUnreadable !== null && (sectionEmpty || active === null)) {
    return (
      <div
        className="flex flex-col items-start gap-3 border-t-2 border-st-fail px-1 py-6 text-data text-text-muted"
        role="alert"
      >
        <p className="m-0 text-intro font-semibold text-text">
          No coverage data for <span className="font-mono" dir="auto">{target}</span>
        </p>
        <UnreadableList documents={[targetUnreadable]} />
        <p className="m-0 max-w-prose">
          Fix the reported project inputs or selected offline snapshot.
        </p>
        <Button size="sm" onClick={onRetry}>
          Retry
        </Button>
      </div>
    );
  }
  if (sectionEmpty) {
    // The section rows have settled, so this is a confirmed empty target, not
    // a pending read. The cause is usually a target the project config
    // declares before its first build (the `/api/targets/<t>/data` contract
    // answers 200 with no sections for it), and Regenerate in the topbar is
    // the next action that writes it — naming it is what gives the reader a
    // path onward instead of a dead end.
    return (
      <div className={EMPTY_CARD_CLASS}>
        <p className="m-0 text-intro font-semibold text-text">
          No coverage data for <span className="font-mono" dir="auto">{target}</span>
        </p>
        <p className="m-0 max-w-empty">
          {portable
            ? "This dashboard serves read-only portable snapshots, so this target cannot be built from here. Point the server at a live project to run the analysis."
            : "This target has no coverage yet — either its first build has not run, or this section holds no blocks. Use Regenerate to run the analysis now."}
        </p>
        {!portable && (
          <Button size="sm" disabled={regenBusy} onClick={onRegenerate}>
            {regenBusy ? MSG.REGEN_IN_PROGRESS : <>Regenerate</>}
          </Button>
        )}
      </div>
    );
  }
  // A loaded section that holds no blocks, distinct from the empty target
  // above: its header row is already on the tab bar, so the reader's
  // section exists and the emptiness is its content, not a missing build.
  if (active !== null && active.cells !== undefined && active.cells.length === 0) {
    // The sibling tabs as buttons, not just words naming them: this stack sits
    // below the topbar, and on a narrow viewport the tab row is a scroll away,
    // so "pick another section tab" read as an instruction to go hunting for
    // the control it named. Each button switches in place, clearing the
    // selection exactly as the tab itself does.
    const siblings = sectionNames.filter((name) => name !== active.name);
    return (
      <div className={EMPTY_CARD_CLASS}>
        <p className="m-0 text-intro font-semibold text-text">
          No blocks in <span className="font-mono" dir="auto">{active.name}</span>
        </p>
        <p className="m-0 max-w-empty">
          This section exists for <span dir="auto">{target}</span> but holds no coverage blocks.
          {siblings.length > 0
            ? " Pick another section:"
            : " Check whether the build that wrote this target covered it."}
        </p>
        {siblings.length > 0 ? (
          <div className="flex flex-wrap gap-1.5">
            {siblings.map((name) => (
              <Button
                key={name}
                size="sm"
                variant="ghost"
                font="mono"
                onClick={() => onSelectSection(name)}
              >
                {name}
              </Button>
            ))}
          </div>
        ) : null}
      </div>
    );
  }
  // A read the shell could not recover from answers with the reason and the
  // retry rather than a loading line that never resolves: with no target
  // resolved, `/data` was never requested, so "Loading coverage data…" sat
  // above an empty map for as long as the reader waited.
  if (active === null) {
    if (loadError !== null) {
      return (
        <div
          className="flex flex-col items-start gap-3 rounded-hair border border-border bg-fail-soft p-4 text-data text-st-fail"
          role="alert"
        >
          <p className="m-0">Coverage data unavailable: {loadError}</p>
          <Button size="sm" onClick={onRetry}>
            Retry
          </Button>
        </div>
      );
    }
    return pending("Loading coverage data…");
  }
  if (active.cells === undefined) {
    if (coverage.cellError?.section !== active.name) {
      return pending(`Loading ${isolate(active.name)}…`);
    }
    return (
      <div
        className="flex flex-col items-start gap-3 rounded-hair border border-border bg-fail-soft p-4 text-data text-st-fail"
        role="alert"
      >
        <p className="m-0">
          Could not load the {isolate(active.name)} map: {coverage.cellError.detail}
        </p>
        <Button size="sm" onClick={() => coverage.ensureCells(active.name)}>
          Retry
        </Button>
      </div>
    );
  }
  return (
    <CoverageMap
      key={active.name}
      section={active}
      filters={filters}
      matchedFns={matchedFns}
      selectedIndex={selectedIndex}
      activeFn={activeFn}
      theme={theme}
      onSelect={onSelect}
      onGridReady={onGridReady}
      onClearFilters={onClearFilters}
      onClearSearch={onClearSearch}
    />
  );
}

/** What the map area is doing, as one sentence for its live region. The
 * loading arms name the section so a reader following a jump into a sibling
 * hears which one landed; the loaded arm names the block count, which is the
 * figure the map header shows beside it. */
export function describeMapArea(
  noTargets: boolean,
  unreadable: boolean,
  failure: string | null,
  active: Section | null,
  cellError: { section: string; detail: string } | null,
  filters: ReadonlySet<string>,
): string {
  if (noTargets) {
    return unreadable ? "Coverage documents could not be read." : "No coverage available.";
  }
  if (active === null) {
    return failure === null ? "Loading coverage data." : "Coverage data unavailable.";
  }
  if (active.cells === undefined) {
    if (cellError?.section === active.name) {
      return `Could not load the ${isolate(active.name)} map.`;
    }
    return `Loading ${isolate(active.name)}.`;
  }
  if (active.cells.length === 0) {
    return `${isolate(active.name)} holds no coverage blocks.`;
  }
  const filtered =
    filters.size > 0 ? ` Filtered by ${listJoin([...filters].toSorted((a, b) => BY_LABEL_COLLATOR.compare(a, b)))}.` : "";
  return `${isolate(active.name)} map, ${count(active.cells.length)} ${plural(
    active.cells.length,
    { one: "block", other: "blocks" },
  )}.${filtered}`;
}

/** Each unreadable document, by file name, with the reader's error. Both are
 * document text, so they render as text in their own direction. */
export function UnreadableList({
  documents,
}: {
  documents: ReadonlyArray<UnreadableDocument>;
}): ComponentChildren {
  return (
    <ul className="m-0 flex max-w-prose list-none flex-col gap-1 p-0">
      {/* Keyed and labelled by target too: in live mode every row's `file` is
          rebrew-project.toml. */}
      {documents.map((doc) => (
        <li key={`${doc.file}\n${doc.target}`} className="break-words">
          <code className="font-mono text-micro text-st-fail" dir="auto">
            {doc.file}
          </code>{" "}
          (<code className="font-mono text-micro" dir="auto">{doc.target}</code>):{" "}
          <span dir="auto">{doc.error}</span>
        </li>
      ))}
    </ul>
  );
}

/** The line above a map that draws while other documents did not load: their
 * targets have no data to show, and this is the only place that says
 * why. */
export function UnreadableNotice({
  documents,
}: {
  documents: ReadonlyArray<UnreadableDocument>;
}): ComponentChildren {
  return (
    <div
      className="mb-3 flex flex-col gap-1 rounded-hair border border-border bg-fail-soft px-3 py-2 text-data text-text"
      role="status"
    >
      <p className="m-0">
        {documents.length === 1
          ? "One coverage document could not be read, so its target has no map:"
          : `${count(documents.length)} ${plural(documents.length, {
              one: "coverage document",
              other: "coverage documents",
            })} could not be read, so their targets have no map:`}
      </p>
      <UnreadableList documents={documents} />
    </div>
  );
}

export function pending(text: string): ComponentChildren {
  // The live region is the map area's own, which stays mounted across a
  // section switch: a `role="status"` element inserted together with the text
  // it carries is announced by some screen readers and dropped by others, and
  // this is the one place a section change lands with nothing else to say
  // (WCAG 4.1.3). `aria-busy` marks the map as replacing itself instead.
  return (
    <div className="border-t-2 border-border-strong px-1 py-6 text-data text-text-muted" aria-busy="true">
      {text}
    </div>
  );
}
