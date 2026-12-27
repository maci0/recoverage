import type { ComponentChildren } from "preact";

import type { Section, UnreadableDocument } from "@/api";
import { CoverageMap, type CoverageMapProps } from "@/components/CoverageMap";
import { Button } from "@/components/ui/button";
import { Message } from "@/components/ui/message";
import type { Coverage } from "@/hooks/useCoverage";
import { MSG, count, isolate, listJoin, plural } from "@/lib/format";

/** Locale collator for the announced filter list (see `describeMapArea`):
 * `localeCompare` without options builds a collator per comparison and
 * defaults to sensitivity "variant", where base sensitivity (SearchResults'
 * `BY_NAME_COLLATOR`) folds case/accents, so the same labels ordered two
 * ways in one announcement and one ranking. */
export const BY_LABEL_COLLATOR = new Intl.Collator(undefined, { sensitivity: "base" });

/** The relumea mark (brand guide, "The mark"): a lowercase r in lamp cells, one
 * of them lit, set in black housing. The 26px drawing: every cell starts and
 * ends on a whole pixel. One drawing in both themes. */
const MARK_CELLS: ReadonlyArray<readonly [number, number, string]> = [
  [3, 3, "fill-panel-ink"],
  [10, 3, "fill-panel-ink"],
  [17, 3, "fill-lamp-exact"],
  [3, 10, "fill-panel-ink"],
  [10, 10, "fill-panel-line"],
  [17, 10, "fill-panel-line"],
  [3, 17, "fill-panel-ink"],
  [10, 17, "fill-panel-line"],
  [17, 17, "fill-panel-line"],
];

export function Mark(): ComponentChildren {
  return (
    <svg className="shrink-0" viewBox="0 0 26 26" width="26" height="26" aria-hidden="true">
      <rect className="fill-panel" width="26" height="26" rx="6" />
      {MARK_CELLS.map(([x, y, fill]) => (
        <rect key={`${x}-${y}`} className={fill} x={x} y={y} width="6" height="6" rx="1.5" />
      ))}
      <rect className="fill-none stroke-panel-line" x="0.5" y="0.5" width="25" height="25" rx="5.5" />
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

/** The map area with no map in it: the well with every lamp out, and under it
 * what is missing and what to do about it. The words stand on the enamel, since
 * a well holds data. A failure is announced as it lands and carries the fail
 * lens beside its title; an absence is neither. */
function NoMap({
  title,
  failed = false,
  children,
  actions,
}: {
  title: ComponentChildren;
  failed?: boolean;
  children: ComponentChildren;
  actions?: ComponentChildren;
}): ComponentChildren {
  return (
    <div className="flex flex-col gap-6">
      <div className="well mx-1.25 p-2" aria-hidden="true">
        <div className="lens-field h-40 sm:h-60" />
      </div>
      <div className="flex flex-col items-start gap-3 text-data text-text-muted" role={failed ? "alert" : undefined}>
        <h2 className="m-0 flex gap-2 font-display text-lede tracking-tight text-text">
          {failed && (
            <span className="first-line" aria-hidden="true">
              <span className="lamp lamp-housed" data-lamp="fail" />
            </span>
          )}
          <span>{title}</span>
        </h2>
        {children}
        {actions === undefined ? null : <div className="flex flex-wrap gap-2">{actions}</div>}
      </div>
    </div>
  );
}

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
  view,
  onView,
  onSelect,
  onGridReady,
  onClearFilters,
  onClearSearch,
}: MapAreaProps): ComponentChildren {
  const retry = (
    <Button variant="primary" onClick={onRetry}>
      Retry
    </Button>
  );
  const regenerate = (
    <Button variant="primary" disabled={regenBusy} onClick={onRegenerate}>
      {regenBusy ? MSG.REGEN_IN_PROGRESS : "Regenerate"}
    </Button>
  );
  if (noTargets && unreadable.length > 0) {
    return (
      <NoMap
        failed
        title={
          unreadable.length === 1
            ? "The coverage document could not be read"
            : `${count(unreadable.length)} ${plural(unreadable.length, {
                one: "coverage document",
                other: "coverage documents",
              })} could not be read`
        }
        actions={retry}
      >
        <UnreadableList documents={unreadable} />
        <p className="m-0 max-w-prose-wide">
          Fix the reported project inputs or selected offline snapshots.
        </p>
      </NoMap>
    );
  }
  if (noTargets) {
    // Retry only re-reads the same documents, so a project whose first build
    // has not run also gets the control that runs it: the target picker beside
    // the topbar's own Regenerate is not drawn here. Portable mode cannot build,
    // so it keeps Retry alone.
    return (
      <NoMap
        title="No coverage available"
        actions={
          portable ? (
            retry
          ) : (
            <>
              {regenerate}
              <Button onClick={onRetry}>Retry</Button>
            </>
          )
        }
      >
        <p className="m-0 max-w-prose-wide">
          {portable
            ? "Check the project configuration and target binaries, or the selected offline snapshots. Use Retry to re-read them."
            : "Check the project configuration and target binaries, or the selected offline snapshots. Project input changes refresh the view automatically. Use Regenerate to run the analysis now."}
        </p>
      </NoMap>
    );
  }
  // A target the project config declares but no build has written yet lands
  // here rather than in the case above: it is in the dropdown, so the reader
  // chose it deliberately. A declared target whose document exists and does not
  // parse is neither: its read answers empty or 503, and the card names the file
  // and the parse error instead.
  if (targetUnreadable !== null && (sectionEmpty || active === null)) {
    return (
      <NoMap failed title={<>No coverage data for <TargetName>{target}</TargetName></>} actions={retry}>
        <UnreadableList documents={[targetUnreadable]} />
        <p className="m-0 max-w-prose-wide">
          Fix the reported project inputs or selected offline snapshot.
        </p>
      </NoMap>
    );
  }
  if (sectionEmpty) {
    // The section rows have settled, so this is a confirmed empty target, not
    // a pending read: a target the project config declares before its first
    // build, or a snapshot that holds no sections.
    return (
      <NoMap title={<>No coverage data for <TargetName>{target}</TargetName></>} actions={portable ? undefined : regenerate}>
        <p className="m-0 max-w-prose-wide">
          {portable
            ? "This snapshot holds no sections for the target. This dashboard serves read-only snapshots, so point the server at a live project to run the analysis."
            : "This target has no coverage yet. Use Regenerate to run the analysis now."}
        </p>
      </NoMap>
    );
  }
  // A loaded section that holds no blocks, distinct from the empty target
  // above: the reader's section exists and the emptiness is its content.
  if (active !== null && active.cells !== undefined && active.cells.length === 0) {
    // The sibling tabs as buttons, not just words naming them: on a narrow
    // viewport the tab row is a scroll away. Each switches in place, clearing
    // the selection exactly as the tab itself does.
    const siblings = sectionNames.filter((name) => name !== active.name);
    return (
      <NoMap
        title={<>No blocks in <TargetName>{active.name}</TargetName></>}
        actions={
          siblings.length === 0
            ? undefined
            : siblings.map((name) => (
                <Button key={name} size="sm" font="mono" onClick={() => onSelectSection(name)}>
                  {name}
                </Button>
              ))
        }
      >
        <p className="m-0 max-w-prose-wide">
          {siblings.length > 0 ? "Other sections:" : "Check whether the build that wrote this target covered this section."}
        </p>
      </NoMap>
    );
  }
  // A read the shell could not recover from answers with the reason and the
  // retry rather than a loading line that never resolves.
  if (active === null) {
    if (loadError !== null) {
      return (
        <NoMap failed title="Coverage data unavailable" actions={retry}>
          <p className="m-0 max-w-prose-wide">
            <Message text={loadError} />
          </p>
        </NoMap>
      );
    }
    return pending("Loading coverage data…");
  }
  if (active.cells === undefined) {
    if (coverage.cellError?.section !== active.name) {
      return pending(`Loading ${isolate(active.name)}…`);
    }
    return (
      <NoMap
        failed
        title={<>Could not load the <TargetName>{active.name}</TargetName> map</>}
        actions={
          <Button variant="primary" onClick={() => coverage.ensureCells(active.name)}>
            Retry
          </Button>
        }
      >
        <p className="m-0 max-w-prose-wide">
          <Message text={coverage.cellError.detail} />
        </p>
      </NoMap>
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
      view={view}
      onView={onView}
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
    <ul className="m-0 flex max-w-prose-wide list-none flex-col gap-1 p-0">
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
      className="flex flex-col gap-1 rounded-panel border border-border bg-fail-soft px-4 py-3 text-data text-text"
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

/** A name out of the document inside a title: data, so it keeps the mono face
 * and its own direction. */
function TargetName({ children }: { children: string }): ComponentChildren {
  return (
    <span className="title-name" dir="auto">
      {children}
    </span>
  );
}

export function pending(text: string): ComponentChildren {
  // The live region is the map area's own, which stays mounted across a
  // section switch: a `role="status"` element inserted together with the text
  // it carries is announced by some screen readers and dropped by others, and
  // this is the one place a section change lands with nothing else to say
  // (WCAG 4.1.3). `aria-busy` marks the map as replacing itself instead.
  // The unlit field holds the room the map is fitted into, so the lamps come on
  // where the reader is already looking.
  return (
    <div className="well mx-1.25" aria-busy="true">
      <div className="p-2">
        <div className="lens-field well-room" />
      </div>
      <p className="m-0 flex min-h-11 items-center border-t border-panel-line px-4 text-micro text-panel-muted">{text}</p>
    </div>
  );
}
