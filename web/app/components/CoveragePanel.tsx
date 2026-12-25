import { useLayoutEffect, useRef, useState } from "preact/hooks";

import type { ComponentChildren, TargetedKeyboardEvent } from "preact";

import type { Cell, FunctionDetail, Section } from "@/api";
import { CodeModal } from "@/components/CodeModal";
import { DataInspector, inspectorText } from "@/components/DataInspector";
import { HighlightedCode } from "@/components/HighlightedCode";
import { Button } from "@/components/ui/button";
import { CopyButton } from "@/components/ui/copy-button";
import { META_GRID, MetaItem } from "@/components/ui/meta";
import type { Panes } from "@/hooks/useSelection";
import type { HighlightLanguage } from "@/lib/highlight";
import { cn } from "@/lib/cn";
import {
  MSG,
  byteCount,
  count,
  dateTime,
  hex,
  isolate,
  listJoin,
  similarityPct,
  sourceFileUrl,
  toVa,
  trimSearch,
} from "@/lib/format";
import { LAMP, MARK_CLASS, stateSlot, stateWord } from "@/states";

import { Icon } from "@/system/icons/Icon";
import type { IconName } from "@/system/icons/paths";

// Spelled as server._STORAGE_KIND_LABELS spells them (see the call site):
// "object", the ordinary data symbol, is absent on purpose and reads as
// the default. The vocabulary pins name this map against rebrew's set.
const STORAGE_KIND_LABELS = {
  import: "Import pointer",
  span: "Layout span",
  literal: "Compiler literal",
  alias: "Storage view",
} as const satisfies Readonly<Record<string, string>>;

/** The ghost VA jump button's class, spelled once for its three call sites
 * (global VA, function VA, parent VA), which differ only in label and click. */
const VA_JUMP_CLASS =
  "meta-value asm-link -ms-2 min-h-6 border-0 align-top bg-transparent font-mono text-micro leading-5 text-text hover:bg-transparent";

/** One block's address range, spelled once for the Range row and Copy VA:
 * both callers read the same cell on the same render, so each paid two
 * `hex` calls for the identical strings. Verbatim: same base arithmetic,
 * same width, same separator. */
function cellRange(base: number, cell: Cell): string {
  return `${hex(base + cell.start, 8)}..${hex(base + cell.end, 8)}`;
}

/** The selected block's detail.
 *
 * The panel head names the selection and carries the metadata grid; the body is
 * three code panes — C source, disassembly (or the data inspector for a
 * non-code section) and the original bytes — each with its own Copy and Open.
 * The class names (`panel`, `panel-head`, `panel-body`, `section`) are the hooks
 * the browser specs query. */

export type CoveragePanelProps = {
  section: Section | null;
  cellIndex: number | null;
  panes: Panes;
  target: string;
  /** Resolve a parent reference (hexadecimal VA or legacy name) for navigation. */
  parentVaFor: (name: string) => number | null;
  onJumpToAddress: (address: number) => void;
  /** Dismiss the open selection, returning the panel to its hint. The map's
   * click-again and Escape already close it, but neither is discoverable from
   * the panel itself, so the panel carries its own affordance beside the
   * copy controls. */
  onClose?: (() => void) | undefined;
  /** Refetch this selection after a pane failed to load. Shown only while a
   * pane carries a failure message; without it the reader's only way onward
   * from "(failed to load: ...)" was re-selecting the block or reloading
   * the page. */
  onRetry?: (() => void) | undefined;
  /** Out of the flow while the map above it is still a loading line, which
   * would push it down when the map lands. */
  hidden: boolean;
};

/** The `dock` utility's gap under the panel. */
const DOCK_MARGIN_PX = 16;

/** Pane text that stands for "nothing to", which turns Copy and Open off:
 * copying "(select a function)" is never what the reader wants. One frozen
 * set, built once, answers the test in O(1) instead of up to fifteen string
 * comparisons per pane render; the two prefix arms stay verbatim. */
const EMPTY_MESSAGES: ReadonlySet<string> = new Set([
  MSG.SELECT_FUNCTION,
  MSG.ASM_PLACEHOLDER,
  MSG.NO_C_SOURCE,
  MSG.NO_C_FOR_BLOCK,
  MSG.UNDOCUMENTED_BLOCK,
  MSG.DATA_SECTION_NO_ASM,
  MSG.BYTES_FAILED,
  MSG.BYTES_BSS,
  MSG.BYTES_LOAD_FAILED,
  MSG.GLOBAL_VAR,
  MSG.NO_DECL,
  MSG.NA,
  MSG.LOADING,
  MSG.ASM_LOADING,
  MSG.DETAIL_UNAVAILABLE,
]);

/** A reason the server gave instead of a pane's text ("(not enough bytes in
 * DLL: ...)"): one line, all of it in parentheses, which no source file,
 * disassembly or dump is. */
const SERVER_MESSAGE_RE = /^\([^\n]*\)$/u;

function isEmptyMessage(text: string): boolean {
  return (
    EMPTY_MESSAGES.has(text) || text.startsWith(MSG.ERROR_PREFIX) || text.startsWith("(failed to load:") || SERVER_MESSAGE_RE.test(text)
  );
}

/** A pane message that names a failure rather than an absence: the fetch
 * itself failed, so a Retry can plausibly succeed where re-reading cannot.
 * Absences ("(no C implementation ...)", a byte range outside the binary)
 * are settled facts about this document, and offering Retry beside them
 * would send the reader after a result no reload can change. */
function isFailureMessage(text: string | null): boolean {
  return (
    text !== null &&
    (text.startsWith(MSG.ERROR_PREFIX) ||
      text.startsWith("(failed to load:") ||
      text === MSG.BYTES_LOAD_FAILED)
  );
}

/** The verdict word's ink (`st-*`), keyed by the status rebrew wrote. A status
 * this table does not name reads in the muted ink rather than a verdict colour
 * it has not earned. */
const STATUS_INK = new Map<string, string>([
  ["EXACT", "text-st-exact"],
  ["VERIFIED", "text-st-exact"],
  ["RELOC", "text-st-reloc"],
  ["PROVEN", "text-st-proven"],
  ["NEAR", "text-st-near"],
  ["NEAR_MATCH", "text-st-near"],
  ["NEAR_MATCHING", "text-st-near"],
  ["MATCHING", "text-st-near"],
  ["SIZE_MISMATCH", "text-st-fail"],
  ["STUB", "text-st-stub"],
  ["LIBRARY", "text-st-library"],
  ["COMPILE_ERROR", "text-st-fail"],
  ["EXTRACT_ERROR", "text-st-fail"],
  ["INVALID_VA", "text-st-fail"],
  ["MISSING_FILE", "text-st-fail"],
  ["MISSING_SIZE", "text-st-fail"],
  ["SKIP", "text-st-fail"],
  ["UNKNOWN", "text-st-fail"],
]);

/** The ink for each status spelling, folded once per distinct status.
 * `statusInk` runs per panel render; the verdict vocabulary is a handful of
 * words, so the upper-case fold the old code allocated on every render is
 * paid once per spelling and the common spelling is a map hit with no
 * allocation. Byte-equal to the direct `toUpperCase` lookup: a miss runs
 * the same fold and the same muted fallthrough. */
const STATUS_INK_MEMO = new Map<string, string>();

/** A document column as a value, or null when the document left it empty.
 * rebrew writes an unset text column as `""` rather than omitting it, so
 * `updated_by = ""` beside `updated_at = ""` rendered the row as ` ()`. */
function filled(column: string | null | undefined): string | null {
  return column == null || column === "" ? null : column;
}

function statusInk(status: string): string {
  const folded = STATUS_INK_MEMO.get(status);
  if (folded !== undefined) {
    return folded;
  }
  const ink = STATUS_INK.get(status.toUpperCase()) ?? "text-text-muted";
  // Bound the memo to the vocabulary it caches: an unbounded map keyed by
  // document text is a growth path, not a cache. The verdict words number
  // in the low dozens at most; past the bound the fold is recomputed.
  if (STATUS_INK_MEMO.size < 64) {
    STATUS_INK_MEMO.set(status, ink);
  }
  return ink;
}

/** A pane heading: the pane's icon beside its name. The icon is decorative;
 * the heading carries the name. An `h3`: the panel head above it is an
 * `h2`, so the pane titles sit one level below it (WCAG 1.3.1). */
function PaneTitle({ icon, heading }: { icon: IconName; heading: string }): ComponentChildren {
  return (
    <div className="flex min-w-0 items-center gap-2 text-text-muted">
      <Icon name={icon} />
      <h3 className="section-title-text m-0 text-data font-semibold text-text">{heading}</h3>
    </div>
  );
}

/** The line of *source* that defines *name*, or 0. A source file holds its
 * includes, its types and often other functions first, so a pane opened at the
 * top shows none of the function beside its own disassembly. A definition is the
 * name and a parenthesis on a line that starts at the margin and does not end
 * the statement, which a call and a prototype each fail. */
export function definitionLine(source: string, name: string): number {
  if (name === "") {
    return 0;
  }
  const lines = source.split("\n");
  const found = lines.findIndex((line) => {
    const at = line.indexOf(`${name}(`);
    return at !== -1 && !/[\w$]/u.test(line.charAt(at - 1)) && !/^[\s/*]/u.test(line) && !line.trimEnd().endsWith(";");
  });
  return Math.max(0, found);
}

/** One of the three panes under the head: a bar with its name and controls, and
 * its text filling the rest, so the three end on one line. */
const PANE_CLASS = "section flex min-w-0 flex-col border-t border-border bg-surface";
const PANE_HEAD_CLASS = "section-title flex min-h-10 items-center gap-2 py-1 ps-4 pe-2";

function CodeSection({
  icon,
  heading,
  language,
  text,
  topLine = 0,
  onOpen,
  onAddressClick,
}: {
  icon: IconName;
  heading: string;
  language: HighlightLanguage;
  text: string;
  /** The line the pane opens at. */
  topLine?: number;
  onOpen: (heading: string, text: string, language: HighlightLanguage) => void;
  onAddressClick?: (address: string) => void;
}): ComponentChildren {
  const empty = isEmptyMessage(text);
  return (
    <section className={PANE_CLASS}>
      <div className={PANE_HEAD_CLASS}>
        <PaneTitle icon={icon} heading={heading} />
        <div className="section-actions ms-auto flex gap-1">
          <CopyButton
            label="Copy"
            variant="ghost"
            value={text}
            ariaLabel={`Copy ${heading}`}
            title={empty ? "This pane holds no code to copy" : ""}
            disabled={empty}
          />
          <Button
            size="sm"
            variant="ghost"
            aria-label={`Open ${heading} in a larger view`}
            title={empty ? "This pane holds no code to open" : ""}
            disabled={empty}
            onClick={() => onOpen(heading, text, language)}
          >
            Open
          </Button>
        </div>
      </div>
      <HighlightedCode
        text={text}
        language={language}
        className="grow border-t border-border"
        label={`${heading} pane`}
        topLine={topLine}
        plain={empty}
        {...(onAddressClick === undefined ? {} : { onAddressClick })}
      />
    </section>
  );
}

export function FunctionMeta({
  fn,
  target,
  docs,
  onJumpToAddress,
}: {
  fn: FunctionDetail;
  target: string;
  docs: string | null;
  onJumpToAddress: (address: number) => void;
}): ComponentChildren {
  if (fn.isGlobal === true) {
    // Spelled as the Python panels spell it (server._STORAGE_KIND_LABELS):
    // a kind outside the map -- "object", the ordinary data symbol -- reads
    // as the default, and the vocabulary pins in test_server.py /
    // test_potato.py name every kind rebrew validates as labelled or
    // deliberately default, so a new kind fails there first.
    const storageKind = fn.storage_kind ?? "";
    const storageLabel =
      storageKind === "import" ||
      storageKind === "span" ||
      storageKind === "literal" ||
      storageKind === "alias"
        ? STORAGE_KIND_LABELS[storageKind]
        : "Global variable";
    let ownerLabel = "Unknown";
    if (fn.storage_kind === "span") {
      ownerLabel = "Layout span";
    } else if (fn.backing) {
      ownerLabel = `View of ${fn.backing}`;
    }
    const va = toVa(fn.va);
    const vaHex = hex(va, 8);
    return (
      <dl className={META_GRID}>
        <MetaItem label="VA">
          <Button
            variant="ghost"
            size="sm"
            className={VA_JUMP_CLASS}
            title={`Jump the map to ${vaHex}`}
            aria-label={`Jump the map to ${vaHex}`}
            onClick={() => onJumpToAddress(va)}
          >
            {vaHex}
          </Button>
        </MetaItem>
        <MetaItem label="Type">
          {storageLabel}
        </MetaItem>
        <MetaItem label="Owner">{listJoin(fn.owners ?? []) || ownerLabel}</MetaItem>
        <MetaItem label="Users">{listJoin(fn.referenced_in ?? []) || MSG.NA}</MetaItem>
        <MetaItem label="Declarations">
          {listJoin(fn.declared_in ?? []) || listJoin(fn.files ?? []) || MSG.NA}
        </MetaItem>
      </dl>
    );
  }

  // Built after the global branch above, which returns before this row and
  // never renders it: a global's `files` paid a per-file map and URL build
  // on every panel render for a subtree the reader discarded.
  const sourceItem =
    fn.files !== undefined && fn.files.length > 0 ? (
      <MetaItem label="Source">
        {fn.files.map((file, index) => (
          <span key={file}>
            {index > 0 ? ", " : ""}
            <a
              className="source-link inline-flex min-h-6 items-center"
              href={sourceFileUrl(target, file)}
              target="_blank"
              rel="noopener noreferrer"
              // The link opens a new tab: a screen-reader announcement that
              // names only the file leaves the reader unsure focus left the
              // page (WCAG 3.2.5). The visible text stays the file name, so
              // the frame word travels in the accessible name alone.
              aria-label={`Open source file ${file} in a new tab`}
            >
              {file}
            </a>
          </span>
        ))}
      </MetaItem>
    ) : null;
  const address = fn.vaStart ?? fn.va;
  // `/functions/<va>` carries the address as a bare number, which is the
  // spelling for the wire, not for the page: every other address on this panel
  // is hex, and a reader matching this one against a map range, a search term
  // or a disassembly line has to convert it by hand.
  // `toVa` parses the one address twice below (the jump button's label and
  // its click target spell the same value), so parse it once and share the
  // number: same spelling, one parse.
  const addressVa = toVa(address);
  const addressHex = hex(addressVa, 8);
  const status = filled(fn.status) ?? MSG.NA;
  // Both similarity columns are 0-1 fractions off the wire; `similarityPct`
  // scales, floors, and refuses a value the document spelled as something else.
  const fnSimilarity = similarityPct(fn.similarity);
  const lastVerifySimilarity = similarityPct(fn.last_verify?.similarity);
  const updatedBy = filled(fn.updated_by);
  const symbol = filled(fn.symbol);
  const ghidraName = filled(fn.ghidra_name);
  const listName = filled(fn.list_name);
  const sizeReason = filled(fn.size_reason);
  const sha256 = filled(fn.sha256);
  const updatedAt = filled(fn.updated_at);
  // The Blocker row already prints the blocker, so its formatted metadata
  // entry is left out of the annotations rather than repeated under it.
  const blocker = filled(fn.blocker);
  const annotations =
    docs === null || docs === MSG.SELECT_FUNCTION || docs === MSG.NO_DOCS
      ? null
      : withoutRepeatedBlocker(docs, blocker);
  return (
    <dl className={META_GRID}>
      <MetaItem label="VA">
        <Button
          variant="ghost"
          size="sm"
          className={VA_JUMP_CLASS}
          title={`Jump the map to ${addressHex}`}
          aria-label={`Jump the map to ${addressHex}`}
          onClick={() => onJumpToAddress(addressVa)}
        >
          {addressHex}
        </Button>
      </MetaItem>
      <MetaItem label="Size">{byteCount(fn.size ?? 0)}</MetaItem>
      <MetaItem label="Offset">{hex(fn.fileOffset ?? 0, 1)}</MetaItem>
      <MetaItem label="Symbol">{symbol ?? MSG.NA}</MetaItem>
      <MetaItem label="Status">
        <span
          className={cn(
            "meta-value font-mono font-semibold tracking-chip",
            statusInk(status),
          )}
        >
          {status}
        </span>
      </MetaItem>
      <MetaItem label="Module">{filled(fn.module) ?? MSG.NA}</MetaItem>
      <MetaItem label="Compiler">{filled(fn.cflags) ?? MSG.NA}</MetaItem>
      <MetaItem label="Kind">{filled(fn.markerType) ?? MSG.NA}</MetaItem>
      {blocker === null ? null : (
        <MetaItem label="Blocker" fullWidth>
          <span className="meta-value">{blocker}</span>
        </MetaItem>
      )}
      {fn.blockerDelta == null ? null : (
        <MetaItem label="Delta">
          <span className="meta-value">{byteCount(fn.blockerDelta)}</span>
        </MetaItem>
      )}
      {ghidraName !== null && ghidraName !== fn.name ? (
        <MetaItem label="Ghidra">{ghidraName}</MetaItem>
      ) : null}
      {listName !== null && listName !== fn.name ? (
        <MetaItem label="Function list">{listName}</MetaItem>
      ) : null}
      {sizeReason === null ? null : <MetaItem label="Size source">{sizeReason}</MetaItem>}
      {fn.last_verify == null ? null : (
        <MetaItem label="Verified" wide>
          {`${fn.last_verify.verified_at == null ? "" : dateTime(fn.last_verify.verified_at)}${
            fn.last_verify.byte_delta == null ? "" : ` (${isolate(`Δ${byteCount(fn.last_verify.byte_delta)}`)})`
          }`}
        </MetaItem>
      )}
      {lastVerifySimilarity === null ? null : (
        <MetaItem label="Code similarity">{lastVerifySimilarity}</MetaItem>
      )}
      {fn.last_verify?.diff_lines == null ? null : (
        <MetaItem label="Diff lines">{count(fn.last_verify.diff_lines)}</MetaItem>
      )}
      {fn.last_verify?.reg_delta == null ? null : (
        <MetaItem label="Register delta">{count(fn.last_verify.reg_delta)}</MetaItem>
      )}
      {fn.last_verify?.effective_match === true ? (
        <MetaItem label="Effective">register-only delta, a candidate for a proof</MetaItem>
      ) : null}
      {updatedBy === null ? null : (
        <MetaItem label="Updated by" wide>
          {`${updatedBy}${updatedAt === null ? "" : ` (${dateTime(updatedAt)})`}`}
        </MetaItem>
      )}
      {fnSimilarity === null ? null : <MetaItem label="Similarity">{fnSimilarity}</MetaItem>}
      {fn.is_thunk === 1 ? <MetaItem label="Type">IAT thunk (not reversible)</MetaItem> : null}
      {fn.is_export === 1 ? <MetaItem label="Type">Exported function</MetaItem> : null}
      {sha256 === null ? null : (
        // The row shows enough of the digest to recognise it beside another
        // report, and the rest is one hover away: a digest truncated with no
        // way to read or take the whole of it is a value the reader cannot
        // use, and the panel head's Copy button is how the rest of this panel
        // hands over a value verbatim.
        <MetaItem label="SHA256">
          <span title={sha256}>{`${sha256.slice(0, 16)}…`}</span>
        </MetaItem>
      )}
      {sourceItem}
      {annotations === null ? null : (
        <MetaItem label="Annotations" fullWidth>
          <pre className="m-0 whitespace-pre-wrap text-micro">{annotations}</pre>
        </MetaItem>
      )}
    </dl>
  );
}

const BLOCKER_PREFIX = "Blocker:";

/** Remove the trailing blocker entry generated by extractDocs, preserving
 * multiline notes and blockers. Return null when nothing else is left. */
function withoutRepeatedBlocker(docs: string, blocker: string | null): string | null {
  if (blocker === null) {
    return docs;
  }
  // `trimSearch`, matching `extractDocs`: `.trim()` here would build a
  // spelling the generator never produced for a blocker whose edges are
  // NBSP/ideographic spaces, and the dedup would miss.
  const repeated = `${BLOCKER_PREFIX} ${trimSearch(blocker)}`;
  if (docs === repeated) {
    return null;
  }
  const suffix = `\n${repeated}`;
  return docs.endsWith(suffix) ? docs.slice(0, -suffix.length) : docs;
}

/** The metadata under the title: a selected function's grid, a block's three
 * facts, or nothing when no block is selected. */
function PanelMeta({
  fn,
  cell,
  section,
  cellRangeText,
  target,
  docs,
  parentVaFor,
  onJumpToAddress,
}: {
  fn: FunctionDetail | null;
  cell: Cell | undefined;
  section: Section | null;
  /** The Range row's spelling, computed once by the panel head that also
   * hands it to Copy VA. Absent on the function arm, which never reads it;
   * a standalone call without it falls back to spelling the range here. */
  cellRangeText?: string | undefined;
  target: string;
  docs: string | null;
  parentVaFor: (name: string) => number | null;
  onJumpToAddress: (address: number) => void;
}): ComponentChildren {
  if (fn !== null) {
    return (
      <FunctionMeta
        fn={fn}
        target={target}
        docs={docs}
        onJumpToAddress={onJumpToAddress}
      />
    );
  }
  if (cell === undefined) {
    return null;
  }
  const parent = cell.parent_function;
  const parentVa = parent === undefined ? null : parentVaFor(parent);
  const range = cellRangeText ?? cellRange(section?.va ?? 0, cell);
  return (
    <dl className={META_GRID}>
      <MetaItem label="State">{stateWord(cell.state)}</MetaItem>
      <MetaItem label="Range" wide>{range}</MetaItem>
      {/* `span` is the cell's width in lattice units, not its length: the
          bytes are `end - start`, the range the row above prints and the
          Original bytes pane dumps (Potato's block panel reads the same). */}
      <MetaItem label="Size">{byteCount(cell.end - cell.start)}</MetaItem>
      {/* A data or thunk cell carries no function of its own: `parent_function`
       * is the link to the function that owns it, and `label` the name rebrew
       * gave it. Both are on the cell the server sends and on the Potato panel
       * beside this one; a block without a function is exactly the case they
       * exist for, so the branch that has no function panel is the branch that
       * needs them. Both hexadecimal VAs and legacy names resolve through
       * parentVaFor, so a Rebrew-produced parent stays navigable. */}
      {cell.label === undefined ? null : <MetaItem label="Label">{cell.label}</MetaItem>}
      {parent === undefined ? null : (
        <MetaItem label="Parent">
          {parentVa === null ? (
            <span className="meta-value">{parent}</span>
          ) : (
            <Button
              variant="ghost"
              size="sm"
              className={VA_JUMP_CLASS}
              title={`Jump the map to ${parent}`}
              aria-label={`Jump the map to ${parent}`}
              onClick={() => onJumpToAddress(parentVa)}
            >
              {parent}
            </Button>
          )}
        </MetaItem>
      )}
    </dl>
  );
}

export function CoveragePanel({
  section,
  cellIndex,
  panes,
  target,
  parentVaFor,
  onJumpToAddress,
  onClose,
  onRetry,
  hidden,
}: CoveragePanelProps): ComponentChildren {
  const [modal, setModal] = useState<{
    title: string;
    text: string;
    language: HighlightLanguage;
  } | null>(null);

  const { cells } = section ?? {};
  // `cells.at(-1)` wraps to the LAST cell, so a negative index (the
  // `cellIndexForVa` miss arm is -1) would show the wrong block as
  // "Block 0". Only a non-negative integer inside the array selects one.
  const cell =
    cellIndex === null ||
    cells === undefined ||
    !Number.isInteger(cellIndex) ||
    cellIndex < 0 ||
    cellIndex >= cells.length
      ? undefined
      : cells[cellIndex];
  const { fn } = panes;
  const selected = fn !== null || cellIndex !== null;
  // Any pane naming a failed fetch puts Retry beside Close: the failure
  // text alone ("(failed to load: /files/...)") left re-selecting the
  // block or reloading the page as the only ways onward.
  const paneFailed =
    onRetry !== undefined &&
    (isFailureMessage(panes.source) ||
      isFailureMessage(panes.asm) ||
      isFailureMessage(panes.bytes) ||
      isFailureMessage(panes.docs));
  const subject = cellIndex === null ? (section?.name ?? "") : `Block ${count(cellIndex)}`;
  const title = isolate(fn?.name ?? subject);
  const openModal = (heading: string, text: string, language: HighlightLanguage): void => {
    setModal({ title: `${heading}: ${title}`, text, language });
  };
  let copyVA: string | null = null;
  let cellRangeText: string | undefined = undefined;
  if (fn !== null) {
    // The hex the VA row above shows, so the button hands over the address the
    // reader can see rather than a second spelling of it.
    copyVA = hex(toVa(fn.vaStart ?? fn.va), 8);
  } else if (cell !== undefined) {
    cellRangeText = cellRange(section?.va ?? 0, cell);
    copyVA = cellRangeText;
  }
  // The whole digest behind the abbreviated SHA256 row, or null when the
  // function carries none. Shown beside the other two copy controls because a
  // digest the panel abbreviates is otherwise a value no reader can take
  // anywhere: it is the one row whose full text is longer than the row.
  const copySha = filled(fn?.sha256);
  const copySymbol = filled(fn?.symbol);
  // The Data inspector's readings as text, for the Copy and Open its pane
  // carries. Empty when the section is `.text` (no inspector) and when the
  // block has no file-backed bytes, which is the same empty message the pane
  // itself draws.
  const inspector = inspectorText(panes.inspector);
  const inspectorEmpty = inspector === "";

  // What the docked panel covers, for the map to keep its cursor and its readout
  // above it. Nothing is covered in a window too small to dock it (`dock`).
  const panelRef = useRef<HTMLElement | null>(null);
  useLayoutEffect(() => {
    const panel = panelRef.current;
    if (panel === null || !selected) {
      return;
    }
    const root = document.documentElement.style;
    const measure = (): void => {
      if (getComputedStyle(panel).position === "sticky") {
        root.setProperty("--dock-h", `${panel.offsetHeight + DOCK_MARGIN_PX}px`);
      } else {
        root.removeProperty("--dock-h");
      }
    };
    measure();
    const observer = new ResizeObserver(measure);
    observer.observe(panel);
    window.addEventListener("resize", measure);
    return () => {
      observer.disconnect();
      window.removeEventListener("resize", measure);
      root.removeProperty("--dock-h");
    };
  }, [selected]);

  function onPanelKeyDown(event: TargetedKeyboardEvent<HTMLElement>): void {
    if (event.key !== "Escape" || modal !== null || onClose === undefined) {
      return;
    }
    event.preventDefault();
    onClose();
  }

  return (
    <aside
      ref={panelRef}
      onKeyDown={onPanelKeyDown}
      className={cn(
        "panel",
        selected && "dock overflow-hidden rounded-panel border border-border bg-raised",
        hidden && "hidden",
      )}
      id="panel"
      style={{
        // JS-driven because the bar's height is measured, not a token:
        // `matchMedia` mirrors the `lg:sticky` breakpoint, so the margin
        // applies exactly where the bar sticks.
        // oxlint-disable-next-line shadcn/no-inline-styles -- the margin is the measured topbar height plus a gap; no class or token can name a runtime measurement
        scrollMarginTop: window.matchMedia?.("(min-width: 64rem)").matches === true ? "calc(var(--topbar-h, 0px) + 0.5rem)" : undefined,
      }}
      // With nothing selected there is no title to name the panel by, and an
      // `aria-labelledby` naming a missing id names nothing.
      aria-labelledby={selected ? "panel-title" : undefined}
      aria-label={selected ? undefined : "Block detail"}
    >
      {/* The head names a selection and hands over its values. Before one
          exists it would be a title naming the section the tabs already
          name, over copy buttons with nothing to copy. */}
      {selected && (
        <div className="panel-head p-4">
          <div className="flex flex-wrap items-start gap-2">
            {/* A decompiled C identifier is as long as the analyst's patience, and
                in the terminal face it has no break opportunity, so it pushes the
                copy buttons out of the panel unless the title may break and the
                buttons are the part that stays whole. The title keeps at least
                10rem; past that the buttons wrap to their own row, or a phone
                stacks the title one letter per line. */}
            {cell !== undefined && (
              <span className="flex min-h-7 items-center" aria-hidden="true">
                <span className={cn("lamp lamp-housed", MARK_CLASS[stateSlot(cell.state)])} data-lamp={LAMP[stateSlot(cell.state)]} />
              </span>
            )}
            <h2
              className="panel-title m-0 min-w-0 flex-1 basis-40 font-mono text-intro font-semibold leading-snug wrap-anywhere"
              id="panel-title"
              dir="auto"
            >
              {title}
            </h2>
            {/* Under `sm` the buttons always take a row of their own, so they
                start at the title's edge rather than hanging off the right. */}
            <div className="panel-actions flex shrink-0 flex-wrap gap-2 sm:ms-auto sm:justify-end">
              {/* Not disabled when there is no address to take: a disabled
                  button swallows the click and its title with it, so the
                  reader got no answer at all, while every other copy control
                  here answers "Nothing to copy" on the click itself (the
                  empty-value flash CopyButton already carries). The panel
                  head is always drawn, including before a selection, so
                  this arm is the pre-selection state: the click says what
                  is missing instead of sitting greyed beside the Copy
                  controls that do answer. */}
              <CopyButton
                label="Copy VA"
                value={copyVA ?? ""}
                ariaLabel="Copy VA"
                title="Copy this block's address range"
              />
              {/* Offered when there is a symbol to take, like Copy SHA: a
                  block with no function would otherwise carry a button that
                  can never do anything. */}
              {copySymbol === null ? null : (
                <CopyButton
                  label="Copy symbol"
                  value={copySymbol}
                  ariaLabel="Copy symbol"
                  title="Copy the function's symbol"
                />
              )}
              {copySha === null ? null : (
                <CopyButton
                  label="Copy SHA"
                  value={copySha}
                  ariaLabel="Copy SHA256"
                  title="Copy the function's full SHA256 digest"
                />
              )}
              {onClose !== undefined && (
                <Button
                  variant="ghost"
                  size="icon"
                  aria-label="Close block detail"
                  title="Close this block's detail"
                  onClick={onClose}
                >
                  <Icon name="x" />
                </Button>
              )}
              {paneFailed && (
                <Button
                  size="sm"
                  aria-label="Retry loading this block's detail"
                  title="Reload this block's panes"
                  onClick={onRetry}
                >
                  Retry
                </Button>
              )}
            </div>
          </div>
          <div className="mt-3">
            <PanelMeta
              fn={fn}
              cell={cell}
              section={section}
              cellRangeText={cellRangeText}
              target={target}
              docs={panes.docs}
              parentVaFor={parentVaFor}
              onJumpToAddress={onJumpToAddress}
            />
          </div>
        </div>
      )}
        {selected ? (
          <div className="panes">
            <CodeSection
              icon="braces"
              heading="C source"
              language="c"
              text={panes.source}
              topLine={fn === null ? 0 : definitionLine(panes.source, fn.name)}
              onOpen={openModal}
            />
            {section?.name === ".text" ? (
              <CodeSection
                icon="cpu"
                heading="Assembly"
                language="x86asm"
                text={panes.asm}
                onOpen={openModal}
                onAddressClick={(address) => {
                  onJumpToAddress(toVa(address));
                }}
              />
            ) : (
              <section className={PANE_CLASS}>
                {/* The same head and the same two controls the three text panes
                    carry: a reader who copies a block's disassembly can copy
                    its interpreted values the same way, and a data block's
                    readings are the ones most often wanted as text (into a
                    note, a diff, a review). A pane the pattern skipped is a
                    pane a reader has to read off the screen. A block with no
                    file-backed bytes leaves nothing to take, so both controls
                    go off with them, as they do on a text pane that holds only
                    a message. */}
                <div className={PANE_HEAD_CLASS}>
                  <PaneTitle icon="list" heading="Data inspector" />
                  <div className="section-actions ms-auto flex gap-1">
                    <CopyButton
                      label="Copy"
                      variant="ghost"
                      value={inspector}
                      ariaLabel="Copy Data inspector"
                      title={inspectorEmpty ? "This block has no file-backed bytes to copy" : ""}
                      disabled={inspectorEmpty}
                    />
                    <Button
                      size="sm"
                      variant="ghost"
                      aria-label="Open Data inspector in a larger view"
                      title={inspectorEmpty ? "This block has no file-backed bytes to open" : ""}
                      disabled={inspectorEmpty}
                      onClick={() => openModal("Data inspector", inspector, "hex")}
                    >
                      Open
                    </Button>
                  </div>
                </div>
                <DataInspector items={panes.inspector} missing={panes.bytes} />
              </section>
            )}
            <CodeSection
              icon="file-binary"
              heading="Original bytes"
              language="hex"
              text={panes.bytes}
              onOpen={openModal}
            />
          </div>
        ) : (
          <p className="hint m-0 text-data text-text-muted">
            Click a block on the map, move to one with the arrow keys and press Enter, or search
            for a function in the topbar, to see its C source, disassembly and original bytes here.
          </p>
        )}
      <CodeModal
        open={modal !== null}
        title={modal?.title ?? ""}
        text={modal?.text ?? ""}
        language={modal?.language ?? "c"}
        onClose={() => setModal(null)}
      />
    </aside>
  );
}
