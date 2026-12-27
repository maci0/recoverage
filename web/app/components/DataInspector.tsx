import type { ComponentChildren } from "preact";

import type { InspectorItem } from "@/lib/bytes";
import { META_PANE, MetaItem } from "@/components/ui/meta";

/** The readings as the text every other pane hands to Copy and Open. One
 * spelling, so what a reader pastes is what the pane shows.
 *
 * No identity memo: `CoveragePanel` re-renders on every cursor move, and
 * the `panes.inspector` array is rebuilt only when a new bytes slice
 * lands (`inspectBytes` in the selection effect) -- the same array
 * across the renders in between. Filing by identity alone proved
 * nothing about the current elements: an in-place edit (a replaced
 * element's `value`, a pushed row) keeps the identity and filed the
 * PREVIOUS slice's text under the new selection's label. The
 * identity-plus-full-fingerprint memo fixed that (`tests/test_release.py`
 * pins those lanes), but a hit still had to walk every row comparing
 * label/value pairs -- the same pass, at the same size, as the join it
 * exists to skip (9 rows today; the ceiling the earlier spelling named
 * is already the operating point). A memo whose verification costs the
 * work it skips is strictly dominated: it saves only the final
 * concatenation while paying a WeakMap lookup, two fingerprint arrays
 * filed per miss, and a second walk per hit. Spelling directly is one
 * pass, allocates only the result string, and cannot go stale -- there
 * is no filed text to disagree with the array handed in. If
 * `inspectBytes` ever grows to thousands of rows and the join shows up
 * in a profile, the fix is to memoize at the owner (`CoveragePanel`
 * keying on the `panes.inspector` array identity it already holds,
 * rebuilt only when a new slice lands), not a per-call fingerprint. */
export function inspectorText(items: Array<InspectorItem> | null): string {
  if (items === null || items.length === 0) return "";
  // Separator before each row after the first, so no trailing newline is
  // built and sliced away: `CoveragePanel` re-runs this on every render,
  // and the output is byte for byte the previous spelling.
  let out = "";
  let first = true;
  for (const item of items) {
    if (first) {
      first = false;
    } else {
      out += "\n";
    }
    out += `${item.label}: ${item.value}`;
  }
  return out;
}

/** The little-endian readings of a .data or .bss block's first bytes, which is
 * what a data section has instead of disassembly. */
export function DataInspector({
  items,
  missing,
}: {
  items: Array<InspectorItem> | null;
  /** Shown when there are no readings: the bytes pane's message for why. */
  missing: string;
}): ComponentChildren {
  if (items === null || items.length === 0) {
    return <div className="grow border-t border-border bg-code px-4 py-3 text-data leading-snug text-text-muted">{missing}</div>;
  }
  return (
    <dl className={`${META_PANE} m-0 grow content-start border-t border-border bg-code px-4 py-3`}>
      {items.map((item) => (
        <MetaItem key={item.label} label={item.label} fullWidth={item.fullWidth === true}>
          {item.value}
        </MetaItem>
      ))}
    </dl>
  );
}
