import type { ComponentChildren } from "preact";

import type { InspectorItem } from "@/lib/bytes";
import { META_GRID, MetaItem } from "@/components/ui/meta";

/** The text for one `items` array, filed by identity AND content fingerprint.
 *
 * `CoveragePanel` re-renders on every cursor move, and the
 * `panes.inspector` array is rebuilt only when a new bytes slice lands
 * (`inspectBytes` in the selection effect) — the same array across the
 * renders in between. Filing by identity therefore skips the rebuild on
 * every render that did not change the readings; a fresh array (new
 * selection, new slice) misses and re-spells. A `WeakMap` so a dropped
 * array's text is collected with it. The spelling below is verbatim the
 * unmemoized one, so a hit and a miss return the same string.
 *
 * Identity alone proved nothing about the current elements: an in-place
 * edit (a replaced element's `value`, a pushed row) keeps the identity
 * and filed the PREVIOUS slice's text under the new selection's label —
 * the Copy/Open text a reader pastes is then readings nobody computed for
 * that block. The entry therefore records the length and every item's
 * label/value beside the text, and a hit is trusted only when all still
 * match; any in-place change re-spells. The fingerprint is the items
 * themselves (9 rows today), so the check costs what the join it skips
 * costs nothing against — one string build saved is one fingerprint
 * pass, and a stale hit is impossible rather than merely unlikely the
 * way a length/first/last fingerprint leaves a mid-array swap unseen.
 * (Ceiling: if `inspectBytes` ever grows to thousands of rows, the pass
 * stops being free and the memo should be dropped, not fingerprinted
 * harder — its only win today is skipping the join on cursor-move
 * renders, which a fingerprint of the same size already bounds.) */
const inspectorTextCache = new WeakMap<
  Array<InspectorItem>,
  { text: string; fingerprint: Array<string> }
>();

function inspectorFingerprint(items: Array<InspectorItem>): Array<string> {
  return items.map((item) => `${item.label}\0${item.value}`);
}

/** The readings as the text every other pane hands to Copy and Open. One
 * spelling, so what a reader pastes is what the pane shows. */
export function inspectorText(items: Array<InspectorItem> | null): string {
  if (items === null || items.length === 0) return "";
  const fingerprint = inspectorFingerprint(items);
  const cached = inspectorTextCache.get(items);
  if (
    cached !== undefined &&
    cached.fingerprint.length === fingerprint.length &&
    cached.fingerprint.every((entry, index) => entry === fingerprint[index])
  ) {
    return cached.text;
  }
  // Separator before each row after the first, so no trailing newline is
  // built and sliced away: `CoveragePanel` re-runs this on every render, and
  // the output is byte for byte the previous spelling.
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
  inspectorTextCache.set(items, { text: out, fingerprint });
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
    return <div className="rounded-action border border-border bg-code p-3 text-micro text-text-muted">{missing}</div>;
  }
  return (
    <dl className={META_GRID}>
      {items.map((item) => (
        <MetaItem key={item.label} label={item.label} fullWidth={item.fullWidth === true}>
          {item.value}
        </MetaItem>
      ))}
    </dl>
  );
}
