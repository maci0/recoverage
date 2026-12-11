import type { ComponentChildren } from "preact";

import type { InspectorItem } from "@/lib/bytes";
import { META_GRID, MetaItem } from "@/components/ui/meta";

/** The text for one `items` array, filed by identity.
 *
 * `CoveragePanel` re-renders on every cursor move, and the
 * `panes.inspector` array is rebuilt only when a new bytes slice lands
 * (`inspectBytes` in the selection effect) — the same array across the
 * renders in between. Filing by identity therefore skips the rebuild on
 * every render that did not change the readings; a fresh array (new
 * selection, new slice) misses and re-spells. A `WeakMap` so a dropped
 * array's text is collected with it. The spelling below is verbatim the
 * unmemoized one, so a hit and a miss return the same string. */
const inspectorTextCache = new WeakMap<Array<InspectorItem>, string>();

/** The readings as the text every other pane hands to Copy and Open. One
 * spelling, so what a reader pastes is what the pane shows. */
export function inspectorText(items: Array<InspectorItem> | null): string {
  if (items === null || items.length === 0) return "";
  const cached = inspectorTextCache.get(items);
  if (cached !== undefined) return cached;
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
  inspectorTextCache.set(items, out);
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
