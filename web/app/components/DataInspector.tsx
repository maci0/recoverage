import type { ComponentChildren } from "preact";

import type { InspectorItem } from "@/lib/bytes";
import { META_GRID, MetaItem } from "@/components/ui/meta";

/** The readings as the text every other pane hands to Copy and Open. One
 * spelling, so what a reader pastes is what the pane shows. */
export function inspectorText(items: Array<InspectorItem> | null): string {
  if (items === null || items.length === 0) return "";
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
