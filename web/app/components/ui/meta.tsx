import type { ComponentChildren } from "preact";

import { cn } from "@/lib/cn";

/** The metadata grid of the detail panel, as wide as the page. */
export const META_GRID = "meta-grid grid grid-cols-2 gap-x-6 gap-y-2 text-micro sm:grid-cols-4 xl:grid-cols-8";

/** The same rows in one of the three panes, for the data inspector. The second
 * column holds the longer values (an unsigned number with its hex). */
export const META_PANE = "meta-grid inspector-grid grid gap-x-6 gap-y-3 text-micro";

/** One label/value row inside a `META_GRID` list.
 *
 * The label is a word, so it is set in the sans; the value is data (an
 * address, a symbol, a size), so it is set in the mono.
 *
 * The value cell is `dir="auto"` because most of what lands in it is a value
 * out of a coverage document: a symbol, a module, a Ghidra name, an analyst's
 * blocker's prose. Those are ASCII for most targets and anything else for the
 * rest, and a base direction of the page's own reorders an Arabic or Hebrew
 * value against the cell edge. `auto` reads the value's own first strong
 * character, so an ASCII value is laid out exactly as it was. */
export function MetaItem({
  label,
  children,
  fullWidth = false,
  wide = false,
}: {
  label: string;
  children: ComponentChildren;
  fullWidth?: boolean;
  /** Two columns, for a value one column would wrap. */
  wide?: boolean;
}): ComponentChildren {
  return (
    <div className={cn("meta-item flex min-w-0 flex-col gap-0", fullWidth && "col-span-full", wide && "col-span-2")}>
      <dt className="meta-label text-text-muted">{label}</dt>
      <dd className="meta-value m-0 min-w-0 font-mono leading-6 text-text wrap-anywhere" dir="auto">
        {children}
      </dd>
    </div>
  );
}
