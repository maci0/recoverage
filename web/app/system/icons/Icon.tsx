/* One icon from the relumea set (docs/brand/BRAND.md "Icons"). The drawing
   comes from ./paths.ts, generated from ./svg/*.svg by `bun run icons`, and
   reaches this file through ./drawings.ts; the stroke, the fills and the tint
   come from the `[data-icon]` and `[data-layer]` rules in ../tokens.css. Other
   repos copy these files unchanged.

   The markup uses only attributes React and Preact spell the same way, so the
   file compiles under either JSX runtime. Color is `currentColor`: set the
   text color on the element around it.

   One size, 16px, the size the set is drawn at: scaling would put its edges
   between pixels. Where a control needs more room, the box around it grows.

   An icon is always decorative and hidden from assistive technology. The
   control or text beside it carries the name: a visible label, or
   `aria-label` on an icon-only button. */
import { useDrawing } from "./drawings";

/** The layers of a drawing, in the order paths.ts packs them. */
const LAYERS = ["body", "line", "solid", "tint"];

export function Icon({ name }: { name: Parameters<typeof useDrawing>[0] }) {
  return (
    <svg data-icon={name} viewBox="0 0 16 16" width="16" height="16" aria-hidden="true">
      {useDrawing(name).split("|").map((data, index) => data !== "" && <path key={LAYERS[index]} data-layer={LAYERS[index]} d={data} />)}
    </svg>
  );
}
