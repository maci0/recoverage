import { clsx, type ClassValue } from "clsx";

/** Join class names (`clsx` semantics; no conflict resolution).
 *
 * This used to run the result through `tailwind-merge`, told the relumea
 * scale names: an unknown `text-*` read as a colour, an unknown `rounded-*`
 * kept both classes, and so on. The full default class-group table that
 * merger carries cost ~9.4 KB brotli (~20% of the shell it inlines into)
 * to resolve conflicts at exactly four call sites. Auditing every live
 * `cn` call under `bun` against plain `clsx` showed the merger only ever
 * dropped a class at places that now resolve the conflict explicitly:
 *
 *   - `hidden` after `flex` (the tablist and legend show/hide pairs): the
 *     stylesheet already orders `.hidden` after `.flex`, so the pair reads
 *     correctly with no merger — and with the merger it read correctly
 *     only by the same accident, the merger keeping the later token.
 *   - Button recipe overrides (`rounded-chip`/`font-mono` on a tab,
 *     `min-h-8 min-w-8` on the clear-search button): now spelled as
 *     `controlVariants` variant axes (`rounded`, `font`) and an explicit
 *     size at the call site, so one element never carries two utilities
 *     from one group.
 *
 * What “last wins” therefore does NOT promise any more: `cn("p-3 p-4")`
 * is `"p-3 p-4"` verbatim, and the stylesheet order picks the winner.
 * A caller that needs an override to beat a recipe names the group it
 * overrides in a variant axis, or drops the recipe's own utility first —
 * it does not lean on this helper to arbitrate. That is the trade for
 * 9.4 KB off the first paint: the shadcn `cn` idiom's silent conflict
 * resolution, exchanged for conflicts resolved where they are written. */
export function cn(...inputs: Array<ClassValue>): string {
  // One single-token string is the whole result (`clsx` of a lone string
  // is that string), so the common call (`cn("swatch")` built up by its
  // caller, or the HighlightedCode recipe's own leading tokens) skips the
  // join entirely. A lone non-string likewise keeps the `clsx` rules below.
  //
  // The gate is the token SHAPE, not a `typeof` narrowing of a document
  // value: `ClassValue` is this module's own declared contract for its
  // callers, and the check asks only whether the one input is already a
  // finished class string (no whitespace, so there is nothing to join) — a
  // non-string `ClassValue` fails the `includes` read and takes the slow
  // path, which is `clsx`'s own handling. Same strings in, same string out.
  // clsx joins with a single space, so a lone token carrying any other
  // whitespace spelling (`"a\rb"`) would come back verbatim here where the
  // slow path spells it `"a\rb"` too (clsx never splits) — the identity
  // holds either way, but the whitespace gate keeps the fast path exactly
  // where the slow one is the identity and costs one scan instead of
  // building the joined string.
  const only: ClassValue | undefined = inputs[0];
  if (
    inputs.length === 1 &&
    // oxlint-disable-next-line anti-slop/no-runtime-typeof -- as above: a shape check on the declared input contract, falling through to clsx for anything else
    typeof only === "string" &&
    !WHITESPACE.test(only)
  ) {
    return only;
  }
  return clsx(inputs);
}

/** The whitespace `clsx`'s caller-visible join splits on is none (clsx
 * never splits), so this guards only the lone-token fast path above: a
 * token carrying `\r`, `\f`, `\v`, U+00A0 or any other `\s` spelling takes
 * the slow path, where `clsx` returns it verbatim and the result is
 * byte-identical — one test against the `\s` class keeps the fast path
 * exactly where it is the identity, at one scan instead of one search per
 * character. Compiled once at module scope so the literal is not rebuilt
 * per call. */
const WHITESPACE = /\s/u;
