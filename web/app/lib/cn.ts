import { clsx, type ClassValue } from "clsx";
import { extendTailwindMerge } from "tailwind-merge";

/** `twMerge`, told the relumea scale names.
 *
 * `system/tokens.css` names its scales (`text-chip`, `rounded-control`,
 * `leading-title`, ...), and `twMerge` knows only Tailwind's defaults. An
 * unknown `text-*` reads as a TEXT COLOUR, so a recipe's size lost to a colour
 * it never conflicted with; an unknown `rounded-*` joins no group, so an
 * override kept both classes and the stylesheet order picked the winner
 * (`rounded-chip` on a tab rendered at the Button recipe's `rounded-control`).
 * Every name below is a token, and tests/test_server.py fails when one is
 * missing. */
const twMerge = extendTailwindMerge({
  extend: {
    theme: {
      text: ["chip", "micro", "data", "intro", "lede", "figure", "title", "headline", "display"],
      radius: ["hair", "cell", "chip", "control", "action"],
      shadow: ["lift"],
      leading: ["display", "title", "snug", "body", "prose", "code"],
      tracking: ["display", "title", "figure", "tight", "logo", "label", "chip"],
    },
  },
});

/** The whitespace `twMerge` splits on (see the fast path below), compiled once:
 * `cn` runs per render across the dashboard, and a literal here is rebuilt
 * per call. Verbatim hoist: same pattern, same flags, no `g`/`y` state. */
const WHITESPACE = /\s/u;

/** Join class names, letting a later Tailwind utility win over an earlier one. */
export function cn(...inputs: Array<ClassValue>): string {
  // One single-token string is the whole result for both halves: `clsx` of a
  // lone string is that string, and `twMerge` keeps a class it cannot merge
  // with anything — with no second token there is nothing to resolve, so the
  // common call (`cn("swatch")` built up by its caller, or the HighlightedCode
  // recipe's own leading tokens) skips both. A multi-token string still goes
  // through `twMerge`, which DOES merge conflicting utilities inside one
  // string (`"p-3 p-4"` reads `"p-4"`) and normalizes its whitespace, so a
  // fast path that returned the string verbatim would change the output.
  // A lone non-string likewise keeps the `clsx` rules below.
  //
  // The gate is the token SHAPE, not a `typeof` narrowing of a document value:
  // `ClassValue` is this module's own declared contract for its callers, and
  // the check asks only whether the one input is already a finished class
  // string (no whitespace, so `twMerge` has nothing to split or merge) — a
  // non-string `ClassValue` fails the `includes` read and takes the slow
  // path, which is `clsx`'s own handling. Same strings in, same string out.
  // Whitespace is the HTML set `twMerge` splits on (space, tab, LF, CR, FF),
  // plus VT: checking only space/tab/LF let `cn("p-3\rp-4")` return verbatim
  // where `twMerge` merges to `"p-4"`, and `cn("\r")` return `"\r"` where it
  // returns `""` — a faster form changing output, which is not a speed-up.
  const only: ClassValue | undefined = inputs[0];
  if (
    inputs.length === 1 &&
    // oxlint-disable-next-line anti-slop/no-runtime-typeof -- as above: a shape check on the declared input contract, falling through to clsx for anything else
    typeof only === "string" &&
    // No `only !== ""` arm: `""` is the identity through both halves
    // (`clsx("")` and `twMerge("")` are both `""`), and `!WHITESPACE.test`
    // below is already true for it, so excluding it sent the one spelling
    // every conditional recipe produces for an absent class through the
    // slow path for no output difference.
    // `twMerge` splits on /\s+/, not on the three characters named here:
    // a lone token carrying \r, \f, \v, U+00A0 or any other \s spelling
    // came back split ("a\rb" -> "a b"). One test against the splitter's
    // own class keeps the fast path exactly where the slow one is the
    // identity, and is one scan instead of one search per character.
    !WHITESPACE.test(only)
  ) {
    return only;
  }
  return twMerge(clsx(inputs));
}
