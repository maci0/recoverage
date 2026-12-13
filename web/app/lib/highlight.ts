/** Syntax highlighting, loaded on first use rather than inlined.
 *
 * The VanJS build loaded `/hljs.min.js` and its grammars as separate scripts
 * after first paint, because the shell had a hard byte budget. The bundle kept
 * that split in name only: highlight.js was a STATIC import here, so the core
 * plus the `c` and `x86asm` grammars rode in `app.js`, which `ui.py` inlines
 * into the one document on the critical path. Measured on the committed
 * bundle that was ~10 KB brotli of the shell's ~54 KB, downloaded and parsed
 * on every visit by readers who never open a code pane — a selection, and
 * therefore the only thing that highlights anything, has to happen first.
 *
 * So the highlighter is a second build (`highlight-entry.ts`, see
 * `vite.config.ts`) that registers itself on `window.__recoverageHljs`, pulled
 * in here the first time a pane renders. An IIFE cannot code-split and a CSP
 * without `unsafe-eval` forbids evaluating fetched text, so a `<script src>` is
 * the mechanism: the shell's `script-src 'self'` allows it.
 *
 * `loadHighlighter` memoises the in-flight load, so a reader with two panes
 * open fetches it once, and a load that FAILS rejects: the pane says the
 * highlighting is unavailable rather than leaving the reader with permanently
 * plain text they cannot tell from a finished render. */

import { HIGHLIGHT_GLOBAL, type Highlighter } from "@/lib/highlight-global";

/** The script the second build emits; `ui.py` serves it beside `app.js`. */
const HIGHLIGHT_SRC = "/highlight.js";

/** What went wrong loading the highlighter, named rather than carried as an
 * `unknown`: the failures below are the only two, and a pane that cannot load
 * the highlighter is a real state the reader has to be told about rather than a
 * parse of an arbitrary thrown value. */
export type HighlightLoadError =
  /** The script was refused, blocked, or did not arrive. */
  | { readonly kind: "unreachable"; readonly source: string }
  /** The script ran and registered nothing, which is a stale `highlight.js`
   * beside a newer `app.js`: what a half-updated asset set serves. Resolving
   * with the fallback would render every pane unhighlighted for ever, so this
   * is the same failure a 404 is. */
  | { readonly kind: "not-registered"; readonly source: string };

/** Builds the rejection, so both sites name the same failure. */
function loadFailure(kind: HighlightLoadError["kind"]): HighlightLoadError {
  return { kind, source: HIGHLIGHT_SRC };
}

/** Addresses in highlighted disassembly, linked after the highlight pass.
 * Hoisted to module scope: a literal here compiled once per `highlightCode`
 * call (per pane render). `replaceAll` resets `lastIndex`, so sharing one
 * global RegExp across panes is safe and compiles it once. */
const ADDRESS_RE = /(?<address>0x[0-9a-fA-F]+)/gu;

let pending: Promise<Highlighter> | null = null;

function present(): Highlighter | null {
  return window[HIGHLIGHT_GLOBAL] ?? null;
}

/** The document the script is inserted into.
 *
 * `head` is null only for a document parsed without one, which cannot happen
 * for the served shell; the guard is here so a bad host environment leaves the
 * pane reporting a failure rather than throwing inside the effect. */
function head(): HTMLHeadElement {
  const found = document.head;
  if (found === null) {
    throw new Error("recoverage: the document has no head to load the highlighter into");
  }
  return found;
}

/** Bound on one highlighter fetch. A fetch that neither loads nor errors
 * (a stalled connection, a deferred low-priority request starved by
 * busier panes) left `pending` unsettled for ever: every later pane
 * awaited the same promise and never painted colour, and the memo could
 * never clear because clearing happens only on settle. Thirty seconds is
 * far past a healthy 45 KB local fetch and far inside a reader's
 * patience for a pane that already shows plain text. */
const LOAD_TIMEOUT_MS = 30_000;

async function loadScript(): Promise<Highlighter> {
  const script = document.createElement("script");
  script.src = HIGHLIGHT_SRC;
  script.async = true;
  // First-use only, and the pane already painted its plain text: the
  // ~14 KB brotli / ~45 KB raw bundle must not outrank the fetches the
  // next pane is waiting on.
  script.fetchPriority = "low";
  const loaded = new Promise<void>((resolve) => {
    script.addEventListener(
      "load",
      () => {
        resolve();
      },
      { once: true },
    );
  });
  // `error` fires for a 404, a blocked request and a parse failure alike;
  // either way nothing waits on this promise for ever.
  const failed = new Promise<void>((_resolve, reject) => {
    script.addEventListener(
      "error",
      () => {
        reject(loadFailure("unreachable"));
      },
      { once: true },
    );
  });
  // Neither event is guaranteed: a fetch can stall without erroring, and
  // the race above would then park every pane on `pending` for the life
  // of the page. The timer settles the race as `unreachable`, which
  // clears the in-flight memo in `loadHighlighter` exactly like a 404,
  // so the next pane retries instead of awaiting a dead load. A load
  // that lands after the timeout merely re-registers the same global
  // `present()` already reads; the settled rejection stands.
  let timer: ReturnType<typeof setTimeout> = setTimeout(() => {
    // Replaced below, before the timer can fire: see `timedOut`.
  }, LOAD_TIMEOUT_MS);
  const timedOut = new Promise<never>((_resolve, reject) => {
    clearTimeout(timer);
    timer = setTimeout(() => {
      reject(loadFailure("unreachable"));
    }, LOAD_TIMEOUT_MS);
  });
  try {
    head().append(script);
    await Promise.race([loaded, failed, timedOut]);
  } finally {
    if (timer !== undefined) {
      clearTimeout(timer);
    }
    // A failed or timed-out element must not stay in `head` ready to
    // execute late and overwrite the global a retry has since
    // registered, nor accumulate one dead element per retry.
    if (script.isConnected) {
      script.remove();
    }
  }
  const hljs = present();
  if (hljs === null) {
    throw loadFailure("not-registered");
  }
  return hljs;
}

/** The registered highlighter, fetched on first call and shared after that. */
export function loadHighlighter(): Promise<Highlighter> {
  const already = present();
  if (already !== null) {
    return Promise.resolve(already);
  }
  if (pending !== null) {
    return pending;
  }
  // A settled load must not be memoised as the answer: a failed one would
  // make every retry fail without re-asking, and a succeeded one goes stale
  // if the registered global is ever cleared or replaced (a second bundle
  // load, a test double), after which `present()` decides again. The memo
  // therefore lives only while the load is in flight, and the clear is
  // identity-guarded: a handler settling after a newer load started must
  // not drop the newer load's memo.
  const created = loadScript()
    .then((hljs) => {
      if (pending === created) {
        pending = null;
      }
      return hljs;
    })
    // oxlint-disable-next-line promise/prefer-await-to-callbacks -- a rejection handler must run as the load settles, clearing the memo so the next call retries; an async wrapper would reconnect the throw downstream instead
    .catch((error: HighlightLoadError) => {
      if (pending === created) {
        pending = null;
      }
      throw error;
    });
  pending = created;
  return created;
}

export type HighlightLanguage = "c" | "x86asm" | "hex";

/** The pane's HTML for *text*, highlighted by a loaded *hljs*.
 *
 * An address in a disassembly line becomes an `.asm-link` with the address in
 * `data-addr`, which is what makes a jump target clickable; the anchor is added
 * after the highlight pass, exactly as the VanJS code did, because escaping
 * would otherwise turn the inserted markup into text. */
export function highlightCode(
  hljs: Highlighter,
  text: string,
  language: HighlightLanguage,
): string {
  if (text === "" || hljs.getLanguage(language) === undefined) {
    return escapeHtml(text);
  }
  const html = hljs.highlight(text, { language, ignoreIllegals: true }).value;
  // Exact zero-skip: the address pattern needs a literal `0x`, so highlighted
  // disassembly with no address in it (the common case for a block with no
  // jump/call target) pays one substring scan instead of a regex scan that
  // can only return the input unchanged.
  if (language !== "x86asm" || !html.includes("0x")) {
    return html;
  }
  return html.replaceAll(
    ADDRESS_RE,
    // The link is reachable by Tab and by the screen reader's link list, where
    // it read as a bare hex number with no indication of what activating it
    // does: a disassembly is hundreds of lines, so the link list was hundreds
    // of rows of "0x00401000". The name says the action and names the target
    // it jumps to; the visible text stays the address, so nothing on screen
    // changes and the name never drifts from what is shown.
    '<button type="button" class="asm-link" data-addr="$<address>" title="Jump to address $<address>" aria-label="Jump to address $<address>">$<address></button>',
  );
}

/** One scan for any escapable character, and the entities it spells.
 * The previous form ran the one-char gate, then an `includes` and a
 * `replaceAll` per character kind present: four full-pane scans for a
 * pane holding all three. One global scan maps each character to its
 * entity in a single pass, which is the identity on every other
 * character and spells `&`/`</>` exactly as the ordered replaceAll chain
 * did (`&` first, so a literal `&lt;` in the input becomes `&amp;lt;`
 * either way: the scan matches the input's `&`, never a character an
 * earlier replacement inserted). No match returns the input unchanged,
 * byte for byte. */
const ESCAPABLE_RE = /[&<>]/gu;
const ESCAPE_SPELLING = {
  "&": "&amp;",
  "<": "&lt;",
  ">": "&gt;",
} satisfies Readonly<Record<string, string>>;

type EscapeCharacter = keyof typeof ESCAPE_SPELLING;

function escapeHtml(text: string): string {
  return text.replaceAll(ESCAPABLE_RE, (character: string): string => {
    // ESCAPABLE_RE matches only the three keys of ESCAPE_SPELLING; a string
    // index would need an assertion the vendored widening rule rightly
    // refuses, so narrow by membership and keep the character itself as
    // the unreachable fallback.
    if (character !== "&" && character !== "<" && character !== ">") {
      return character;
    }
    const key: EscapeCharacter = character;
    return ESCAPE_SPELLING[key];
  });
}
