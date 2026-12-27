import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "preact/hooks";

import type { ComponentChildren } from "preact";

import { Button } from "@/components/ui/button";
import { Message } from "@/components/ui/message";
import { cn } from "@/lib/cn";
import { MSG } from "@/lib/format";
import { highlightCode, loadHighlighter, type HighlightLanguage } from "@/lib/highlight";

/** A pane's code block, highlighted.
 *
 * The HTML comes from highlight.js rather than from React children: the
 * highlighter returns markup, and escaping it would print the markup instead of
 * colouring the text. Addresses the disassembly pass turned into `<a>` elements
 * are routed back to the dashboard through one delegated click handler.
 *
 * The highlighter itself is loaded on demand (`loadHighlighter`), because it is
 * a tenth of the SPA shell and only a SELECTION renders a pane. So the text is
 * shown escaped and unhighlighted on the first paint and repainted in colour
 * once the module lands — the pane is never blank and never waits on it. A
 * failed import says so on the pane instead of leaving the reader with
 * permanently plain text they cannot tell from a finished render.
 *
 * The one-scan escape below is a speed claim (one pane scan, not four), so
 * it owes a rerunnable proof its output is unchanged: an exact comparison
 * against the ordered chain it replaced, on an input that distinguishes
 * them (`&lt;` in the source). That comparison lives in
 * `tests/test_metrics.py` (`TestHighlightedCodeEscapeProof`), which runs
 * this file's own `escapeHtml` under bun; a spelling change here wins no
 * speed verdict while that test stays green by accident. */

export type HighlightedCodeProps = {
  text: string;
  language: HighlightLanguage;
  className?: string;
  /** Names the pane for assistive technology, and is required: the pane is a
   * scroll container, so it is focusable and reads as its own region. */
  label: string;
  /** False when an ancestor already is the scroll container and the focusable
   * region for this text, which is what `CodeModal`'s body is. Two focusable
   * regions under one name over one scroll area is a tab stop that scrolls
   * nothing and an announcement that says the same thing twice (WCAG 2.4.3). */
  region?: boolean;
  /** Called with the numeric address of a clicked `.asm-link`. */
  onAddressClick?: (address: string) => void;
  /** True when *text* is a pane message ("(no disassembly for this block)",
   * an `Error:` line) rather than code: it is shown as it is, the
   * highlighter is not fetched for it, and a highlighter that failed to load
   * is not reported under a line that was never going to be coloured. */
  plain?: boolean;
  /** The line the pane is scrolled to when its text changes. */
  topLine?: number;
};

type Highlighter = Awaited<ReturnType<typeof loadHighlighter>>;

/** One global scan for any escapable character, as in `lib/highlight.ts`:
 * hoisted to module scope, and `replaceAll` resets `lastIndex` on a global
 * RegExp, so sharing one across renders is safe. */
const ESCAPABLE_RE = /[&<>]/gu;

/** Scroll *scroller* so that line *topLine* of *text* is its first one, whole.
 * Near the end of the text, where the scroller cannot go that far, it stops at
 * the last line it can put at its top edge. */
export function scrollToLine(scroller: HTMLElement, pane: HTMLElement, text: string, topLine: number): void {
  const code = pane.firstElementChild;
  scroller.scrollLeft = 0;
  if (topLine === 0 || code === null) {
    scroller.scrollTop = 0;
    return;
  }
  // A final line break ends the last line and draws no line of its own.
  const lineHeight = code.clientHeight / (text.split("\n").length - (text.endsWith("\n") ? 1 : 0));
  const start = code.getBoundingClientRect().top - scroller.getBoundingClientRect().top - scroller.clientTop + scroller.scrollTop;
  const last = Math.floor((scroller.scrollHeight - scroller.clientHeight - start) / lineHeight);
  scroller.scrollTop = last < 0 ? 0 : start + Math.min(topLine, last) * lineHeight;
}

export function HighlightedCode({
  text,
  language,
  className,
  label,
  region = true,
  onAddressClick,
  plain = false,
  topLine = 0,
}: HighlightedCodeProps): ComponentChildren {
  const [highlighter, setHighlighter] = useState<Highlighter | null>(null);
  const [failed, setFailed] = useState(false);
  // Bumped by the failure line's Retry: re-running the effect re-asks
  // `loadHighlighter`, whose memo lives only while a load is in flight, so
  // the retry is a fresh request rather than the settled failure.
  const [attempt, setAttempt] = useState(0);

  // Only a pane with text asks for the highlighter, and only the first pane
  // does any work: `loadHighlighter` memoises the in-flight load, so opening a
  // second cell costs a resolved promise rather than a second request.
  useEffect(() => {
    if (text === "" || plain) {
      return;
    }
    let live = true;
    // A new (text, language) pair starts a new load, so the previous load's
    // failure verdict must not describe this pane while its own load is in
    // flight: without the reset, a pane whose predecessor failed to load
    // shows "highlighting unavailable" for the new text until the new load
    // settles -- and for good when the new load never runs (empty text, then
    // text again settles it only via the success arm below).
    setFailed(false);
    void (async () => {
      try {
        const hljs = await loadHighlighter();
        if (live) {
          setHighlighter(hljs);
          setFailed(false);
        }
        // The rejection becomes a RENDERED state, not a silence: the pane keeps
        // showing the text unhighlighted and says so underneath it, which is
        // what a reader can act on. Re-throwing here would take the whole cell
        // panel down over a missing syntax highlighter.
        // oxlint-disable-next-line @rikalabs/no-silent-catch-fallback -- (perf, first-paint) the fallback is `setFailed`, which the pane renders as a status line; the rule's "return a typed error" is a state, and this one is on screen
      } catch (error: unknown) {
        if (live) {
          setFailed(true);
          // The console line is the diagnostic: the pane's own status names the
          // condition for the reader, and the detail — which of the two
          // failures, and which URL — is what a maintainer needs and a reader
          // does not.
          // oxlint-disable-next-line eslint/no-console -- the SPA has no logger, and a pane that can never highlight is worth one line here
          console.error("recoverage: syntax highlighting unavailable", error);
        }
      }
    })();
    return () => {
      live = false;
    };
    // `language` is a dependency (not just `text`/`plain`): the memo below
    // highlights with it, so a pane whose language changes under the same
    // text — the modal reusing one pane across source/disassembly/hex —
    // must re-run the load too, or the memo re-highlights with the new
    // language while `failed`/`highlighter` still describe the old load and
    // the pane shows the wrong grammar (or a stale failure line) until the
    // text itself changes. The `live` guard already drops the superseded
    // effect's completion, so a late load for the old language cannot land.
    // `attempt` is the failure line's Retry: it re-runs this effect with the
    // same text, which is the only in-pane way back from a failed load —
    // re-selecting another block and returning also re-ran it, at the cost
    // of leaving the block being read.
  }, [attempt, language, plain, text]);

  // A search keystroke re-renders the shell, and the panel is a child of it.
  // Re-running `highlight` on a multi-thousand-line pane for text that did
  // not change drops frames the keystroke is painting, so the result is
  // memoized. No millisecond figure is recorded here: a p50 without its
  // saved runs reads as a verdict none backs. The memo key is the text
  // and the highlighter.
  //
  // The memo runs BEFORE the empty-pane return below, unconditionally: a
  // hook skipped on one render and called on the next shifts every hook
  // after it by one slot in preact's linked list, so a pane that fills in
  // (empty -> text, the ordinary cell-switch sequence) reads the memo's
  // storage as the state hooks' and renders the highlighter object (or the
  // failed flag) as text.  Hooks are positional; the early return is after
  // all of them.
  const html = useMemo(
    () =>
      highlighter === null || plain
        ? escapeHtml(text)
        : highlightCode(highlighter, text, language),
    [highlighter, language, plain, text],
  );

  // Set when the text lands and left alone after that: the highlighted repaint
  // keeps the same lines, and a reader who has scrolled keeps their place.
  const paneRef = useRef<HTMLPreElement | null>(null);
  useLayoutEffect(() => {
    const pane = paneRef.current;
    if (pane !== null && region) {
      scrollToLine(pane, pane, text, topLine);
    }
  }, [region, text, topLine]);

  // An empty pane has nothing to colour and nothing to show, so it does not
  // render a border around a blank box and does not fetch the highlighter.
  if (text === "") {
    return null;
  }

  return (
    <pre
      ref={paneRef}
      className={cn("m-0 bg-code px-4 pb-3", className, {
        // The space over the first line is a border, so it stays when the pane
        // is scrolled: a function opens at its first line, on one height with
        // the panes beside it. A listing's lines are 4px taller.
        "max-h-80 overflow-auto border-code": region,
        "border-t-12": region && (language !== "x86asm" || plain),
        "border-t-10": region && language === "x86asm" && !plain,
      })}
      // A scroll container that is not focusable cannot be scrolled from the
      // keyboard, which strands a long disassembly or byte dump off to the
      // right for anyone not using a mouse (WCAG 2.1.1).
      tabIndex={region ? 0 : undefined}
      role={region ? "region" : undefined}
      aria-label={region ? label : undefined}
    >
      {plain ? (
        // A message in place of code is prose, so it is set as prose and wraps.
        <span className="block font-sans text-data leading-snug whitespace-pre-wrap text-text-muted">
          <Message text={text} />
        </span>
      ) : (
        <code
          className={cn(
            "hljs block font-mono text-micro whitespace-pre",
            // An address in a listing is a link, 24px high: the lines have that
            // height before the highlighter draws the links, and after.
            language === "x86asm" ? "leading-6" : "leading-code",
          )}
          // The highlighter's own output once it is loaded, escaped text before
          // that: the same pane either way, and never unescaped document text.
          dangerouslySetInnerHTML={{ __html: html }}
          onClick={(event) => {
            const { target } = event;
            if (!(target instanceof HTMLElement) || onAddressClick === undefined) {
              return;
            }
            const { dataset } = target.closest<HTMLElement>(".asm-link") ?? {};
            const address = dataset?.["addr"];
            if (address !== undefined) {
              event.preventDefault();
              onAddressClick(address);
            }
          }}
        />
      )}
      {/* The status line is inside the labelled region, so a screen reader
       * reaching the pane is told the same thing the line shows. `role=status`
       * announces it without taking focus. */}
      {failed && !plain && (
        <span role="status" className="mt-2 flex flex-wrap items-center gap-2 font-mono text-micro text-text-muted">
          <span className="min-w-0">{MSG.HIGHLIGHT_FAILED}</span>
          <Button
            size="sm"
            aria-label="Retry loading the syntax highlighter"
            title="Retry loading the syntax highlighter"
            onClick={() => {
              setAttempt((n) => n + 1);
            }}
          >
            Retry
          </Button>
        </span>
      )}
    </pre>
  );
}

function escapeHtml(text: string): string {
  // One scan, as in `lib/highlight.ts`: the gate plus an `includes` and a
  // `replaceAll` per character kind present was four full-pane scans for a
  // pane holding all three. One global scan maps each character to its
  // entity in a single pass and is the identity on every other character;
  // it spells `&`/`</>` exactly as the ordered chain did (`&` first, so a
  // literal `&lt;` becomes `&amp;lt;` either way: the scan matches the
  // input's `&`, never a character an earlier replacement inserted). No
  // match returns the input unchanged, byte for byte.
  // No includes gate: `replaceAll` on no match returns the input unchanged,
  // so the gate bought only a shorter plain-pane scan (three `includes`
  // passes) at the cost of up to three extra full scans before the
  // replaceAll scan on every pane that does hold an escapable.
  return text.replaceAll(
    ESCAPABLE_RE,
    // ESCAPABLE_RE matches only &, < and >, so the fallback arm is unreachable
    // and spells the matched character itself rather than widening to a
    // record lookup per match.
    (character: string): string => {
      if (character === "&") return "&amp;";
      if (character === "<") return "&lt;";
      return "&gt;";
    },
  );
}
