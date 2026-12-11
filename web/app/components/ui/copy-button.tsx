import { useEffect, useRef, useState } from "preact/compat";

import type { ComponentChildren } from "preact";

import { Button } from "@/components/ui/button";
import { Icon } from "@/system/icons/Icon";

/** How long a success holds before the button returns to its own. A failure
 * is not a flash: the reader who needs the text most is the one whose copy
 * was refused, and a one-second "Copy failed" they were not looking at
 * leaves the button reading as though nothing happened. */
const COPIED_FLASH_MS = 1000;

/** A button that flashes the outcome of a copy, then restores its label. The
 * same outcome label every copy control in the dashboard shows: a copy with no
 * confirmation is the one action the reader cannot tell succeeded. */
export function CopyButton({
  label,
  value,
  ariaLabel,
  title,
  disabled,
}: {
  label: string;
  value: string;
  ariaLabel: string;
  title?: string;
  disabled?: boolean;
}): ComponentChildren {
  const [flashed, setFlashed] = useState<string | null>(null);
  // The pending reset, so the next copy replaces it and unmount cancels it.
  // `value` is the pane's text, which for a disassembly is tens of kilobytes:
  // an uncancelled timer keeps that alive for a second after every copy, and
  // a rapid second click used to leave the first timer to fire on its own and
  // cut the second flash short.
  const resetTimer = useRef<number | null>(null);
  // Set on unmount so an in-flight clipboard write cannot flash state into a
  // dead component (a fast target switch unmounts the panel mid-copy).
  const unmounted = useRef(false);
  // Bumped per copy: a slow first write resolving after a faster second one
  // must not overwrite the newer outcome (or its reset timer) with its own.
  const copyGeneration = useRef(0);
  useEffect(
    () => () => {
      unmounted.current = true;
      copyGeneration.current += 1;
      if (resetTimer.current !== null) {
        window.clearTimeout(resetTimer.current);
      }
    },
    [],
  );
  const scheduleReset = (sticky = false): void => {
    if (resetTimer.current !== null) {
      window.clearTimeout(resetTimer.current);
      resetTimer.current = null;
    }
    if (sticky) {
      return;
    }
    resetTimer.current = window.setTimeout(() => setFlashed(null), COPIED_FLASH_MS);
  };
  const copy = (): void => {
    if (value === "") {
      setFlashed("Nothing to copy");
      scheduleReset();
      return;
    }
    copyGeneration.current += 1;
    const generation = copyGeneration.current;
    void (async () => {
      if (unmounted.current || generation !== copyGeneration.current) {
        return;
      }
      try {
        // `navigator.clipboard` is undefined on insecure origins and in
        // some browsers; the guard reads as a Copy failed until the
        // fallback below also refuses, so an absent API is not a safe
        // copy that failed for the user.
        // oxlint-disable-next-line anti-slop/no-runtime-typeof -- the Clipboard API is absent on a non-secure origin; the boundary is the presence of navigator.clipboard
        if (typeof navigator === "undefined" || navigator.clipboard === undefined) {
          throw new Error("Clipboard API unavailable");
        }
        await navigator.clipboard.writeText(value);
        if (unmounted.current || generation !== copyGeneration.current) {
          return;
        }
        setFlashed("Copied");
        // oxlint-disable-next-line @rikalabs/no-silent-catch-fallback -- a refused clipboard is reported on the button itself ("Copy failed")
      } catch {
        if (unmounted.current || generation !== copyGeneration.current) {
          return;
        }
        setFlashed("Copy failed");
        scheduleReset(true);
        return;
      }
      scheduleReset();
    })();
  };
  return (
    <Button
      size="sm"
      // The outcome replaces the visible label, so it joins the accessible name
      // too: a name that still read only "Copy VA" left a voice-control user
      // saying "click Copied" with nothing to match (WCAG 2.5.3).
      aria-label={flashed === null ? ariaLabel : `${flashed} ${ariaLabel}`}
      title={title}
      disabled={disabled === true}
      onClick={copy}
    >
      <Icon name={flashed === "Copied" ? "check" : "copy"} />
      {flashed ?? label}
      {/* The outcome repeats into a live region of its own: the button's
          accessible name is the fixed aria-label above, so a screen reader
          focused on it hears the label and never the "Copied" its label
          replaced (WCAG 4.1.3). The region is always in the tree, so the text
          lands in a region that already existed when it changed. */}
      <span className="sr-only" role="status">
        {flashed ?? ""}
      </span>
    </Button>
  );
}
