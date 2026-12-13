import { useCallback, useEffect, useRef, useState } from "preact/compat";
import type { StateUpdater } from "preact/hooks";

import { postRegen, newRegenKey } from "@/api";
import { MSG } from "@/lib/format";

/** Live reload and the Reload button.
 *
 * The stream is `/api/events`: a `db-updated` event (the coverage documents
 * rewritten by `rebrew coverage build`) refreshes the map, and EventSource reconnects
 * on its own, so a dropped stream self-heals. Reload regenerates first, which
 * is rate-limited server-side and cooldown-limited here so a double click is
 * not reported as a failure. */

const REGEN_COOLDOWN_MS = 5000;
const EVENTS_DEBOUNCE_MS = 300;

export type LiveReload = {
  /** Regenerate, then refresh; cooldown-limited. */
  reload: () => void;
  /** True while a regen is in flight, which disables the button. */
  busy: boolean;
};

export function useLiveReload({
  enabled,
  onDbUpdated,
  onNotice,
  onFailure,
  onDone,
  nowMs = () => performance.now(),
}: {
  enabled: boolean;
  onDbUpdated: () => void;
  /** A message that stays until something replaces it: an in-flight line and a
   * failure both have to outlive the read that raised them. */
  onNotice: (text: StateUpdater<string | null>) => void;
  /** A regen failure, which must not expire unseen like a transient notice. */
  onFailure?: ((text: string) => void) | undefined;
  /** A transient confirmation, which the shell clears on its own. */
  onDone: (text: string) => void;
  /** The monotonic clock the cooldown reads, injected so a simulated run
   * advances it by hand instead of waiting real seconds (the Python half's
   * `recoverage.clock` seam, mirrored). Defaults to `performance.now`. */
  nowMs?: () => number;
}): LiveReload {
  const [busy, setBusy] = useState(false);
  // null, not 0: performance.now() counts from page load, so a first Reload
  // clicked within the cooldown of loading the page would read as inside the
  // window and silently skip the regen.
  const lastRegen = useRef<number | null>(null);
  // The callbacks and the busy flag are read at FIRE time, not captured at
  // effect or callback creation: `reload` used to capture `busy`, so its
  // closure still read the busy it was minted under. `setBusy(true)` queued
  // a render but `reload` only changed identity after it committed, and a
  // second click in that window (or a dblclick dispatched before the
  // re-render) sailed past the guard, past the cooldown ref it had just
  // stamped, and started a second pipeline the server then had to refuse.
  // The EventSource effect likewise captured `onDbUpdated`/`onNotice`: the
  // shell re-mints `onDbUpdated` whenever `loadTargets` changes identity,
  // and each change tore the stream down and reopened it — a fresh SSE
  // connection (the server's scarcest client slot) per shell render that
  // followed a state write. Mirroring the latest values into refs, as
  // CodeModal's `latestClose` does, keeps both effects keyed only on what
  // actually restarts them.
  const busyRef = useRef(busy);
  busyRef.current = busy;
  const onDbUpdatedRef = useRef(onDbUpdated);
  onDbUpdatedRef.current = onDbUpdated;
  const onNoticeRef = useRef(onNotice);
  onNoticeRef.current = onNotice;
  const onDoneRef = useRef(onDone);
  onDoneRef.current = onDone;
  const onFailureRef = useRef(onFailure);
  onFailureRef.current = onFailure;
  // The clock is read through a ref for the same reason: `reload` is minted
  // once ([] deps), so a clock supplied after the first render must still be
  // the one the cooldown reads, or a simulated run that swaps its clock in
  // would keep reading the wall-clock default.
  const nowMsRef = useRef(nowMs);
  nowMsRef.current = nowMs;
  // Cleared on unmount: a regen POST outlives the component that minted it
  // (minutes behind a dashboard the reader can navigate away from), and its
  // continuation writes `busy`, the notice and the callbacks below. Without
  // the clear, that continuation fires after unmount -- a setState on a dead
  // component and a notice/callback into a shell that no longer owns them,
  // racing a remounted instance's own notice line.
  const mountedRef = useRef(true);
  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);
  // The terminal regen callbacks are read through the refs above at fire
  // time, not captured at click time: the continuation outlives the click
  // that minted it, and the shell may re-mint `onDone`/`onFailure` while
  // the minutes-long POST is still in flight.

  useEffect(() => {
    if (!enabled) {
      return;
    }
    const events = new EventSource("/api/events");
    let timer: number | null = null;
    // Whether the notice line is currently carrying the "live reload is off"
    // message, so a reconnect clears it and a repeat error does not re-set it
    // against a notice some OTHER surface owns (a regen in progress, a failed
    // lookup). Without this the error handler would clobber those on every
    // reconnect attempt.
    let reloadNotice = false;
    events.addEventListener("db-updated", () => {
      // Coalesce bursts: a build may rewrite the documents in stages.
      if (timer !== null) {
        window.clearTimeout(timer);
      }
      timer = window.setTimeout(() => onDbUpdatedRef.current(), EVENTS_DEBOUNCE_MS);
    });
    // An EventSource that cannot connect (the server is down, /api/events is
    // refused at its client cap with 503, the network dropped) auto-reconnects
    // and reports NOTHING while it fails: the reader kept a map that stops
    // updating when the next build lands and had no way to know. The SPA never
    // polls /api/health, so this is the only place the disconnect is visible.
    // onerror also fires for a transient blip, so it is a sticky notice the
    // next onopen takes back, not a modal.
    events.addEventListener("error", () => {
      if (reloadNotice) {
        return;
      }
      // Claimed only through the updater, never blindly: the plain set this
      // replaced overwrote whatever this line was carrying when the stream
      // dropped -- a regen in flight, a failed lookup -- the same ownership
      // the open handler below now honours in the other direction. The
      // updater claims the line only when it is empty or already this
      // surface's own, and the flag is raised only on a claim, so an error
      // that found another surface owning the line retries on the next
      // error instead of going silent about a dead stream forever.
      let claimed = false;
      onNoticeRef.current((current) => {
        if (current !== null && current !== MSG.LIVE_RELOAD_OFF) {
          return current;
        }
        claimed = true;
        return MSG.LIVE_RELOAD_OFF;
      });
      reloadNotice = claimed;
    });
    events.addEventListener("open", () => {
      // Cleared unconditionally (the updater nulls only its own text): this
      // effect run's flag starts false, so gating on it left the previous
      // run's off-notice standing after an enabled toggle tore the stream
      // down and this one reconnected -- it outlived the disconnect it
      // announced, with nothing left to clear it.
      reloadNotice = false;
      onNoticeRef.current((current) => (current === MSG.LIVE_RELOAD_OFF ? null : current));
    });
    return () => {
      if (timer !== null) {
        window.clearTimeout(timer);
      }
      events.close();
    };
  }, [enabled]);

  const reload = useCallback((): void => {
    if (busyRef.current) {
      return;
    }
    const now = nowMsRef.current();
    const since = lastRegen.current === null ? Number.POSITIVE_INFINITY : now - lastRegen.current;
    if (since < REGEN_COOLDOWN_MS) {
      // Ceiled to whole seconds, floored at 1: a sub-second remainder
      // ceils to 1 already, but the floor states the promise ("available
      // in N seconds" never reads 0 while a wait remains) rather than
      // deriving it from the ceiling, matching the server's
      // `_retry_after_seconds` (`max(1, ceil(...))`).
      onNoticeRef.current(
        MSG.REGEN_USING_CACHE(Math.max(1, Math.ceil((REGEN_COOLDOWN_MS - since) / 1000))),
      );
      onDbUpdatedRef.current();
      return;
    }
    lastRegen.current = now;
    // Stamp the ref before the state write queues, so a re-entrant call in
    // the same tick reads busy as true rather than re-entering on the
    // still-uncommitted state value.
    busyRef.current = true;
    setBusy(true);
    onNoticeRef.current(MSG.REGEN_IN_PROGRESS);
    // One key per action, minted here and not inside postRegen: the key is what
    // tells the server a re-send is the same regenerate rather than a second
    // one, so it has to outlive the request it is attached to.
    const key = newRegenKey();
    void (async () => {
      try {
        const { ok, inProgress, reason } = await postRegen(key);
        if (!mountedRef.current) {
          return;
        }
        // A regen runs for minutes behind a button that says "Regenerating…".
        // Saying nothing when it ends leaves the reader to tell a finished
        // rebuild from a failed one out of the map's own repaint, so the
        // success is stated; the failure still holds the line until it is
        // replaced, which is what the two callbacks are for. A re-send that
        // reached a run already under way is neither: the line stays as it is
        // and the documents land when that run writes them.
        if (ok) {
          onDoneRef.current(MSG.REGEN_DONE);
        } else if (inProgress) {
          // The run this key named is still going: a re-send that reached the
          // run its own first send started. Neither a success nor a refusal,
          // and the line left as it stood said neither: "Regenerating…"
          // beside a button already back to "Regenerate" is a run nothing
          // owns, so the reader clicks again and asks for a second pipeline.
          // The documents land on their own and `db-updated` refreshes the
          // map, so the line says that instead of holding a claim nothing
          // will ever complete.
          onNoticeRef.current(MSG.REGEN_ALREADY_RUNNING);
        } else {
          // A refusal carries the server's own words and the request id, so
          // the reader is left with something an operator can look up rather
          // than one line covering every way this can fail.
          (onFailureRef.current ?? onNoticeRef.current)(reason ?? MSG.REGEN_UNAVAILABLE);
        }
        // oxlint-disable-next-line @rikalabs/no-silent-catch-fallback -- a failed regen is reported to the reader as REGEN_UNAVAILABLE, and the refresh still runs
      } catch {
        if (mountedRef.current) {
          (onFailureRef.current ?? onNoticeRef.current)(MSG.REGEN_UNAVAILABLE);
        }
      } finally {
        if (mountedRef.current) {
          busyRef.current = false;
          setBusy(false);
          onDbUpdatedRef.current();
        }
      }
    })();
  }, []);

  return { reload, busy };
}
