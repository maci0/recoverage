import { useCallback, useEffect, useRef, useState } from "preact/hooks";

import { fetchData, fetchStats, type DataPayload, type SearchEntry, type Section, type StatsPayload } from "@/api";
import { errorMessage } from "@/lib/format";

/** The dashboard's coverage data.
 *
 * Every payload carries all section rows but only the requested one's cells —
 * an absent `cells` key is the lazy-load signal, not an empty grid — so the hook
 * keeps one merged section map and fetches a sibling's cells when its tab asks
 * for them. A failed fetch is remembered per section, because a tab that
 * silently paints nothing is unusable. */

export type Coverage = {
  sections: Record<string, Section>;
  searchIndex: Record<string, SearchEntry>;
  paths: { sourceRoot?: string; originalDll?: string };
  /** The target's headline numbers and per-section rows, or null while they
   * load and after a rebuild asks for them again. */
  stats: StatsPayload | null;
  statsError: string | null;
  /** Re-run the /stats read after it failed, without refetching the cells. */
  retryStats: () => void;
  /** The search index's failure, or null: the shell's failure line joins
   * this to `error` so its Retry re-reads the index (and the cells) rather
   * than leaving a typed query's only retry at retyping. */
  searchIndexError: string | null;
  loading: boolean;
  error: string | null;
  /** A section whose cells could not be fetched, with the reason. */
  cellError: { section: string; detail: string } | null;
  /** Fetch the cells of a section that has none yet. Called on tab hover and
   * focus as well as on selection, so the fetch is already in flight when
   * the click lands rather than discovered by it. */
  ensureCells: (name: string) => void;
  /** Fetch the target-wide search index if this build does not hold it yet.
   * Called when the search box gains focus or a term, and once on idle after
   * the first frame: the index is the part of `/data` that grows with the
   * function count (260 KB compressed at 40k functions on the server's own
   * measurement) and no cell read needs it, so it rides no critical path. */
  ensureSearchIndex: (priority?: RequestPriority) => void;
  /** Whether the search index for the current target/build has landed,
   * is on its way, or failed (failed reads as neither, so the next focus
   * or keystroke retries it instead of reporting no matches in silence). */
  searchIndexState: "ready" | "loading" | "failed" | "pending";
  /** Refetch after a regen or a `db-updated` event. */
  reload: () => void;
  /** Counts the reloads, so a consumer memoizing its own build-derived data
   * can key it on the build it fetched against. A rebuild that rewrites the
   * target without changing the target id or the paths leaves both of those
   * unchanged, so the token is the only thing that moves. */
  reloadToken: number;
};

export function useCoverage(target: string, section: string): Coverage {
  const [sections, setSections] = useState<Record<string, Section>>({});
  const [searchIndex, setSearchIndex] = useState<Record<string, SearchEntry>>({});
  // The index's own lifecycle, kept apart from `searchIndex` itself: an empty
  // record is both "not fetched yet" and a built index over no functions, and
  // only this state tells the search status line which sentence is true. One
  // fetch at a time (`searchIndexFlight`); a failure lands in "failed", from
  // which the next `ensureSearchIndex` retries.
  const [searchIndexState, setSearchIndexState] = useState<
    "ready" | "loading" | "failed" | "pending"
  >("pending");
  // The failed index read's own cause, beside its state: the shell's
  // failure line names it and its Retry re-reads it, so a typed query
  // never dead-ends at "type to retry" while the reader is looking at it.
  const [searchIndexError, setSearchIndexError] = useState<string | null>(null);
  const searchIndexFlight = useRef<AbortController | null>(null);
  const [paths, setPaths] = useState<{ sourceRoot?: string; originalDll?: string }>({});
  // The request the last settled /data load answered, as `requestKey` spells
  // it, target included so a settled load for the previous target never
  // reads as settled for the next. `loading` is derived from it rather than set by the load effect: an
  // effect runs after the frame that first names a target is painted, so a
  // flag it raises leaves that frame with a target, no sections and no load,
  // which the shell draws as "No coverage data" until the next frame.
  const [settledKey, setSettledKey] = useState<RequestKey | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [cellError, setCellError] = useState<{ section: string; detail: string } | null>(null);
  const [stats, setStats] = useState<StatsPayload | null>(null);
  const [statsError, setStatsError] = useState<string | null>(null);
  const inflight = useRef(new Map<string, AbortController>());
  const [reloadToken, setReloadToken] = useState(0);
  // The search index is fetched apart from every cell read (see
  // `ensureSearchIndex` below), so no `/data` request asks for it and every
  // one passes `index=0`: the index is the part of the payload that grows
  // with the function count, and the paint never reads it. `indexed` still
  // records which (target, build) the held index belongs to, so a stale
  // index is never read as current after a switch or a rebuild.
  const reloadTokenRef = useRef(reloadToken);
  reloadTokenRef.current = reloadToken;
  // The held sections, mirrored so `load` can answer "cells already here"
  // without taking `sections` itself as a dependency: that identity changes
  // on every merge, and the load effect keys on `load`.
  const sectionsRef = useRef(sections);
  sectionsRef.current = sections;
  const indexed = useRef<{ target: string; token: number } | null>(null);
  const indexIsCurrent = useCallback(
    (name: string): boolean =>
      indexed.current !== null &&
      indexed.current.target === name &&
      indexed.current.token === reloadTokenRef.current,
    [],
  );

  // `token` is the build the request was ISSUED under, read before the await.
  // The memo below is only published when it is still the current one, which is
  // what stops a response for a superseded build from being filed under the
  // build that replaced it: `reload()` bumps the token to retire the index, and
  // reading the token after the await would hand the retired slot back the
  // index of the build it retired. The same watermark re-check every server-side
  // coverage memo publishes through. The check is re-made here, at the publish
  // itself, not only at the call sites: an abort cannot retract a response
  // already decoded whose continuation is queued behind `reload()`'s token
  // bump, so a superseded payload reaching this function must not overwrite
  // the current build's sections or paths with the previous build's rows.
  const merge = useCallback((payload: DataPayload, wanted: string, token: number): void => {
    if (token !== reloadTokenRef.current) {
      return;
    }
    setSections((current) => {
      // Binary section names such as __proto__ must remain ordinary keys.
      // The payload names every section of the target, and a payload row
      // REPLACES the stored row for its section, so the merged map is the
      // payload's rows overlaid on the loaded cells — built straight onto a
      // payload-local dictionary instead of copying the whole stored map
      // (`current`, whose cells arrays for the sections this payload does not
      // carry are the multi-megabyte part) and then overwriting every key
      // the payload names. Only a section the payload does not name survives
      // from `current`, and those are the ones with no row here; copying them
      // individually is the same result without the map-sized copy.
      const merged: Record<string, Section> = Object.assign(Object.create(null), payload.sections);
      // One `Object.keys(payload.sections)` enumeration serves both passes:
      // a section row the payload names is also the membership test the
      // survivor pass below used to run as `Object.hasOwn` per stored row.
      // Filing the payload's rows in that same pass — spelling each name
      // once instead of enumerating the dictionary twice and probing it
      // per survivor — keeps the merged map byte for byte the same: the
      // assignment, the survivor copy and the cells carry-over below are
      // verbatim, only their order of enumeration changed.
      const payloadNames = Object.keys(payload.sections);
      for (const name of payloadNames) {
        // SAFETY: `name` came from `Object.keys(payload.sections)`, so it
        // is an own key of `payload.sections`, whose values are `Section`
        // by the API type.
        const row = payload.sections[name] as Section;
        merged[name] = row;
        // A sibling row arrives without cells; keep the cells already loaded
        // rather than replacing a painted section with an empty one.
        if (row.cells === undefined) {
          const prior = current[name];
          if (prior?.cells !== undefined) {
            merged[name] = { ...row, cells: prior.cells };
          }
        }
      }
      for (const name of Object.keys(current)) {
        if (Object.hasOwn(merged, name)) {
          continue;
        }
        // SAFETY: `name` came from `Object.keys(current)`, so it is an own
        // enumerable key of `current` — a section row, by this module's state
        // type. The `as` only tells the checker what the dictionary holds.
        merged[name] = current[name] as Section;
      }
      return merged;
    });
    // An absent key means the request already holds the index, not that the
    // target has none, so a section switch keeps the one it has.
    if (payload.search_index !== undefined && token === reloadTokenRef.current) {
      setSearchIndex(payload.search_index);
      setSearchIndexState("ready");
      setSearchIndexError(null);
      indexed.current = { target, token };
    }
    setPaths(payload.paths ?? {});
    if (payload.sections[wanted]?.cells !== undefined) {
      setCellError((current) => (current?.section === wanted ? null : current));
    }
  }, [indexed, reloadTokenRef, target]);

  const load = useCallback(
    async (name: string, signal: AbortSignal): Promise<void> => {
      const token = reloadTokenRef.current;
      const key: RequestKey = { target, section: name, token };
      // Switching back to a section whose cells are already held re-sent
      // `/data` for them, the multi-megabyte part, on every tab round trip:
      // the effect keys on `section`, and `ensureCells` already carried this
      // guard. Settling the key here keeps `loading` honest without a fetch.
      if (name !== "" && sectionsRef.current[name]?.cells !== undefined) {
        setSettledKey(key);
        return;
      }
      // The main load and ensureCells ask for the same `/data` row. Register
      // this load as the section's in-flight claim (when the caller did not
      // already register one for us) so a tab switch landing while it is on
      // the wire joins it instead of issuing a second, identical request
      // whose index flag is decided before either reply lands. Only a claim
      // this load installed is cleared here; ensureCells' own claim is
      // cleared in its finally.
      // The map holds AbortControllers (reload and the target switch abort
      // through it); this load's signal is not one, so wrap it: the wrapper
      // is aborted exactly when the caller's signal aborts, and the fetch
      // below runs on the wrapper's signal so an abort through the map
      // (reload, a target switch, unmount) cancels this load too, not only
      // the caller's. Fetching on the caller's signal left a reload or a
      // target switch aborting a controller nothing was listening to while
      // the multi-megabyte reply downloaded to a merge the token check then
      // discarded. The finally identifies the claim by identity and always
      // releases it, aborted or not: a claim left behind by an aborted load
      // would make ensureCells join a dead request and never fetch the
      // section again.
      let wrapper: AbortController | null = null;
      let onAbort: (() => void) | null = null;
      if (name !== "" && inflight.current.has(name)) {
        // `ensureCells` (a tab hover/focus prefetch) already holds this
        // section's claim and its fetch is on the wire. Issuing our own copy
        // beside it raced two merges of the same rows and two `index=`
        // decisions taken before either reply landed either (a failure of
        // one copy then filed `cellError` over the other's good cells: the
        // retry button on a loaded section). Take the claim over instead:
        // aborting the prior fetch makes its continuation return silently
        // (aborted, or token-retired by `reload`), and its finally deletes
        // by identity, so it cannot clear the claim installed below. This
        // load stays the one fetch — the one that settles `settledKey` and
        // files `loadError` — which joining the prefetch would lose.
        inflight.current.get(name)?.abort();
        inflight.current.delete(name);
      }
      if (name !== "" && !inflight.current.has(name)) {
        wrapper = new AbortController();
        onAbort = (): void => {
          wrapper?.abort();
        };
        if (signal.aborted) {
          wrapper.abort();
        } else {
          signal.addEventListener("abort", onAbort, { once: true });
        }
        inflight.current.set(name, wrapper);
      }
      // The fetch runs on the wrapper's signal when this load installed one;
      // the caller's signal otherwise (an empty section name files no claim).
      // Every guard below reads the signal the fetch actually ran on, so a
      // map abort reads as aborted here exactly as the caller's does.
      const fetchSignal = wrapper?.signal ?? signal;
      try {
        // Cells only: the search index rides its own request (see
        // `ensureSearchIndex`), never this one, so the multi-hundred-KB
        // index is off the path to the first painted frame.
        // A target without this section, `.text` on a first visit, still names
        // the sections it has: the shell opens the first, or says there is none.
        const payload = await fetchData(target, name, fetchSignal, false, "high", true, true);
        if (!fetchSignal.aborted && token === reloadTokenRef.current) {
          merge(payload, name, token);
        }
        // oxlint-disable-next-line @rikalabs/no-silent-catch-fallback -- the failure is surfaced as the header's error line, and the map keeps its last good frame
      } catch (error: unknown) {
        if (!fetchSignal.aborted && token === reloadTokenRef.current) {
          setLoadError(errorMessage(error));
        }
      } finally {
        if (onAbort !== null) {
          signal.removeEventListener("abort", onAbort);
        }
        if (wrapper !== null && inflight.current.get(name) === wrapper) {
          inflight.current.delete(name);
        }
        if (!fetchSignal.aborted && token === reloadTokenRef.current) {
          setSettledKey(key);
        }
      }
    },
    [merge, target],
  );

  // A target switch replaces every document behind the dashboard, so nothing
  // the previous target's payloads put in state survives it. The map kept
  // painting the old target's cells (a sibling row with its cells already
  // merged stays a painted row, so the `pending(...)` overlay never showed),
  // the code pane fetched from the old target's `sourceRoot` with the new
  // target's id, and the stats strip stated a figure the map under it was not.
  // `reload` drops the same state for a rebuild and a section switch reaches
  // neither, so the target is the invalidation signal and it is dropped here.
  //
  // Declared before the load effect so the clear lands before the request the
  // switch starts, not after it: a fast response merged into state the clear
  // then emptied is a dashboard that never fills in.
  const shownTarget = useRef(target);
  useEffect(() => {
    if (shownTarget.current === target) {
      return;
    }
    shownTarget.current = target;
    for (const control of inflight.current.values()) {
      control.abort();
    }
    inflight.current.clear();
    indexed.current = null;
    searchIndexFlight.current?.abort();
    searchIndexFlight.current = null;
    setSearchIndexState("pending");
    setSearchIndexError(null);
    setSections({});
    setSearchIndex({});
    setPaths({});
    setStats(null);
    setStatsError(null);
    setCellError(null);
  }, [target]);

  useEffect(() => {
    // A superseded load's error goes with it. The effect re-runs on a target
    // switch, a section switch and a rebuild, and each of those starts a
    // request for a different document: a stale target the server no longer
    // serves answers 404 here, and without the clear the red line for THAT
    // target stayed up over the real target's map while it loaded. Cleared
    // before the empty-target return too, since a target dropped for an empty
    // list leaves nothing loading that could replace the stale line.
    setLoadError(null);
    if (target === "") {
      return;
    }
    const control = new AbortController();
    void load(section, control.signal);
    return () => control.abort();
  }, [load, reloadToken, section, target]);

  // The stats read lives in its own effect so its failure can be retried
  // without refetching the cells: `retryStats` bumps the token the effect
  // keys on, which is the same signal a rebuild uses. Held in a ref so the
  // shell's retry can call it without the hook re-creating the callback.
  const statsToken = useState(0);
  const [statsRetry, bumpStatsRetry] = statsToken;
  // The live retry stamp, mirrored at render like `reloadTokenRef`: a
  // continuation that captured `statsRetry` reads its OWN closure value
  // forever, so comparing the captured retry against itself is true by
  // construction and retires nothing -- the abort was the only real guard,
  // and it cannot retract a response already decoded whose continuation
  // runs after the retry's effect replaced this one. Reading the ref at
  // publish retires a pre-retry reply that resolves after the retry's own:
  // the ref is what a stale continuation checks its stamp against.
  const statsRetryRef = useRef(statsRetry);
  statsRetryRef.current = statsRetry;
  const retryStats = useCallback((): void => {
    bumpStatsRetry((token) => token + 1);
  }, [bumpStatsRetry]);

  // The stats are target-wide, so this asks once per (target, build) and not
  // per section: the section cells come from /data, the numbers from here.
  useEffect(() => {
    if (target === "") {
      setStats(null);
      return;
    }
    const control = new AbortController();
    const token = reloadTokenRef.current;
    // Stamp the retry too: `retryStats` re-runs this effect by bumping
    // `statsRetry` alone, so a still-in-flight pre-retry fetch that resolves
    // after the retry's own would publish stale stats over the fresh ones.
    // The abort above is the only guard the cleanup supplies, and `fetch`
    // honours it only while the request is pending -- a response already
    // parsed but not yet continued past the `await` still publishes. The
    // stamp is compared against the ref at publish, not against this
    // render's `statsRetry` (which is this run's own value by construction).
    const retry = statsRetry;
    void (async () => {
      try {
        const payload = await fetchStats(target, control.signal);
        if (
          !control.signal.aborted &&
          token === reloadTokenRef.current &&
          retry === statsRetryRef.current
        ) {
          setStats(payload);
          setStatsError(null);
        }
        // oxlint-disable-next-line @rikalabs/no-silent-catch-fallback -- the failure is reported on the stats strip itself; the map above and below it is unaffected, so it does not take the page's error line
      } catch (error: unknown) {
        if (
          !control.signal.aborted &&
          token === reloadTokenRef.current &&
          retry === statsRetryRef.current
        ) {
          setStats(null);
          setStatsError(errorMessage(error));
        }
      }
    })();
    return () => control.abort();
  }, [reloadToken, statsRetry, target]);

  const ensureCells = useCallback(
    (name: string): void => {
      if (sections[name]?.cells !== undefined || target === "") {
        return;
      }
      if (inflight.current.has(name)) {
        return;
      }
      const control = new AbortController();
      const token = reloadTokenRef.current;
      const fetchCells = async (): Promise<void> => {
        try {
          const payload = await fetchData(target, name, control.signal, false);
          if (!control.signal.aborted && token === reloadTokenRef.current) {
            merge(payload, name, token);
          }
          // oxlint-disable-next-line @rikalabs/no-silent-catch-fallback -- the failure is reported on the tab itself, with a retry, and kept per section
        } catch (error: unknown) {
          if (control.signal.aborted || token !== reloadTokenRef.current) {
            return;
          }
          setCellError({
            section: name,
            detail: errorMessage(error),
          });
        } finally {
          // Only this request's own claim: a reload aborts and clears the map,
          // and the next fetch for this section installs a new one that this
          // finally must not delete.
          if (inflight.current.get(name) === control) {
            inflight.current.delete(name);
          }
        }
      };
      inflight.current.set(name, control);
      void fetchCells();
    },
    [merge, sections, target],
  );

  // The search index, fetched on its own request asking for no cells
  // (`?cells=0`): the payload carries every section row but no `cells` key,
  // which `merge` reads as "keep the cells already loaded", so what arrives
  // is exactly the index and nothing painted. Without the opt-out this
  // request re-downloaded every section's cells — the multi-megabyte part
  // of `/data` — to fetch an index that costs a fraction of it. One flight at
  // a time; a settled failure reads "failed" so the next focus/keystroke
  // retries rather than leaving search silently empty, and a token-retired
  // reply (reload/target switch while on the wire) publishes nothing.
  const ensureSearchIndex = useCallback((priority: RequestPriority = "high"): void => {
    if (target === "" || indexIsCurrent(target) || searchIndexFlight.current !== null) {
      return;
    }
    const token = reloadTokenRef.current;
    const control = new AbortController();
    searchIndexFlight.current = control;
    setSearchIndexState("loading");
    void (async () => {
      try {
        const payload = await fetchData(target, null, control.signal, true, priority, false);
        if (!control.signal.aborted && token === reloadTokenRef.current) {
          merge(payload, "", token);
        }
        // oxlint-disable-next-line @rikalabs/no-silent-catch-fallback -- the failure is the shell's failure line itself (named there, with its Retry), and stays retryable on the next focus or keystroke too
      } catch (error: unknown) {
        if (!control.signal.aborted && token === reloadTokenRef.current) {
          setSearchIndexState("failed");
          setSearchIndexError(errorMessage(error));
        }
      } finally {
        if (searchIndexFlight.current === control) {
          searchIndexFlight.current = null;
        }
      }
    })();
  }, [indexIsCurrent, merge, target]);

  // Prefetch the index once the browser is idle after the first frame, so a
  // reader who reaches for the search box usually finds it already here,
  // without the index delaying any paint: `requestIdleCallback` where it
  // exists, a plain timer elsewhere (the shell's print stylesheet uses the
  // same pair). The fetch itself is the guard above; this only schedules it.
  useEffect(() => {
    if (target === "") {
      return;
    }
    if ("requestIdleCallback" in window) {
      const handle = window.requestIdleCallback(() => ensureSearchIndex("low"), { timeout: 4000 });
      return () => window.cancelIdleCallback(handle);
    }
    const timer = setTimeout(() => ensureSearchIndex("low"), 1500);
    return () => clearTimeout(timer);
  }, [ensureSearchIndex, reloadToken, target]);

  // Every cell fetch the tab strip started is aborted when the hook goes away.
  // `reload` is the only other path that releases them, and it is not reached
  // on a target switch or on unmount: without this, each abandoned section
  // kept a multi-megabyte /data response downloading to a `merge` nothing will
  // read, one per section per switch, and the last reader to switch targets
  // walked away with all of them still open.
  useEffect(() => {
    const claims = inflight.current;
    return () => {
      for (const control of claims.values()) {
        control.abort();
      }
      claims.clear();
    };
  }, []);

  const reload = useCallback(() => {
    // Every section's cells are refetched, not just the visible one: a rebuild
    // re-spans cells, so the loaded siblings are as stale as the map on screen.
    // The token bump retires the search index with them, so the next request
    // asks for a fresh one rather than passing `index=0` against a stale index.
    // Retire replies before scheduling the render: abort cannot retract an
    // already decoded response whose continuation is waiting to run.
    reloadTokenRef.current += 1;
    for (const control of inflight.current.values()) {
      control.abort();
    }
    inflight.current.clear();
    searchIndexFlight.current?.abort();
    searchIndexFlight.current = null;
    setSearchIndexState("pending");
    setSearchIndexError(null);
    // The numbers a rebuild is about to replace are dropped with the cells, so
    // the strip never states a coverage figure for a map it is no longer over.
    setStats(null);
    setSections((current) => {
      const next: Record<string, Section> = Object.create(null);
      for (const [name, row] of Object.entries(current)) {
        const { cells: _dropped, ...rest } = row;
        next[name] = rest;
      }
      return next;
    });
    setReloadToken(reloadTokenRef.current);
  }, []);

  // Field comparison, not a spelled key: this runs on every render, and a
  // JSON spelling of the same three scalars rebuilt its string to answer
  // what three `!==` reads already answer. Same reachability — the token
  // is a counter from 0 (`reload` only increments it), so the one input
  // where the spellings diverge, NaN, cannot occur. `settledKey` is null
  // before the first load settles, which reads as still loading.
  const loading =
    target !== "" &&
    (settledKey === null ||
      settledKey.target !== target ||
      settledKey.section !== section ||
      settledKey.token !== reloadToken);

  return {
    sections,
    searchIndex,
    searchIndexState,
    ensureSearchIndex,
    paths,
    stats,
    statsError,
    retryStats,
    searchIndexError,
    loading,
    error: loadError,
    cellError,
    ensureCells,
    reload,
    reloadToken,
  };
}

/** One /data load's identity: the target, the section and the build it was
 * issued under. Compared field by field wherever it is read; storing the
 * record is the whole of it now. */
type RequestKey = {
  target: string;
  section: string;
  token: number;
};
