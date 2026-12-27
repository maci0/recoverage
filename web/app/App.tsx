import { useCallback, useEffect, useMemo, useRef, useState, type StateUpdater } from "preact/hooks";

import type { TargetedKeyboardEvent } from "preact";

import { fetchTargets, type TargetInfo, type UnreadableDocument } from "@/api";
import { CoveragePanel } from "@/components/CoveragePanel";
import { SearchResults, searchResultRows } from "@/components/SearchResults";
import { StatsStrip } from "@/components/StatsStrip";
import { Button, controlVariants } from "@/components/ui/button";
import { Message } from "@/components/ui/message";
import { useCoverage } from "@/hooks/useCoverage";
import { useLiveReload } from "@/hooks/useLiveReload";
import { originalDllPath, useOriginalBinary } from "@/hooks/useOriginalBinary";
import { cellIndexForVa, useSelection } from "@/hooks/useSelection";
import { cn } from "@/lib/cn";
import {
  MSG,
  count,
  errorMessage,
  foldCellName,
  foldForSearch,
  hex,
  isolate,
  isRtl,
  sectionTabNext,
  listJoin, plural,
  toVa,
  trimSearch,
} from "@/lib/format";
import { readStored, writeStored } from "@/lib/storage";
import type { View } from "@/grid/pack";
import { FILTER_KEY } from "@/states";
import { Icon } from "@/system/icons/Icon";
import { MapArea, Mark, UnreadableNotice, describeMapArea } from "@/components/MapArea";

// `UnreadableList` is rendered by the main module and by the test harness
// that imports it from App.tsx; MapArea owns the definition.
export { UnreadableList } from "@/components/MapArea";

/** The dashboard shell: the document, the topbar's controls, and the map.
 *
 * The query string is the dashboard's state — `target`, `section`, `q`,
 * `filter` — so a link to a search or a section is shareable and a reload lands
 * where it left. The panel beside the map is the selected block's detail. */

const TARGET_KEY = "recoverage_target";
const THEME_KEY = "recoverage_theme";
/** A bare hex VA spelled `0x…`: the parent-name arm's shape test. Hoisted
 * out of `parentVaFor`, which the panel calls per render: a literal there
 * is a fresh RegExp per call, this one is compiled once at module load. */
const HEX_VA_RE = /^0x[\da-f]+$/iu;
const NAV_NOTICE_MS = 10_000;
/** How many matches the result list shows before it says how many it left out.
 * A target-wide term can match thousands of names, and the list is there to be
 * scanned, not to be a second index: past the cap it narrows the term. */
const SEARCH_RESULT_LIMIT = 20;
/** A notice being hovered or focused keeps its expiry paused: ten seconds is
 * time to read a miss and reach for dismiss, not merely to glance at a toast.
 * The expiry restarts when the reader leaves. */
const NOTICE_PAUSE_MS = 20_000;

/** The id the list's row N carries, which is what the search box's
 * `aria-activedescendant` names. One derivation, so the field and the list
 * cannot spell the same row two different ways (an `aria-activedescendant`
 * pointing at nothing names nothing). */
const searchResultOptionId = (index: number): string => `search-result-${index}`;

/** Sections in load order (ascending VA), which puts `.text` first instead
 * of leaving the section that carries the work at the end of an alphabetical
 * row. Sections without a VA sort last, keeping their relative order, and so do
 * several sections that share VA 0: an ELF file writes 0 for a section it does
 * not load. */
export function computeSectionNames(
  sections: Record<string, { va: number | null }>,
): Array<string> {
  // A missing VA sorts last by rank, never by a magnitude sentinel: a
  // 64-bit VA (up to 2^64-1) is past any finite sentinel a reader could
  // spell, so ``?? 1e18`` filed a section at 2^63 BEFORE a VA-less one
  // and left two VAs a double cannot tell apart ordered by whichever
  // subtraction happened to round to zero.  NaN (a document value the
  // wire blanked nowhere else on this surface) ranks with the missing
  // rather than poisoning the comparator, which the sort reads as 0.
  // Decorate once: the rank of a section is fixed for this call, so the
  // comparator reads precomputed fields instead of allocating a rank
  // object (and re-reading the row) on every comparison.
  const names = Object.keys(sections);
  const unloaded = names.filter((name) => sections[name]?.va === 0).length > 1;
  const ranked = names.map((name): { name: string; missing: boolean; va: number } => {
    const va = sections[name]?.va;
    return va === undefined || va === null || !Number.isFinite(va) || (unloaded && va === 0)
      ? { name, missing: true, va: 0 }
      : { name, missing: false, va };
  });
  return ranked
    .toSorted((a, b) => {
    if (a.missing || b.missing) {
      if (a.missing === b.missing) {
        return 0;
      }
      return a.missing ? 1 : -1;
    }
    if (a.va < b.va) {
      return -1;
    }
    return a.va > b.va ? 1 : 0;
    })
    .map((row) => row.name);
}

// One slot per sections object: `names` is read on every render, and the
// ordering is pure over `sections`, so a re-render with the same object
// (a keystroke that leaves the section set alone) reuses the sorted array
// instead of re-sorting. A new object — a new payload — gets its own
// entry; keying on identity here is exact, never stale.
const sectionNamesCache = new WeakMap<
  Record<string, { va: number | null }>,
  Array<string>
>();

function sortedSectionNames(
  sections: Record<string, { va: number | null }>,
): ReadonlyArray<string> {
  let names = sectionNamesCache.get(sections);
  if (names === undefined) {
    names = computeSectionNames(sections);
    sectionNamesCache.set(sections, names);
  }
  return names;
}

type Theme = "dark" | "light";

/** The theme the reader pinned with the toggle, or null to follow the OS. */
function pinnedTheme(): Theme | null {
  const saved = readStored(THEME_KEY);
  return saved === "light" || saved === "dark" ? saved : null;
}

function systemTheme(): Theme {
  return window.matchMedia?.("(prefers-color-scheme: dark)").matches === true ? "dark" : "light";
}

/** The Potato Mode link for the current view. Potato reads `search` for the
 * query and a comma-joined `filter`, so both are translated rather than
 * appended verbatim, and an empty value is left out. */
function potatoUrl(state: {
  target: string;
  section: string;
  search: string;
  filters: ReadonlySet<string>;
  /** The selected block, carried across so Potato opens on the same detail
   * panel (and pages to it) instead of the map's default prompt. */
  idx: number | null;
}): string {
  const params = new URLSearchParams();
  for (const [key, value] of [
    ["target", state.target],
    ["section", state.section],
    ["search", state.search],
  ] as const) {
    if (value !== "") {
      params.set(key, value);
    }
  }
  if (state.filters.size > 0) {
    params.set("filter", [...state.filters].toSorted().join(","));
  }
  if (state.idx !== null && Number.isSafeInteger(state.idx) && state.idx >= 0) {
    params.set("idx", String(state.idx));
  }
  return `/potato?${params.toString()}`;
}

/** What the search found, in one line: how many names match, whether any of
 * them is in the section on screen, and what Enter does. */
function searchSummary(matches: number, sectionMatches: number | null, section: string | null, query: string): string {
  const term = `"${isolate(query)}"`;
  if (matches === 0) {
    return `No function matches ${term}.`;
  }
  const found = `${count(matches)} ${plural(matches, { one: "match", other: "matches" })} for ${term}`;
  const elsewhere = sectionMatches === 0 ? `, none in ${isolate(section ?? "this section")}` : "";
  return `${found}${elsewhere}. Press Enter to go to the first.`;
}

/** How much of the detail panel has to be on screen for a selection to show. */
const PANEL_HEAD_PX = 200;

export function App() {
  const params = useMemo(() => new URLSearchParams(window.location.search), []);
  const [targets, setTargets] = useState<Array<TargetInfo>>([]);
  // Documents the server found and could not parse. They are named beside the
  // target list rather than dropped from it: a directory whose only document
  // is corrupt otherwise reads as an empty project, and a broken document
  // beside good ones loses its target from the picker without a word.
  const [unreadable, setUnreadable] = useState<Array<UnreadableDocument>>([]);
  // Portable mode: the server only serves read-only snapshot exports. The
  // Regenerate button stays visible (removing it would be a layout shift and
  // hide the action in the mode where it is most often pressed), but its
  // tooltip and the empty-state copy say it cannot run here.
  const [portable, setPortable] = useState(false);
  // A `?target=` in the URL is the page's own state, so it seeds the selection
  // before the target list arrives: `/api/targets/<t>/data` then starts in
  // parallel with `/api/targets` instead of one round trip behind it, which is
  // the path every reload and every shared link takes. It is still validated
  // against the list below, and a name the server no longer serves falls back
  // the same way a stale remembered one does.
  //
  // The REMEMBERED target seeds it for the same reason, and it is already in
  // hand: `localStorage` is synchronous, while the validation effect below
  // needed the network to say what to pick, so every reload without a `?target=`
  // — the plain `recoverage serve` visit, which is most of them — sat out one
  // full round trip of `/api/targets` before `/data` and `/stats` were even
  // requested. The validation is the one that runs either way, and it was
  // already written to replace a remembered id the server no longer serves,
  // so a stale entry costs the same 404 it costs when the list arrives and
  // corrects itself; `useCoverage` clears the error that one raises, so the
  // switch to the real target starts on a clean line rather than under the
  // previous target's refusal.
  const [urlTarget] = useState<string>(() => params.get("target") ?? "");
  const [target, setTarget] = useState<string>(
    () => params.get("target") ?? readStored(TARGET_KEY) ?? "",
  );
  const [targetReady, setTargetReady] = useState(false);
  const [section, setSection] = useState<string>(() => params.get("section") ?? ".text");
  const [query, setQuery] = useState<string>(() => params.get("q") ?? "");
  const [filters, setFilters] = useState<ReadonlySet<string>>(() => {
    // A `?filter=` seeds the same closed set the toolbar toggles, so a name no
    // pill offers is dropped rather than kept: an unknown key matches no packed
    // state, so keeping it dims every painted block and lights no pill. Potato
    // Mode draws the same line (`potato._parse_filters`), so a link copied
    // between the two surfaces lands in the same state on both.
    const known = new Set(FILTER_KEY.filter((key) => key !== ""));
    return new Set(params.getAll("filter").filter((key) => known.has(key)));
  });
  // The block a shared or returned link named (?idx=, the spelling Potato
  // Mode writes): restored once, before the first paint, so a round trip
  // between the surfaces lands on the same detail. Anything but a plain
  // non-negative safe integer names no block and is ignored.
  const [selectedIndex, setSelectedIndex] = useState<number | null>(() => {
    const raw = params.get("idx");
    if (raw === null || !/^\d+$/u.test(raw)) {
      return null;
    }
    const value = Number(raw);
    return Number.isSafeInteger(value) ? value : null;
  });
  // Whether the match list under the search box is showing. It is the reader's
  // to close: it is an overlay over the map, so a pointerdown anywhere else, a
  // pick from it, or Escape puts the map back. It used to stay until the query
  // itself changed, which left twenty rows floating over the lattice for the
  // rest of the visit after one search.
  const [resultsOpen, setResultsOpen] = useState(false);
  // The row the arrow keys walked to inside the open list, or null while the
  // reader has not moved through it. It is announced with
  // `aria-activedescendant` rather than by moving focus: focus stays in the
  // field, so a reader can keep typing while walking the list (ARIA 1.2
  // combobox), and a list that took focus would strand the term mid-word.
  const [activeResult, setActiveResult] = useState<number | null>(null);
  const [pinned, setPinned] = useState<Theme | null>(pinnedTheme);
  const [system, setSystem] = useState<Theme>(systemTheme);
  const theme = pinned ?? system;
  const otherTheme: Theme = theme === "light" ? "dark" : "light";
  const [notice, setNotice] = useState<string | null>(null);
  const [view, setView] = useState<View>("whole");
  const [loadError, setLoadError] = useState<string | null>(null);
  const gridFocus = useRef<((index: number) => void) | null>(null);
  // The map cell a panel close returns focus to (WCAG 2.4.3 focus order):
  // the close control unmounts with the panel, so without this the reader's
  // place is lost to <body> and the next Tab restarts at the topbar.
  const panelReturnFocus = useRef<number | null>(null);
  const searchBoxRef = useRef<HTMLDivElement | null>(null);
  // The search field itself, so Clear puts focus back in it (Clear unmounts
  // with its own click) — the panel close's return, for the field.
  const searchInputRef = useRef<HTMLInputElement | null>(null);
  const noticeTimer = useRef<number | null>(null);
  const topbarRef = useRef<HTMLElement | null>(null);
  // The address a jump is waiting on: a sibling section's cells are fetched
  // before the map can say which block covers it.
  const deferredJump = useRef<number | null>(null);
  const sectionTabRef = useRef<HTMLDivElement | null>(null);

  // A notice that is a result rather than a state: a jump that found no
  // block, a search that matched nothing. It expires on its own. A notice
  // that IS the state (a regen in flight, a failure) is set directly and
  // stays until something replaces it.
  const cancelFlashTimer = useCallback((): void => {
    if (noticeTimer.current !== null) {
      window.clearTimeout(noticeTimer.current);
      noticeTimer.current = null;
    }
  }, []);

  // Every notice write goes through here so a timer armed for an earlier
  // notice cannot expire the one that replaced it: `onNotice` from
  // useLiveReload (`setNotice` directly) replaced a flashed notice without
  // cancelling its timer, and that timer then cleared the sticky
  // live-reload-off line the reader was meant to keep. A functional update
  // keeps the one clear still conditional on the notice it armed for.
  const showNotice = useCallback(
    (update: StateUpdater<string | null>): void => {
      cancelFlashTimer();
      setNotice((current) => {
        // oxlint-disable-next-line anti-slop/no-runtime-typeof -- StateUpdater is the declared onNotice contract; the function arm is useLiveReload's conditional clear, the value arm is its plain notices
        const text = typeof update === "function" ? update(current) : update;
        return current === text ? current : text;
      });
    },
    [cancelFlashTimer],
  );

  const flash = useCallback(
    (text: string) => {
      cancelFlashTimer();
      setNotice(text);
      const handle = window.setTimeout(() => {
        if (noticeTimer.current === handle) {
          noticeTimer.current = null;
          setNotice((current) => (current === text ? null : current));
        }
      }, NAV_NOTICE_MS);
      noticeTimer.current = handle;
    },
    [cancelFlashTimer],
  );

  // The finished regen is the one result the reader clicked and waited
  // minutes for, so it does not expire unseen: the reader is looking at the
  // map when it lands, not at the toast. It stays until dismissed or until
  // the next notice replaces it, and the toast carries the dismiss control
  // beside it.
  const flashPersistent = useCallback(
    (text: string) => {
      cancelFlashTimer();
      setNotice(text);
    },
    [cancelFlashTimer],
  );

  const dismissNotice = useCallback((): void => {
    cancelFlashTimer();
    setNotice(null);
    // The dismiss button unmounts with the notice, so without this focus
    // falls to <body> and the next Tab restarts at the top (WCAG 2.4.3).
    // The search field is where the reader who dismissed by keyboard was
    // heading; the panel close returns focus the same way.
    searchInputRef.current?.focus();
  }, [cancelFlashTimer]);

  // A notice with no timer is a result the reader is meant to keep until
  // dismissed (a finished regen, a failure): hovering it and leaving must not
  // arm the expiry `flash` alone owns, or the leave clears the line the
  // reader came to read.
  const armFlashTimer = useCallback(
    (delay: number): void => {
      if (notice === null || noticeTimer.current === null) {
        return;
      }
      cancelFlashTimer();
      const armedFor = notice;
      const handle = window.setTimeout(() => {
        if (noticeTimer.current === handle) {
          noticeTimer.current = null;
          setNotice((current) => (current === armedFor ? null : current));
        }
      }, delay);
      noticeTimer.current = handle;
    },
    [cancelFlashTimer, notice],
  );
  // On leave the expiry restarts as a full window: when the pause began is
  // not tracked, and a partial window would fire under the next glance.
  const onNoticeLeave = useCallback((): void => {
    armFlashTimer(NAV_NOTICE_MS);
  }, [armFlashTimer]);
  const onNoticeEnter = useCallback((): void => {
    armFlashTimer(NOTICE_PAUSE_MS);
  }, [armFlashTimer]);

  // The pending expiry is cancelled on unmount. It is the one timer here with
  // no other stop path: `flash` clears its predecessor, but the last one
  // outlives the shell, and the `setNotice` it closes over keeps the whole
  // component state alive until it fires.
  useEffect(
    () => () => {
      if (noticeTimer.current !== null) {
        window.clearTimeout(noticeTimer.current);
        noticeTimer.current = null;
      }
    },
    [],
  );

  const coverage = useCoverage(target, section);
  // The original binary is the largest thing this page will ever download —
  // a built PE of several megabytes — and only the byte pane and the
  // inspector read it, through useSelection, which runs for a SELECTION. It
  // used to be gated on the target resolving, so every visit paid for it
  // before anything was selected and most visits never select anything. The
  // pane shows MSG.LOADING while the fetch is in flight, so the one visit
  // that does need the bytes waits a moment longer and no other notice moves.
  const dll = useOriginalBinary(
    originalDllPath(target),
    selectedIndex !== null,
    coverage.reloadToken,
  );
  // Bumped by the panel's Retry control; see SelectionInput.reloadToken.
  const [panelReload, setPanelReload] = useState(0);
  const panes = useSelection({
    target,
    targetName: targets.find(({ id }) => id === target)?.name ?? target,
    section,
    sections: coverage.sections,
    cellIndex: selectedIndex,
    dll,
    reloadToken: panelReload,
  });
  const trimmedQuery = trimSearch(query);
  useEffect(() => {
    // The tab is a second surface for the same selection the topbar shows, and
    // a flat "ReCoverage" left it reading as a marketing page in every state.
    const parts = ["recoverage"];
    if (target !== "") {
      parts.push(target);
    }
    if (section !== "") {
      parts.push(section);
    }
    if (trimmedQuery !== "") {
      parts.push(`"${trimmedQuery}"`);
    }
    // Through `listJoin`: the parts are a list in the reader's locale
    // (`recoverage · GAME · .text · "term"`), and its separators and
    // conjunction are the locale's, where a hard-coded ` · ` join
    // spelled the English list punctuation in every locale. The query
    // part keeps its quotes, so the joined string reads the same in
    // en-US up to the pre-final conjunction the locale itself adds.
    document.title = listJoin(parts);
  }, [target, section, trimmedQuery]);

  // The tokens resolve through `color-scheme`, which `data-theme` on <html>
  // pins; with no attribute they follow the OS. The shell sets the same
  // attribute before the first paint, from the same stored value.
  useEffect(() => {
    if (pinned === null) {
      delete document.documentElement.dataset["theme"];
    } else {
      document.documentElement.dataset["theme"] = pinned;
    }
  }, [pinned]);

  // While the OS decides, the toggle has to name the other theme when the OS
  // changes its mind.
  useEffect(() => {
    const scheme = window.matchMedia?.("(prefers-color-scheme: dark)");
    if (scheme === undefined) {
      return;
    }
    const control = new AbortController();
    scheme.addEventListener("change", () => setSystem(scheme.matches ? "dark" : "light"), {
      signal: control.signal,
    });
    return () => control.abort();
  }, []);

  useEffect(() => {
    const topbar = topbarRef.current;
    if (topbar === null) {
      return;
    }
    // The measured height, so whatever parks below the topbar reads the height
    // it is actually wrapped to at this viewport rather than a guess.
    const measure = (): void => {
      document.documentElement.style.setProperty(
        "--topbar-h",
        `${topbar.getBoundingClientRect().height}px`,
      );
    };
    measure();
    const observer = new ResizeObserver(measure);
    observer.observe(topbar);
    return () => observer.disconnect();
  }, []);

  // The target list's own controller, held so the error line's Retry can start
  // a fresh request. The first load is driven by the effect below, which
  // aborts its own controller on unmount; a retry outlives that effect, so a
  // retry left to an unmounted shell would write state into a dead component.
  const targetsControl = useRef<AbortController | null>(null);

  const loadTargets = useCallback((signal: AbortSignal): void => {
    void (async () => {
      try {
        const listed = await fetchTargets(signal);
        // Aborted by a newer load (retry / rebuild refresh): the fetch may
        // still resolve with a response already in hand, and applying it
        // would overwrite the newer load's list with this older one.
        if (signal.aborted) {
          return;
        }
        setTargets(listed.targets);
        setUnreadable(listed.unreadable);
        setPortable(listed.portable ?? false);
        setLoadError(null);
        setTargetReady(true);
        // oxlint-disable-next-line @rikalabs/no-silent-catch-fallback -- the failure is surfaced in the header's error line, which carries the Retry, and the dashboard still renders its empty state
      } catch (error: unknown) {
        if (!signal.aborted) {
          setLoadError(errorMessage(error));
          setTargetReady(true);
        }
      }
    })();
  }, []);

  useEffect(() => {
    const control = new AbortController();
    targetsControl.current = control;
    loadTargets(control.signal);
    return () => {
      control.abort();
      // Identity-guarded: a retry/db-updated load may already have replaced
      // this controller with its own; nulling unconditionally would orphan
      // that live load (its late answer then publishes stale targets over
      // the newer list, since its signal never aborts).
      if (targetsControl.current === control) {
        targetsControl.current = null;
      }
    };
  }, [loadTargets]);

  // Pick a target once the list is known: a URL target that the server still
  // serves stays, then the remembered one, then the first the server offers.
  useEffect(() => {
    if (!targetReady || loadError !== null) {
      return;
    }
    if (targets.length === 0) {
      // Nothing is served, so a remembered or linked target can only answer
      // 404, and that refusal would stand in for the empty-project state.
      setTarget("");
      return;
    }
    const served = targets.some((entry) => entry.id === target);
    if (target !== "" && served) {
      return;
    }
    setTarget(
      [urlTarget, readStored(TARGET_KEY)].find(
        (candidate) => candidate !== null && targets.some((entry) => entry.id === candidate),
      ) ??
        targets[0]?.id ??
        "",
    );
  }, [loadError, target, targetReady, targets, urlTarget]);

  // The URL carries the state a reload or a shared link has to restore.
  //
  // `token` is the one parameter that is NOT state, and it is dropped from the
  // address bar here. The share link is the only way a browser hands this page
  // a credential, and `server.set_auth_cookie` (called by `/` before this
  // renders) has already turned it into an HttpOnly cookie by the time this
  // effect runs, which is what every later fetch, EventSource and relative
  // link authenticates with. Leaving the value in `window.location` therefore
  // bought nothing and cost a credential that sits in the history entry, in
  // the address bar over a screenshot or a screen share, and in the bookmark a
  // reader saves the page under, for as long as the tab is open. The
  // `Referrer-Policy: no-referrer` the server sends keeps it off the wire; this
  // keeps it off the screen.
  useEffect(() => {
    if (!targetReady) {
      return;
    }
    const url = new URL(window.location.href);
    url.searchParams.delete("token");
    if (target === "") {
      url.searchParams.delete("target");
    } else {
      url.searchParams.set("target", target);
    }
    url.searchParams.set("section", section);
    if (trimmedQuery === "") {
      url.searchParams.delete("q");
    } else {
      url.searchParams.set("q", trimmedQuery);
    }
    url.searchParams.delete("filter");
    for (const key of filters) {
      url.searchParams.append("filter", key);
    }
    window.history.replaceState({}, "", url);
  }, [filters, query, section, target, targetReady]);

  const { sections } = coverage;
  const names = useMemo(() => sortedSectionNames(sections), [sections]);
  // The server joins sections on NFC composition (`section_key`), so a
  // document spelling a name NFD (a macOS-built export) and a link spelling
  // it NFC name one section there — but this map is keyed by the document's
  // own spelling, and a raw lookup by the link's spelling missed, fell back
  // to the first section and rewrote the URL to it. Resolve the requested
  // spelling against the served names under NFC, and read the row by the
  // document's spelling. Case stays significant, as `section_key` spells it.
  const resolvedSection =
    section === "" || Object.hasOwn(sections, section)
      ? section
      : (names.find((name) => name.normalize("NFC") === section.normalize("NFC")) ?? section);
  const active = sections[resolvedSection] ?? sections[names[0] ?? ""] ?? null;

  /** The arrow keys move the section selection, as a tablist promises: they
   * wrap, skip nothing, and are AUTOMATIC activation (APG tabs, WCAG 2.1.1),
   * so the focus landing is the confirmation. Home/End are the row's ends. */
  const onSectionTabKeyDown = (
    event: TargetedKeyboardEvent<HTMLButtonElement>,
    name: string,
  ): void => {
    if (names.length === 0) {
      return;
    }
    const at = names.indexOf(name);
    const { key } = event;
    const next = sectionTabNext(key, at, names.length - 1, isRtl(null));
    if (next === null) {
      return;
    }
    const chosen = names[next];
    if (chosen === undefined) {
      return;
    }
    event.preventDefault();
    setSection(chosen);
    setSelectedIndex(null);
    sectionTabRef.current
      ?.querySelector<HTMLButtonElement>(`#${CSS.escape(`section-tab-${chosen}`)}`)
      ?.focus();
  };

  // A section's cells arrive lazily, so switching tabs asks for them. The
  // resolved spelling, not the requested one: `ensureCells` keys its merge
  // on the name it is handed, and the row it must fill is the document's.
  useEffect(() => {
    if (resolvedSection !== "" && sections[resolvedSection] !== undefined) {
      coverage.ensureCells(resolvedSection);
    }
  }, [coverage, resolvedSection, sections]);

  // A `section` the target does not have (a stale link) falls back to the first.
  useEffect(() => {
    if (section !== "" && sections[resolvedSection] === undefined && names.length > 0) {
      setSection(names[0] ?? "");
    }
  }, [names, resolvedSection, section, sections]);

  // The four columns `/api/.../functions?search=` folds the same term over:
  // name, symbol, the decimal VA and the hex spelling. `entry.va` crosses as a
  // HEX STRING, so `hex()` on it hands back "0X0X10001000" and a term naming an
  // address matches nothing here while the API lists the row.
  //
  // Folded ONCE per index rather than once per keystroke. The haystack depends
  // only on the index, so rebuilding it per query re-ran `normalize` +
  // `toLowerCase` + the full-fold replace over every function in the target on
  // every character typed, on the main thread, inside the render the keystroke
  // triggered. A large target is exactly the case where the index is
  // big enough for that to be the long task that drops the frames the search
  // status line is animating into.
  const foldedIndex = useMemo(() => {
    const rows: Array<[string, string]> = [];
    for (const [name, entry] of Object.entries(coverage.searchIndex)) {
      const va = toVa(entry.va);
      // A va the wire spells unparseably (`vaStart` is a document string the
      // reader preserves verbatim) reads back as NaN/Infinity: interpolating
      // it folds "nan"/"0x00000000" into the haystack, so a search for `nan`
      // or address zero matches a row at no address. The server search folds
      // the integer va column, which such a row spells as 0 only from its own
      // coercion; here a non-finite va contributes no VA spelling at all.
      const vaText = Number.isFinite(va) ? `${va} ${hex(va, 8)}` : "";
      rows.push([
        name,
        foldForSearch(`${name} ${entry.symbol ?? ""} ${entry.name ?? ""} ${vaText}`),
      ]);
    }
    return rows;
  }, [coverage.searchIndex]);

  // Names first, then the VA spellings: `.text` cells store the function's name
  // in `cell.functions`, while a search hit is keyed by name and carries the VA
  // — the dimming test compares against both, so both go in the set. Both sides
  // fold through `foldForSearch`, the SPA's half of `server.fold_text`, so a
  // term and a symbol agree on `ß`/`ss` and on an NFD spelling alike. The
  // needle is folded here and the rows above: folding is what decides the match
  // set, and both halves now run it once each rather than once per row.
  // The needle is folded once per trimmed query, not once per keystroke
  // pass: `matchedNames` reruns on `query` changes that leave the trimmed
  // term unchanged (a trailing space), and refolding there paid the NFC +
  // full-fold scan for a needle it already had.
  const foldedNeedle = useMemo(() => foldForSearch(trimmedQuery), [trimmedQuery]);
  const matchedNames = useMemo(() => {
    const needle = foldedNeedle;
    if (needle === "") {
      return null;
    }
    const matched = new Set<string>();
    for (const [name, haystack] of foldedIndex) {
      if (haystack.includes(needle)) {
        matched.add(name);
      }
    }
    return matched;
  }, [foldedIndex, foldedNeedle]);

  const matchedFns = useMemo(() => {
    if (matchedNames === null) {
      return null;
    }
    // Members are FOLDED (`foldCellName`), the form the search that filled
    // `matchedNames` compared in, so a cell's raw `functions[0]` — matched
    // through `foldCellName` at every call site — agrees with the set.
    const matched = new Set<string>();
    for (const name of matchedNames) {
      matched.add(foldCellName(name));
      const rawVa = coverage.searchIndex[name]?.va;
      // The VA arm takes the same fold as the name arm and as the cell
      // side: a function entry stores a number, a global stores
      // `hex(va)`, and a cell naming either folds its own spelling, so
      // the raw wire spelling added un-folded missed the folded cell
      // form whenever they differed (an upper-case hex global, a
      // non-finite VA). The empty fold (an absent or blanked VA) names
      // no cell, so it is not added: an empty member would light every
      // cell that carries no function.
      if (rawVa !== undefined && rawVa !== null && rawVa !== "") {
        const va = foldCellName(rawVa);
        if (va !== "") {
          matched.add(String(va));
        }
      }
    }
    return matched;
  }, [coverage.searchIndex, matchedNames]);

  // Rebrew emits parent VAs; older portable documents can carry names.
  const parentVaFor = useCallback(
    (name: string): number | null => {
      const entry = coverage.searchIndex[name];
      if (entry !== undefined) {
        // Same safe-integer fence as the hex-name arm below: a blanked or
        // non-finite wire ``va`` reads back through ``toVa`` as NaN or
        // Infinity, and one past ``2^53`` has already lost its low digits
        // to the double.  Returned unchecked, the panel renders a jump
        // button for it and the jump flashes ``0x00000000`` (``hex``'s
        // non-finite fallback) or selects the rounded block instead of
        // the parent's; ``null`` keeps the parent as plain text.
        const address = toVa(entry.va);
        return Number.isSafeInteger(address) ? address : null;
      }
      if (!HEX_VA_RE.test(name)) {
        return null;
      }
      const address = toVa(name);
      return Number.isSafeInteger(address) ? address : null;
    },
    [coverage.searchIndex],
  );

  // Whether any section row carries a finite VA: the per-row guards in
  // jumpToAddress and sectionOfAddress below test the same fixed rows
  // on every call, so the existence question is answered once per
  // sections object rather than re-asked per row per jump.
  const hasFiniteVaSection = useMemo(
    () => Object.values(coverage.sections).some((row) => Number.isFinite(row.va)),
    [coverage.sections],
  );
  // The section rows as [name, va, size] triples, spelled once per sections
  // object: `jumpToAddress` (per jump/Enter) and `sectionOfAddress` (per
  // search-result row, hence per keystroke) both walked
  // `Object.entries(coverage.sections)` and re-read `va`/`size` off the row
  // on every call. The finite guards stay at the readers below, verbatim;
  // the table only hoists the enumeration and the field reads.
  const sectionRanges = useMemo(
    () =>
      Object.entries(coverage.sections).map(
        ([name, row]) => [name, row.va, row.size, row] as const,
      ),
    [coverage.sections],
  );
  const jumpToAddress = useCallback(
    (address: number) => {
      // Every section is a candidate: an asm operand, a parent-function link or
      // a search hit can point into a sibling, and the jump switches the tab
      // to it. The section that HOLDS the address is decided from its row,
      // which every /data payload carries, so a sibling whose cells are not
      // loaded yet is a request, not a dead end.
      let unloaded: string | null = null;
      for (const [name, va, size, row] of sectionRanges) {
        // A section with no VA has no base to claim an address against:
        // ``?? 0`` filed it at VA 0, so a jump to a small address landed
        // in a section that carries no cells at that address while the
        // section holding it was skipped once its span rounded past
        // ``2^53`` in the addition.  The containment test is on the
        // offset -- ``address - base < size`` -- which needs no sum
        // that can overflow a double, and a non-finite value on either side (an
        // address ``toVa`` refused, or a blanked wire value) holds no
        // section rather than every comparison reading false and the
        // first row winning. ``address`` is fixed for the whole walk, so its
        // finite test is taken once before the loop (the rows' own answers are
        // fixed for the same walk); a non-finite address holds no section.
        if (!Number.isFinite(address) || !hasFiniteVaSection) {
          flash(MSG.JUMP_NO_BLOCK(hex(address, 8)));
          return;
        }
        if (va === null || va === undefined || !Number.isFinite(va)) {
          continue;
        }
        const offset = address - va;
        // ``size`` needs the finite guard ``va`` already has: a document
        // size past the double range (``10**400`` spelled digit for digit)
        // arrives as ``Infinity``, and ``offset < Infinity`` holds for
        // every address, so the first such row claimed every jump.
        if (offset < 0 || offset >= (Number.isFinite(size) ? size : 0)) {
          continue;
        }
        if (row.cells === undefined) {
          unloaded = name;
          continue;
        }
        const index = cellIndexForVa(row, address);
        if (index < 0) {
          continue;
        }
        setSection(name);
        setSelectedIndex(index);
        gridFocus.current?.(index);
        deferredJump.current = null;
        return;
      }
      if (unloaded !== null && deferredJump.current !== address) {
        // One deferred attempt per address: the cells are fetched and the
        // effect below retries when they land. A fetch that never lands (the
        // tab's own retry) falls through to the notice on the next attempt
        // rather than deferring forever.
        deferredJump.current = address;
        setSection(unloaded);
        coverage.ensureCells(unloaded);
        // Name the wait: the tab switch alone reads as a jump that landed
        // nowhere. Every other load here announces itself.
        flash(MSG.JUMP_LOADING_SECTION(unloaded));
        return;
      }
      deferredJump.current = null;
      flash(MSG.JUMP_NO_BLOCK(hex(address, 8)));
    },
    [coverage, flash, hasFiniteVaSection, sectionRanges],
  );

  // A deferred jump is a bare address, so it only means anything for the target
  // it was issued against. The retry below keys on `coverage.sections`, which a
  // target switch replaces, so a marker left behind by the previous target
  // resolved against the new one's rows and selected a block at that address
  // in a binary the reader never asked about. Declared first so the clear wins.
  useEffect(() => {
    deferredJump.current = null;
  }, [target]);

  // A jump deferred for cells that were not loaded: retried when the section
  // the address is in has them. The marker stays until then, so the retry
  // cannot defer itself a second time, and nothing is reported while the
  // section is still on its way (its own error line and Retry own that wait).
  useEffect(() => {
    const address = deferredJump.current;
    if (address === null) {
      return;
    }
    // The deferred retry asks jumpToAddress's own question: a VA-less
    // section holds nothing (never VA 0), and containment is the offset
    // test so a span past 2^53 cannot round the end past the jump.
    const loaded = Object.values(coverage.sections).some(
      (row) =>
        row.cells !== undefined &&
        row.va !== null &&
        row.va !== undefined &&
        Number.isFinite(row.va) &&
        Number.isFinite(address) &&
        address - row.va >= 0 &&
        address - row.va < (Number.isFinite(row.size) ? row.size : 0),
    );
    if (!loaded) {
      return;
    }
    deferredJump.current = null;
    jumpToAddress(address);
  }, [coverage.sections, jumpToAddress]);

  /** How many of the matched blocks are in the section on screen, or null when
   * the search index is not there or the section's cells are still loading. A
   * search spans the whole target, so the count beside the input says nothing
   * about the map under it: without this, a reader who switches to a section
   * the hits are not in reads a "12 matches" line over a wholly dimmed grid. */
  // Folded once per cells array, not once per section object or keystroke.
  // `active` is a fresh object on every sibling-cell merge (useCoverage spreads
  // rows), so keying on it re-folded 40k cells on a section switch that changed
  // no cell; `sectionMatches` used to fold inside the query memo too
  // The cells array identity is
  // the cells themselves: a reload replaces it, a merge keeps the loaded one.
  const foldedCellNames = useMemo(() => {
    const cells = active?.cells;
    if (cells === undefined) {
      return null;
    }
    return cells.map((cell) => foldCellName(cell.functions?.[0]));
  }, [active?.cells]);

  // One pass per keystroke serves both readers: the count beside the input
  // and Enter's first match in this section (below). Folding the scan into
  // the memo stops Enter re-walking the same 40k names to find what this
  // pass already counted.
  const sectionMatch = useMemo(() => {
    if (matchedFns === null || foldedCellNames === null) {
      return null;
    }
    let localCount = 0;
    let first = -1;
    for (let i = 0; i < foldedCellNames.length; i += 1) {
      const name = foldedCellNames[i];
      if (name !== undefined && matchedFns.has(name)) {
        localCount += 1;
        if (first < 0) {
          first = i;
        }
      }
    }
    return { count: localCount, first };
  }, [foldedCellNames, matchedFns]);
  const sectionMatches = sectionMatch?.count ?? null;

  /** What the search status line says, or null when no query is typed. The
   * index a search reads is target-wide and rides its own request, not the
   * cells' (see `ensureSearchIndex`), so a reader who types before it lands
   * got a blank line and an Enter that did nothing: the second arm says the
   * index is still coming rather than letting a typed query read as a query
   * that matched nothing, and the third names a failed fetch as failed, so
   * the next focus or keystroke retries it instead of repeating the lie. */
  const indexReady = coverage.searchIndexState === "ready";
  const searchStatus = useMemo(() => {
    if (query === "") {
      // Empty, not null: a null arm unmounted the live region on clear,
      // so the next query's first sentence had no region to carry it
      // (WCAG 4.1.3).
      return "";
    }
    if (!indexReady) {
      if (coverage.searchIndexState === "failed") {
        return `Searching for "${isolate(query)}": the function index could not be loaded.`;
      }
      return `Searching for "${isolate(query)}": loading the function index…`;
    }
    if (matchedNames === null) {
      return `Searching for "${isolate(query)}": loading the function index…`;
    }
    return searchSummary(matchedNames.size, sectionMatches, active?.name ?? null, query);
  }, [active?.name, coverage.searchIndexState, indexReady, matchedNames, query, sectionMatches]);

  /** The match count at the field's end, or null with no term or no index yet. */
  const matchCount =
    query === "" || !indexReady || matchedNames === null ? null : `${count(matchedNames.size)} ${plural(matchedNames.size, { one: "match", other: "matches" })}`;

  /** The section an address falls in, for a search result's own row. Every
   * section is a candidate, so this reads the same ranges `jumpToAddress`
   * does; an address no section claims is listed without one rather than
   * hidden, because a hit the map cannot select is still a hit. */
  const sectionOfAddress = useCallback(
    (va: number): string | null => {
      // ``va`` is fixed for the whole walk (see jumpToAddress); a
      // non-finite one is held by no section, and with no finite-VA row
      // every row is skipped by its own guard, so both answer null here.
      if (!Number.isFinite(va) || !hasFiniteVaSection) {
        return null;
      }
      for (const [name, base, size] of sectionRanges) {
        // Same rule ``jumpToAddress`` holds: a VA-less (or NaN-VA) section
        // holds no address -- ``?? 0`` filed it at VA 0, so a hit at a small
        // address was labelled with that section while the section holding
        // it was skipped once ``base + size`` rounded in a double. The
        // offset test needs no sum that can overflow a double, and NaN on
        // either side claims nothing rather than falling through.
        if (base === null || base === undefined || !Number.isFinite(base)) {
          continue;
        }
        const offset = va - base;
        if (offset >= 0 && offset < (Number.isFinite(size) ? size : 0)) {
          return name;
        }
      }
      return null;
    },
    [hasFiniteVaSection, sectionRanges],
  );

  const searchResults = useMemo(
    () =>
      matchedNames === null
        ? []
        : searchResultRows(
            matchedNames,
            coverage.searchIndex,
            sectionOfAddress,
            SEARCH_RESULT_LIMIT,
          ),
    [coverage.searchIndex, matchedNames, sectionOfAddress],
  );

  // The row `aria-activedescendant` and Enter both name, clamped to the list
  // that is on screen. The arrows and the reset sites keep `activeResult` in
  // step with the rows they walk, but the list is not derived from the term
  // alone: a live reload (`reload()` retires the index and refetches it) or a
  // section switch replaces `coverage.searchIndex` and `coverage.sections`
  // while the term and the walked row stand, so a rebuild that dropped a
  // match left the index pointing past the end of a shorter list. The id it
  // named was then carried by no row, which is the one thing
  // `searchResultOptionId` documents it cannot do, and Enter fell through the
  // `chosen === undefined` arm to the map's own first match — the exact row the
  // reader did not aim at. Clamping here rather than resetting makes the
  // invariant hold for every future path that rebuilds the list, not only for
  // the ones that also remember to clear the row.
  const activeRow =
    activeResult !== null && activeResult >= 0 && activeResult < searchResults.length
      ? activeResult
      : null;

  const onSearchKeyDown = (event: TargetedKeyboardEvent<HTMLInputElement>): void => {
    if (event.key === "Escape") {
      // Escape is the way out of a search box everywhere else, and here it had
      // to be hunted for the Clear button: the typed term, the result list and
      // the dimming on the map all clear together.
      if (query !== "") {
        event.preventDefault();
      }
      clearSearch();
      return;
    }
    // The list's own navigation, which the combobox role promises and which a
    // pointer-only list did not: without it a keyboard user who has not
    // pressed Enter has no way to reach a match beyond the first
    // (WCAG 2.1.1). Down opens the list on an unopened one, so the arrow key
    // is the whole affordance a reader needs to discover.
    if (event.key === "ArrowDown" || event.key === "ArrowUp") {
      const rows = searchResults.length;
      if (rows === 0) {
        return;
      }
      event.preventDefault();
      setResultsOpen(true);
      const step = event.key === "ArrowDown" ? 1 : -1;
      setActiveResult((current) => {
        if (current === null) {
          return event.key === "ArrowDown" ? 0 : rows - 1;
        }
        // Wraps, like the section tab row: the list is a ring, not a queue.
        return (current + step + rows) % rows;
      });
      return;
    }
    if (event.key !== "Enter") {
      return;
    }
    // A row the arrow keys walked to is the one Enter picks. A listbox's
    // contract is that the active option is the selection, so Enter has to
    // take it; falling through to the map's own first match would answer a
    // keypress the reader aimed at one row with a different one.
    if (resultsOpen && activeRow !== null) {
      const chosen = searchResults[activeRow];
      if (chosen !== undefined) {
        event.preventDefault();
        setResultsOpen(false);
        setActiveResult(null);
        jumpToAddress(chosen.va);
        return;
      }
    }
    if (matchedNames === null) {
      // The Enter that has nothing to jump to says so, rather than leaving the
      // keypress with no effect beside a line that has not counted the matches
      // yet.
      if (trimmedQuery !== "") {
        flash(`The function index is still loading; press Enter again for "${isolate(trimmedQuery)}".`);
      }
      return;
    }
    // The section on screen wins over the target-wide set, whose iteration order
    // is whatever order the index was served in: taking its first entry could
    // put the hit in a sibling, and Enter then switched tabs away from the
    // section the reader was reading. Within the section the cell order is the
    // map's own top-to-bottom order.
    const local = sectionMatch?.first ?? -1;
    // A jump answers the search, so the list that offered it closes: left
    // open, it covers the head of the detail panel the jump just filled.
    setResultsOpen(false);
    setActiveResult(null);
    if (local >= 0) {
      panelReturnFocus.current = local;
      setSelectedIndex(local);
      gridFocus.current?.(local);
      return;
    }
    // Otherwise the lowest address among the matches, so the jump lands where
    // the reader's eye would start on the lattice. One linear pass keeps the
    // lowest addressed name (a name with no finite VA ranks after every
    // addressed one, and ties keep the first seen, as the stable sort did):
    // sorting every match to read its first element was O(n log n) plus a
    // ``vaOf`` lookup per comparison on every Enter, against O(n) here.
    // ``Infinity - Infinity`` is NaN and a NaN VA from ``toVa`` poisons a
    // subtraction comparator the same way, so ``vaOf`` nulls a non-finite VA
    // and the comparison stays three-way rather than a subtraction a sort
    // reads as "equal" whenever the magnitudes collide.
    const vaOf = (name: string): number | null => {
      const entry = coverage.searchIndex[name];
      if (entry === undefined) {
        return null;
      }
      const va = toVa(entry.va);
      return Number.isFinite(va) ? va : null;
    };
    let first: string | undefined = undefined;
    let firstVa: number | null = null;
    for (const name of matchedNames) {
      const va = vaOf(name);
      if (va === null) {
        if (first === undefined) {
          first = name;
        }
        continue;
      }
      if (firstVa === null || va < firstVa) {
        first = name;
        firstVa = va;
      }
    }
    if (first === undefined) {
      flash("Search matched nothing in this target.");
      return;
    }
    const entry = coverage.searchIndex[first];
    if (entry === undefined) {
      flash(`"${isolate(first)}" is not at an address this map can select.`);
      return;
    }
    jumpToAddress(toVa(entry.va));
  };

  // Reset a typed search: the term, the open list and the picked row go
  // together. The field Clear, Escape, the map dim caption and the results
  // head all read this one reset, so the spellings of clear-the-search
  // cannot drift apart.
  const clearSearch = (): void => {
    setQuery("");
    setResultsOpen(false);
    setActiveResult(null);
  };

  const toggleFilter = (key: string): void => {
    setFilters((current) => {
      if (key === "all") {
        return new Set<string>();
      }
      const toggled = new Set(current);
      if (toggled.has(key)) {
        toggled.delete(key);
      } else {
        toggled.add(key);
      }
      return toggled;
    });
  };

  const onTarget = (next: string): void => {
    writeStored(TARGET_KEY, next);
    // A query belongs to the binary it was typed for: keeping it would dim the
    // whole new map against a name that does not exist there.
    clearSearch();
    setSelectedIndex(null);
    setTarget(next);
    // Confirmation that the switch happened: the map area replaces itself with
    // a loading sentence, but a sighted reader who picked from the dropdown
    // had only the dropdown's own text to confirm it, and a slow load left
    // the old map's replacement ambiguous. The transient notice names the
    // target now loading; the map's own live region says when it lands.
    flash(`Loading ${isolate(next)}.`);
  };

  /** Where a selection leaves the reader in a window too small to dock the panel.
   *
   * The panel is under the map, so there a tap selected a block whose detail
   * was below the fold: the tap looked like it did nothing at all. The panel is
   * brought into view only when less than its head is on screen, so a docked
   * one and the arrow-key walk (which scrolls the map on every move) are
   * untouched, and the scroll is instant under `prefers-reduced-motion`.
   *
   * The gate is the selection itself, not the parent function: a block that no
   * function contains — a data block, or a section whose symbol inventory does
   * not cover every byte — selects exactly as a matched one does, and tying
   * the scroll to `panes.fn` left every such tap scrolling nothing. */
  useEffect(() => {
    if (selectedIndex === null) {
      return;
    }
    const panel = document.querySelector<HTMLElement>("#panel");
    if (panel === null) {
      return;
    }
    const box = panel.getBoundingClientRect();
    if (box.top < window.innerHeight - PANEL_HEAD_PX && box.bottom > 0) {
      return;
    }
    const smooth = window.matchMedia?.("(prefers-reduced-motion: reduce)").matches !== true;
    panel.scrollIntoView({ behavior: smooth ? "smooth" : "auto", block: "start" });
  }, [selectedIndex]);

  // Clicking the block already open closes it, which is the one way back from
  // the detail panel to the whole map. Without it the only ways out were a
  // section or target switch: a reader who mis-clicked a block, or finished
  // reading one, had nothing to press to dismiss the panel and no clue that
  // switching tabs was the intended escape. Every other panel here leaves on a
  // click outside or on Escape, so this was the one dead end in the flow.
  const onGridSelect = useCallback((index: number): void => {
    setSelectedIndex((current) => {
      const next = current === index ? null : index;
      // Remember the cell that opened the panel so its Close can return
      // focus to the map cell (WCAG 2.4.3); a toggle-off clears it.
      panelReturnFocus.current = next;
      return next;
    });
  }, []);

  // A target list that failed to load is the failure, not an empty project:
  // the error names the cause, and an empty-state card beside it telling the
  // reader to build documents that may well exist contradicts it.
  const noTargets = targetReady && targets.length === 0 && loadError === null;

  /** Re-run the read the error line is reporting. The target list and the
   * section data are separate requests and a reader cannot tell from the line
   * which one failed, so the line's retry answers for the one the shell
   * actually holds: the list when `/api/targets` was refused, everything
   * otherwise. */
  const retryFailedLoad = useCallback((): void => {
    if (loadError !== null || targets.length === 0) {
      // A retry supersedes any load still in flight: aborting the previous
      // controller cancels its fetch, and the fresh signal it replaces it
      // with means a late answer from that load can no longer clear a newer
      // load's error or overwrite its list.
      targetsControl.current?.abort();
      targetsControl.current = new AbortController();
      loadTargets(targetsControl.current.signal);
      return;
    }
    coverage.reload();
  }, [coverage, loadError, loadTargets, targets.length]);

  /** What a rebuild refreshes: the target list as well as the map. A rebuild
   * can add a target, and the first live read beside an empty
   * dashboard (or a Regenerate pressed on its empty state) adds every one: a
   * list read once at load kept the empty state up over the new documents
   * until the page was reloaded by hand. The stream is opened once the list
   * has answered, not once a target is chosen, so that empty state hears it. */
  const { reload: reloadCoverage } = coverage;
  const onDbUpdated = useCallback((): void => {
    // A rebuild supersedes any target load still in flight, exactly as a
    // retry does: the previous controller is aborted and a fresh one issued,
    // so the older load's late answer cannot overwrite this newer list.
    targetsControl.current?.abort();
    targetsControl.current = new AbortController();
    loadTargets(targetsControl.current.signal);
    reloadCoverage();
  }, [loadTargets, reloadCoverage]);
  const { reload, busy } = useLiveReload({
    enabled: targetReady && loadError === null,
    onDbUpdated,
    // A regen failure is the failure the reader waited minutes for: it
    // must not expire unseen under the transient-notice timer, so it
    // holds like the success beside it until dismissed or replaced.
    onNotice: showNotice,
    onFailure: flashPersistent,
    onDone: flashPersistent,
  });

  // Potato Mode reads `search` and a comma-joined `filter`, so the link carries
  // the reader's position across instead of dropping them on the default view.
  const potatoHref = useMemo(
    () => potatoUrl({ target, section, search: query, filters, idx: selectedIndex }),
    [filters, query, section, selectedIndex, target],
  );

  // The Regenerate button's name and reason, hoisted out of the JSX so the
  // two do not nest: busy first, then the portable refusal, then the run.
  let regenLabel = "Regenerate coverage data";
  let regenTitle = "Re-run the coverage analysis. Takes minutes.";
  if (busy) {
    regenLabel = MSG.REGEN_IN_PROGRESS;
    regenTitle = MSG.REGEN_IN_PROGRESS;
  } else if (portable) {
    regenLabel = "Regenerate coverage data (unavailable in portable mode)";
    regenTitle = "Unavailable: this dashboard serves read-only portable snapshots.";
  }

  /** What the map area is doing, for the live region above it. A section
   * switch and a lazy cell load both replace the canvas with no focusable
   * element, so without this the only signal that anything happened is the
   * pixels changing. */
  const failure = loadError ?? coverage.error ?? (coverage.searchIndexError === null ? null : `${coverage.searchIndexError} (the function index could not be loaded)`);
  const mapStatus = describeMapArea(
    noTargets,
    unreadable.length > 0,
    failure,
    active,
    coverage.cellError,
    filters,
  );
  /** The selected target's own document, when it is one the server could not
   * read: a target the project config declares is still listed, and its map
   * area says why it is empty instead of asking for a build that ran. */
  const targetUnreadable = unreadable.find((doc) => doc.target === target) ?? null;
  /** The other broken documents, named above a map that does draw. */
  const otherUnreadable = unreadable.filter((doc) => doc !== targetUnreadable);
  const sectionEmpty =
    failure === null && !coverage.loading && target !== "" && names.length === 0;
  /** The map area is a loading line whose height is not the map's. Whatever
   * sits under it (the legend, and the panel once the layout stacks below
   * `lg`) would jump down when the map lands, which Lighthouse scores as
   * layout shift, so it stays out of the flow until then. */
  const mapPending =
    !noTargets &&
    !sectionEmpty &&
    (active === null
      ? failure === null
      : active.cells === undefined && coverage.cellError?.section !== active.name);
  /** No section will draw: the project is empty, the target has no document,
   * or the read failed before any section arrived. The filter pills, the
   * legend and the detail panel all describe a map, so with none to describe
   * they are controls that do nothing and a key to nothing. */
  const blank = active === null && !mapPending;
  /** The summary above the map is still a loading line. It grows by a figure
   * and a wrapped sentence when `/stats` answers, and its filter pills gain
   * their counts and wrap onto another row, so a loading line under it would
   * move twice. Hold the map and stacked details until the summary settles,
   * including when cells arrive before stats. Summary errors release the map. */
  const holdMapArea =
    !blank &&
    active !== null &&
    target !== "" &&
    coverage.stats === null &&
    coverage.statsError === null;

  return (
    <>
      <a
        href="#main-content"
        className="skip-link sr-only focus:not-sr-only focus:absolute focus:start-2 focus:top-2 focus:z-30 focus:rounded-control focus:border focus:border-control-line focus:bg-surface focus:px-3 focus:py-2 focus:text-data"
      >
        Skip to main content
      </a>
      <header
        ref={topbarRef}
        // Pinned only where it is one row tall. A narrow viewport wraps the
        // tabs, the search and the actions into a block that can take half
        // the screen, and a sticky block that size scrolls the map out from
        // under the reader who is trying to read it.
        className="topbar z-20 flex flex-wrap items-center gap-x-5 gap-y-3 border-b border-border bg-surface px-4 py-3 lg:sticky lg:top-0 lg:px-6"
      >
        {/* Below `sm` the tabs take a row of their own from the first frame:
            beside the wordmark, a target with several sections wrapped them
            onto a new row when the list arrived and pushed the page down. */}
        <div className="flex min-w-0 flex-col items-start gap-x-5 gap-y-3 sm:flex-row sm:flex-wrap sm:items-center">
          <div className="flex items-center gap-2">
            <Mark />
            <h1 className="title m-0 font-display text-lede leading-title tracking-tight">recoverage</h1>
          </div>
          {/* A tablist, not a row of toggle buttons: the section tabs select
              what the ONE panel below them shows, and the pattern pairs the
              active tab's state with the `tabpanel` the map is. */}
          <div
            ref={sectionTabRef}
            // min-h-8.5 is one row of tabs (a 24px tab, the padding and the
            // border), held before the section list arrives so the topbar does
            // not grow under the reader when it does (CLS).
            className={cn(
              "tabs flex min-h-8.5 flex-wrap gap-0.5 rounded-control border border-border bg-surface-2 p-0.5",
              // Its height is held while the sections load. The empty frame is
              // not drawn: it is a stub beside the wordmark.
              names.length === 0 && (blank ? "hidden" : "invisible"),
            )}
            role="tablist"
            aria-label="Sections"
            aria-orientation="horizontal"
          >
            {names.map((name) => {
              const current = name === section;
              return (
                <Button
                  key={name}
                  variant="ghost"
                  size="sm"
                  rounded="chip"
                  font="mono"
                  className="tab-btn data-active:border-border-strong data-active:bg-surface"
                  active={current}
                  role="tab"
                  id={`section-tab-${name}`}
                  aria-selected={current}
                  // Roving tabindex: one stop for the whole row, and the arrow
                  // keys move within it, which is what a tablist promises
                  // (WCAG 2.1.1).
                  tabIndex={current ? 0 : -1}
                  aria-controls="section-panel"
                  onMouseEnter={() => coverage.ensureCells(name)}
                  // Automatic activation (APG tabs): focus selects, as the
                  // arrow-key handler above does.
                  onFocus={() => {
                    if (name !== section) { setSection(name); setSelectedIndex(null); }
                    coverage.ensureCells(name);
                  }}
                  onClick={() => {
                    setSection(name);
                    setSelectedIndex(null);
                  }}
                  onKeyDown={(event) => onSectionTabKeyDown(event, name)}
                >
                  {name}
                </Button>
              );
            })}
          </div>
        </div>
        <div className="flex min-w-0 grow flex-wrap items-start gap-x-3 gap-y-3 sm:justify-end">
          {/* The search column may shrink and the rows wrap: the body clips
              horizontal overflow, so a row that cannot break at 320 CSS px
              (WCAG 1.4.10) would lose its last control with no scroll
              position that brings it back. */}
          <div
            // One width with and without a term. The field's own width counted
            // the room for the match count, and the row wrapped at 1280px.
            className="search relative flex w-full min-w-0 grow flex-col gap-1 sm:w-56 xl:max-w-80"
            ref={searchBoxRef}
            // Nothing to search: no target was served, or the list failed.
            hidden={noTargets || loadError !== null}
          >
            <div className="search-row flex flex-wrap items-center gap-1.5">
              {/* A real <label>: the hint inside the field is gone once a reader types
                  (WCAG 3.3.2), and the name is this element's own text so the
                  two cannot drift apart (WCAG 2.5.3). Visually hidden so the
                  topbar keeps its one-row shape. */}
              <label className="sr-only" for="search-input">
                Search functions by name or address
              </label>
              <div className="search-box relative min-w-0 grow">
                <span className="pointer-events-none absolute inset-y-0 start-2.5 flex items-center text-text-faint">
                  <Icon name="search" />
                </span>
                <input
                  ref={searchInputRef}
                  id="search-input"
                  type="text"
                  className="search-field min-h-8 w-full min-w-0 rounded-control border border-control-line bg-surface ps-8 pe-2 text-data text-text hover:border-control-line-hover"
                  // With a term typed, `data-filled` widens the end padding so
                  // the text stays clear of the count and Clear drawn there
                  // (`search-field`).
                  data-filled={query === "" ? undefined : ""}
                  placeholder="Function name or address"
                  value={query}
                  // The editable-combobox pattern (ARIA 1.2): the field owns the
                  // list, the arrows walk it, and the row the reader is on is
                  // named by `aria-activedescendant` rather than by focus. A
                  // plain text field announced nothing about the list at
                  // all, so a screen-reader user had no way to know matches
                  // existed or how many (WCAG 4.1.2).
                  role="combobox"
                  aria-expanded={resultsOpen && searchResults.length > 0}
                  // Only while the list is in the DOM. The `SearchResults`
                  // element renders only when `resultsOpen`, so naming it
                  // unconditionally left `aria-controls` pointing at an id
                  // that did not exist for as long as the field was collapsed
                  // — a dangling reference a screen reader either ignored or
                  // announced as an empty popup. `aria-expanded="false"` is
                  // what conveys the closed state (ARIA 1.2 combobox pattern;
                  // WCAG 4.1.2).
                  aria-controls={resultsOpen && searchResults.length > 0 ? "search-results-list" : undefined}
                  // `aria-owns` is the other half of the ARIA 1.2 combobox
                  // contract: the listbox is a DOM sibling (a child of the
                  // search box, outside the field's own subtree), so without
                  // it a screen reader in browse mode has no tree path from
                  // the combobox to its options and `aria-expanded` alone
                  // names a popup it never surfaces in the virtual buffer
                  // (WCAG 4.1.2). `aria-controls` already names it; `owns`
                  // is what places it under the combobox.
                  aria-owns={resultsOpen && searchResults.length > 0 ? "search-results-list" : undefined}
                  aria-autocomplete="list"
                  aria-activedescendant={resultsOpen && activeRow !== null ? searchResultOptionId(activeRow) : undefined}
                  // `onInput`: Preact without its compat layer leaves
                  // `onChange` as the native event, which a text field fires on
                  // Enter or blur and never while the reader types.
                  onInput={(event) => {
                    coverage.ensureSearchIndex();
                    setQuery(event.currentTarget.value);
                    setResultsOpen(true);
                  // A new term is a new list; the row the arrows were on belonged to the old one.
                    setActiveResult(null);
                  }}
                  onFocus={() => {
                    coverage.ensureSearchIndex();
                    setResultsOpen(true);
                  }}
                  // The list is an overlay on the map, so focus leaving the box
                  // for anything outside it puts the map back. The rows are
                  // not tab stops, so this fires on leaving the widget itself.
                  onBlur={(event) => {
                    const { relatedTarget: next } = event;
                    const box = searchBoxRef.current;
                    if (next instanceof Node && box !== null && box.contains(next)) {
                      return;
                    }
                    setResultsOpen(false);
                    setActiveResult(null);
                  }}
                  onKeyDown={onSearchKeyDown}
                />
                {/* The count and Clear sit inside the field, so typing costs
                    the topbar no row: beside it, Clear wrapped onto a line of
                    its own at the field's full width. The count is hidden from
                    assistive technology; the live region above says it, with
                    the guidance this abbreviates. */}
                {matchCount === null ? null : (
                  <span
                    className="search-count pointer-events-none absolute inset-y-0 end-9 font-mono text-micro tabular-nums text-text-muted"
                    aria-hidden="true"
                  >
                    {matchCount}
                  </span>
                )}
                {query !== "" && (
                  <Button
                    className="absolute inset-y-0 end-0"
                    variant="ghost"
                    size="icon"
                    aria-label="Clear search"
                    title="Clear search"
                    onClick={() => {
                      clearSearch();
                      searchInputRef.current?.focus();
                    }}
                  >
                    <Icon name="x" />
                  </Button>
                )}
              </div>
            </div>
            {/* The live region stays in the tree while the query is empty: a
                status element inserted together with its text is announced by
                some screen readers and dropped by others (WCAG 4.1.3). It is
                read, not seen: a visible line here grew the sticky topbar on
                the first keystroke and pushed the map down. Sighted readers
                get the same sentence at the head of the match list, and the
                count inside the field while the list is closed. */}
            <div className="sr-only" role="status" aria-live="polite">
              {searchStatus}
            </div>
            {resultsOpen && searchStatus !== "" && (
              <SearchResults
                status={searchStatus}
                results={searchResults}
                total={matchedNames?.size ?? 0}
                section={active?.name ?? null}
                activeIndex={activeRow}
                listId="search-results-list"
                optionId={searchResultOptionId}
                onPick={(result) => {
                  setResultsOpen(false);
                  setActiveResult(null);
                  jumpToAddress(result.va);
                }}
                onRetry={coverage.searchIndexState === "failed" ? () => coverage.ensureSearchIndex() : undefined}
              />
            )}
          </div>
          <div className="actions flex flex-wrap items-center gap-x-4.75 gap-y-1.5 max-sm:w-full">
            <div className="flex min-w-0 flex-wrap items-center gap-1.5 max-sm:w-full">
              {/* Rendered while the target list loads, disabled, and as wide as
                  its row allows below `sm`: sized to its longest option, the
                  arrival of the list moved the buttons after it onto or off a
                  second line on a phone and the page with them (CLS). At 200%
                  text the button takes a line of its own, so the name stays
                  readable. A list that loaded empty, or failed to load,
                  removes it. */}
              {!noTargets && loadError === null && (
                <div className="relative min-w-0 max-sm:grow max-sm:basis-36">
                <select
                  className="min-h-8 w-full min-w-0 max-w-full cursor-pointer appearance-none rounded-control border border-control-line bg-surface ps-3 pe-8 font-mono text-micro text-text hover:border-control-line-hover"
                  aria-label="Target binary"
                  value={target}
                  disabled={targets.length === 0}
                  onChange={(event) => onTarget(event.currentTarget.value)}
                >
                  {targets.length === 0 ? (
                    <option value="">Loading targets…</option>
                  ) : (
                    targets.map((entry) => (
                      <option key={entry.id} value={entry.id} dir="auto">
                        {entry.name}
                      </option>
                    ))
                  )}
                </select>
                <span className="pointer-events-none absolute inset-y-0 end-2 flex items-center text-text-muted">
                  <Icon name="chevron-down" />
                </span>
                </div>
              )}
              <Button
                // "Regenerate" leads the accessible name (WCAG 2.5.3), and it is
                // the honest name for what the click runs: rebrew's catalog
                // analysis, for minutes at a time.
                aria-label={regenLabel}
                title={regenTitle}
                // Under a minute-scale run the button must leave the tab order
                // while keeping a visible busy state: a keep-focusable button
                // invites a second click and a second pipeline, and the
                // progress is announced by the topbar status, not by focus.
                // In portable mode the server always refuses the run, so the
                // button is disabled rather than inviting a click that can only
                // fail: it stays visible (no layout shift) and the title names
                // why it is off.
                disabled={busy || portable}
                aria-busy={busy ? true : undefined}
                onClick={reload}
              >
                {busy ? MSG.REGEN_IN_PROGRESS : "Regenerate"}
              </Button>
            </div>
            {/* Pulled out by a link's own padding, so the words and not their
                empty boxes stand on the page's margin. */}
            <div className="-mx-3.25 flex flex-wrap items-center gap-1.5">
              <a
                className={cn(controlVariants({ variant: "ghost" }), "no-underline")}
                href={potatoHref}
                title="Potato Mode: this view as plain server-rendered HTML, with no JavaScript"
                // Potato Mode replaces the dashboard in this tab, so the
                // frame word travels in the accessible name alone (WCAG 3.2.5).
                aria-label="Potato Mode (opens in this tab)"
              >
                Potato Mode
              </a>
              <Button
                variant="ghost"
                aria-label={`Switch to the ${otherTheme} theme`}
                onClick={() => {
                  setPinned(otherTheme);
                  writeStored(THEME_KEY, otherTheme);
                }}
              >
                {otherTheme === "dark" ? "Dark theme" : "Light theme"}
              </Button>
            </div>
          </div>
        </div>
      </header>

      {/* `tabIndex={-1}` below is the skip link's target: `<main>` is not
          focusable by default, so activating the link moved the reading
          position without moving the focus ring, and the next Tab landed on a
          control somewhere inside the page with nothing focused to announce as
          its start (WCAG 2.4.1). A programmatic destination only, so it is not
          a tab stop. */}
      <main
        // Bottom padding only while the fixed notice floats over the foot of
        // the viewport: the notice is out of flow, so without reserved space
        // it covers the panel's last lines (and the page's) at the moment the
        // reader scrolls there to read what the notice is about. Reserved
        // only while shown, so no blank tail is left after it expires.
        className={cn(
          "flex flex-col gap-6 px-4 py-5 lg:px-6",
          notice !== null && "pb-24",
        )}
        id="main-content"
        tabIndex={-1}
      >
        {/* The tabpanel the section tabs control: the map and everything that
            describes it. The tab row is outside it so the panel is the one
            thing a tab switch replaces. */}
        <div
          className="flex min-w-0 flex-col gap-5"
          id="section-panel"
          role="tabpanel"
          // The tab that selected this panel names it (WCAG 4.1.2): the one the panel SHOWS
          // (`active`), not the requested `section`, which moves first on a switch.
          aria-labelledby={active !== null && names.includes(active.name) ? `section-tab-${active.name}` : undefined}
          aria-label={active !== null && names.includes(active.name) ? undefined : "Coverage map"}
        >
          {/* The topbar, which names the target, is not printed. */}
          {target !== "" && (
            <p className="m-0 hidden font-mono text-data print:block">
              recoverage: {targets.find(({ id }) => id === target)?.name ?? target}
            </p>
          )}
          {!blank && (
            <StatsStrip
              stats={coverage.stats}
              error={coverage.statsError}
              onRetry={coverage.retryStats}
              loading={coverage.loading || holdMapArea}
              section={active?.name ?? null}
              filters={filters}
              onToggleFilter={toggleFilter}
            />
          )}
          {/* Always mounted, like the search status: a finished regen or a
              jump that found nothing has to be announced (WCAG 4.1.3). Empty,
              it is visually nothing. Shown, it floats over the foot of the
              viewport rather than sitting above the map: in the flow it pushed
              the map down when it arrived and pulled it back up four seconds
              later, under a reader who was reading it. While a regen runs the
              copy says so and is never dismissed mid-run: the confirmation
              after it leaves is the REGEN_DONE notice. */}
          <div
            className={
              notice === null
                ? "sr-only"
                : "fixed inset-x-4 bottom-4 z-30 mx-auto flex max-w-prose items-center gap-3 rounded-panel border border-border bg-live-soft px-4 py-3 text-data text-text shadow-lift"
            }
            role="status"
            aria-live="polite"
            aria-busy={busy ? "true" : undefined}
            onMouseEnter={notice === null ? undefined : onNoticeEnter}
            onMouseLeave={notice === null ? undefined : onNoticeLeave}
            // The bubbling pair, for the Dismiss button inside: native `focus`
            // and `blur` never reach this element.
            onFocusIn={notice === null ? undefined : onNoticeEnter}
            onFocusOut={notice === null ? undefined : onNoticeLeave}
          >
            <span className="min-w-0">{notice ?? ""}</span>
            {notice !== null && notice !== MSG.REGEN_IN_PROGRESS && (
              <Button
                variant="ghost"
                size="icon"
                className="ms-auto shrink-0"
                aria-label="Dismiss notice"
                title="Dismiss"
                onClick={dismissNotice}
              >
                <Icon name="x" />
              </Button>
            )}
          </div>
          {/* Over a map that is still drawn, a failed reload is a line above
              it. With no map, the map area itself carries the failure and its
              Retry, and a second copy here would say it twice. */}
          {!noTargets && otherUnreadable.length > 0 && (
            <UnreadableNotice documents={otherUnreadable} />
          )}
          {failure !== null && !blank && (
            <p
              className="m-0 flex flex-wrap items-center gap-3 rounded-panel border border-border bg-fail-soft px-4 py-3 text-data text-st-fail"
              role="alert"
            >
              <span className="min-w-0">
                <Message text={failure} />
              </span>
              {/* Re-runs the read that failed: the target list when that is
                  what was refused, the current section's data otherwise. */}
              <Button size="sm" onClick={retryFailedLoad}>
                Retry
              </Button>
            </p>
          )}
          {/* The map area's own live region, mounted for the life of the shell.
              A section switch, a lazy cell load and a failed cell load each
              replace the map, and this region exists before the write
              (WCAG 4.1.3). */}
          <p className="sr-only" role="status" aria-live="polite">
            {mapStatus}
          </p>
          {!holdMapArea && (
            <MapArea
              sectionNames={names}
              onSelectSection={(next) => {
                setSection(next);
                setSelectedIndex(null);
              }}
              noTargets={noTargets}
              unreadable={unreadable}
              targetUnreadable={targetUnreadable}
              target={target}
              coverage={coverage}
              active={active}
              sectionEmpty={sectionEmpty}
              portable={portable}
              loadError={failure}
              onRetry={retryFailedLoad}
              onRegenerate={reload}
              regenBusy={busy}
              filters={filters}
              matchedFns={matchedFns}
              selectedIndex={selectedIndex}
              activeFn={panes.fnKey}
              view={view}
              onView={setView}
              onSelect={onGridSelect}
              onClearFilters={() => toggleFilter("all")}
              onClearSearch={clearSearch}
              onGridReady={(focus) => {
                gridFocus.current = focus;
              }}
            />
          )}
        </div>
        {!blank && (
          <CoveragePanel
            section={active}
            cellIndex={selectedIndex}
            panes={panes}
            target={target}
            parentVaFor={parentVaFor}
            onJumpToAddress={jumpToAddress}
            onRetry={() => {
              setPanelReload((n) => n + 1);
            }}
            onClose={() => {
              setSelectedIndex(null);
              const back = panelReturnFocus.current;
              panelReturnFocus.current = null;
              if (back !== null) {
                gridFocus.current?.(back);
              }
            }}
            hidden={mapPending || holdMapArea}
          />
        )}
      </main>
    </>
  );
}

