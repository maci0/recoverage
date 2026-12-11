/* oxlint-disable @rikalabs/no-placeholder-implementation -- every
   `MSG.*PLACEHOLDER` below is a user-facing pane message from the shared MSG
   vocabulary ("(no disassembly for this block)"), not an unimplemented stub. */

import { useEffect, useRef, useState } from "preact/compat";

import { fetchAsm, fetchFunction, fetchTextSafe, type FunctionDetail, type Section } from "@/api";
import type { OriginalBinary } from "@/hooks/useOriginalBinary";
import { formatBytes, inspectBytes, type InspectorItem } from "@/lib/bytes";
import { MSG, errorMessage, extractDocs, hex, sourceFileUrl, toVa } from "@/lib/format";

/** The selected block's detail panes.
 *
 * One effect owns the whole flow: resolve the cell, fetch the function, fetch
 * its C source and its disassembly, and slice the original binary. Every fetch
 * shares one AbortController, because a newer selection supersedes an older one
 * and a superseded request that still writes would land the previous
 * function's panes on top of the current one. */

export type Panes = {
  fn: FunctionDetail | null;
  /** The selected cell's function name (or VA spelling), for the map outline. */
  fnKey: string | number | null;
  source: string;
  docs: string | null;
  asm: string;
  bytes: string;
  inspector: Array<InspectorItem> | null;
};

const IDLE: Panes = {
  fn: null,
  fnKey: null,
  source: MSG.SELECT_FUNCTION,
  docs: null,
  asm: MSG.ASM_PLACEHOLDER,
  bytes: MSG.SELECT_FUNCTION,
  inspector: null,
};

export type SelectionInput = {
  target: string;
  section: string;
  sections: Record<string, Section>;
  cellIndex: number | null;
  dll: OriginalBinary;
};

/** Hex-spelling gates for `vaDeltaFromSection`, hoisted so they compile once
 * instead of on every global selection's delta. */
const HEX_PREFIX_RE = /^0[xX][0-9a-fA-F]+$/u;
const HEX_BODY_RE = /^[0-9a-fA-F]+$/u;

/** `address - sectionBase` with the subtraction done before any double rounding.
 *
 * `toVa` parses a hex string through `parseInt`, so a VA past 2^53 comes back
 * as the nearest double (`0x2000000000000010` -> `0x2000000000000000`), and
 * subtracting two such doubles collapses the difference the slice is priced
 * on to 0: the pane then reads at `fileOffset` instead of `fileOffset + 16`
 * and labels the wrong bytes with the global's address. The string arm is
 * what globals carry (`vaStart`), so parse the spelling as a `BigInt` and
 * subtract in integers; the delta is a section offset, back in `Number`
 * range whenever the slice could land inside the file. The number arm has
 * already crossed JSON as a double, so its rounding is upstream of here and
 * stays. A string `toVa` cannot spell (`NaN`) falls back to the double
 * subtraction, which yields `NaN` and the same no-slice verdict `sliceAt`
 * gives either way. */
function vaDeltaFromSection(
  addressRaw: string | number,
  address: number,
  sectionBase: number,
): number {
  // oxlint-disable-next-line anti-slop/no-runtime-typeof -- the VA parameter is exactly "hex string | number" from the document; only the string arm still carries the digits a double would round away
  if (typeof addressRaw !== "string" || !Number.isInteger(address) || !Number.isInteger(sectionBase)) {
    return address - sectionBase;
  }
  const text = addressRaw.trim();
  const negative = text.startsWith("-");
  const signed = negative || text.startsWith("+");
  const body = signed ? text.slice(1) : text;
  let digits: string | null = null;
  if (HEX_PREFIX_RE.test(body)) {
    digits = body;
  } else if (HEX_BODY_RE.test(body)) {
    digits = `0x${body}`;
  }
  if (digits === null) {
    return address - sectionBase;
  }
  const magnitude = BigInt(digits);
  return Number((negative ? -magnitude : magnitude) - BigInt(sectionBase));
}

/** The cell covering *va* in *section*, or -1.
 *
 * `end` is EXCLUSIVE: a cell's size is `end - start` (the slice in
 * `useSelection` below and rebrew's grid, which writes `cur = cell_end` for the
 * next cell, so the two abut), so a test reading it as inclusive returns the
 * PREVIOUS cell for every address on a cell boundary — which is what a
 * function's entry VA is, so every search hit and every parent-function link
 * opened the block before the one named. */
/** Sorted-`cells` arrays already verified by `cellIndexForVa`, keyed by array
 * identity: the memo the verification scan below buys when the same `cells`
 * array is looked up again (every search jump and deferred retry against one
 * loaded section), at zero cost for a first look. A `WeakSet`, so an array the
 * payload dropped is collected with its entry rather than pinned. Only a
 * VERIFIED array is stored: an unsorted array re-scans (and re-falls-back)
 * every call. Identity alone cannot prove the array still holds what was
 * verified — an in-place edit (a replaced element object, a pushed cell)
 * keeps the identity and unsorts it, and the search then answers -1 where
 * the linear scan answers the covering cell (proven by mutating a verified
 * array in the bun driver in `tests/test_release.py`). The memo therefore
 * records the verified length and the first/last cell identities beside the
 * array, and a hit is trusted only when all three still match; any in-place
 * change re-verifies, so the fast path can never outlive the premise it was
 * filed under. A mid-array element swap keeping length and endpoints is the
 * one spelling this fingerprint cannot see — and it is also the spelling no
 * caller produces: `useCoverage.merge` builds a fresh map per payload and
 * never mutates a loaded `cells` array. (Ceiling: a fingerprint over every
 * element would be the O(n) scan the memo exists to skip; the upgrade path,
 * if a mutating caller ever appears, is to drop the memo, not widen it.) */
const sortedCells = new WeakMap<
  Array<{ start: number; end: number }>,
  { length: number; first: unknown; last: unknown }
>();

export function cellIndexForVa(section: Section | undefined, va: number): number {
  const cells = section?.cells;
  // A section with no VA has no base to relativize an address against:
  // `?? 0` filed it at VA 0, so a small jump address matched section
  // OFFSETS as if they were addresses (App.tsx guards the same spelling
  // before calling here, but the helper is exported and must not invent
  // the base its callers refuse). No base, no cell.
  const base = section?.va;
  if (cells === undefined || base === null || base === undefined || Number.isNaN(base)) {
    return -1;
  }
  const relative = va - base;
  // Binary-search for the last cell starting at or before the address and
  // check its end: O(log n) over a 40k-cell `.text` per jump, where the
  // linear scan was O(n). The end stays exclusive, so a miss between cells
  // or past the last end still matches nothing. The premise is sorted
  // starts, and it is VERIFIED on the array at hand rather than assumed:
  // the server accepts unsorted cells (`documents._check_cells` judges
  // overlap on sorted intervals and says "order itself is not a
  // correctness condition (the SPA resolves a VA with a linear
  // findIndex)"), and a stored [(16,24),(0,16)] read linearly matches
  // rel 8 -> 1 and rel 20 -> 0 where the search read -1 for both. So the
  // search runs only on an array whose starts are non-decreasing and
  // whose cells are pairwise non-overlapping as stored; any other array
  // takes the linear scan, whose first-match answer is the reference the
  // search must reproduce. Non-overlap is already refused server-side on
  // SORTED intervals, which leaves one server-accepted spelling the
  // sorted-starts premise alone does not cover: a zero-width cell
  // (`start == end`, which `_check_cells` says overlaps nothing) sharing
  // its start with the cell that covers the address. Stored
  // [(0,2),(0,0)], the last-start-at-or-before search lands on the
  // zero-width cell, reads its empty range, and answers -1 where the
  // linear scan answers 0 — so equal starts with a covering cell among
  // them take the scan too, and the search's premise is the two
  // properties together, not sorted starts alone.
  const filed = sortedCells.get(cells);
  // Endpoint reads hoisted verbatim: the fingerprint check and the filing
  // below both read them, and the verification scan already holds the first
  // cell in `prev` — re-indexing `cells` for either repeats work the scan
  // did. Direct indexing spells the same reads `at(0)`/`at(-1)` did,
  // without the method call on every lookup: `[0]` is `at(0)`, and
  // `[length - 1]` is `at(-1)` for every length including 0 (index -1
  // reads `undefined`, the empty array's answer either way), holes
  // included.
  // oxlint-disable-next-line eslint/prefer-destructuring -- direct index is the read the scan below holds in `prev`; destructuring `const [firstCell] = cells` reads the same slot but the rule's fix would still leave the last cell indexed
  const firstCell = cells[0];
  // oxlint-disable-next-line unicorn/prefer-at -- direct index avoids a method call per lookup; `[length - 1]` is `at(-1)` for every length including 0
  const lastCell = cells[cells.length - 1];
  let sorted =
    filed !== undefined &&
    filed.length === cells.length &&
    filed.first === firstCell &&
    filed.last === lastCell;
  if (!sorted) {
    // One read per cell is possible here: `curr.start` is read once into
    // `currStart` and both `>=` tests compare that same value, and the
    // predecessor's `start`/`end` are carried in locals instead of being
    // re-read off the predecessor on every boundary — each boundary's
    // carried pair is the previous cell's own `start`/`end`, verbatim.
    // The two `>=` reads stay verbatim — `!(a >= b)` is the NaN refusal
    // above, where
    // `a < b` would read a NaN start as sorted. Holding them verbatim is
    // what keeps this scan bit-for-bit the uncut pair test: a getter that
    // changed value between reads would answer differently, and no array
    // this package loads carries one (`merge` builds plain payload rows).
    sorted = true;
    if (firstCell === undefined) {
      // Empty reads sorted; a hole at index 0 of a non-empty array does
      // not — the binary search below breaks on the first undefined it
      // probes and answers -1 over cells that do cover the address. The
      // linear fallback guards the hole the same way the scan does.
      sorted = cells.length === 0;
    } else {
      const count = cells.length;
      let prevStart = firstCell.start;
      let prevEnd = firstCell.end;
      for (let index = 1; index < count; index += 1) {
        const curr = cells[index];
        if (curr === undefined) {
          sorted = false;
          break;
        }
        const currStart = curr.start;
        if (!(currStart >= prevStart) || !(currStart >= prevEnd)) {
          sorted = false;
          break;
        }
        prevStart = currStart;
        prevEnd = curr.end;
      }
    }
    if (sorted) {
      sortedCells.set(cells, {
        length: cells.length,
        first: firstCell,
        last: lastCell,
      });
    }
  }
  if (!sorted) {
    const count = cells.length;
    for (let index = 0; index < count; index += 1) {
      const cell = cells[index];
      if (cell !== undefined && relative >= cell.start && relative < cell.end) {
        return index;
      }
    }
    return -1;
  }
  let lo = 0;
  let hi = cells.length - 1;
  let candidate = -1;
  while (lo <= hi) {
    const mid = Math.floor((lo + hi) / 2);
    const cell = cells[mid];
    if (cell === undefined) break;
    if (relative >= cell.start) {
      candidate = mid;
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }
  if (candidate < 0) return -1;
  const cell = cells[candidate];
  return cell !== undefined && relative >= cell.start && relative < cell.end ? candidate : -1;
}

function bytesMissMessage(dll: OriginalBinary): string {
  if (dll.buffer !== null) {
    return MSG.BYTES_FAILED;
  }
  // A ladder over the hook's three states rather than `loading ? ... : ...`.
  // The download starts on the first SELECTION rather than the moment a
  // target resolves, so the first frame of a selection carries neither flag
  // yet: the old pair read that as a failure and flashed "(failed to load)"
  // over a download that was about to start. Nothing requested yet is
  // "loading"; only a finished one is "failed".
  if (dll.failed) {
    return MSG.BYTES_LOAD_FAILED;
  }
  return MSG.LOADING;
}

/** A slice of the original binary, or null when the offset is not file
 * backed or starts outside it. `fileOffset` and `size` are nullable, and
 * `null < 0` is false, so an unchecked null would slice from byte 0 and
 * label the start of the binary with this block's address. A size that
 * overshoots the tail is CLIPPED to what the file holds, not refused: the
 * documented `.data` fallback reads a native word at the cell, and at the
 * last cell of the last section fewer than that many bytes remain in a
 * file whose declared sections end exactly there, so refusing the whole
 * range read the bytes that ARE present as "(byte range falls outside
 * the original binary)" — the same clipping `/bytes` applies server-side.
 * `inspectBytes` already renders a short buffer as `N/A` readings, so a
 * clipped slice degrades row by row instead of vanishing. Pure over its
 * arguments, so it lives at module scope: rebuilt per render it bought the
 * hook nothing but a fresh closure, and the bytes effect below closes over
 * the same function instead of its own copy. */
function sliceAt(
  buffer: ArrayBuffer | null,
  start: number | null | undefined,
  size: number | null | undefined,
): ArrayBuffer | null {
  if (buffer === null || start === null || start === undefined || size === null || size === undefined) {
    return null;
  }
  if (!Number.isInteger(start) || !Number.isInteger(size) || size <= 0) {
    return null;
  }
  if (start < 0 || start >= buffer.byteLength) {
    return null;
  }
  return buffer.slice(start, start + Math.min(size, buffer.byteLength - start));
}

/** The panes for a selection of *cellIndex* in *section*, fetched and sliced. */
export function useSelection({
  target,
  section,
  sections,
  cellIndex,
  dll,
}: SelectionInput): Panes {
  const [panes, setPanes] = useState<Panes>(IDLE);
  // The settled bytes slice for the current selection, recorded when the
  // fetch effect decides it. It carries the dll's buffer identity, so the
  // bytes effect below knows whether the pane already shows these bytes,
  // shows a miss, or is waiting on a download that has not landed.
  const [byteSlice, setByteSlice] = useState<{
    buffer: ArrayBuffer | null;
    start: number | null;
    size: number | null;
    base: number | null;
    /** Identity of the selection the slice was recorded for, and of the
     * effect run that recorded it. The bytes effect compares both before
     * re-slicing: the fetch effect records only after its first await for a
     * documented cell, so between the selection change and that record the
     * standing slice is the PREVIOUS selection's, at the previous buffer —
     * and a download landing in that window otherwise re-slices the old
     * range and paints it under the new block's address. */
    epoch: { cellKey: string; generation: number };
  } | null>(null);
  // The epoch the current fetch-effect run records under, held so the bytes
  // effect below can tell a slice recorded for the current selection from
  // the previous selection's slice still standing in the window before the
  // current run's first await resolves. Set at the top of that effect,
  // which runs before the bytes effect in the same commit.
  const currentEpoch = useRef<{ cellKey: string; generation: number } | null>(null);
  // Monotonic generation backing every epoch stamp. The null-selection
  // arms of the fetch effect mint a fresh stamp with no cleanup/abort to
  // retire the previous run, so a prior run's fetch can still resolve
  // after them and stamp `byteSlice` under the new stamp -- the check
  // then reads as current and paints the previous block's bytes under
  // the new selection. A generation counter makes every stamp distinct
  // and incomparable across runs, so a stale continuation is
  // recognisable even when no cleanup ran.
  const epochGeneration = useRef(0);
  const row = sections[section];
  const cells = row?.cells;

  useEffect(() => {
    // This run's stamp, published before any await so the bytes effect in
    // this same commit already knows the standing slice belongs to the
    // previous selection and must not be re-sliced onto this one.
    epochGeneration.current += 1;
    currentEpoch.current = {
      cellKey: `${target}\u0000${section}\u0000${cellIndex === null ? "" : cellIndex}`,
      generation: epochGeneration.current,
    };
    if (cellIndex === null || row === undefined || cells === undefined) {
      setPanes(IDLE);
      setByteSlice((current) => (current === null ? current : null));
      return;
    }
    const { [cellIndex]: cell } = cells;
    if (cell === undefined) {
      setPanes(IDLE);
      setByteSlice((current) => (current === null ? current : null));
      return;
    }
    const control = new AbortController();
    const { signal } = control;
    const epoch = currentEpoch.current;
    // Aborted only by this run's cleanup. When a later run replaced the
    // selection without running this cleanup (the null arms above, and
    // the undefined-cell arm), `signal` stays un-aborted, so the
    // generation comparison against the live stamp is the guard that
    // keeps a stale continuation from recording under the new epoch.
    const isCurrentSelection = (): boolean =>
      epoch !== null && !signal.aborted && currentEpoch.current === epoch;
    const firstFn = cell.functions?.[0] ?? null;
    const sectionBase = row.va ?? 0;
    const sectionOffset = row.fileOffset;

    const bytesPane = (buffer: ArrayBuffer | null, start: number | null, size: number | null, base: number): Pick<Panes, "bytes" | "inspector"> => {
      const sliced = sliceAt(buffer, start, size);
      if (isCurrentSelection()) {
        // Record every decision, including a miss: recording only a success
        // left a stale slice from the previous selection standing, and the
        // bytes effect below re-sliced THAT range onto this selection when
        // the download landed (offsets are section-relative, so the old
        // block's bytes painted under the new block's address). A slice
        // recorded with this buffer can never be mistaken for one still
        // waiting on it.
        setByteSlice({ buffer, start, size, base, epoch });
      }
      if (sliced === null) {
        // While no buffer is held the miss is "still loading" and the bytes
        // effect re-slices on arrival; `buffer !== null` means the range
        // itself missed. dll.failed is settled here: the bytes effect
        // re-reads it once the download settles (see below).
        return {
          bytes: bytesMissMessage({ buffer, failed: false, loading: false, path: dll.path }),
          inspector: null,
        };
      }
      return { bytes: formatBytes(sliced, base), inspector: inspectBytes(sliced) };
    };

    void (async () => {
      if (firstFn === null) {
        // An undocumented block: nothing to fetch, but its bytes and, in .text,
        // its disassembly are still worth showing.
        const base = sectionBase + cell.start;
        const size = cell.end - cell.start;
        const bytes =
          section === ".bss"
            ? // Record the .bss decision under a null base (this effect's
              // guard already treats null base as no bytes to re-read) so a
              // stale slice from the previous selection cannot be re-sliced
              // onto this .bss cell when the download lands after this arm
              // runs (setPanes below already shows BYTES_BSS correctly).
              ((): Pick<Panes, "bytes" | "inspector"> => {
                if (isCurrentSelection()) {
                  setByteSlice({ buffer: dll.buffer, start: null, size: null, base: null, epoch });
                }
                return { bytes: MSG.BYTES_BSS, inspector: null };
              })()
            : bytesPane(
                dll.buffer,
                sectionOffset === null ? null : sectionOffset + cell.start,
                section === ".text" ? size : 16,
                base,
              );
        setPanes({
          fn: null,
          fnKey: null,
          source: MSG.NO_C_FOR_BLOCK,
          docs: MSG.UNDOCUMENTED_BLOCK,
          asm: section === ".text" ? MSG.ASM_LOADING : MSG.DATA_SECTION_NO_ASM,
          ...bytes,
        });
        if (section !== ".text") {
          return;
        }
        // A VA-less section has no address to disassemble at: the display
        // base filed it at 0, so fetching `0 + cell.start` asked for the
        // disassembly of a section OFFSET as if it were a VA, and the pane
        // showed the server's refusal for an address nobody holds. Leave
        // the placeholder (the catch below would only have replaced the
        // loading line with it).
        if (row.va === null) {
          if (isCurrentSelection()) {
            setPanes((current) => ({ ...current, asm: MSG.ASM_PLACEHOLDER }));
          }
          return;
        }
        try {
          // A zero-width cell (`end == start`, which the overlap check
          // accepts) has no bytes to disassemble: fetching a non-positive
          // or fractional `size` answered with the server's "(size must be
          // positive: …)" refusal in the pane — `fetchAsm` resolves error
          // payloads as text — instead of the placeholder the bytes arm
          // gives the same size (`sliceAt`). Same guard, same verdict.
          // `isSafeInteger`, not `isInteger`: a size past 2**53 is still a
          // double-integer, but `end - start` on two already-rounded
          // document numbers is a rounded difference nobody chose, and
          // `fetchAsm` refuses it for the same reason; holding the line
          // here keeps the placeholder a local verdict, not a trip.
          const asm =
            Number.isSafeInteger(size) && size > 0
              ? await fetchAsm(target, hex(base, 8), size, section, signal)
              : MSG.ASM_PLACEHOLDER;
          if (isCurrentSelection()) {
            setPanes((current) => ({ ...current, asm }));
          }
          // oxlint-disable-next-line @rikalabs/no-silent-catch-fallback -- the pane falls back to its placeholder and says so on the console
        } catch (error: unknown) {
          if (isCurrentSelection()) {
            // oxlint-disable-next-line eslint/no-console -- a pane that never resolves is worth a console trace
            console.warn("recoverage: assembly fetch failed", error);
            setPanes((current) => ({ ...current, asm: MSG.ASM_PLACEHOLDER }));
          }
        }
        return;
      }

      const global = section !== ".text";
      setPanes({
        fn: null,
        fnKey: firstFn,
        source: MSG.LOADING,
        docs: MSG.LOADING,
        asm: global ? MSG.DATA_SECTION_NO_ASM : MSG.ASM_LOADING,
        bytes: MSG.LOADING,
        inspector: null,
      });

      try {
        const detail = await fetchFunction(target, firstFn, signal);
        if (!isCurrentSelection()) {
          return;
        }
        if (global) {
          const address = toVa(detail.va);
          // The slice offset is `fileOffset + (address - sectionVa)`, and
          // BOTH terms must be known: a VA-less section (`row.va` null,
          // filed as 0 by the display base above) has no base, so the
          // subtraction invents one and reads the binary at
          // `fileOffset + address` — bytes the global's VA never named,
          // labelled with its address. Mirror the fileOffset guard: no
          // base, no slice.
          const start =
            (sectionOffset ?? 0) + vaDeltaFromSection(detail.va, address, sectionBase);
          const bytes =
            section === ".bss"
              ? // As in the undocumented arm: record the .bss decision so no
                // stale slice survives onto it.
                ((): Pick<Panes, "bytes" | "inspector"> => {
                  if (isCurrentSelection()) {
                    setByteSlice({ buffer: dll.buffer, start: null, size: null, base: null, epoch });
                  }
                  return { bytes: MSG.BYTES_BSS, inspector: null };
                })()
              : bytesPane(
                  dll.buffer,
                  sectionOffset === null || row.va === null ? null : start,
                  16,
                  address,
                );
          setPanes({
            fn: { ...detail, isGlobal: true },
            fnKey: firstFn,
            source: detail.decl ?? MSG.NO_DECL,
            docs: MSG.GLOBAL_VAR,
            asm: MSG.DATA_SECTION_NO_ASM,
            ...bytes,
          });
          return;
        }

        const file = detail.files?.at(0);
        const sourceUrl =
          file === undefined
            ? null
            : sourceFileUrl(target, file);
        const address = detail.vaStart ?? detail.va;
        const size = detail.size ?? 0;

        // The C source and the disassembly load in parallel: neither is needed
        // to start the other, and the panes whichever lands first.
        // Same size guard as the undocumented arm and `sliceAt`: a zero or
        // fractional `detail.size` has nothing to disassemble, and fetching
        // it put the server's size refusal in the pane as text. Safe, not
        // just integer: `detail.size` arrives as a JSON number, so a
        // document int past 2**53 already rounded at `JSON.parse`, and an
        // unsafe spelling asks for a window nobody chose (`fetchAsm`
        // refuses it either way; the guard here keeps the verdict local).
        const asm =
          Number.isSafeInteger(size) && size > 0
            ? fetchAsm(target, address, size, section, signal).catch(
                (): string => MSG.ASM_PLACEHOLDER,
              )
            : Promise.resolve(MSG.ASM_PLACEHOLDER);
        const source = await fetchTextSafe(sourceUrl, signal);
        if (!isCurrentSelection()) {
          return;
        }
        const bytes = bytesPane(dll.buffer, detail.fileOffset ?? null, size, toVa(address));
        setPanes({
          fn: detail,
          fnKey: firstFn,
          source,
          docs: extractDocs({ note: detail.note, blocker: detail.blocker }) ?? MSG.NO_DOCS,
          asm: MSG.ASM_LOADING,
          ...bytes,
        });
        const text = await asm;
        if (isCurrentSelection()) {
          setPanes((current) => ({ ...current, asm: text }));
        }
        // oxlint-disable-next-line @rikalabs/no-silent-catch-fallback -- a failed selection renders as the error text the panes show, not a swallow
      } catch (error: unknown) {
        if (!isCurrentSelection()) {
          return;
        }
        // A failed fetch decides no slice: record that under this epoch (a
        // null-base slice, which the bytes effect never re-slices) rather
        // than leaving the previous selection's slice standing for a late
        // download to re-slice under this selection's address.
        if (currentEpoch.current === epoch) {
          setByteSlice({ buffer: dll.buffer, start: null, size: null, base: null, epoch });
        }
        setPanes({
          fn: null,
          fnKey: firstFn,
          source: MSG.ERROR_PREFIX + (errorMessage(error)),
          docs: MSG.NO_DOCS,
          asm: global ? MSG.DATA_SECTION_NO_ASM : MSG.ASM_PLACEHOLDER,
          bytes: bytesMissMessage({ buffer: dll.buffer, failed: false, loading: dll.loading, path: dll.path }),
          inspector: null,
        });
      }
    })();

    return () => control.abort();
    // `dll` is deliberately NOT a dependency. The fetch effect reads the
    // buffer it was started against (the closure above) and records the slice
    // it decided in `byteSlice`; the bytes effect below re-slices from the
    // recorded start/size when the download lands. Depending on `dll` here
    // re-ran the whole selection — fetchFunction, the C source and /asm —
    // every time the multi-megabyte binary arrived, discarding the replies
    // already on screen for identical ones. The snapshot the effect started
    // against is part of `byteSlice`, so a late arrival can never be filed
    // under a selection that has since moved on.
    //
    // `cells`, not the `row` it hangs off: `merge` in useCoverage replaces a
    // sibling row object on every payload while keeping the already-loaded
    // cells array, so keying on the row re-fetched this selection's function,
    // source and disassembly for a section switch that changed none of them.
    // The row's own scalars (`va`, `fileOffset`) ride along with `cells` —
    // they are fields of the same payload row the cells arrived on, and a
    // payload that replaces the row replaces its cells array too (the sibling
    // merge above keeps the prior cells only when the new row carries none).
    // Every arm records its bytes decision in `byteSlice` under this effect
    // run's `epoch` (`bytesPane` for the file-backed arms, a null-base
    // record for .bss), and the bytes effect re-slices only a slice that
    // carries the CURRENT epoch — so the window before a documented cell's
    // first await resolves, where the standing slice is still the previous
    // selection's at the previous buffer, cannot be re-sliced onto the new
    // selection when the download lands in it. The error arm below likewise
    // records under the epoch and leaves no slice decision standing.
    //
    // `row` itself stays out of the list: it is read above only for the
    // `row === undefined` guard (which `cells === undefined` already implies —
    // `cells` is `row?.cells`) and to take `cells`, so the dep that moves when
    // the effect's inputs move is the array.
  }, [cellIndex, cells, section, target]);

  // The bytes pane alone follows the download: when the buffer arrives (or
  // the download settles as failed) re-slice the recorded range and patch
  // only `bytes`/`inspector`, leaving source, docs and asm — already fetched
  // — untouched. A recorded slice whose buffer is already the current one
  // was decided with the bytes in hand and needs no second pass.
  const { buffer: dllBuffer, failed: dllFailed } = dll;
  useEffect(() => {
    // A null base is the .bss slice, which has no bytes to re-read. And only
    // a slice recorded under the CURRENT fetch effect's epoch may be
    // re-sliced: a documented cell records after its first await, so until
    // it does the standing slice is the previous selection's — at the
    // previous buffer — and a download landing in that window must not
    // paint that old range under the new selection's address. The epoch
    // check is the whole guard for that window; the buffer-identity guard
    // below is the one for a slice decided against a buffer already held.
    if (byteSlice === null || byteSlice.base === null || byteSlice.epoch !== currentEpoch.current) {
      return;
    }
    if (byteSlice.buffer === dllBuffer) {
      // Decided with this buffer (or with none, on the failure arm): only a
      // settled failure changes the message, from the loading miss to the
      // "not found" one. A miss decided with no buffer and no failure yet
      // is still the loading text the fetch effect showed.
      if (byteSlice.buffer === null && dllFailed) {
        setPanes((current) => ({ ...current, bytes: MSG.BYTES_LOAD_FAILED, inspector: null }));
      }
      return;
    }
    const sliced = sliceAt(dllBuffer, byteSlice.start, byteSlice.size);
    const { base } = byteSlice;
    setByteSlice({ ...byteSlice, buffer: dllBuffer });
    setPanes((current) => ({
      ...current,
      ...(sliced === null
        ? { bytes: bytesMissMessage(dll), inspector: null }
        : { bytes: formatBytes(sliced, base), inspector: inspectBytes(sliced) }),
    }));
  }, [byteSlice, dll, dllBuffer, dllFailed]);

  return panes;
}
