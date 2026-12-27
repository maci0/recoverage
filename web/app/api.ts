/** The dashboard's API surface.
 *
 * One module owns every path, so a component never spells a URL and the field
 * names the server serves live in one place.  The payloads are the ones
 * `recoverage.api` builds: `sections` always carries every section row, a
 * `?section=` request omits its siblings' `cells` (an absent key, which is the
 * lazy-load signal, not an empty grid), `?index=0` omits `search_index` the
 * same way for the caller that already holds it, and `?cells=0` omits every
 * section's cells for the caller that came only for the index. */

import { MSG, encodeUrlValue, hex } from "@/lib/format";

/** One coverage cell, in spatial order. Optional keys are omitted by the
 * server rather than sent as null (`server._cell_json`); the default
 * `span: 1` is omitted the same way, and every reader defaults it back. */
export type Cell = {
  start: number;
  end: number;
  span?: number;
  state: string;
  /** The function(s) covering the cell: a name, or a VA spelling. */
  functions?: Array<string | number>;
  label?: string;
  /** The parent function's hexadecimal VA, or its name in older exports. */
  parent_function?: string;
};

export type Section = {
  target: string;
  name: string;
  /** A section the document does not place (`rebrew` writes NULL for a
   * section with no VA, and a .bss with no file backing carries no
   * `fileOffset`), so both are null rather than 0. A reader that adds them
   * without a guard maps a section at address 0. */
  va: number | null;
  size: number;
  fileOffset: number | null;
  unitBytes: number;
  columns: number;
  /** Absent when the request named another section, or asked for no cells. */
  cells?: Array<Cell>;
};

export type CellBucket = {
  total_cells: number;
} & Record<string, number>;

/** One section's row from `/stats`: the buckets `/data` serves, plus the byte
 * sums only the stats reader computes. */
export type SectionStats = CellBucket & {
  matched: number;
  covered_bytes: number;
  total_bytes: number;
  coverage_pct: number;
  size_bytes: number;
};

/** `/stats`'s `summary`: the `.text` grid figures (`server._summary`). Per-section
 * figures are `sections`. */
export type SummaryBlock = {
  totalFunctions: number;
  matchedFunctions: number;
  exactMatches: number;
  relocMatches: number;
  nearMatchCount: number;
  stubCount: number;
  coveredBytes: number;
  paddingBytes: number;
  dataBytes: number;
  thunkBytes: number;
  coveragePercent: number;
  textSize: number;
};

export type StatsPayload = {
  target: string;
  summary: SummaryBlock;
  sections: Record<string, SectionStats>;
  /** Function counts by rebrew's status vocabulary (`server._section_stats`),
   * which is the same vocabulary `?status=` filters on. */
  functions_by_status: Record<string, number>;
};

export type SearchEntry = {
  /** The entry's address as the server spells it, and the two spellings are
   * NOT the same: `api._build_search_index` writes `vaStart` (a number) for a
   * function entry and `hex(va)` (a string) for a global one, so this is
   * `string | number` rather than either. Read through `toVa`; `hex(entry.va)`
   * on the number arm hands back `0X0X10001000` and matches nothing. */
  va: string | number;
  symbol?: string;
  name?: string;
};

export type DataPayload = {
  sections: Record<string, Section>;
  section_cell_stats?: Record<string, CellBucket>;
  /** Absent when the request asked with `index=0`. */
  search_index?: Record<string, SearchEntry>;
  known_schema?: Array<string>;
  db_version?: number;
  paths?: { sourceRoot?: string; originalDll?: string };
};

export type TargetInfo = {
  id: string;
  name: string;
};

/** A coverage document the server could not read: its file name, the target
 * id the name carries, and the reader's error. Document text, rendered as
 * text. */
export type UnreadableDocument = {
  file: string;
  target: string;
  error: string;
};

export type TargetsPayload = {
  targets: Array<TargetInfo>;
  unreadable: Array<UnreadableDocument>;
  portable?: boolean | undefined;
};

/** `cache: "no-cache"` on every read: the server answers 304 from its ETag, so
 * a rebuild is picked up on the next request instead of after a freshness
 * lifetime. This is the SPA's contract with `/api/targets/*\/data`. */
const NO_CACHE: RequestInit = { cache: "no-cache" };

/** A hung request must not spin forever: 30 s bounds a stalled server while
 * leaving room for a large /data payload on a slow link. */
const FETCH_TIMEOUT_MS = 30_000;

function init(signal?: AbortSignal): RequestInit {
  // `exactOptionalPropertyTypes` is on, so an absent signal is an absent key
  // rather than an explicit `undefined`.
  if (signal !== undefined) {
    return { ...NO_CACHE, signal: AbortSignal.any([signal, AbortSignal.timeout(FETCH_TIMEOUT_MS)]) };
  }
  return { ...NO_CACHE, signal: AbortSignal.timeout(FETCH_TIMEOUT_MS) };
}

export async function fetchTargets(signal?: AbortSignal): Promise<TargetsPayload> {
  // High like the shell's `/api/targets` fetch preload it joins: the first
  // usable frame waits on this list, and a default-priority fetch behind the
  // low-priority font preloads is the wait that gates every other request.
  const res = await fetch("/api/targets", { ...init(signal), priority: "high" });
  if (!res.ok) {
    throw new Error(await refusal(res));
  }
  // SAFETY: the response is this origin's own JSON, whose shape
  // `recoverage.api.handle_api_targets` pins to `{"targets": [...],
  // "unreadable": [...]}`.
  const body = await decodeJson<Partial<TargetsPayload>>(res, "GET /api/targets");
  // A 200 missing either key is not an empty project: `handle_api_targets`
  // always writes both, so an absent or non-array key is a truncated or
  // proxied body. Refusing it keeps "no targets" from passing as a verdict.
  // oxlint-disable-next-line @rikalabs/no-trivial-runtime-guard-helpers -- fetchTargets is the HTTP trust boundary; a missing key must refuse, not default to an empty project
  if (!Array.isArray(body.targets) || !Array.isArray(body.unreadable)) {
    const id = res.headers.get("X-Request-ID");
    const request = id === null ? "" : ` [request ${id}]`;
    throw new Error(
      `GET /api/targets returned an invalid JSON response (HTTP ${res.status}): ` +
        `expected targets and unreadable arrays${request}`,
    );
  }
  const payload: TargetsPayload = {
    targets: body.targets,
    unreadable: body.unreadable,
  };
  if (body.portable !== undefined) {
    payload.portable = body.portable;
  }
  return payload;
}

/** The section rows of *target* with the cells of *section*. With *orRows* a
 * target that lacks the section answers with the rows it has and no cells; one
 * the server does not know is refused either way. */
export async function fetchData(
  target: string,
  section: string | null,
  signal?: AbortSignal,
  withSearchIndex = true,
  priority: RequestPriority = "high",
  withCells = true,
  orRows = false,
): Promise<DataPayload> {
  const query = new URLSearchParams();
  if (section !== null) {
    query.set("section", section);
  }
  if (!withSearchIndex) {
    // The index is target-wide and only the search box reads it, so NO cell
    // request carries it: the first `/data` is cells-only and the index is
    // fetched separately once the frame is usable (see `ensureSearchIndex`
    // in useCoverage). The server omits the key rather than re-sending it.
    query.set("index", "0");
  }
  if (!withCells) {
    // The index request already holds the cells, so it asks for none: the
    // cells are the multi-megabyte part of `/data`, and re-sending them to
    // fetch the index alone cost more than the index itself. The server
    // omits every `cells` key the same way a sibling section does.
    query.set("cells", "0");
  }
  const suffix = query.size === 0 ? "" : `?${query.toString()}`;
  // The map cannot paint until these cells land, so the fetch asks high
  // priority by default: the browser otherwise schedules it behind the
  // shell's low priority font preloads, and the `/data` wait was the one
  // wait on the critical path with no priority at all (the pane fetches
  // below already ask). The idle search-index prefetch passes "low": it
  // runs after the first frame, and at high it would outrank a user's
  // section switch that lands while it is still on the wire.
  const res = await fetch(`/api/targets/${encodeUrlValue(target)}/data${suffix}`, {
    ...init(signal),
    priority,
  });
  if (res.status === 404 && section !== null && orRows) {
    return fetchData(target, null, signal, false, priority, false);
  }
  if (!res.ok) {
    throw new Error(await refusal(res));
  }
  // SAFETY: this origin's own JSON, whose shape
  // `recoverage.api._build_data_raw` pins: the fields read below are the ones
  // it writes, and the cells splice never changes the envelope.
  return decodeJson<DataPayload>(res, "GET /api/targets/<target>/data");
}

export async function fetchStats(target: string, signal?: AbortSignal): Promise<StatsPayload> {
  // Low: the stats strip is secondary to the map cells, which `/data` (high)
  // gates the first frame on. The numbers still arrive on the same round
  // trip's tail; they just stop competing with the cells for the first bytes.
  const res = await fetch(`/api/targets/${encodeUrlValue(target)}/stats`, {
    ...init(signal),
    priority: "low",
  });
  if (!res.ok) {
    throw new Error(await refusal(res));
  }
  // SAFETY: this origin's own JSON, whose shape
  // `recoverage.api.handle_api_stats` pins: `summary` and `sections` are the
  // rows `recoverage.server._section_stats` writes.
  return decodeJson<StatsPayload>(res, "GET /api/targets/<target>/stats");
}

/** A function or global as `/api/targets/<t>/functions/<va>` serves it. */
export type FunctionDetail = {
  va: string | number;
  /** Set by the dashboard for a `/functions/<va>` row in a non-.text section. */
  isGlobal?: boolean;
  name: string;
  vaStart?: string | number;
  size?: number;
  fileOffset?: number | null;
  symbol?: string | null;
  status?: string;
  module?: string;
  cflags?: string | null;
  markerType?: string | null;
  blocker?: string | null;
  /** Set from the `MODULE.0xVA` row when the coverage document has no note column. */
  note?: string | null;
  blockerDelta?: number | null;
  ghidra_name?: string | null;
  list_name?: string | null;
  size_reason?: string | null;
  similarity?: number | null;
  /** rebrew's 0/1 flags (`int(bool(...))` in the coverage document), served as is. */
  is_thunk?: number;
  is_export?: number;
  sha256?: string | null;
  files?: Array<string>;
  owners?: Array<string>;
  storage_kind?: string;
  backing?: string;
  referenced_in?: Array<string>;
  declared_in?: Array<string>;
  /** Every key `server.function_json` writes is declared here, so a field the
   * server serves is never out of this type's reach. */
  detected_by?: Array<string>;
  size_by_tool?: string | null;
  textOffset?: number | null;
  updated_by?: string | null;
  updated_at?: string | null;
  decl?: string | null;
  last_verify?: {
    verified_at?: string;
    byte_delta?: number | null;
    diff_lines?: number | null;
    similarity?: number | null;
    reg_delta?: number | null;
    effective_match?: boolean;
  } | null;
};

export type AsmPayload = { asm?: string; error?: string; detail?: string };

/** The part of `server._json_err`'s envelope a pane quotes. */
type ErrorEnvelope = { error?: string; detail?: string };

/** What a body that is not the error contract parses to: the status line is
 * the only thing left to read, and the caller already has it. */
const NO_ENVELOPE: ErrorEnvelope = {};

/** The body of a successful answer, read as a JSON object, with the operation named.
 *
 * A `res.json()` rejected by a body that is not JSON (a proxy's HTML 502
 * served with a 200, a truncated payload) throws a bare `SyntaxError`: the
 * browser holds it, the server holds a 200, and nothing joins them. Naming
 * the operation here is what turns that into one line a reader can act on,
 * and the status line the response carries the same way `refusal` does. */
async function decodeJson<T>(res: Response, operation: string): Promise<T> {
  try {
    const payload: unknown = await res.json();
    if (
      payload === null ||
      // oxlint-disable-next-line anti-slop/no-runtime-typeof -- decodeJson is the HTTP trust boundary; JSON is unchecked until this guard
      typeof payload !== "object" ||
      // oxlint-disable-next-line @rikalabs/no-trivial-runtime-guard-helpers -- every read endpoint returns an object, so array JSON is refused at the HTTP boundary
      Array.isArray(payload)
    ) {
      throw new Error("expected a JSON object");
    }
    // SAFETY: payload is a JSON object; the same-origin handler owns the endpoint field contract.
    return payload as T;
  } catch (error: unknown) {
    const id = res.headers.get("X-Request-ID");
    const detail = error instanceof Error ? error.message : String(error);
    const request = id === null ? "" : ` [request ${id}]`;
    throw new Error(
      `${operation} returned an invalid JSON response (HTTP ${res.status}): ${detail}${request}`,
      { cause: error },
    );
  }
}

/** The regen POST's own body shape, and the error envelope's: one response
 * carries one of them, and a caller reading a refusal needs both the status
 * and the words that came with it. */
type RegenEnvelope = ErrorEnvelope & { ok?: boolean; in_progress?: boolean };

/** The reason a JSON endpoint refused, read as the pane states it.
 *
 * `server._json_err` sends `{error, code, detail}` for every failure, so the
 * reason is in the body rather than in the status alone. *notFound* is the
 * caller's sentence for a 404 that means "no such row". */
async function refusal(res: Response, notFound?: string): Promise<string> {
  // SAFETY: this origin's own JSON, whose shape `recoverage.server._json_err`
  // pins. A body outside that contract (a proxy's HTML error page) parses to
  // nothing to read, which is the empty envelope, not a wrong answer.
  const payload: ErrorEnvelope = (await res.json().catch(() => NO_ENVELOPE)) ?? NO_ENVELOPE;
  return notFound !== undefined && res.status === 404 && payload.error === "Not found"
    ? notFound + requestTail(res)
    : describeRefusal(res, payload);
}

/** Render a refusal from a body that has already been read.
 *
 * Split from `refusal` because a `Response` body is a stream: reading it
 * twice throws, so a caller that needs the envelope for its own decision
 * (the regen POST) and the message for the reader has to read once and render
 * from what it read. */
function describeRefusal(res: Response, payload: ErrorEnvelope): string {
  const status = `${res.status} ${res.statusText}`;
  const headline = payload.error ?? status;
  // A semicolon, not a colon: headlines are often "Label: reason" already, and
  // a second colon read as "Rate limited: wait before regenerating again:
  // retry after 1.8s", a chain of labels with no sentence in it.
  const reason = payload.detail ? `${headline}; ${payload.detail}` : headline;
  // The server mints a correlation id on every response and stamps it on
  // every log line it writes (`server._RequestIdFilter`). Carrying it in the
  // message is what lets a reader who reports "the map failed to load" hand
  // the operator something they can grep: without it the browser holds the
  // error and the server holds the line, and nothing joins them. Absent only
  // when something between here and the app answered (a proxy's own error
  // page), where the header is not the one this dashboard minted.
  return reason + requestTail(res);
}

/** The response's correlation id as the tail `format.splitRequest` reads back
 * off a message, or nothing when the response carries none. */
function requestTail(res: Response): string {
  const id = res.headers.get("X-Request-ID");
  return id === null ? "" : ` [request ${id}]`;
}

/** Wire spelling of a numeric VA/address: `0x` kept (bare digits re-parse
 * decimal-first server-side), negatives as `-0x` magnitude (hex() masks
 * negatives at the width, collapsing -4096 to "0"). */
function vaWireText(va: string | number): string {
  // oxlint-disable-next-line anti-slop/no-runtime-typeof -- the parameter is exactly "hex string | number" from the document; decode here so no call site re-spells it
  if (typeof va === "string") {
    return va;
  }
  if (va < 0) {
    return `-${hex(-va, 1)}`;
  }
  return hex(va, 1);
}

export async function fetchFunction(
  target: string,
  va: string | number,
  signal?: AbortSignal,
  /** The target as a message names it. */
  targetName: string = target,
): Promise<FunctionDetail> {
  // `priority: "high"` for the same reason `fetchTextSafe` asks it: this
  // fetch fires because the reader selected a cell, the pane is waiting on
  // it, and the source disassembly below cannot start until it lands.
  // A numeric VA is spelled in hex, not `String(va)`: past 2**53 the
  // decimal spelling has already rounded (`String(9223372036854775807)`
  // is "9223372036854776000", past VA_MAX, which the server's
  // `parse_va_candidates` refuses outright), and past 1e21
  // `String(1e21)` is "1e+21", not a digit string at all. `hex(va, 1)`
  // names the double the page holds in the server's other accepted VA
  // form; a string VA is already spelled for the wire. The `0x` is kept,
  // not sliced off: `parse_va_candidates` reads a bare all-digit string
  // DECIMAL first (`"1000"` from 4096 also names VA 1000, tried first),
  // and `hex` spells a negative at its width, so a sliced `-4096` was
  // `"0"` and `-1` was `"f"` (VA 15) -- neither names the stored negative
  // VA the server keeps as a candidate. `-0x…` is the signed form
  // that parser accepts (`int("-0x1000", 16)`).
  const vaText = vaWireText(va);
  const res = await fetch(
    `/api/targets/${encodeUrlValue(target)}/functions/${encodeUrlValue(vaText)}`,
    { ...init(signal), priority: "high" },
  );
  if (!res.ok) {
    // The server's own reason, not a fixed "Not found": this route answers 404
    // for an unknown VA and also 401 without a token and 503 when the coverage
    // document is unreadable, and a pane reading "Not found" for either of
    // those names the wrong cause. `fetchAsm` reads the same envelope.
    throw new Error(await refusal(res, MSG.FUNCTION_MISSING(String(va), targetName)));
  }
  // SAFETY: this origin's own JSON, whose shape `recoverage.server.function_json`
  // pins: the fields read below are the ones it writes.
  return decodeJson<FunctionDetail>(res, "GET /api/targets/<target>/functions/<va>");
}

export async function fetchAsm(
  target: string,
  address: string | number,
  size: number,
  section: string,
  signal?: AbortSignal,
  /** The target as a message names it. */
  targetName: string = target,
): Promise<string> {
  // `size` crosses into the query string verbatim: a fractional, NaN,
  // infinite, negative or zero spelling (`size=NaN`, `size=4096.5`) is one
  // the server's `parse_ascii_int` refuses, and the pane then rendered that
  // refusal as if it were the disassembly. The callers already guard
  // `Number.isInteger(size) && size > 0`; hold the same line here so a
  // future caller cannot spell a size the endpoint never documented. A
  // refused size answers the no-disassembly message rather than a trip whose
  // only possible reply is the server's own refusal text.
  // `Number.isSafeInteger`, not `isInteger`: past 2**53 the interpolated
  // `${size}` is a rounded double's spelling (and past 1e21 it is "1e+21",
  // which `parse_ascii_int` refuses), so a size the caller computed past
  // the safe bound asked for a window nobody chose. The server clamps to
  // `_MAX_SLICE_SIZE` (4096) either way; this guard keeps the spelling a
  // digit string the endpoint accepts. The address gets the same hex
  // spelling as `fetchFunction`: `String(va)` on a VA past 2**53 rounds
  // it to a different address than the one selected.
  if (!Number.isSafeInteger(size) || size <= 0) {
    return MSG.ASM_PLACEHOLDER;
  }
  const addressText = vaWireText(address);
  const query = `?va=${encodeUrlValue(addressText)}&size=${size}&section=${encodeUrlValue(section)}`;
  // `priority: "high"`: like `fetchFunction` above, this fires on selection
  // and the assembly pane is waiting on nothing else.
  const res = await fetch(`/api/targets/${encodeUrlValue(target)}/asm${query}`, {
    ...init(signal),
    priority: "high",
  });
  // SAFETY: this origin's own JSON, whose shape `recoverage.api.handle_api_asm`
  // pins to `{asm}` or `{error, detail}`.
  const payload = await decodeJson<AsmPayload>(res, "GET /api/targets/<target>/asm");
  // A non-2xx answer is a refusal however its body spells itself: an error
  // envelope that also carried an `asm` field (or a proxy error page that
  // parsed as one) rendered as disassembly, so the pane showed refusal
  // bytes as if the timed work had run.
  if (!res.ok && payload.error === undefined) {
    return MSG.ASM_FAILED(describeRefusal(res, payload));
  }
  if (res.ok && payload.asm !== undefined && payload.asm !== "") {
    return payload.asm;
  }
  if (payload.error === "DLL not found") {
    return MSG.BINARY_MISSING(targetName);
  }
  if (payload.error !== undefined) {
    // The endpoint answers failures with {error, detail}; showing that beats a
    // generic fallback, which would blame the wrong cause.
    return MSG.ASM_REFUSED(payload.detail ?? payload.error);
  }
  return MSG.ASM_PLACEHOLDER;
}

/** C source and the original binary are not API routes: they are the project's
 * own files, served from `/src/...` and `/original/...`. A failure is a pane
 * message, not an exception, because both panes render their own state.
 * `priority: "high"` on both: each fires because the reader selected a cell,
 * so the pane is waiting on it and nothing else on the page is — the inverse
 * of the shell's low-priority font preloads, which must not outrank it. */
export async function fetchTextSafe(url: string | null, signal?: AbortSignal): Promise<string> {
  if (url === null) {
    return MSG.NO_C_SOURCE;
  }
  try {
    const res = await fetch(url, { ...init(signal), priority: "high" });
    if (!res.ok) {
      return MSG.FETCH_FAILED(url);
    }
    return await res.text();
    // oxlint-disable-next-line @rikalabs/no-silent-catch-fallback -- a missing source file renders as the pane's own failure text; only an abort is re-thrown
  } catch (error: unknown) {
    if (signal?.aborted === true) {
      throw error;
    }
    return MSG.FETCH_FAILED(url);
  }
}

export async function fetchArrayBufferSafe(
  url: string,
  signal?: AbortSignal,
): Promise<ArrayBuffer | null> {
  try {
    // Low priority, unlike the text panes above: this is the whole PE
    // (several megabytes) for byte slices the reader may never look at,
    // started on selection only so it is ready if they do. At high
    // priority it outranked the /data and /stats fetches the map itself
    // was still waiting on and delayed the first paintable frame for
    // bytes behind a pane the reader had not opened.
    const res = await fetch(url, { ...init(signal), priority: "low" });
    if (!res.ok) {
      return null;
    }
    return await res.arrayBuffer();
    // oxlint-disable-next-line @rikalabs/no-silent-catch-fallback -- a missing binary is a supported state: the bytes pane says so, and callers read null; an abort is re-thrown, as in fetchTextSafe, so a superseded read cannot settle as a missing binary
  } catch (error: unknown) {
    if (signal?.aborted === true) {
      throw error;
    }
    return null;
  }
}

/** One window of the original binary, by file offset, over `Range`.
 *
 * The bytes pane renders at most one selection's slice, so asking for it
 * by range moves that window instead of the whole PE (several megabytes)
 * on every first selection. Only a `206` whose `Content-Range` spells
 * exactly the window asked for is accepted: a `200` is the whole file
 * under a Range-blind proxy or stack, and slicing its head would label
 * the binary's first bytes with this selection's address. Anything else
 * resolves to `null` and the caller falls back to slicing the
 * whole-buffer download (`useOriginalBinary`), so a stack that cannot
 * range loses nothing but the saving. A clipped tail likewise resolves
 * to `null`: the caller's whole-buffer arm clips to the file it holds
 * and spells the same short slice, so nothing is lost here. */
export async function fetchBytesSlice(
  url: string,
  start: number,
  size: number,
  signal?: AbortSignal,
): Promise<ArrayBuffer | null> {
  // `start + size - 1` must itself stay a safe integer: near 2**53 the
  // double sum rounds (spacing 2), so the Range end and the Content-Range
  // compare would both spell a window the caller never asked for, and a
  // reply whose end is off by one rounds to the same double and passes.
  // Refusing here falls back to the whole-buffer download, as every other
  // refusal in this helper does.
  if (
    !Number.isSafeInteger(start) ||
    !Number.isSafeInteger(size) ||
    start < 0 ||
    size <= 0 ||
    !Number.isSafeInteger(start + size - 1)
  ) {
    return null;
  }
  try {
    const res = await fetch(url, {
      ...init(signal),
      priority: "high",
      headers: { Range: `bytes=${start}-${start + size - 1}` },
    });
    if (res.status !== 206) {
      return null;
    }
    const range = res.headers.get("Content-Range") ?? "";
    const match = /^bytes (?<from>\d+)-(?<to>\d+)\/\d+$/u.exec(range.trim());
    // Compare in BigInt, not Number(): the spellings can name integers past
    // 2**53 (a file that large, or a proxy spelling one), where Number()
    // rounds two different ends to one double and a wrong window passes.
    if (
      match === null ||
      BigInt(match.groups?.["from"] ?? "") !== BigInt(start) ||
      BigInt(match.groups?.["to"] ?? "") !== BigInt(start) + BigInt(size) - 1n
    ) {
      return null;
    }
    const buf = await res.arrayBuffer();
    return buf.byteLength === size ? buf : null;
    // oxlint-disable-next-line @rikalabs/no-silent-catch-fallback -- a range the stack cannot serve falls back to the whole-buffer download in useSelection; an abort is re-thrown so a superseded read cannot settle as that fallback
  } catch (error: unknown) {
    if (signal?.aborted === true) {
      throw error;
    }
    return null;
  }
}

/** The outcome of one regenerate action.
 *
 * `reason` is set only when the server refused the POST: it carries the
 * envelope's own words and the request id, so the notice the reader is left
 * looking at is the one an operator can grep in the server log. */
export type RegenResult = { ok: boolean; inProgress: boolean; reason?: string };

/** The ledger key for one regenerate action. */
export type RegenKey = string;

/** Mint the key for ONE regenerate action, at the action site.
 *
 * The server keeps a completed key for a bounded window and answers a later
 * request carrying it from that ledger instead of re-running the pipeline, so
 * the key identifies the action, not the request: a re-send of the same action
 * has to present the same key or the ledger never engages.  A key minted per
 * request would make every re-send a fresh one.
 *
 * `randomUUID` needs a secure context, which a plain-HTTP LAN visit is not.
 * The fallback is `crypto.getRandomValues`, which is available in
 * non-secure contexts, so the key stays unpredictable rather than
 * falling back to the non-cryptographic `Math.random`.
 */
export function newRegenKey(): RegenKey {
  if (crypto.randomUUID !== undefined) {
    return crypto.randomUUID();
  }
  return [...crypto.getRandomValues(new Uint8Array(16))]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function sendRegen(key: RegenKey, signal: AbortSignal): Promise<Response> {
  return fetch("/api/regen", {
    method: "POST",
    cache: "no-store",
    headers: { "Idempotency-Key": key },
    signal,
  });
}

/** Regenerate, re-sending once on a transport failure with the SAME *key*.
 *
 * A `fetch` that throws never got an answer, and the answer is the only thing
 * that says whether the pipeline ran: the run is minutes long, the response
 * can be lost on the way back, and the documents on disk are already the new
 * ones.  The re-send is answered from the ledger when the first run completed,
 * answered 202 when the first run is still going, and runs the pipeline once
 * when the first request never arrived.  It never re-sends an answered
 * request, because re-sending a refusal the server gave on purpose would turn
 * a 429 into a second pipeline.
 */
export async function postRegen(key: RegenKey): Promise<RegenResult> {
  // One deadline for the logical operation, shared by both sends: the
  // re-send replaces a lost response, it does not extend the wait. Two
  // independent 10-minute signals let one click hold the reader for 20
  // minutes and leave the first send live on the server beside the
  // re-send; one controller aborts whichever send is in flight when the
  // deadline passes, so the bound the comment below states is the bound
  // on the whole action. A regen runs for minutes; 10 min bounds a hung
  // server without cutting a long pipeline short.
  const controller = new AbortController();
  const deadline = setTimeout(() => controller.abort(), 10 * 60_000);
  const res = await sendRegen(key, controller.signal)
    .catch(() => sendRegen(key, controller.signal))
    .finally(() => clearTimeout(deadline));
  // SAFETY: this origin's own JSON; `handle_regen` answers `{"ok": bool}` and,
  // for a retry of a run still going, `{"ok": true, "in_progress": true}`.
  // Guarded, because a refusal is not that body: a 401 page from an expired
  // share link, a proxy's 502 HTML, or the endpoint's own 403/429/500
  // envelope. An unguarded `res.json()` threw a SyntaxError out of this
  // function, and every one of those reached the reader as the same
  // "regeneration unavailable" line with no status, no reason and no id.
  const payload: RegenEnvelope = (await res.json().catch(() => NO_ENVELOPE)) ?? NO_ENVELOPE;
  if (!res.ok) {
    // The reason rides along in the notice rather than being dropped: a 429
    // means somebody else's run is going, a 403 means this page was not
    // allowed to ask, and a 500 names the failure the server logged. The
    // request id is what turns any of them into a line in the server log.
    return {
      ok: false,
      inProgress: res.status === 202 && payload.in_progress === true,
      reason: describeRefusal(res, payload),
    };
  }
  // `in_progress` is not `ok`: the run was accepted and has not finished, so
  // reporting it as done would claim documents the pipeline has not written.
  return { ok: payload.ok === true && payload.in_progress !== true, inProgress: payload.in_progress === true };
}
