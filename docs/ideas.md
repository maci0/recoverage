# Recoverage API Improvement Ideas

Open ideas for extending the recoverage REST API and CLI. Shipped behavior is
documented in [REFERENCE.md](REFERENCE.md) and recorded in the
[changelog](../CHANGELOG.md).

---

## New API Endpoints

### `GET /api/targets/<target>/diff/<va>`
Return a structural diff between the compiled output and the original bytes for `NEAR_MATCHING` and `STUB` functions. Wraps the existing `rebrew diff` logic. The frontend could render this inline instead of requiring the user to run CLI commands. Tracked as **Diff View** in [DESIGN.md](DESIGN.md#future-ideas--todos), which is the canonical list (under the `## Future Ideas / TODOs` section).

### `GET /api/targets/<target>/xrefs/<va>`
Cross-reference lookup: which functions call this VA, and which VAs this function calls. Requires building a call graph from the disassembly (Capstone) or from dedicated Rebrew metadata (function documentation lives in `note`/`blocker` metadata, not in source comments). Tracked as **XREFs** in [DESIGN.md](DESIGN.md#future-ideas--todos), which is the canonical list (under the `## Future Ideas / TODOs` section).

### `POST /api/targets/<target>/functions/<va>/annotate`
Write annotations back from the dashboard. Accept a JSON body with annotation key-value pairs (`note`, `blocker`, `STATUS`, etc.) and write them through Rebrew's metadata owners; function documentation lives in dedicated Rebrew metadata, not in source comments. Enables in-browser editing of annotations without leaving the dashboard.

---

## SSE Support

The cross-call rebuild broadcast already ships: `/api/events` streams `db-updated` when the coverage documents change (see [REFERENCE.md](REFERENCE.md)), and clients connect with `EventSource`.

### Regen Progress
Stream `/api/regen` progress as SSE events instead of blocking the request until completion (a long regen keeps the connection open for its whole run). Regen writes no coverage files: it refreshes the live view in memory and clears the server's derived caches itself, so no `db-updated` broadcast fires on completion; intermediate progress events do not exist yet, and a browser that needs the refreshed figures polls or reloads.

---

## Performance

### Response Streaming
For very large targets, stream the `/data` JSON response using chunked transfer encoding instead of materializing the entire payload in memory.

### Pre-compressed Cache Files
Write `.br` and `.gz` cache files to disk for the inlined index and large JSON payloads. Avoids re-compressing on every cold start.

Note the in-memory half already ships: static bodies are compressed once per accepted-encoding set and served from a dict (`server.compress_static_bodies` / `ui._STATIC_CACHE`), so this idea is now only about persisting those bodies to disk across restarts.
