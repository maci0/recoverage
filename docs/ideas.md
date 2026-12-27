# recoverage API improvement ideas

Open ideas for the recoverage REST API and CLI. [REFERENCE.md](REFERENCE.md)
documents shipped behavior, and the [changelog](../CHANGELOG.md) records it.

## New API endpoints

### `GET /api/targets/<target>/diff/<va>`

Return a structural diff between the compiled output and the original bytes for `NEAR_MATCHING` and `SIZE_MISMATCH` functions, from the existing `rebrew diff` logic. The frontend could show the diff in place, so the user would not have to run a CLI command. Tracked as "Diff View" in [DESIGN.md](DESIGN.md#future-ideas--todos), which is the canonical list (under the `## Future Ideas / TODOs` section).

### `GET /api/targets/<target>/xrefs/<va>`

Return which functions call this VA, and which VAs this function calls. This needs a call graph, built from the disassembly (Capstone) or from dedicated Rebrew metadata. Function documentation lives in `note`/`blocker` metadata, not in source comments. Tracked as "XREFs" in [DESIGN.md](DESIGN.md#future-ideas--todos), which is the canonical list (under the `## Future Ideas / TODOs` section).

### `POST /api/targets/<target>/functions/<va>/annotate`

Write annotations back from the dashboard. Accept a JSON body with annotation key-value pairs (`note`, `blocker`, `STATUS` and so on) and write them through Rebrew's metadata owners. Function documentation lives in dedicated Rebrew metadata, not in source comments. A user could then edit annotations without leaving the dashboard.

## SSE support

`/api/events` already streams `db-updated` when the coverage documents change (see [REFERENCE.md](REFERENCE.md)), and clients connect with `EventSource`.

### Regen progress

Stream `/api/regen` progress as SSE events. Today the request blocks until the regen completes, so a long regen keeps the connection open for its whole run. Regen writes no coverage files. It refreshes the live view in memory and clears the server's derived caches itself, so no `db-updated` broadcast fires when it completes. A browser that needs the refreshed figures polls or reloads.

## Performance

### Response streaming

For large targets, stream the `/data` JSON response with chunked transfer encoding. Today the server holds the entire payload in memory.

### Compressed cache files on disk

Write `.br` and `.gz` cache files for the inlined index and large JSON payloads, so a cold start does not compress them again. The server already compresses each static body once per accepted-encoding set and serves it from memory (`server.compress_static_bodies` / `ui._STATIC_CACHE`). This idea covers only keeping those bodies across restarts.
