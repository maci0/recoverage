# recoverage threat model

Scope: the `recoverage` package as shipped (`src/recoverage/`) and the way it is
started (`recoverage serve` and the sibling commands). Claims name a file or a
symbol so that a later review can check them, and a commit where the control was
added or changed.

Normal mode is a read-only view of canonical Rebrew project inputs through
`rebrew.coverage.project.load_project_coverage`. `RECOVERAGE_SNAPSHOTS`
explicitly selects portable, offline exports. Changed inputs can cause a request
to derive a fresh view. Reads and refreshes do not compile, change canonical
metadata or write exports. Bottle runs on the threaded listener in
`devserver.py` or on a separately configured WSGI host. The deployment in scope
is a developer's own project and the explicitly acknowledged LAN case.

Review status:

- The whole package was reviewed at commit `5fe9ea7` on 2026-10-03.
- Coverage authority and the source, filesystem and refresh boundaries were
  reviewed again on 2026-10-15 and 2026-10-16.
- The commits up to `7321cee5` were checked against this model on 2026-12-13.
  Later commits and releases have not been reviewed as a whole. The document is
  maintained for `__version__ = "12.6.3"` (`src/recoverage/__init__.py`).
- For 8.7.1, only the basename-only health control was checked again, against
  its `/api/health` `config.source` fix.
- A citation has a line number only where that line still holds the claim.

[The review log](archive/THREAT_MODEL_REVIEW_LOG.md) lists what each pass read.
It describes the commits of its time, not the current tree.

## Risk-ranked summary

| # | Risk | Where | Mitigation in code |
|---|------|-------|--------------------|
| 1 | The default deployment has no authentication. A loopback bind without a token, and any WSGI host that mounts `recoverage.app` (`recoverage.webapp.app`) and skips `server.configure_security(...)`, serve project sources, original binaries, hex bytes and disassembly to any caller that can reach the socket. | `src/recoverage/cli.py`, `src/recoverage/server.py`, `src/recoverage/api.py`, `src/recoverage/__init__.py`, `src/recoverage/webapp.py` | The CLI's remote path is closed (`d2523da`): `cli._remote_bind_gate`, shared by `serve` and `recoverage config`, exits 1 for a non-loopback bind without `--allow-remote`, and exits 1 for one without a token even with it. A mount does not pass through that gate. `configure_security` defaults to no token, no CORS and no `Host` allowlist, and `recoverage.app` has no acknowledgement either. |
| 2 | The expensive read endpoints have no request rate limit. A multi-megabyte grid build plus brotli or zstd compression costs CPU and memory on every request. | `src/recoverage/api.py` (`/data`, `/asm`), `src/recoverage/potato.py` (`/potato`) | Memos are bounded per process and drop their oldest entry (`server._evict_oldest`; caps in `src/recoverage/api.py`). The caps count entries, not bytes. The search-fold tables (`server.folded_row_columns`, `server.folded_va_columns`) hold one entry per function and per global, so their size follows the document. `_SNAPSHOT_INDEX_KINDS` is 14 and `_SNAPSHOT_INDEX_MAX` 28, which bounds how many tables are live and not how large one is; a page that searches, opens a cell and calls the batch endpoint uses all fourteen (`tests/test_server.py`, `TestSnapshotIndexHoldsOneSnapshotsWorkingSet`). In-flight index claims stop at `_SNAPSHOT_INDEX_BUILDING_MAX` 64 (`088150e1`); past it a caller builds inline without a claim. `ui._STATIC_CACHE` stops at `_STATIC_CACHE_MAX` 128 entries (`51d80643`), `_IDENTITY_ETAGS` at 64 and `_UNREADABLE_ASSET_WARNED` at 64. The SPA shell memo is keyed on its asset generation (`e26676d6`, `ui._INDEX_GENERATION`), which keeps it fresh and does not bound its size. Below the process-wide connection cap, the only per-route cap is on `/api/events`. |
| 3 | The failed-token window is keyed on the raw `REMOTE_ADDR` string, so a client that can choose its source address gets a fresh window per spelling. The window is 10 attempts per key per 60 s, not per identity, and every host behind one NAT shares one. | `src/recoverage/server.py` | One client cannot answer 429 to the operator: the token is compared before the window is read, so the right token is served even when the window is full. The prune, the cap check and the slot reservation share one lock, so a burst of bad tokens cannot pass the cap. The map holds at most 1024 keys and drops a window whose newest failure is older than 60 s before it drops the oldest (`_evict_spent_peer_window`). A verified request clears only its own peer's window (`server._clear_auth_failures`). Unmitigated 4 says what the keying does not bound. |
| 4 | There is no transport security. The token travels as `?token=` in a URL and in a cookie, in cleartext on any non-loopback bind. | `src/recoverage/ui.py`, `src/recoverage/potato.py`, `src/recoverage/server.py` | `Referrer-Policy: no-referrer`; an `HttpOnly; SameSite=Strict` cookie that is `Secure` only when the request arrived over TLS (`server.set_auth_cookie`, through `server.request_is_https`, which reads `wsgi.url_scheme` alone and ignores a client's `X-Forwarded-Proto`, `6c1e580`); a constant-time compare. |
| 5 | Project configuration controls the live analysis inputs, which may lie outside the file trees served over HTTP. | `_paths.coverage_source`, `load_project_coverage`, `ui.serve_repo_file` | Operator trust and input validation. Route containment does not sandbox project analysis. |
| 6 | Thread exhaustion: `ThreadingMixIn` runs one daemon thread per connection, so a flood of requests or a set of idle keep-alive connections holds one thread each. | `src/recoverage/devserver.py` | `_MAX_CONNECTIONS` (128) admits connections, and one over the cap gets a 503 with `Retry-After` before a thread is created. Each socket has a 120 s deadline on every read and write in flight and a 15 s idle deadline between requests. `/api/events` has its own lower cap (`src/recoverage/api.py`). |
| 7 | A request may trigger expensive read-only analysis of changed project inputs. | `regen.run_regen`, `load_project_coverage` | POST has loopback and origin checks, a cooldown, single flight and idempotency, and a cross-process advisory lock (`734e057`, `regen._project_lock`) serializes CLI and API refreshes of one project. These POST controls do not cover the analysis a GET starts. |
| 8 | Response `detail` fields carry raw exception and request text to the client: filesystem paths, TOML parser messages, echoed input. | `src/recoverage/server.py`, `src/recoverage/api.py` | A traceback never reaches a response body; only the one-line exception class and a rebuild hint do. The batch endpoint keeps caller input out of the `error` headline: a bad value is the static `"invalid VA"` with the value only in `detail` (`504dfe8f`), and a missing `vas` field is the static `"vas is required"` (`_batch_request_vas`, `d75ecbb8`). |
| 9 | An untrusted native binary is parsed in process by capstone and by the DLL reader. | `src/recoverage/server.py`, `src/recoverage/api.py` | `_MAX_DLL_SIZE` (512 MiB) is checked on `stat()` and enforced during the read: `server.load_dll` reads 1 MiB chunks through the opened descriptor, up to `_MAX_DLL_SIZE + 1` (`85d6c24`), so a file that grows after the stat is never loaded past one byte over the cap. The decoder refuses a negative VA, file offset or size before it slices (`disasm._disassemble_loaded`), and reads the image width from a range-checked container header (unmitigated 10). |
| 10 | There is no per-client identity: every action belongs to a shared token and a socket peer. | `src/recoverage/server.py` | Rejected tokens and rejected `Host` values are logged with the peer address. Regen start, replay, completion and failure are logged (`src/recoverage/api.py`). |
| 11 | The prefix accepts thirty `RECOVERAGE_*` variables. Ten select the bind address, the token, the snapshot directory, the log level, the CORS allowlist and the transport limits, so a compromised parent environment can republish the project. The variables are listed under Environment in the entry points below. `XDG_CACHE_HOME`, outside the prefix, selects where a copy of every parsed document is written, with no startup validation and no banner line. | `src/recoverage/config.py`, `src/recoverage/cli.py`, `src/recoverage/backup.py`, `src/recoverage/ops.py`, `web/vite.config.ts` | `serve` validates every value it resolves before the listener binds, and an unknown `RECOVERAGE_*` name is a startup error (`config.check_unknown_vars`). A value that is set but empty is an error everywhere except `RECOVERAGE_TOKEN`, where it means "auth off" on purpose. The ops and tool settings are validated by their own readers: `ops.serve_command` requires a token of at least `MIN_TOKEN_BYTES` and an existing `--workspace`. Both ops commands also run `config.check_unknown_vars` and `config.check_snapshot_override` (`2953ecc5`), and `_flag_or_env` sends a set-but-empty `RECOVERAGE_OPS_HOST`, `_PORT` or `_CONCURRENCY` through the same validation as a flag. |
| 12 | A restore writes the selected portable read path from a tar file whose names and sizes its author chose. `recoverage restore` replaces every coverage document the archive names. `/api/targets`, `/data`, `/stats` and the Potato map then serve the result, with no sign that it came from an archive and not from `rebrew coverage export --output <directory>`. | `src/recoverage/backup.py` (`restore_backup`, `_read_archive`, `drill_restore`), `src/recoverage/cli.py` (`restore`) | Every refusal happens before the first write, and a restore either lands whole or leaves the previous documents. The checks are listed under Backup and restore in detail below. |
| 13 | Portable backup archives copy exported reverse-engineering facts outside their snapshot directory, without encryption. | `backup.write_backup`, `default_backup_dir`, `backup_dir_from_env` | File modes `0o600`, a verified manifest and a refusal of symlinked documents. `_require_outside_coverage_dir` refuses a destination inside the coverage directory and warns about one in its parent tree. Retention keeps 30 stamped archives. Filesystem access remains a deployment control. |
| 14 | The portable-mode parse cache copies exported facts to an operator-selected XDG location. | `documents._load`, `_read_cached`, `_write_cached` | Entries are tied to a content digest and checked against the schema again, new directories are private, and slots are pruned on a best-effort basis. Live reads bypass the cache. The permissions of an existing directory are not checked. |
| 15 | The ops worker (`recoverage ops serve`) is a second HTTP listener with its own credential. It answers `POST /<op>` over rebrew's ops server, resolves every request's `project_dir` against `--workspace`, and reads retained inputs and verification records inside it. The token is a second secret with its own lifecycle (risk 10), and every item below about an in-process parser of hostile input applies here too. | `src/recoverage/ops.py`, `src/recoverage/config.py` | `ops serve` refuses to start without a token of at least 32 bytes (`MIN_TOKEN_BYTES`), the floor `config.validate_token` also applies to `--token`. A non-loopback `--host` needs `RECOVERAGE_ALLOW_REMOTE=1` as well (`c3d0b94b`). The server has a host allowlist and a concurrency limit (`DEFAULT_CONCURRENCY`, at most `MAX_CONCURRENCY` 64). `ops.project_root` confines `project_dir`, and a digest that matches no target is refused. Requests stop at `MAX_REQUEST_BYTES`, replies at `MAX_REPLY_BYTES`, and JSON nesting past `MAX_JSON_DEPTH` (256) is refused before the decoder allocates it. A verification record with a non-integer extent is refused (`67bb247`). An engine failure gets a fixed detail, and the cause is only logged. |
| 16 | A quote or control character in the URL handed to the Windows browser opener could end the argument of `cmd /c start` and start a second command. `cmd` parses its tail again as a command line, `&` and `\|` outside quotes separate commands, and no escape exists inside a quoted token. `dashboard_url` builds the URL from a validated bind and an integer port and cannot produce one, but every caller shares `open_browser`. | `cli.open_browser` (`src/recoverage/cli.py`) | The Windows arm refuses a URL with `"` or any character below `0x20` (event `browser_opener_url_refused`, no browser launched) and puts the rest in quotes once (`2a22d940`). The refusal is the control: `subprocess.list2cmdline`'s backslash escaping means nothing to `cmd`. A new caller goes through this function. |

The repository names no owner and no review cadence.

Start a review from the recurring classes listed after the threats, which this
tree has already fixed at least once.

## Entry points

Transport, before any route runs:

- `devserver._server_class_for` picks the socket family from the bind address
  through `getaddrinfo`, and `devserver._ThreadingWSGIServer6` is the `AF_INET6`
  class. A wildcard `AF_INET6` socket also accepts IPv4-mapped peers on Linux,
  so `server._peer_is_loopback` has to recognize those for `POST /api/regen`.
  The class turns `IPV6_V6ONLY` off in `server_bind` where the platform allows
  it (`ab8c35f7`), so BSD-derived kernels behave the same. A platform that
  refuses the option binds with its kernel default and logs the warning
  `ipv6_v6only_failed`, which says the bind may be dual-stack (`47cdca8f`).
- `devserver._ThreadingWSGIServer` runs one daemon thread per connection,
  admitted against `_MAX_CONNECTIONS` and refused with a 503 above it. The ops
  listener has the same choice of family: `ops._ops_server_type` returns the
  `AF_INET6` class when `devserver.listen_family` resolves `--host` to IPv6 only
  (`837a9a37`), so `ops serve --host ::1` binds. A name with both families keeps
  `AF_INET`, as on the dashboard.
- `devserver.listen_family` and `devserver._scoped_bind_address` resolve the
  bind address without reverse DNS. A scoped IPv6 literal (`fe80::1%eth0`) is
  supported (`6383ce92`): the kernel needs the zone as the fourth `sockaddr_in6`
  field, a numeric zone passes through as the index, a name goes through
  `if_nametoindex`, and a zone that resolves neither way keeps the `OSError`
  naming the interface. An unresponsive resolver leaves its probe thread behind,
  at most `_ABANDONED_RESOLVERS_MAX` (3) of them. Past that a new probe is
  refused, and the bind proceeds undecided on `AF_INET`, logged as
  `dns_resolution_abandoned_cap` and not memoized. An IPv6-only name then fails
  at `bind()` with the resolver's own error and never binds the wrong family
  (`8189a6b9`, `8e7cdaad`).
- `devserver._KeepAliveRequestHandler` speaks HTTP/1.1 keep-alive, so one
  connection carries many requests. This package limits the request line itself:
  it reads 65537 bytes and answers 414 on overflow. The standard library limits
  the headers (`http.client.parse_headers`: 65536 bytes per line and 100
  headers, answered 431).
- `devserver._KeepAliveServerHandler` sends `Connection: close` with a response
  that has neither `Content-Length` nor `Transfer-Encoding`, so the unframed
  `/api/events` stream cannot misframe the next response on the socket.

Network, all on the single threaded Bottle app:

- A mounted deployment. `recoverage.webapp.app` is the same Bottle application,
  and a WSGI host can serve it without `recoverage serve`. The routes and
  threats are identical, but the host then owns four controls.
  `server.configure_security(...)` installs the bearer token, the CORS allowlist
  and the `Host` allowlist into one `_SECURITY_POLICY` tuple, published under
  `_SECURITY_LOCK` and read through `_security_snapshot`. All its defaults are
  off, and without a `Host` allowlist (`allowed_hosts()` is None) there is no
  `Host` validation. A host that omits the call serves the whole project to
  every peer that can reach it, because `cli._remote_bind_gate` belongs to the
  CLI. The admission cap (`devserver._MAX_CONNECTIONS`), the per-connection
  deadline (`devserver._CLIENT_SOCKET_TIMEOUT_SECONDS`) and the keep-alive
  framing are in `src/recoverage/devserver.py`, so risks 6 and 2 become the
  host's to answer. `server.configure_startup` only publishes what `/api/health`
  reports; without it that block is `null`.
- `GET /` and `GET /index.html` (`src/recoverage/ui.py`) inline and compress the
  whole SPA and set the auth cookie from `?token=` (`server.set_auth_cookie`).
- `GET /potato` (`src/recoverage/potato.py`, `render_potato`) renders the entire
  coverage map as HTML on the server.
- `GET /files/<target>/source/<path>` and `GET /files/<target>/binary`
  (`src/recoverage/ui.py`) validate the target, resolve its source root or
  configured binary, and refuse a path outside the project or outside that
  target's root. `GET /src/<path>` and `GET /original/<path>` serve their fixed
  project subtrees. Every project file response has an inert CSP. The
  uncompressed path (`ui._serve_repo_file`) revalidates with a streamed content
  ETag, so a matching `If-None-Match` answers 304 without sending the binary
  again (`81b64b0e`); a file that changes while it is hashed gets no tag.
- `GET /<asset>` (`src/recoverage/ui.py`) matches an allowlist regex of 14
  packaged files: `app.js`, `style.css`, `print.css`, `favicon.svg`,
  `og-image.svg`, `highlight.js`, `archivo.woff2`, `archivo-display.woff2`,
  `national-park.woff2`, `jetbrains-mono.woff2` and an `-ext.woff2` file of
  accented letters for each of those four fonts. The shell inlines `app.js`;
  the SPA fetches `highlight.js`, the highlighter's own bundle, for the first
  code pane (`web/app/lib/highlight.ts:26`). `og-image.svg` is the share card
  named in `og:image` by the shell and the 401 page (`8ed14e2e`). All 14 are
  answered from `ui._STATIC_CACHE` (unmitigated 12).
- `GET /api/health`, `GET /api/targets` and
  `GET /api/targets/<t>/stats|data|functions|functions/<va>|asm|sections/<s>/bytes`
  (`src/recoverage/api.py`). The `/data` payload has no top-level `summary` and
  no per-section `function_stats` (`729afa3a`); the SPA reads those figures from
  `/stats`, and Potato Mode reads `load_metadata` directly.
- `POST /api/targets/<t>/functions` (`src/recoverage/api.py`), the only endpoint
  with a body.
- `GET /api/events` (`src/recoverage/api.py`), long-lived Server-Sent Events.
  `api._events_refusal` answers 403 to a cross-site browser request before it
  reserves a slot, and logs it: an `Origin` other than this dashboard or a
  CORS-allowlisted one, or `Sec-Fetch-Site: cross-site` without an `Origin`.
- `POST /api/regen` (`src/recoverage/api.py`), the only endpoint that changes
  state.
- `OPTIONS <path>` (`src/recoverage/server.py`), the catch-all for CORS
  preflights.
- `@app.error(500)` (`src/recoverage/server.py`), the response for every
  unhandled exception and the only place that calls `_reclassify_request`.
- The `GET|POST|PUT|DELETE|PATCH <path>` catch-all and `@app.error(404)` /
  `@app.error(405)` (`src/recoverage/webapp.py`), which answer JSON under
  `/api/` and HTML elsewhere.

The endpoint with a body parses the message framing as well as the payload, and
a client chooses the framing freely: `server.read_request_body`, its chunked arm
`server._read_chunked_body`, its declared-length arm
`server._declared_content_length`, and the `Transfer-Encoding` test
`server._body_is_chunked`. `Content-Length`, `Transfer-Encoding`, `Content-Type`
and the chunk-size lines are therefore entry points too. Their errors
(`server.RequestBodyError` and its two subclasses) can be the answer before the
payload is parsed.

Values a request controls:

- Headers: `Host`, `Origin`, `Sec-Fetch-Site`, `Authorization`, `Cookie`,
  `X-Request-ID`, `Accept-Encoding`, `If-None-Match`, `Content-Length`,
  `Transfer-Encoding`, `Content-Type`.
- API query: `token`, `target`, `va`, `section`, `status`, `search`, `sort`,
  `limit`, `offset`, `size`, `format`, and `index` (the `/data` flag that omits
  `search_index`: `0`, `1` or absent).
- Potato Mode adds `filter`, `idx`, `view` and `page` from the same
  `request.query_string`.
- The only request body is `{"vas": [...]}`.

Entry points outside the network:

- `PYTHONHASHSEED` (`src/recoverage/config.py`) is pinned at every interpreter
  start so that hash-ordered iteration is the same in every run. It is read
  before any import this tree controls. It is not in `config.KNOWN_VARS`, so an
  exported value does not stop startup, and the banner does not report it.
- The CLI (`src/recoverage/cli.py`, `src/recoverage/ops.py`): `serve`, `stats`,
  `export`, `check`, `regen`, `backup`, `restore`, `restore-drill`, `verify`,
  `verify-backups`, `check-backup`, `open`, `config`, `schema`, `ops call`,
  `ops serve`, and the global `--no-color` and `--version`. The operator's shell
  is the trust source, and every path argument is an operator-supplied path,
  expanded with `~`.
  - `verify ARCHIVE [--json]` reads a backup archive again through
    `backup.verify_backup`. It writes nothing and does not touch the coverage
    directory.
  - `verify-backups DIRECTORY [--json]` reads every stamped archive in the
    retention set through `backup.verify_all_backups`. `docs/RECOVERY.md` names
    it for a restore after logical corruption. It skips symlinks, writes
    nothing, needs no `RECOVERAGE_SNAPSHOTS`, and exits 1 naming the first
    archive that fails. Unstamped `*.tar` archives are verified too, alone or
    beside the stamped ones (`c7065c27`).
  - `restore-drill ARCHIVE --into DIR [--json]` (`1bc9d11`) proves a restore on
    a schedule. It restores a verified archive through `backup.drill_restore`
    into a fresh directory, refuses one that already holds files or is the live
    snapshot directory, reads the restored set back through
    `documents.snapshot_set`, and exits 1 naming the archive or directory that
    failed. It reads no `RECOVERAGE_SNAPSHOTS`, writes only under `--into` and
    serves nothing.
  - `schema [COMMAND...]` prints the clispec 0.3 JSON document from
    `clispec.build_schema`. It reads no project, token or network, and exits 2
    for an unknown command path.
  - `ops call` is the stdio worker: one JSON request on stdin and one reply on
    stdout, through `ops.dispatch` with the same workspace confinement
    `ops serve` uses, without a socket or token. It refuses a TTY on stdin with
    exit 2.
  - Every startup refusal by an ops command goes through `ops._refuse`. With the
    global `-o` or `--json` choice it is a JSON error on stderr, otherwise a
    line of prose, and the process exits 2 either way (`ec48b76f`). The choice
    reaches the worker through the `ops._ops_json_output` contextvar, set in
    `cli._app_callback`.
  - `ops serve` is the token-gated HTTP worker (boundary 10). It can also export
    OTLP/HTTP traces (`34dc80f`, `--otlp-endpoint` or
    `RECOVERAGE_OTLP_ENDPOINT`). rebrew's `telemetry.configure` validates the
    endpoint before the listener binds, refuses a non-loopback plain-`http` one
    without `REBREW_OTLP_ALLOW_HTTP=1`, and refuses one with credentials. An
    empty endpoint means no export.
  - `recoverage config` prints every resolved setting, including whether a token
    is set.
  - `open` has its own `--bind` (`7d107a7`), validated by `config.validate_bind`
    and defaulted from `RECOVERAGE_BIND`.
- Environment. `config.KNOWN_VARS` holds thirty names, more than either server
  reads, and `config.check_unknown_vars` refuses any other name with the prefix.
  Flags win over the environment, and values are validated before the listener
  binds.
  - Ten configure `serve`: `RECOVERAGE_PORT`, `RECOVERAGE_BIND`,
    `RECOVERAGE_ALLOW_REMOTE`, `RECOVERAGE_CORS`, `RECOVERAGE_CORS_ORIGIN`,
    `RECOVERAGE_TOKEN`, `RECOVERAGE_SNAPSHOTS`, `RECOVERAGE_LOG_LEVEL`,
    `RECOVERAGE_MAX_CONNECTIONS` and `RECOVERAGE_CLIENT_TIMEOUT`.
    `RECOVERAGE_LOG_LEVEL` is the only one that changes what an operator can
    see: at DEBUG the per-request lines reach the log.
  - Eight configure the ops worker: `RECOVERAGE_OPS_TOKEN`,
    `RECOVERAGE_OPS_WORKSPACE`, `RECOVERAGE_OPS_FILESTORE`,
    `RECOVERAGE_OPS_CONCURRENCY`, `RECOVERAGE_OPS_ALLOWED_HOSTS`,
    `RECOVERAGE_OPS_PORT`, `RECOVERAGE_OPS_HOST` and `RECOVERAGE_OTLP_ENDPOINT`.
    Neither server's reader validates the other's token.
  - Twelve are for tools and are read by neither server: `RECOVERAGE_FUZZ_SEED`
    and `RECOVERAGE_FUZZ_ITERATIONS` (`tests/test_fuzz.py`);
    `RECOVERAGE_REQUIRE_BUN`, `_CAPSTONE`, `_CASE_SENSITIVE_FS`, `_CONTRACT`,
    `_DB`, `_NODE`, `_PLAYWRIGHT` and `_TIDY` (`tests/conftest.py` and its
    siblings, exported by `make test`, `test-one` and `test-browser`);
    `RECOVERAGE_DEV_API`; and `RECOVERAGE_BACKUP_DIR`.
  - `RECOVERAGE_DEV_API` is the origin `web/vite.config.ts:120` proxies `/api`,
    `/files`, `/src` and `/original` to in `make web-dev`. Node reads it, so no
    Python startup check covers it. It must be an exact `http(s)://host[:port]`
    origin with no path, query, fragment or userinfo, checked before any proxy
    is built (`654fd34a`, `d28a6fe6`), and `make web-build` unsets it.
  - `RECOVERAGE_BACKUP_DIR` is read by `recoverage backup` alone
    (`backup.backup_dir_from_env`). It is in `config.KNOWN_VARS` so that a cron
    line that exports it does not make every command exit as if it were a
    misspelling (`86ef853`).
  - Outside the prefix, `XDG_CACHE_HOME` moves the persisted parse cache
    (boundary 2, risk 14), and `NO_COLOR` and `TERM` only change terminal
    output.
- `rebrew-project.toml` in the working directory, read again when its mtime or
  size changes (`src/recoverage/_paths.py`, `src/recoverage/server.py`).
- The target binary named by `[targets.*].binary`, resolved by
  `_target_filename` and `find_dll_path` (`src/recoverage/server.py`).
- The filesystem: configured live inputs, or the selected portable
  `coverage-<target>.toml` files (read as UTF-8 through `rebrew.coverage.toml`,
  with nothing held open between requests); `<project>/src`,
  `<project>/original` and the target file roots behind `/files/`; and the
  function sources Potato Mode reads through its own containment check
  (`src/recoverage/potato.py`).
- A backup archive, as both a writer and a reader of the coverage directory.
  `recoverage backup` and `recoverage restore` read and write explicitly
  selected portable exports, and `restore` is the only entry point here whose
  bytes neither this package nor rebrew produced. The untrusted input is a whole
  tar: member names, member sizes and payload. The operator names it, so an
  `ARCHIVE` path with a parent hop names another file on purpose. `--force` is
  the one flag that changes what is written. Output goes to
  `../backups/coverage-<utc-stamp>.tar` by default or to
  `$RECOVERAGE_BACKUP_DIR` (`backup.default_backup_dir`). Neither command is
  reachable over HTTP, and both run with the invoking user's rights.
- The browser opener (`cli.open_browser`): `xdg-open`, `open` or `cmd /c start`,
  as an argv list in its own session, killed and reaped after 10 s.
  `creationflags` is passed only on Windows, since `Popen` raises `ValueError`
  for it elsewhere. Every POSIX host except macOS uses `xdg-open`, and any other
  host falls through to `webbrowser.open`. Risk 16 covers the Windows arm
  (`81352ce0`, `2a22d940`). The argv holds the URL this process composed from
  the operator's bind address and port, never request input. `cli.dashboard_url`
  composes it for both `serve` and `recoverage open` (`7d107a7`): it brackets an
  IPv6 literal, points a wildcard bind at loopback
  (`config.bind_names_every_interface`), and opens any other address as itself.
  `open` validates its own `--bind` through `config.validate_bind`, as `serve`
  does.
- Startup threads, all daemon and none joined: the coverage watcher
  (`api._ensure_db_watcher`) and the SPA shell warm-up (`ui.warm_index_cache`,
  which builds up to eight compression variants). Both start before the bind.
  Each logs a failure and leaves the work to the first request.
- The ops worker over HTTP. `recoverage ops serve` (`ops.serve_command`) answers
  `POST /<op>` (`recoverage.coverage_plan`, `recoverage.coverage_gate`,
  `recoverage.coverage_map`, `recoverage.coverage_export`) through
  `rebrew.ops.OpsServer`, which owns the listener, the bearer check, the host
  allowlist, the concurrency limit and a `/health` endpoint. It gets
  recoverage's op table and dispatch, so the process serves only these ops. It
  stops through the server's `request_stop` and `drain`. Every shutdown step
  (drain, `server_close`, telemetry stop, signal-handler restore) runs even when
  an earlier one raises, is logged as `ops_shutdown_cleanup_failed`, and the
  first error is raised again at the end (`e2e0712b`), so a failed drain cannot
  leak the socket. A request controls `Authorization: Bearer`, `Host` and the
  JSON body, which names `project_dir` (an absolute path), a `sha256` digest,
  and a coverage threshold or an export format. `ops call` is the same dispatch
  over stdin and stdout, without a token. `--workspace` is required by `serve`
  and optional for `call`, which it also confines (`ops.project_root`).

Dependencies and deployment: every `Makefile` recipe and the CI sync step run
`uv` with the ambient environment isolated (`env -i` beside the pinned path set,
`.github/actions/uv-sync/uv_sync.sh`, `5a44b765`), so an inherited variable
cannot steer a sync or a build away from the lock. The server is `wsgiref`'s
threading mixin (no TLS; the connection cap is this package's own) with Bottle.
rebrew is imported in process by `regen.run_regen` for `recoverage regen`,
`serve --regen` and `POST /api/regen`.

The standard library limits the headers: `http.client.parse_headers` stops at
`_MAXLINE` (65536 bytes per line) and `_MAXHEADERS` (100 headers), and
`http.server.BaseHTTPRequestHandler.parse_request` answers either with 431
before any route runs. Those refusals are counted as
`requests.transport_rejected` and logged at WARNING (`devserver.log_error`),
like the 414 this package answers itself. A header block can total 100 lines of
64 KiB, so the 120 s in-flight deadline bounds the read, not a byte total.

`python -m recoverage` reaches the same Typer app as `recoverage serve`
(`src/recoverage/__main__.py`), and every command validates the `RECOVERAGE_*`
environment before it uses a setting.

`/asm` parses in process with capstone (`src/recoverage/disasm.py`). Before it
decodes, `disasm.binary_width_bits` reads a container header from the target
binary: the PE `Machine` field at the signed 32-bit file offset `e_lfanew`,
after the `PE\0\0` signature, or the ELF `e_machine` at `0x12` in the byte order
`EI_DATA` declares (`3d611d3`). `e_lfanew` is therefore a second offset taken
from a hostile file. It is checked against the length of the data, and the
signature is checked before `Machine` is read; a failure answers
`_DEFAULT_WIDTH_BITS` (32) and logs once per distinct header, because `/asm` has
to answer. A machine outside the x86 family is not decoded. A sample can still
plant the `Machine` field it wants. The width is
memoized on the header bytes it was read from (`disasm._target_width_bits`,
`_WIDTH_MEMO_MAX` 64 entries), so a rebuild that changes the architecture is
decoded at its own width, and `disasm.clear_disassembly_cache` empties that memo
too.

Three of the decoder's arguments are untrusted numbers: the VA, the file offset
and the size. They come from the request on `/asm` and from the coverage
document in Potato Mode's panel. `disasm._disassemble_loaded`, which both routes
reach, refuses all three below zero, because a negative Python index counts back
from the end of the buffer and a negative VA has no unsigned `insn.address`. A
refusal leaves the disassembly panel empty beside the bytes.

## Trust boundaries

1. Browser or LAN client to the app. Everything in the request is untrusted.
   - The `before_request` hooks run in registration order: `_start_request`,
     `_require_auth`, `_reject_broken_project_config`
     (`src/recoverage/server.py`), then the Host allowlist (installed from
     `src/recoverage/cli.py`). A request with neither a token nor a valid Host
     is therefore answered 401, and a bad Host on a deployment without a token
     is answered 400.
   - Handlers have their own limits (`_MAX_BATCH_LOOKUP`,
     `_MAX_BATCH_BODY_BYTES`, `_MAX_PAGE_OFFSET`, `_MAX_SLICE_SIZE`,
     `_MAX_SEARCH_CHARS` in `src/recoverage/api.py`). The body cap applies where
     the body is read: `api._batch_request_vas` calls
     `server.read_request_body(_MAX_BATCH_BODY_BYTES)`, which compares the
     declared `Content-Length` before it reads a byte, reads a framed body to
     its declared length and no further, and limits a chunked body by its
     decoded bytes.
   - `server._reject_broken_project_config` checks the data source. A
     `rebrew-project.toml` that exists and does not parse answers 503 for every
     route, because the alternative is to report broken inputs as an empty,
     healthy project. `RECOVERAGE_SNAPSHOTS` is resolved first, so a portable
     selection can serve exported facts without a readable project
     configuration. It never claims those are live facts.
   - `_require_auth` passes a browser CORS preflight without a credential
     (`server._is_cors_preflight`: `OPTIONS` with both `Origin` and
     `Access-Control-Request-Method`), because a browser sends none on it and
     `--cors` with `--token` could not work otherwise. The preflight reads
     nothing: the `OPTIONS <path>` catch-all returns an empty body. A bare
     `OPTIONS` stays gated, the request that follows is authenticated, and an
     exempt preflight does not clear the failed-token window.
   - It also passes a `GET` or `HEAD` of five files (`server._UNGATED_ASSETS`):
     the fonts `/archivo.woff2`, `/archivo-display.woff2` and
     `/jetbrains-mono.woff2`, the mark `/favicon.svg` and the share card
     `/og-image.svg`. The 401 page and the browser error page use the fonts and
     the mark, and the shell and the 401 page name the share card in `og:image`.
     They are OFL files or committed brand assets, identical in every wheel and
     credited in `NOTICE`, so a peer that fetches one learns only that
     recoverage is listening. The fetch neither charges nor clears the
     failed-token window. Every other static asset (`style.css`, `app.js`,
     `print.css`, `highlight.js`, `national-park.woff2`, the `-ext` fonts) stays gated.
2. App to coverage inputs. Live reads use Rebrew's shared project reader, which
   validates the configured binary, source, inventory, metadata and link inputs
   and isolates failed targets (`load_project_coverage`,
   `server.coverage_snapshots`). Project analysis runs with the process's OS
   read permissions, and HTTP path containment does not sandbox it.
   - Offline reads need an explicit `RECOVERAGE_SNAPSHOTS` and validate
     `coverage-<target>.toml` through `snapshot_from_document`. Corrupt inputs
     are reported separately from absent targets. Portable exports contain facts
     and evidence, not the source or binary files they refer to.
   - Only portable reads use the persisted JSON parse cache in
     `$XDG_CACHE_HOME/recoverage/documents/` (`documents._load`, `_read_cached`,
     `_write_cached`). A slot is tied to the document path and content digest,
     its shape is checked again through `snapshot_from_document`, and an invalid
     entry falls back to parsing the document. A writable cache is an input
     trust boundary. It holds derived data that nobody has signed, and no code.
     New cache directories use mode 0700; access to an existing directory or a
     shared XDG location is the deployment's responsibility.
   - `documents._parse_toml` turns the `RecursionError` of deeply nested TOML
     into `CoverageTomlError` (503 `db_unavailable`), so such a document cannot
     make every snapshot-keyed route answer 500 (`eeb8156`). The outer document
     walk is capped as well.
3. App to project filesystem. `ui.serve_repo_file` maps `/src/*` to
   `<serving-project>/src/*` and `/original/*` to
   `<serving-project>/original/*`, with resolved-path containment and
   plain-relative and NUL checks. The fixed roots are resolved through symlinks
   before the file containment runs (`ui._repo_tree_root`, `34fee579`).
   - `/files/<target>/source/*` and Potato Mode's source reads keep
     `paths.sourceRoot` beneath the project (`_contained_source_path`).
     `/files/<target>/binary` uses the same resolver as the byte and disassembly
     endpoints (`server.find_dll_path`). Unknown targets do not fall back.
   - Portable mode may resolve `paths.originalDll` within the serving project,
     ahead of an incidental project config, so that snapshot offsets apply to
     the intended binary. Portable exports alone do not carry or grant access to
     their sources or binaries.
   - A missing file under `/src/`, `/original/` or `/files/<target>/source/`
     answers the JSON 404 with `Cache-Control: no-store` (`eda71ec4`,
     `ui._serve_repo_file`), so a consumer cannot mistake an HTML error page for
     a served document. A client that asks for `text/html` gets the error page
     (`server.page_or_json_err`). It holds no project bytes, its path is escaped,
     and it answers under the dashboard's policy.
   - Native parsing runs in process. Replacing a readable binary changes cached
     analysis inputs and no authorization.
4. App to local process (regen). This is the only privilege transition: a POST
   makes the server import rebrew and rebuild the coverage view with the
   process's own filesystem authority (`src/recoverage/regen.py`).
5. Config to runtime. Project configuration selects live target, source, binary,
   inventory, archive and link-analysis inputs. It does not select a generated
   coverage directory, and `RECOVERAGE_DB` is removed without an alias.
   `coverage_source` resolves an explicit portable selection first.
   - Live configuration is validated, changed inputs invalidate derived views,
     and a failed read is never accepted as a healthy empty project. The
     configuration is operator-controlled and unsigned.
   - Startup validates the `RECOVERAGE_*` server settings
     (`config.check_unknown_vars`, `check_snapshot_override`).
   - `XDG_CACHE_HOME` moves only the portable parse cache. `documents.cache_dir`
     ignores a Windows-shaped absolute path on POSIX, so a value carried over
     from a Windows checkout cannot create a relative `C:\...` directory under
     the working directory.
   - `RECOVERAGE_DEV_API` is a development proxy setting. `make web-build`
     unsets it, so a local value never reaches the shipped bundle.
   - `backup._require_outside_coverage_dir` refuses an archive destination
     inside the coverage directory and warns about one anywhere in that
     directory's parent tree (`7843b770`), where one deletion removes data and
     backup together.
6. CLI to host. The browser opener and the bind address are operator decisions,
   not attacker input.
7. Live refresh inside the web process. `regen.run_regen` runs shared read-only
   project analysis with the process's OS read permissions.
   - POST admission uses `api._REGEN_LOCK`, a cooldown and bounded idempotency
     replay. Rebrew serializes its live caches per project in process.
   - The CLI and API paths also take a cross-process advisory lock (`734e057`,
     `regen._project_lock`: `.recoverage-regen.lock` beside
     `rebrew-project.toml`, non-blocking, `RegenBusyError` on contention), so a
     `recoverage regen` cron job and a running `serve` cannot run two pipelines
     over one project. The lock is held on an open descriptor, so a killed run
     releases it. Nothing beyond that lock checks that the directories match.
   - A GET can also derive changed inputs, so the POST controls neither sandbox
     parsing nor limit all read cost. Configured archive and compiler inputs may
     lie outside the HTTP file trees (`load_project_coverage`,
     `rebrew.data.ownership.ownership_inputs`).
8. This app into someone else's WSGI host. A host can mount
   `recoverage.webapp.app` directly, and must then supply what the bundled
   listener does: the token, the CORS allowlist and the `Host` allowlist
   (`server.configure_security`, all off by default), the admission cap, the
   per-connection deadline and the keep-alive framing
   (`src/recoverage/devserver.py`). The routes, parsers and documents are the
   same. The app cannot tell that the mount is unconfigured: there is no
   handshake, marker or refusal. The loopback acknowledgement
   (`cli._remote_bind_gate`) belongs to the CLI, so this is part of risk 1.
9. An archive into selected portable exports. The archive's member names,
   declared sizes and payloads are untrusted.
   - `cli.backup` and `cli.restore` require `RECOVERAGE_SNAPSHOTS`.
     `cli.restore_drill` (`1bc9d11`) does not: it restores into a fresh
     operator-chosen directory, refuses the live snapshot directory, reads the
     restored set back and serves nothing.
   - `backup.restore_backup` verifies the complete archive and manifest,
     enforces plain coverage basenames, duplicate and size limits, and refuses
     differing files before it publishes. Writes use temporary files and
     replacement, with rollback on failure.
   - An archive holds the coverage documents and the manifest only.
     `backup._left_out` reports every `metadata.paths` entry it does not carry,
     and the implied `src/<target>` tree of a document without a `sourceRoot`,
     so a restore never drops the source pane silently.
   - These writes affect selected offline facts. They never overwrite live
     Rebrew metadata or roll canonical verdicts or history back. The manifest
     proves that the archive is consistent, not who made it or whether its
     evidence is authentic.
   - `backup.check_backup_freshness` verifies the whole stamped retention set
     under the archive-directory lock. A directory that holds only `--to`
     archives falls back to the newest regular archive, aged by its manifest
     `created` and verified by name (`d971b56c`). It has no retained set behind
     it, and `recoverage verify <archive>` proves any other explicit copy.
10. Backend worker to the ops listener. `recoverage ops serve` is the second
    HTTP listener in this package, and the only one that always requires its
    credential: without a `RECOVERAGE_OPS_TOKEN` of at least `MIN_TOKEN_BYTES`
    (32) bytes the process does not start.
    - `rebrew.ops.OpsServer` checks the bearer token and the host allowlist
      (`--allowed-hosts`, exact DNS names with optional ports, validated before
      the bind), and refuses calls above `DEFAULT_CONCURRENCY` with 503.
    - In `ops.dispatch` the body stops at `MAX_REQUEST_BYTES`,
      `ops.project_root` confines `project_dir` to `--workspace`, and rebrew's
      project config resolves the target from the binary `sha256`. A caller
      names a project and a digest, never a configured target name.
    - An engine failure is answered with a fixed detail, and the cause is only
      logged.
    - The optional OTLP/HTTP trace export (`34dc80f`) sends spans to the
      collector it names, so a compromised parent environment can add an egress
      the dashboard listener does not have. The endpoint checks are listed under
      Entry points.
    - A non-loopback `--host` is refused before the bind without
      `RECOVERAGE_ALLOW_REMOTE=1` (`c3d0b94b`, `config.allow_remote`; loopback
      is `server.LOOPBACK_HOSTS`). `ops serve` has no flag for it. With the
      mandatory token, both halves of the dashboard's remote-bind gate apply
      here.
    - `MAX_REPLY_BYTES` equals the backend's `dispatch.MaxReply`, so a reply too
      large for the caller is refused here and not truncated there.
11. Build to runtime. A builder's ambient `NODE_ENV`, `LC_ALL` or `TZ`, a home
    bun config, or a package's `postinstall` script could change the shipped
    bytes without a commit to `src/recoverage/`.
    - Vite is pinned to production on every entry point (`09d576e5`:
      `mode: "production"` and the `NODE_ENV` define, `web/vite.config.ts:47`
      and `:57`).
    - `tools/normalize_sdist.py` records only tracked executables at `0o755`
      (`_EXECUTABLE_PATHS`) and sorts the members.
    - A checked-in `bunfig.toml` states the default registry and
      `ignore-scripts = true` (`c4b1396b`), so a bare `bun install` cannot run a
      postinstall, and `~/.bunfig.toml` cannot redirect it away from `bun.lock`.
    - The sbom job pins `LC_ALL: C.UTF-8` and `TZ: UTC` (`740db293`,
      `.github/workflows/ci.yml`), so a locale change in the runner image cannot
      change the uploaded inventory.
    - The clone lock in `tools/ci_clone_rebrew.sh` is limited by a poll count
      and by a wall-clock deadline (`LOCK_TIMEOUT_SECONDS`, default 900, `:267`,
      `5a512d99`).
    - The Windows tidy gate `throw`s, so a failed HTML check fails the step
      (`ba38e9ae`).
    - A local `make build` still trusts the builder's own toolchain and caches.
      The claim is only that no ambient variable silently changes what a given
      commit builds.

## Assets

- Project sources, configuration, inventory, reference binaries, layout and
  canonical function, data and type metadata are the authoritative project
  assets. Function verdicts, `status_history` and verification provenance belong
  to Rebrew's owners and project backups, not to a Recoverage refresh.
- Portable exports and their backup archives contain exported facts and
  evidence, without the source and binary files. Archives are unencrypted, so
  anyone with filesystem access can read those facts. Preserve old exported
  transitions through `rebrew coverage import-history` before you retire
  exports, and do not assume that every legacy `verify_results` entry can be
  reconstructed.
- `--token` / `RECOVERAGE_TOKEN` is the only credential the dashboard holds.
  `RECOVERAGE_OPS_TOKEN` is the ops worker's, and it lives longer and is worth
  more, because it gives access to the retained inputs and verification records
  in the workspace. Both rotate only by a restart.
- A second copy of the coverage documents: the parse cache writes every parsed
  document as JSON under `$XDG_CACHE_HOME/recoverage/documents/`
  (`documents._write_cached`). The reverse-engineering output worth stealing is
  therefore also outside the project tree, under a name that is a hash of the
  path. A directory mode alone protects it: `documents.cache_dir` creates the
  directory `0o700` and the files inherit it, nothing checks it again, and an
  `XDG_CACHE_HOME` that points at a shared or world-readable path defeats it.
- The availability of the server process and the host's CPU, memory and disk,
  all used by `/data`, `/potato`, `/asm` and regen.
- The integrity of the coverage documents. A wrong or stale map misdirects hours
  of decompilation work.
- The published wheel and sdist bytes and their reproducibility: a machine that
  cannot reproduce the shipped bytes cannot attest them.
  - The sdist carries the build recipe's inputs (`4f773296`, `MANIFEST.in`:
    `Makefile`, `.python-version`, `.node-version`, `package.json`, `bun.lock`,
    `uv.lock`, `.github/actions/uv-sync/uv_sync.sh`, `tools/_publish_lock.py`,
    `tools/check_wheel_assets.py`, `tools/gen_full_fold.py`,
    `tools/normalize_sdist.py`, `tools/normalize_wheel.py`, `bunfig.toml`,
    `uv.toml`, `web/`), so `make build` runs from the published archive with its
    bundle build and asset checks. The rest of `tools/` and the test suite stay
    out, for the reason `MANIFEST.in` states.
  - `make build` runs `tools/normalize_wheel.py` before
    `tools/check_wheel_assets.py` (`e49efa5e`). The first sets every regular
    member to `0o644` and every timestamp to `SOURCE_DATE_EPOCH`; the second
    refuses any other mode. `bdist_wheel` would record the builder's umask, and
    a wheel built under umask 002 or 077 could be world-writable or fail to
    install on another machine.
  - `package.json`'s `files` allowlist limits what an npm package would hold.

## Secrets

Each listener has one secret, and neither shares it with the other.

The dashboard token:

- It enters as `--token` or `RECOVERAGE_TOKEN`. The command-line form is
  world-readable in the process table while the process runs. The environment
  form is visible to anything that can read the parent environment, like every
  other `RECOVERAGE_*` value.
- It lives in `_SECURITY_POLICY`, set once by `server.configure_security` and
  kept for the life of the process. This package never writes it to disk or
  echoes it. A missing or wrong token gets the same 401
  (`server._require_auth`), and the log records the peer address and never the
  value.
- It leaves in three forms, and each one contains the value itself: the
  `?token=` parameter of a share link, the `recoverage_token` cookie
  (`server.AUTH_COOKIE_NAME`, `HttpOnly; SameSite=Strict`, and `Secure` only
  over TLS), and the `Authorization: Bearer` header. Wrong values are throttled
  per peer. Nothing protects the value in transit on a non-loopback bind.
- Rotation is a restart, because nothing reloads `_SECURITY_POLICY`. The new
  token belongs to the new process, and every client has to be given it.
- `recoverage config` and the `config` block of `GET /api/health` say whether a
  token is set (`config.active_config`) and nothing else about it.

The ops token (`RECOVERAGE_OPS_TOKEN`) enters only as an environment variable,
so it never appears in the process table. It lives in rebrew's ops server for
the life of `ops serve`, and it leaves only as the `Authorization: Bearer`
header on `POST /<op>`; rebrew's server never echoes it. Rotation is a restart.
Every backend worker that holds it is the same principal (risk 10).

Both tokens must have at least `MIN_TOKEN_BYTES` (32) bytes.

## Threats per boundary

### Client to app

- Spoofing: a page on any origin can send requests to a loopback dashboard
  through the reader's browser. The Host allowlist on loopback binds and the
  `Sec-Fetch-Site` refusal on regen mitigate it.
- Tampering: read routes and refresh do not write project evidence. Portable
  exports, restores and canonical metadata have their own writers.
- Information disclosure, files: `/files/<target>/source/*`,
  `/files/<target>/binary`, `/src` and `/original` serve contained project
  files, and the byte and asm endpoints serve any offset of the original binary,
  with no per-resource authorization. A served file must not run as a page.
  `ui._repo_file_type` names every content type (`text/plain` except a few
  suffixes with a narrower inert type) and never uses the host's mime guess
  (`75eb49f2`), so an unlisted `.shtml`, `.hta` or `.php` cannot arrive as a
  document or script, and `.html` and `.svg` are inert text.
  `server.csp_for_path` answers `/files/`, `/src/` and `/original/` with
  `_INERT_CSP`, which gives the file an opaque origin without scripts. The error
  page of a missing file is the one answer there with the dashboard's policy.
  `server.is_plain_relative` keeps the path inside the tree.
- Information disclosure, deployment: `GET /api/health` tells any authenticated
  client the bind address, `allow_remote`, the CORS allowlist, the log level,
  the connection and timeout caps, and whether a token is set. The `config`
  block drops `db`, which the `db` block answers by basename. The endpoint also
  carries live counters: request and error rates (`error_rate`), cache hits
  (including `metrics.DISASSEMBLY_CACHE`), the regen lifecycle, stream and
  connection saturation, and the `auth` block's failed attempts and
  `locked_peers`. None of these is the token's value. A client learns the
  configuration, whether a token is set, and whether someone is currently
  guessing it.
- Denial of service: there is no per-client quota. Only `/api/events` and the
  auth window have their own limits.
- Repudiation: an action belongs to a shared token and a socket peer, never to a
  client.
- Elevation of privilege: a peer that reaches a loopback bind without a token,
  or a WSGI mount without `configure_security`, can read everything the operator
  can. A non-loopback `serve` bind always needs a token (`d2523da`).

### Client to app, message framing

A client controls `Content-Length`, `Transfer-Encoding` and the chunk-size lines
before the payload exists. Request smuggling needs a second parser that reads
the same connection differently, and this listener is one `wsgiref` process with
no proxy in front of it by default. A declared length that never arrives holds a
handler in `read()` until the 120 s in-flight deadline; the frame bounds the
read, not EOF.

One gap remains: the cap is per request, not a budget of concurrent bytes.
`_MAX_CONNECTIONS` requests of `_MAX_BATCH_BODY_BYTES` each can be admitted at
once.

### Client to transport

A client that opens keep-alive connections without closing them holds a thread
each until the 15 s idle deadline, which is longer than a slow page load and
much shorter than the 120 s in-flight one. A connection past the cap is refused
before it gets a thread, with a 503, a `Retry-After` and a WARNING naming the
count, so the cap is the ceiling on live threads and the operator sees the
refusal. A request line over 65536 bytes is answered 414 and the connection
dropped.

### App to coverage documents

- Tampering: this server only reads. `rebrew coverage export` and
  `recoverage restore` write portable documents, each replacing a whole document
  through a temporary sibling and an atomic rename (`rebrew.coverage.toml`,
  `backup._atomic_write`), so a reader sees the previous document or the new
  one. A document the reader cannot use is answered 503.
- `documents.snapshot_set` returns the snapshots, the unreadable rows and the
  content versions from one directory read, and the handlers build their answer
  from it, so a rebuild during a request cannot mix two builds.
- Denial of service: a large function list with a `search` term is walked on
  every request. The fold is built once per snapshot
  (`server.folded_row_columns`), so a request costs one substring test per row,
  with a 64-entry memo of totals (`api._LIST_TOTAL_CACHE_MAX`). The size of that
  fold is unmitigated 12a.

### App to filesystem

Traversal and symlink escape are handled explicitly (`src/recoverage/ui.py`,
`src/recoverage/potato.py`). The trees are served in full, so a `.env` or a key
committed under `src/` is published to every client.

### App to live analysis

An authorized loopback caller can request a read-only refresh. Origin and
fetch-site checks protect the POST a browser can send. Cooldown, single flight
and idempotency limit duplicate POSTs, and the advisory lock (`734e057`)
serializes CLI and API refreshes of one project. GET requests derive changed
inputs too, in process and outside those controls.

### Config to runtime

A `rebrew-project.toml` from a cloned or shared project, or a
`RECOVERAGE_SNAPSHOTS` or `RECOVERAGE_BIND` inherited from a parent environment,
silently redirects the analysis inputs, the portable selection or the listener.
Nothing prompts or warns when a config changes under a running server. The memo
keeps only a successful read (`1991284`, `server._get_targets_config`), so an
unreadable config costs one `read_config` per request until it reads again, and
the transition is logged. The file is still unsigned, still read from wherever
the project root resolves, and still able to name the served trees.

### Archive to coverage documents (restore)

This is the only boundary where the untrusted side supplies a file format.

- Tampering: a tar can name a member twice, declare a size that does not match
  the data, carry a name with a parent hop, or include a member the manifest
  never names. `backup._read_archive` refuses each before anything is written.
  The checks are listed under Backup and restore in detail.
- Denial of service: size fields are integers the attacker chooses, so a
  per-member and an archive-wide limit are checked from the headers before any
  member bytes are read (`_MAX_MEMBER_BYTES`, `_MAX_ARCHIVE_BYTES`). A check
  after `extractfile` would come after the allocation.
  `config.json_depth_exceeds` limits the manifest's nesting before `json.loads`
  allocates it.
- Elevation of privilege: a restore writes to the explicitly selected portable
  read path. It is a local command, and whoever holds the filesystem may choose
  the archive. A mistaken archive can replace offline facts once `--force`
  overrides the refusal of differing files; canonical live metadata and history
  do not change. A read-only snapshot directory can still be backed up
  (`2a7f872a`): `backup._backup_file_lock` takes a shared read lock there and
  writes nothing.
- Repudiation: an archive carries a `created` stamp and per-member digests, so
  what was restored and when can be read from the file, and a completed restore
  or a repeat that changed nothing logs INFO `backup_restored` with the archive,
  the destination and the document count (`75eb49f2`). Nothing records who ran
  it, and `/api/health` has no restore count (unmitigated 17).
- Information disclosure: none beyond the archive's own contents, since the
  operator supplies the file.

### Gaps in the audit trail

An offline restore changes selected exported facts, and no served page says that
they were restored. ETags and SSE change detection notice changed content, not
who changed it or where it came from. A live refresh refuses
`RECOVERAGE_SNAPSHOTS` mode. Canonical live verdicts and history do not change.

### Backend worker to the ops listener

- Spoofing: any holder of `RECOVERAGE_OPS_TOKEN` is the backend. There is no
  per-caller identity, nonce or request signature, so a leaked token works until
  the process restarts.
- Tampering: a request names `project_dir` and a binary digest.
  `ops.project_root` confines the path to `--workspace`, and rebrew resolves the
  digest through that project's own config, so a caller cannot point the worker
  at another tree.
- Information disclosure: gate and export replies carry the target's coverage
  verdicts, and a retained-input reply carries the staged files and binary. The
  token therefore reads everything the workspace holds for the projects the
  backend names.
- Denial of service: a call above `DEFAULT_CONCURRENCY` gets a 503, a map call
  peaks near 115 MiB, and a reply the backend could not read is refused.
- Elevation of privilege: the worker runs with the invoking user's filesystem
  authority inside the workspace. Only the workspace confinement refuses a
  project the operator did not intend to serve; there is no per-project
  allowlist.
- A remote bind needs `RECOVERAGE_ALLOW_REMOTE=1` as well as the token
  (`c3d0b94b`), so exposing the workspace takes both a `--host` and that
  acknowledgement.

An origin in the CORS allowlist that contains an invisible character (a BOM or a
zero-width mark, which no browser sends) is refused at startup by
`cli._is_browser_origin`, because it could never match.

### Stale portable data

Only portable mode applies `config.DEFAULT_MAX_DB_AGE_HOURS` to export mtimes.
`/api/health` reports old exports and still serves their facts. An export
stamped in the future degrades health too (`ebe3bd75`), and so does a stamp
whose age is past the finite float range (`9e49c67b`). In live mode, unchanged
input mtimes are not stale: changed inputs derive a new view, and a failed
target is reported as a failure.

## Classes already fixed here

These classes of defect have been fixed at least once and can return. Start a
review from them. Each entry names the fix, the control and the question to ask
of new code.

1. Path traversal and symlink escape out of `/src` and `/original`. Fixed more
   than once: the containment check, its symlink resolution, a decomposed macOS
   filename the request did not spell, and the NUL byte (see "traversal",
   "symlink" and "NUL" in `CHANGELOG.md`). `34fee579` resolves the root itself,
   so a symlinked `src` cannot redirect every file under it. The control is one
   predicate, `server.is_plain_relative`. Does a new path route call that
   predicate, with the spelling the request sent?
2. Log-line injection through an untrusted value. Fixed for the request id,
   `REMOTE_ADDR` behind a reverse proxy, target ids in the DLL loader's
   warnings, and a document's text in a CLI table. The control is
   `metrics.log_safe` (also `server._log_safe`), which escapes the bidi and
   format characters as well (`f42927d6`: `U+200B..U+200F`, `U+202A..U+202E`,
   `U+2060..U+2064`, `U+2066..U+206F`, `U+FEFF`, `metrics._LOG_CONTROL_CHARS`).
   `metrics.terminal_safe` applies the same table to document text bound for a
   terminal (`37fa87a8`). Does every new log line pass an untrusted value
   through it?
3. A gate that passes on a blank header. `POST /api/regen` read an empty
   `Origin` as an absent one, so the same-origin check passed. The control is
   `server.header_present`. Does a new privileged gate treat "no header" as
   "nothing to check"?
4. A shared window that one client could turn against the operator. The
   failed-token window covered the whole process, so one client could make the
   operator see 429, and every success emptied it for a guesser too. It is now
   per peer, and a success clears only that peer. Is a new limit keyed on
   something one client can change?
5. A refusal that no metric counted, because it happened before the hooks.
   Transport rejections and token refusals now count in `metrics.REQUESTS` and
   `metrics.AUTH`. Can a new refusal happen without passing `before_request`?
6. A document value rendered unescaped into a table, a page or an export. Fixed
   for the Potato grid, the function list's empty-result message, the Markdown
   export's cell separator and the structured log line. The controls are
   `potato._esc_strict` (with `_fallback_head`, which replaces a surviving lone
   surrogate with U+FFFD before a strict encode, `d7234311`), `metrics.log_safe`
   and `reporting.md_safe` (more metacharacters since `81352ce0`). Does a new
   render use one of them?
7. A cache that made a rebuild look like a change, or hid one. A token keyed on
   stats invalidated every memo for a build that changed nothing, and a token
   keyed on content left `/asm` and `/bytes` serving the previous binary. The
   controls are `server._snapshot_db_mtime` (content) and `server.binary_stamp`
   (the binary). Both stamps include the device and the inode (`f700b144`,
   `_paths.stat_identity`). Where Windows gives an inode of 0,
   `_paths._path_identity` uses a SHA-256 digest of the path's bytes and never
   the seeded builtin `hash()` (`0a5dd18e`), so the same file has the same stamp
   in every process. A stale stamp also affects risks 9 and 2.
8. A derived table whose size follows the document while its cap counts entries.
   The `/data`, `/stats` and function-total memos hold one payload per entry, so
   a count bounds them. In the search-fold tables an entry is one document row,
   so the cap stops growth across requests and not the size of one table. This
   one is not fixed (unmitigated 12a). Is a new memo's entry a payload of fixed
   size or a row of untrusted input?
9. A memo that kept a failure beside its successes. A persisted-parse read and
   the target-config read each memoized "this input is bad" under the input's
   own stat, so a transient fault (a half-written file, a `git checkout` in
   progress, a permissions error) stayed until something else cleared the cache.
   `1991284` fixed the config half: only a successful read is kept, and
   `server._log_config_error` logs the transition. A stat changes on a rewrite,
   not on a repair. Does a new memo store a failure, and what clears it? The
   remaining cost is unmitigated 6.
10. A credential recorded where a URL is recorded. The token travels in a URL.
    The controls are the HttpOnly cookie `server.set_auth_cookie` writes on `/`
    and `/potato`, `Referrer-Policy: no-referrer` on every response, and
    `web/app/App.tsx`, which deletes `?token=` from `window.location` once the
    cookie exists (`e4ce9d8`). That clears the address bar, the history entry
    and the bookmark. A proxy's access log, a pasted chat message and a URL
    copied earlier still hold it. Does a new page route or share link write the
    credential anywhere else, and must the operator rotate it if a copy leaked?
11. A signed field from an untrusted file used as an index or address. A
    negative `fileOffset` answered with a plausible decode of bytes counted from
    the end of the binary, and a negative `va` did the same at addresses
    capstone rendered as `0xffffffff…` (`cb3f032`,
    `disasm._disassemble_loaded`). Python turns a negative index into a
    different part of the buffer and raises nothing. Is a negative value
    refused, at the function every caller shares?
12. A type the parser accepts and the arithmetic cannot hold. A verification
    record whose `extent` was a float or string could be compared with an
    integer `va`, and the extent arithmetic then raised out of dispatch
    (`67bb247`, `src/recoverage/ops.py`). Is a parsed field's type checked
    before the arithmetic?
13. A failure the parser's own exception does not cover. Deeply nested TOML
    raised `RecursionError`, not `TOMLDecodeError`, and every snapshot-keyed
    route answered 500 (`eeb8156`, `documents._parse_toml`). Which other
    exceptions (recursion, memory) can a new parser call raise, and which
    response answers them?
14. A lock that existed in one process only. The backup lock (`1e20bee`) and the
    regen admission lock serialized threads, while a cron retry and a CLI run,
    or a `recoverage regen` cron job and a running `serve`, could still
    interleave (fixed by `4117251` `backup._backup_file_lock` and `734e057`
    `regen._project_lock`). What serializes a new shared-file writer against
    another process?
15. A map without a cap. The `/data` single-flight claim map grew by one entry
    per distinct target and section, both of which a request can choose
    (`dd0c64a`, `api._DATA_CACHE_BUILDING_MAX` 64: a claimant that finds the map
    full builds without a claim and never drops a live leader's). What caps a
    new map over request input, and does the full case build or drop?
16. A script policy that trusted the page it was meant to contain. The
    dashboard's CSP allowed inline scripts under `'unsafe-inline'`, so a markup
    mistake could have run source-derived text with the dashboard's authority
    (`2b2a6bf6`, `server.register_script_hash`, `server.dashboard_csp`: each
    inline script is named by the SHA-256 of its exact bytes, with `</script>`
    and `</style>` escaped). Is a new inline script hashed from the bytes that
    are served, and registered again when the shell is rebuilt?
17. A trust boundary that logged refusals and not successes. A successful
    `ops call` wrote no line, so a healthy run looked like a hung one
    (`81086fff`, `ops_ok`), and `ops serve` treated set-but-empty variables as
    unset because Typer replaces them with their defaults (`7ffff856`). Does a
    new privileged dispatch log one structured line for both outcomes, and
    refuse a setting that is present but empty?

## Mitigations present, mapped

Files are under `src/recoverage/` unless a path says otherwise.

| Control | Where | Covers |
|---------|-------|--------|
| Optional bearer token, compared in constant time, from three credential sources. | `server.py` | Spoofing and unauthorized reads. |
| `ops serve` starts only with a `RECOVERAGE_OPS_TOKEN` of at least `MIN_TOKEN_BYTES` (32) bytes. The token comes from the environment and has no CLI flag, so it is never in the process table. | `ops.serve_command`, `ops.TOKEN_ENV` | Spoofing on the ops listener. The dashboard token has the same floor (`config.validate_token`), and a remote bind needs one (`d2523da`). |
| Ops dispatch limits: `project_dir` is resolved inside `--workspace`, and the target by the binary's `sha256` through rebrew's project config. The body stops at `MAX_REQUEST_BYTES`, the reply at `MAX_REPLY_BYTES`, and JSON nesting past `MAX_JSON_DEPTH` is refused before allocation. A `Decimal` longer than `_WIRE_DECIMAL_FIXED_MAX_DIGITS` (512) digits is written in exponent form with the same exact value, so a tiny request value cannot ask for a million output digits. `dispatch_json` answers an encoder `RecursionError` as a refusal (`df71e17a`). An engine failure gets a fixed detail and the cause is logged. | `ops.project_root`, `ops.dispatch`, `ops._answer`, `config.json_depth_exceeds` | A path that leaves the workspace, oversized requests and replies, and exception detail reaching the caller. |
| JSON bodies are decoded as UTF-8 explicitly (`a1a94b5b`). `json.loads` on bytes would detect a BOM and accept UTF-16 and UTF-32. The ops body, the dashboard batch endpoint, the backup manifest and the portable parse cache all do this. | `ops._answer`, `api.py`, `backup._manifest_digests`, `backup._read_archive`, `documents._read_cached` | A UTF-16 or UTF-32 body that one endpoint accepts and another refuses, which a smuggling peer could shape per endpoint. |
| A failure throttle per peer: 10 per 60 s, keyed on `REMOTE_ADDR`, answered 429 with `Retry-After`. The prune, the cap check and the slot reservation share one lock. The map holds 1024 peers and drops a spent window before the oldest one. A verified request clears only its own peer's window. | `server.py` | It makes online guessing visible and does not bound it. The token is compared before the window is read, so every guess from a peer with a full window is still checked (a wrong one answers 429, the right one is served), and a guesser behind the operator's NAT cannot lock the operator out. The bound is the token's 32-byte floor (`config.MIN_TOKEN_BYTES`). The shared lock covers check-then-act races, and clearing one window per peer keeps the operator's traffic from resetting a guesser's. |
| `Host` allowlist on loopback binds, with a warning that names the rejected value and the peer. | `server.py` | DNS rebinding. |
| A non-loopback bind exits 1 without `--allow-remote`, and exits 1 without a token even with it (`cli._remote_bind_gate`, `d2523da`). `ops serve` refuses a non-loopback `--host` before binding unless `RECOVERAGE_ALLOW_REMOTE=1` (`c3d0b94b`); it has no `--allow-remote` flag, and its token is always required. | `cli.py`, `ops.serve_command`, `config.allow_remote` | Accidental exposure to the LAN, and exposure without authentication. |
| Every integer in a request goes through `config.parse_ascii_int`, which accepts ASCII digits in the stated base and nothing else. `api._parse_byte_count` and `api._page_int` build on it. A `?limit=` or `?offset=` on the function list that is present and unreadable answers 400 with the parameter's name (`invalid limit`, `invalid offset`) and the default and cap (`47cdca8f`). | `config.py`, `api.py` | Digit smuggling: `int(x, base)` also accepts every Unicode digit and the `_` separator, so `?size=٤٠٩٦` served a 4096-byte slice and `?page=1_0` opened page 10. |
| At most `_BROWSER_WEDGED_MAX` (4) browser-opener threads can be stranded. A `webbrowser.open` call that outlives its wait is left on its worker thread, and past the cap the wait is refused and logged as `browser-opener-wedged` (`cf089561`). | `cli._webbrowser_open`, `cli._WEDGED_WORKERS` | Thread exhaustion of `serve` by a hung opener, one thread per retry. |
| Startup validates every `RECOVERAGE_*` value and rejects an unknown name. | `config.py`, `cli.py` | A misconfigured deployment and a misspelled variable. |
| Live configuration errors are refused. An explicit portable selection is validated on its own, and a path setting that is blank, all whitespace or all invisible characters (a BOM from a unit file, for example) is refused (`config.path_setting_error`, `3cd92987`). | `_paths.coverage_source`, `config.check_snapshot_override`, `server._reject_broken_project_config` | A broken live project read as healthy empty coverage, and a snapshots or backup directory that is ignored while the banner suggests it is used. Offline facts may be served without a project configuration on purpose. |
| `/api/health` answers `degraded`, with the unreadable assets named in `shell.assets`, when the SPA shell cannot be built (`3d260b38`). | `ui.shell_asset_status`, registered through `api.register_shell_probe`, read by `api.handle_api_health` | A broken or partly deployed asset bundle that reads as healthy while every page load answers 500. Only names are sent, because an absolute asset path describes the deployment. |
| A document's `columns` is clamped to 256 before the grid table is sized. | `potato.py` (`_MAX_GRID_COLUMNS`), `web/app/grid/pack.ts` (`MAX_GRID_COLUMNS`) | A document that asks the renderer for gigabytes of table. The document's numbers are plain ints without a ceiling, so nothing else bounds the allocation. |
| The regen POST refuses `Sec-Fetch-Site: cross-site` and an `Origin` that is not this one. | `api.py` | Cross-site POST. |
| `/api/events` refuses a cross-site browser before it reserves a slot (`b39fdfca`): an `Origin` other than this dashboard's or a CORS-allowlisted one, or `Sec-Fetch-Site: cross-site` with no `Origin`, answers 403 `Forbidden: cross-origin` and logs a WARNING with the peer and the reason. A client without these headers passes on the token and `Host` checks alone, as on regen. | `api._events_refusal`, `api.handle_api_events` | A visited page that takes all 32 stream slots with cross-site tabs and starves the operator's own dashboard. |
| A refresh in explicit offline mode is refused, and a refresh writes no project files. The refusal is `RegenError(precondition=True)`, answered 400 `Regenerate unavailable`, counted as `rejected` and logged at WARNING, not as a failed run. | `regen.py`, `api._do_regen` | A refresh that claims to update portable exports, a view operation that changes canonical evidence, and a refusal that reads as a broken pipeline. |
| One refresh runs at a time, with a cooldown. | `api.py` | Duplicate expensive analysis and request floods. |
| `Idempotency-Key` ledger: `[A-Za-z0-9._:-]`, up to 128 characters, kept 600 s, 128 slots. A completed run is replayed, and one in flight answers 202 with `in_progress`, before the cooldown is checked. | `api.py` | Duplicate runs from retries, double clicks and proxy replays. |
| Response headers: CSP, `nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy` with an empty allowlist (camera, microphone, geolocation, payment, USB, serial, fullscreen, web share, XR), `Cross-Origin-Opener-Policy: same-origin` and `Cross-Origin-Resource-Policy: same-origin`. `Cross-Origin-Embedder-Policy` was removed (`85d6c24`), so nothing here may depend on `SharedArrayBuffer`. | `server._security_headers` | Injection, framing, the token in a Referer, browser features, embedding from another origin and access through an opener. The dashboard opens no popups and embeds nothing from another origin, so the isolation headers cost it nothing. `clipboard-write` is left out of the policy on purpose, so the copy buttons work behind the browser's own user-gesture check. |
| `/files/`, `/src` and `/original` answer under `server._INERT_CSP` (`default-src 'none'; sandbox; base-uri 'none'; form-action 'none'`), and every other path under `server.dashboard_csp`. | `server.csp_for_path`, `server._REPO_FILE_PREFIXES` | A project file such as a vendored `.html` or a generated `.svg` that renders as a document at this origin. It could read every `/api/*` response, and with a token set the cookie goes along with those requests. `sandbox` gives the file an opaque origin without scripts or forms, and the file stays readable for the code panes. |
| Scripts in the dashboard's policy are named by hash, and `'unsafe-inline'` covers no script (`2b2a6bf6`). `ui` registers the SHA-256 of each inline script's exact text, and the splices are escaped against `</script>` and `</style>`. The hashes come from the published shell (`5af89ce8`), so a discarded build cannot replace them. | `server.register_script_hash`, `ui._register_published_shell_scripts` | A markup mistake that would run with the dashboard's authority renders as inert text. |
| Every served project file has a content type named by this package: `text/plain`, except a few suffixes with a narrower inert type (`75eb49f2`). | `ui._repo_file_type` | An unlisted suffix (`.shtml`, `.hta`, `.php`) that the host's mime database would turn into a document or script. |
| `Secure` on the auth cookie, and `Strict-Transport-Security` beside it, only when `wsgi.url_scheme` says the request arrived over TLS. `X-Forwarded-Proto` is not read (`6c1e580`). A proxy that terminates TLS must set `wsgi.url_scheme`, or sit behind proxy-aware middleware that strips the client's header. | `server.set_auth_cookie`, `server.request_is_https` | A cookie sent in cleartext after a reader follows an http link to a host that also answers https. A constant `Secure` would keep the cookie from being stored on the plaintext loopback bind. Trusting the client's header would lock out the legitimate user on plaintext, who could store neither the cookie nor the HSTS pin. |
| CORS allowlist: a wildcard is never sent, and every response has `Vary: Origin`. An entry with `@`, `\`, `%`, a control character, whitespace, an invisible character (`3cd92987`), userinfo, a path, a query, a fragment, or a form `urlsplit` cannot parse is refused before it is stored. | `cli._is_browser_origin`, `server._normalize_origin` | Cross-origin reads, and an allowlist entry that normalizes to a different origin than the operator wrote. |
| A Unicode host in the allowlist is folded to the punycode (`xn--`) form a browser sends (`b269f167`), so `münchen.de` matches `xn--mnchen-3ya.de`. | `server._host_key` | An allowlist entry that matches no browser. The fold is the standard library's IDNA 2003, so hosts with `ß` or a final sigma still differ. The punycode copied from the browser always works. |
| `Access-Control-Expose-Headers` lists exactly `ETag, Retry-After, Idempotent-Replay, X-Request-ID`, and `X-Request-ID` is an allowed request header. The echoed `Access-Control-Allow-Origin` is the normalized request origin, sent only when it is in the allowlist (`f42927d6`). | `server._security_headers`, `server._normalize_origin` | A `--cors` frontend that could not revalidate with an ETag, read a replayed answer, or send a request id past the preflight. Each exposed header is a validator or a correlation label, and none is the token. |
| Containment that resolves symlinks and refuses NUL on `/files/`, `/src` and `/original`. The `src` and `original` roots are resolved too (`34fee579`). | `ui.py`, `ui._repo_tree_root` | Path traversal, including through a symlinked root. |
| Potato Mode's source panel has its own containment check and reads at most `_MAX_RAW_READ` (1 MiB) in binary mode (`a1a94b5b`). A multi-byte character cut by the cap is withheld, and the text is then cut on a grapheme. | `potato._panel_fn_source_text`, `reporting.truncate_text` | Path traversal through a second reader, and a large source file loaded and highlighted whole on each request. A text-mode read counted characters, so a CJK file held three times the stated bound. |
| CSV cells that start with `=`, `+`, `-`, `@`, `\|`, `%`, tab or CR, after the whitespace a spreadsheet strips, get a leading `'` (`34fee579`). | `reporting.csv_safe`, `reporting._CSV_FORMULA_PREFIXES` | A hostile section or target name that a spreadsheet runs as a formula. |
| Markdown metacharacters are escaped on export (`81352ce0`): `[ ] ( ) < > \` * _ #`, beside the backslash and pipe escapes and the line-terminator folds. | `reporting.md_safe`, `reporting._MD_SAFE_TABLE` | A target id or section name (`[x](javascript:...)`, `![x](https://evil/leak)`, `<script>`) that becomes a link, image, heading or HTML element in a Markdown viewer. |
| Package assets are served by a literal list of names. | `ui.py` | Arbitrary reads from the assets directory. |
| Bounds on the request body, VA list, page offset, slice size and search length. A blank `?index=` or `?cells=` is a 400 (`168588b9`). A blank `?size=` or `?offset=` on a slice means the default (`92e824c2`), and any other unreadable value there answers 400. | `api.py`, `server.query_param_present`, `api._parse_byte_count` | Memory and CPU exhaustion per request, and a blank flag that means the opposite of what the caller asked. |
| One leader builds a cold `/data` payload while other requests wait on its claim. A claim is taken back after `_DATA_CACHE_BUILD_WAIT_SECONDS`, counted in `requests.stale_claims` and logged with the target and section. | `api.py` | Many simultaneous misses that each pay for the same build, and a claim whose owner was killed before it could release it. |
| Request bodies are read by `server.read_request_body`, never `request.body`. The declared `Content-Length` is compared before a byte is read, a framed body is read to its declared length, a chunked body is bounded on the decoded bytes, and a chunk-size line stops at 1 KiB and goes through `parse_ascii_int`. | `server.py`, `api.py` | A declared 4 GB body allocated before the endpoint's cap sees it, a `read()` to EOF that waits until the client hangs up, and a chunk length in a non-ASCII digit set. Bottle's `request.body` reads the whole declared body into memory and spills past 100 KiB into a temporary file. |
| Every refused body answers `Connection: close`. | `api._body_rejected` | Request smuggling: the reader stops at its cap, and a keep-alive handler would parse the unread bytes as the next request. |
| Bad framing is refused: a chunk size that is not hex, an unterminated chunk, a missing CRLF or an oversize trailer line raises `RequestBodyMalformedError`. | `server.py` | Framing this reader cannot account for, accepted as a shorter body. |
| `sort` accepts only the fields and directions in `_ALLOWED_SORT`, applied as an in-memory sort key. | `api.py` | Access to arbitrary fields. There is no SQL for a sort value to reach. |
| Search is a folded substring test in Python over memos built once per snapshot, and only for a term that can use them. The address arms are skipped for a term that cannot match a hexadecimal or decimal address (`7778aca9`). | `server.fold_match`, `server.fold_match_folded`, `server.fold_can_match_hex`, `server.fold_can_match_decimal` | Wildcard abuse and misses on non-ASCII text. There is no `LIKE` pattern. |
| The browser's search fold is a generated table that covers every code point where JavaScript and Python fold differently. Until `8aa9e88` it was written by hand and covered ten ligatures, so `µ` did not find a symbol spelled `μ` in the SPA. | `web/app/lib/format.ts` (`foldForSearch`), `tools/gen_full_fold.py`, `tests/test_server.py` (`test_the_spa_fold_expansions_cover_every_casefold`) | The API and the SPA listing different rows for one term. 28 code points still differ on purpose: JavaScript's `toLowerCase` applies a SpecialCasing composition that Python's `str.lower` does not. It is a miss in the SPA only, on characters a browser never presents first. |
| `/api/events` admits `_SSE_MAX_CLIENTS` clients, each with a bounded queue, and unregistering twice is safe. A refusal answers `rate_limited`, the code `devserver` uses at its connection cap (`168588b9`). | `api.handle_api_events`, `devserver.py` | Thread exhaustion through streams, memory growth behind a slow client, and two codes for one condition. |
| `_MAX_CONNECTIONS` slots are taken before a thread is created. Above it a connection gets a 503 with `Retry-After`. A slot is released on every exit, including a failure to create the thread. | `devserver.py` | Thread and descriptor exhaustion by stalled peers. A refused connection never has a thread to hold. The refusal is a WARNING with the count. |
| Each socket has a 120 s deadline in flight and 15 s idle between requests. | `devserver.py` | Threads held by half-open, non-reading or idle peers. |
| A request line stops at 65536 bytes, answered 414. | `devserver.py` | An unbounded read per connection. |
| `getaddrinfo` runs on a daemon thread, so a resolver that never answers cannot hang `serve` (`8189a6b9`). At most `_ABANDONED_RESOLVERS_MAX` (3) can be stranded. Past that, the bind proceeds on `AF_INET`, where an IPv6-only name fails at `bind()` instead of answering on the wrong family. | `devserver.listen_family` | Thread exhaustion of the bind path, one thread per attempt. |
| An IPv6 zone id is passed as the fourth `sockaddr_in6` field: a numeric zone as the index, a named one through `if_nametoindex` (`6383ce92`). | `devserver._scoped_bind_address` | A scoped bind that fails with `EINVAL` or answers on the wrong interface. |
| `ops serve` refuses `RECOVERAGE_OPS_ALLOWED_HOSTS` or `RECOVERAGE_OTLP_ENDPOINT` set to an empty value (`7ffff856`). Typer drops an empty variable and uses the default. `--allowed-hosts` values must be exact DNS names with an optional port (`4407cb1e`), and a refused call names its `detail`. | `ops.serve_command`, `ops.error_body` | An operator who believes hosts are restricted or traces are exported while neither is true, and an allowlist entry the `Host` check can never match. |
| A negative VA, file offset or size is refused before the slice, in the one function the API and Potato Mode both call. | `disasm._disassemble_loaded` | A negative index counts from the end of the binary and gives a plausible decode of bytes nobody selected, or an address capstone's unsigned `insn.address` cannot hold. A new route to the decoder inherits the refusals. |
| The image width comes from a container header with a range-checked `e_lfanew` and a checked `PE\0\0` signature. A header that fails gets 32 bits, not an error. | `disasm.binary_width_bits` | A sample that steers the width reader to a `Machine` field it planted. |
| The per-slice disassembly memo counts hits and misses as `DISASSEMBLY_CACHE` in `metrics.CACHES`. | `disasm.get_disassembly` | A memo that stopped hitting is visible in the `caches` block of `/api/health`. |
| The server never writes a coverage document. `rebrew coverage export --output <directory>` and `recoverage restore` do, each document through a temporary sibling and an atomic rename. A restore verifies the whole archive before its first write. | `server.py`, `rebrew.coverage.toml`, `backup._atomic_write` | Accidental writes, a torn read during a rebuild or restore, and a directory that is half restored. |
| Backup and restore checks. | `backup.py` | Listed under Backup and restore in detail below. |
| A document must have the format `version` this build reads, the documented shape for every array and table, and a `target` that matches its filename. A failure answers 503. | `server.py`, `rebrew.coverage.toml` | A truncated, foreign or hand-edited document that reads as an empty target, and a 500 at query time. |
| The Windows browser opener refuses a URL with `"` or a character below `0x20` and puts the rest in quotes once, with no doubling or backslash escapes (`2a22d940`). | `cli.open_browser` | `cmd /c start` parses its tail again, so a quote ends the argument and `&` or `\|` starts a second command. `cmd` has no escape inside a quoted token. `dashboard_url` cannot produce such a URL today, and the refusal covers future callers. |
| Health and SSE payloads name the coverage directory by basename only. | `api.py` | Disclosure of the home directory's layout. |
| Errors are JSON with `Cache-Control: no-store`, bodies carry no traceback, and control characters are escaped in logs. | `server.py` | Information disclosure, cached errors and forged log lines. |
| ETag revalidation, and `no-store` on the 401 page. | `server.py` | Stale data, and a page from before sign-in replayed by a shared cache. |
| `X-Request-ID` is on every request and response, capped and escaped when the client supplies it. Request and transition failures log named fields, so a counter in `/api/health` leads to the requests behind it. The formatter writes `null` for a value JSON cannot hold (`allow_nan=False`, `7778aca9`) instead of losing the record. `requests.error_rate` is the share of 5xx answers and `None` before the first request. | `server.request_log_fields`, `metrics.log_fields`, `metrics.regen_log_fields`, `logging_setup._json_field`, `logging_setup._plain_field` | Incidents that cannot be traced, forged log lines, and an error share that needs a calculation to see. |
| State changes and rejections are logged as named events: health status, the config-only target list, config reads, unreadable documents, `backup_fsync_failed`, `backup_cleanup_failed`, `backup_prune_failed`, `backup_list_failed`, `backup_prune_skipped`, `restore_cleanup_failed`, `ops_failed`, `ops_refused`, `ops_invalid_reply` and `ops_shutdown_drain_timeout` (`d20e4f8`). The parse cache warns once per path as `document_cache_fsync_failed`, and logs listing and prune failures at WARNING (`5151efe9`). | `api._log_health_status`, `api._log_targets_fallback`, `server._log_config_error`, `documents._rebuild`, `documents._warn_fsync_failed_once`, `backup.py`, `ops.py` | Incidents that cannot be traced. |
| The cache counters accept only the names in `CACHE_NAMES`. | `metrics.CacheStats._count` | A counter map that grows with invented names. |
| The 500 handler counts a request under the status it really answers. | `server.py` | An error rate that reads zero. Its two call sites are the 503 for unavailable documents and the 500 itself, both in `@app.error(500)`. No 4xx is reclassified. |

### Backup and restore in detail

Taking a backup:

- An archive holds the coverage documents and a `manifest.json` with every
  member's size and SHA-256. The source and binary paths a document mentions are
  reported as left out (`backup._left_out`) and are not copied.
- A document that is unreadable or a symlink fails the backup. A partial archive
  would verify and restore to a dashboard without one of its targets.
- `backup._document_token` records every document's identity before the copy,
  and `backup._members` refuses when it moved during the read (`e4a87703`), so
  an archive cannot mix two builds.
- `backup._name_key` refuses two documents whose names are equal after NFC and
  casefold (`62e9f5e`). On APFS or Windows they are one file, and a restore
  would overwrite one with the other.
- A destination inside the coverage directory is refused, and so is one whose
  path cannot be resolved (`backup._require_outside_coverage_dir`). One in the
  parent directory is allowed with a warning on every write
  (`event=backup_shares_failure_domain`, `7843b770`), because the default
  `backups/` and the documented `/srv/backups` are both there. Refusing them
  would break every existing schedule. `docs/RECOVERY.md` names the remedy, a
  separate volume.
- `write_backup` reads its own output back before it reports success.
- Staging files are named `.candidate-<attempt>.tar`, counted up from the first
  free number (`b8683156`), and the next run removes what a killed one left
  behind.

Publishing it:

- A default stamped name is published only if it is free (`os.link`, then
  unlink), and a taken name moves to the next suffix
  (`backup._default_archive_path`).
- An unchanged set of documents returns the existing archive
  (`backup._find_identical_archive`, `1efad69`) only while that archive is the
  newest (`f6735161`) and no older than `BACKUP_OVERDUE_HOURS` (25, `c7065c27`).
  Otherwise a fresh archive is published.
- With 30 stamped archives in the directory, the run is refused unless its
  documents are the same as the newest archive's. The check exists so that a
  retry of an old, already pruned set cannot push out a distinct older archive,
  but it cannot tell such a retry from new documents, so it refuses those as
  well. A schedule has to move or delete an archive before the next changed set
  is saved.
- An explicit `--to` file is one rolling slot (`ef0fb7d0`). The new archive is
  staged and verified, replaces the slot atomically and is verified again under
  its final name. If that fails, the previous bytes come back
  (`backup_verify_failed_restored_previous`, or
  `backup_verify_failed_rollback_failed` when that write fails as well,
  `28cae3bd`). An unchanged set returns the slot as it is for 25 hours and then
  writes it again with a new `created` stamp (`60ada47e`), so a nightly run
  cannot exit 0 over a slot that `check-backup` calls overdue. The slot is one
  recovery point and retention does not apply to it: copy each generation to
  another host before the next run replaces it.
- A failed verification names its cause (`e2e0712b`).
- A directory entry that cannot be synced fails the run (`backup._fsync_dir`,
  event `backup_fsync_failed`, `c45098df`). An archive that was published and
  could not be synced is reported as `not durable` and left on disk, since it
  may be the only copy.

Locks:

- `write_backup` and `restore_backup` hold `backup._BACKUP_LOCK` between threads
  (`1e20bee`) and `.recoverage-backup.lock`, beside the documents, between
  processes (`backup._backup_file_lock`, `4117251`).
- A file lock waits at most `_BACKUP_LOCK_TIMEOUT_SECONDS` (300, `4a7f6a49`) and
  then raises `BackupError`.

Retention:

- A successful backup prunes stamped archives beyond `_RETENTION_COUNT` (30).
  The order is the stamped instant and not the filename, so archives with a `-2`
  suffix keep their order (`cc76560`).
- Pruning starts after the new archive is synced and verified, and first
  verifies every archive it will keep (`3a46422e`). One that fails skips the
  prune (`backup_prune_skipped`), and the freshness check reports the damage.
- Only names this module writes are deleted (`coverage-*.tar`, never a symlink).
  A failed deletion is logged and does not fail the backup.
- The archive directory is synced after a prune. A failure there is logged and
  the run continues, since the deletions already happened
  (`backup._sync_pruned_dir`).

Checking the archives:

- `check-backup` (`62c84fa6`) and `verify-backups` read back every stamped
  archive in the retained set, so a corrupt older archive, the one a restore
  after logical corruption needs, fails the check too.
- `verify-backups` also verifies unstamped archives, alone or beside a stamped
  set (`c7065c27`), so a corrupt rolling slot cannot hide behind healthy stamped
  archives.
- Without a stamped archive, `check-backup` takes the newest regular archive,
  dated by its manifest and never by its mtime (`d971b56c`), and refuses it when
  it is corrupt, stamped in the future or overdue. Only that one is checked:
  `verify <archive>` checks any other copy.
- A backup directory that cannot be read is an error, not an empty one.
- `created` counts as an instant only with a `Z` or `+00:00` suffix
  (`backup._created_is_instant`, `df71e17a`), for verification and for
  freshness.
- `make backup-drill` (`tools/backup_drill.py`, `da2dce88`, `3b1630b4`) runs in
  `make all` and CI: synthetic coverage, a verified archive, a drill restore and
  a read through the loader.

Reading an archive:

- A member's name must be a plain basename that matches the coverage glob with
  exact case (`fnmatchcase`). `fnmatch` folds case on some platforms, so
  `Coverage-X.toml` was accepted on Windows and refused on Linux.
- The size limits per member and per archive are checked from the headers before
  any data is read. `manifest.json` is not counted (`cc76560`); its limit is the
  JSON depth check.
- A member that delivers more bytes than its header says is refused, and so is a
  name that appears twice.
- The whole archive is checked against the manifest before the first document is
  written.

Restoring it:

- A restore refuses to replace a document that differs, and refuses when the
  directory holds documents that the archive does not, unless `--force` is
  given. With `--force` those documents move to `previous/` with the rest, so
  the result is the archive's set and not a merge. Other files in the directory
  are untouched, and the integrity checks still apply.
- Every member is staged in a private directory inside the coverage directory
  before an original moves. The originals stay in `previous/` until the restore
  completes. A failure rolls the written files back and restores the originals.
  When the rollback itself fails, the staging directory is kept with a warning.
  It shares the coverage directory's failure domain.
- A staging directory left by a killed restore is refused, because its
  `previous/` may hold the only copy of the earlier documents. A run with
  `--force` discards it and names the directory in a warning.
- The staging directory and `previous/` are synced before the first document is
  replaced, and the coverage directory after staging is removed (`da2dce88`,
  `62c84fa6`), so a crash cannot lose the originals or bring back a finished
  restore's leftovers.
- A destination that is a dangling symlink is unlinked first (`e4a87703`), so
  the write cannot follow it out of the directory.
- A completed restore, and a repeat that changes nothing, logs INFO
  `backup_restored` with the archive, the destination and the document count
  (`75eb49f2`). It does not record who ran it (unmitigated 17). Canonical
  verdicts and history are outside this operation.

## Unmitigated, ranked

The numbers are fixed, because other sections refer to them.

1. A host that mounts `recoverage.app` without `server.configure_security(...)`
   serves without authentication and without a bind check:
   `cli._remote_bind_gate` belongs to the CLI, not to the app. The CLI side is
   closed, since `serve` refuses a non-loopback bind without both
   `--allow-remote` and a token (`d2523da`). A loopback `serve` without a token
   is unauthenticated too. That is the documented deployment assumption
   (`SECURITY.md`), not a gap to fix.
2. The read endpoints have no rate limit or quota per client. A flood of `/data`
   or `/potato` renders is served one thread each until the connection cap
   refuses the next. The `/data` claim map stops at `_DATA_CACHE_BUILDING_MAX`
   (64, `dd0c64a`), so waiting requests cannot grow it, but the CPU work per
   request has no limit.
3. The connection cap limits how many threads exist and not how much each one
   does: 128 connections that each render `/data` are 128 grid builds, and only
   the 15 s idle and 120 s in-flight deadlines free the slots. A client that
   reconnects as fast as it is refused stays at the cap, as intended, and costs
   the operator a full thread pool for as long as it tries.
4. The token throttle is keyed on the raw `REMOTE_ADDR` string, so the limit is
   10 attempts per key and not per client. A process that can choose its source
   address gets a fresh window for each one: a local process against a loopback
   bind can walk `127.0.0.0/8` or alternate the IPv4-mapped and plain spellings,
   and so can the internet behind a proxy that copies a client's forwarded
   address into `REMOTE_ADDR`. The throttle therefore does not limit distributed
   guessing. Requests without a `REMOTE_ADDR` share one bucket
   (`server._UNKNOWN_PEER`), so a WSGI host that omits it has one window for all
   its clients. Hosts behind one NAT share a window as well: after 10 failures
   there, a wrong token answers 429 for the rest of the 60 s, and the right one
   is still served.
5. There is no TLS and no other protection for the token in transit. It is a URL
   parameter by design, which puts it in browser history, shell history and
   proxy logs. The cookie is `Secure` only on a request that arrived over TLS
   (`server.set_auth_cookie`), so on the plaintext non-loopback bind the bundled
   listener offers, it crosses the network without that flag.
6. `rebrew-project.toml` and `RECOVERAGE_*` are trusted by assumption, and the
   served trees follow them without confirmation. A config that stays unreadable
   is read and parsed again on every request that needs it (`1991284`,
   `server._get_targets_config`) and is served as a degraded target list. Only
   the connection cap limits that work. The state is logged when it changes and
   not per request (`server._log_config_error`, `event="config_read"`, with the
   reason or `status="recovered"`).
7. Closed (`85d6c24`). `server.load_dll` reads in `_DLL_READ_CHUNK` chunks
   through the opened descriptor, up to `_MAX_DLL_SIZE + 1`, so a binary that
   grows between the stat and the read is never loaded whole. The in-process
   parse is item 10.
8. There is no authorization per resource. The token is all or nothing, so a
   read-only viewer reaches what the operator reaches.
9. There is no stored audit trail. The only record is stderr at INFO and above,
   request logging is DEBUG, and nothing separates one holder of the shared
   token from another. The counters in `GET /api/health` are live, are shown to
   anyone who can read the endpoint and reset on restart, so a guessing run that
   ended an hour before a restart leaves nothing to investigate.
10. Capstone and the DLL reader parse hostile binaries in process, a risk to
    availability and memory safety. The size cap applies while the file is read
    and does nothing about the parse.
    - The width reader (`disasm.binary_width_bits`) follows `e_lfanew`, a file
      offset the sample chooses. It checks the offset against the length of the
      data and the `PE\0\0` signature before it reads the `Machine` field, and
      answers 32 bits when either check fails. The worst case is a wrong width,
      not a read out of bounds. An `I386` (`0x014C`) machine is recognized as
      32-bit and not guessed (`6383ce92`, `disasm._PE_MACHINE_I386`).
    - A negative offset, length or VA is refused in
      `disasm._disassemble_loaded`, which the API and Potato Mode both call
      (`cb3f032`). A fourth value of that kind belongs in the same check.
11. The CSP allows `'unsafe-inline'` for styles, which the inlined SPA shell
    needs. Scripts are named by hash: `script-src 'self'` and one `'sha256-…'`
    source per inline script, computed from the exact bytes on every shell build
    (`test_csp_hashes_the_served_inline_scripts` compares both in one response).
    What remains is style injection, which cannot read `/api/*` by itself.
12. `ui._STATIC_CACHE` is limited by count and not by bytes. It holds at most
    `_STATIC_CACHE_MAX` (128) entries and drops the oldest (`51d80643`,
    `metrics.evict_oldest`), beside `_IDENTITY_ETAGS` and
    `_UNREADABLE_ASSET_WARNED` at 64 each. An entry is one compressed body per
    filename, variant and stat, so bodies of replaced files stay until the count
    pushes them out. The filename allowlist is a literal list of ten names, and
    `server.SUPPORTED_ENCODINGS` has three members, so a client cannot grow the
    cache. If the list ever became a pattern, only the count would limit it. The
    SPA shell memo is keyed on the `(size, mtime_ns)` of `index.html`,
    `style.css` and `app.js` (`e26676d6`, `ui._index_generation`), so a
    `web-build` under a running server shows up without a restart. That key does
    not limit size: the shell and its encodings are as large as the package's
    own assets.

12a. No memo in this package is limited by bytes, and the search-fold tables
show it. `server.folded_row_columns` and `server.folded_va_columns` hold one
entry per function and per global for the life of a snapshot, so a document with
an inflated function count costs resident memory that no constant limits.
`_SNAPSHOT_INDEX_MAX` (28, twice the 14 names in `_SNAPSHOT_INDEX_KINDS`) says
how many tables are live, not how large one is. It was a literal 4 until
`1991284`. One page that searches, opens a cell and calls the batch endpoint
uses all fourteen, so the memo missed on every pass. The limit now follows the
set of names, and `TestSnapshotIndexHoldsOneSnapshotsWorkingSet`
(`tests/test_server.py`) fails if that changes. The rows come from rebrew's own
pipeline and have passed the reader's checks (`rebrew.coverage.toml`), so this
is a sizing gap on the operator's own build and not a remote one. It is listed
because nothing in the code limits the growth, and a new table over the same
rows inherits it. `disasm._WIDTH_MEMO` is a memo over untrusted input without
the problem: 64 entries, each a small integer under a key made from the header
bytes. Ask of the next memo whether an entry has a fixed size or is a row of the
document, and whether its cap limits what really grows.

13. Two daemon threads start before the listener binds and are never joined
    (`src/recoverage/cli.py`). A failure in either is logged and the start
    continues. A coverage watcher that started and died makes `/api/health`
    answer `degraded`, with or without an SSE client (`1d668ea`; `watcher_alive`
    is `False` only after the watcher started). Nothing restarts it.
14. The parse cache of portable mode is another copy of the exported facts,
    outside the project. Live reads bypass it. A new directory gets mode 0700,
    but the permissions of an existing one or of a shared XDG location are not
    checked, and pruning on a best-effort basis limits neither the total bytes
    nor the retention when a deletion fails. Backup archives are a further copy
    with their own retention and access requirements (`documents.cache_dir`,
    `documents._read_cached`, `documents._write_cached`, `documents._prune`,
    `backup.write_backup`).
15. A read request can start expensive project analysis in the web process, with
    that process's read permissions and no parser sandbox. The cooldown and
    idempotency of the POST limit neither the analysis a GET starts nor the
    total CPU and memory (`regen.run_regen`, `load_project_coverage`).
16. An offline restore can replace portable facts without a mark on the served
    pages. A valid old archive then shows old progress offline. `--force`
    acknowledges differing files and records nothing. Canonical live verdicts
    and status history are never rolled back.
17. Backup and restore record no operator. The manifest's timestamp and digests
    show that an archive is consistent, not who made or restored it. A
    deployment has to keep its own audit trail, for offline exports and
    separately for backups of the canonical project. A completed restore logs
    `backup_restored` (`75eb49f2`), but writes no marker into the coverage
    directory and has no counter in `/api/health`, so only the archive's
    `created` stamp and the log say that a served set was replaced.
18. The ops token cannot be rotated without a restart, so a leaked
    `RECOVERAGE_OPS_TOKEN` works until then. The missing acknowledgement for a
    remote bind is closed (`c3d0b94b`), and so is the dashboard's missing token
    floor: `ops.MIN_TOKEN_BYTES` reads `config.MIN_TOKEN_BYTES`, and
    `config.validate_token` refuses a shorter dashboard token on any bind
    (`2764420`). Two gaps in credential strength remain: an empty value, which
    turns auth off by design, and a token that a WSGI host sets up without
    passing it through `validate_token`.

## Abuse cases

- Anyone on the LAN who holds the shared token can copy the whole project:
  `/files/<t>/source/*` for the configured sources, `/files/<t>/binary` and
  `/api/targets/<t>/sections/<s>/bytes?size=4096` for the binary, and
  `/api/targets/<t>/data` for the map. Nothing separates browsing from bulk
  extraction, and only the page and slice caps limit it.
- An authorized loopback caller can ask for refreshes with fresh idempotency
  keys and spend analysis CPU up to the POST limits. GET requests can also
  derive changed inputs, and those limits do not cover them. A refresh writes no
  exports or native metadata.
- A visited web page could once hold 32 `/api/events` connections to a
  developer's loopback dashboard without a credential and starve the dashboard
  of its stream. A cross-site browser request is now refused before it takes a
  slot, with a 403 and the log line `Refused /api/events` (`b39fdfca`,
  `api._events_refusal`). A client that sends neither `Origin` nor
  `Sec-Fetch-Site`, or a page from the same origin (the operator's own tab),
  still passes on the token and `Host` checks, up to the 32-client cap and the
  socket deadlines.
- The same page can hold threads without a stream. A keep-alive connection that
  sends one cheap request and goes quiet keeps its thread for 15 s, so a few
  hundred of them reach the connection cap and the rest get 503s.
- A deployment that mounts `recoverage.webapp.app` and never calls
  `server.configure_security(...)` has no token, no CORS allowlist and no `Host`
  allowlist, so a browser on another site can read the project's sources and
  coverage without a credential. Every page works and no response says that
  nothing was configured, so the omission looks like a choice.
- The client enforces nothing that matters except the grid's filter toggles.
  `/data` and `/functions` derive every filter again on the server, so a client
  cannot widen its view that way. The server's `status` and `search` filters are
  optional, and a request without them gets everything.
- A caller who sends `X-Request-ID` chooses its own correlation id. It is capped
  at 64 characters and escaped, which limits forgery, but two clients can share
  an id.
- A shared link carries the only credential, as a bearer value in a URL, so the
  token can be read wherever the URL can. `web/app/App.tsx` deletes `?token=`
  from `window.location` once `/` has exchanged it for the HttpOnly cookie
  (`e4ce9d8`), which clears the address bar, the current history entry and a
  later bookmark. The request line, an upstream proxy's access log, the chat
  where the link was pasted and any navigation outside `Referrer-Policy` still
  hold it.
- An operator can restore an old valid archive over offline exports with
  `--force`, and the offline dashboard then shows old facts without a mark
  (`backup.restore_backup`). Canonical live project state and its backups are
  separate.
- A `RECOVERAGE_BACKUP_DIR` inherited from a parent environment decides where
  exported facts are copied (`backup.backup_dir_from_env`), the same trust as in
  risk 11. Nothing `serve` resolves reads it, and the archive is written there
  with mode `0o600` and no encryption. The documented schedule exports the
  variable, because the environment is all a cron line has, so a forgotten value
  sends every backup to a path nobody is thinking of.
- A holder of `RECOVERAGE_OPS_TOKEN` can call the gate and export operations for
  any project inside `--workspace` by naming its directory and a binary digest,
  and can stage retained inputs and read them back. The workspace is the only
  confinement, so one that holds more projects than the backend needs exposes
  them all. The concurrency limit counts calls in flight, not calls per caller.

## Response readiness

What reaches the log:

- Security events: a rejected token (the peer address, never the value), a
  rejected `Host` header, unhandled errors with a request id and traceback,
  unavailable coverage documents, an oversized or unconfigured binary, regen
  start, replay, completion and failure, slow requests at WARNING, and changes
  of the health state. Everything else is DEBUG and off by default.
- A 5xx within the recent window keeps the health state at `degraded` when no
  other reason applies (`10464553`, `metrics.RequestStats.errors_recently`), so
  a server that failed briefly does not read `healthy` between polls.
- A backup prune that cannot list or delete old archives logs a WARNING
  (`backup._prune_old_archives`), and a source root or path that `resolve()`
  cannot resolve logs at DEBUG (`server._contained_source_path`, `992e3c4`).
- A document that cannot be parsed is named by the `recoverage` logger with the
  `rid` of the request that got the 503, and the end of an `/api/events` stream
  is logged (`f276c0b`).
- `ops call` logs `ops_ok` at INFO with the operation, status, duration and
  reply size (`81086fff`), and `ops_failed`, `ops_refused` or
  `ops_invalid_reply` otherwise. A duration that overflows or is not finite is
  left out and not logged as `0` (`c12ec1eb`, `ops._op_duration_ms`;
  `cli._serve_regen` does the same for `serve --regen`). The success line of
  `ops serve` comes from rebrew's `OpsHandler.log_request`. Failure lines carry
  the transport's request id, the trace id, structured fields and a timestamp
  (`296705e0`, `ops._attach_ops_log_handler`).
- A completed restore logs `backup_restored` (`75eb49f2`).
- Every request has an `X-Request-ID`, from the client or minted here and echoed
  in the response, so a report such as "the export was slow" leads to one log
  line.

What counts without a line per request:

- A request the transport refused (a malformed or over-long request line,
  oversized headers, a client past the socket deadline) counts as
  `requests.transport_rejected`, and a rejected or throttled token as
  `auth.failures` and `auth.throttled`, beside the `auth.locked_peers` gauge.
  `GET /api/health` shows them. The health log line is written when the state
  changes, so a monitor on a server that is being scanned sees one line per
  change and not one per poll.

What is missing:

- No log names which holder of the shared token called. The calls of a leaked
  ops token can be listed as a sequence of operations and not traced to a
  caller.
- A restore has a log line and nothing else: no marker in the coverage
  directory, no counter in `/api/health` and no operator (unmitigated 16 and
  17), so a reader of the served pages cannot tell a restore from a rebuild. A
  successful backup does not name an operator either. A deployment that runs
  `recoverage backup` from cron has whatever audit trail cron gives it, which is
  outside this model.
- `SECURITY.md` records the supported version line and that the repository
  defines no reporting address.
