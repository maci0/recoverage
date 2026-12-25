# recoverage Threat Model

Scope: the `recoverage` package as shipped (`src/recoverage/`) and the way it is
started (`recoverage serve` and the sibling commands). Every claim below carries
a file reference so a later pass can re-verify it. Coverage authority and
source/refresh boundaries reviewed: 2026-10-16. Last reviewed: 2026-12-13
Thirty-third pass at HEAD `7321cee5` (2026-12-13): the 10 commits since
`2707e3f4` were re-checked; no entry point, trust boundary or risk
ranking moved. `09d576e5` pins Vite to production mode on every entry
point (`mode: "production"` and the `NODE_ENV` define,
`web/vite.config.ts:47` and `:57`), ships `tools/gen_full_fold.py`
beside the three build tools plus `tools/_publish_lock.py` in
`MANIFEST.in`, and records only tracked executables
(`tools/normalize_sdist.py:_EXECUTABLE_PATHS`) at `0o755` with sorted
members; `740db293` pins `LC_ALL: C.UTF-8` / `TZ: UTC` on the sbom
job (`.github/workflows/ci.yml`) and adds the three uploaded SBOM
artifacts to `make clean`; `c4b1396b` adds `ignore-scripts = true` to
`bunfig.toml` so a bare `bun install` outside the Makefile/CI
`--ignore-scripts` recipes still cannot run a postinstall, and gates
lock prereleases in `tests/test_supply_chain.py`; `52bb1c36` opens
`tools/_publish_lock.py:publish_lock` (`:64`) in binary mode (`a+b`,
`:75`) like the regen/backup locks; `5a512d99` bounds the clone-lock
wait in `tools/ci_clone_rebrew.sh` by both poll count and a wall-clock
epoch deadline (`LOCK_TIMEOUT_SECONDS`, default 900, `:267`) so a
stalled `sleep` cannot stretch the bound, and builds year-0 leap days
at year 2000 in `calendarFieldsExist` (`web/app/lib/format.ts:912`) so
`0000-02-29` is not refused as impossible; `b275cc42` adds the
`og:image` dimensions/type and `twitter:card` `summary_large_image`
to the shell (`src/recoverage/assets/index.html:23`--`:28`);
`ba38e9ae` makes the Windows tidy gate `throw` (fail the step) rather
than `Write-Error`-and-continue in `.github/workflows/ci.yml`;
`fdc43969` refreshes the payload-size figures only; `c12ec1eb` guards
the ops dispatch durations (`ops._op_duration_ms`,
`src/recoverage/ops.py`) and the `serve --regen` elapsed reads
(`cli._serve_regen`, `src/recoverage/cli.py`) against an overflowing
patched clock so a broken read omits the duration / closes the
`in_flight` gauge instead of stranding it. `SECURITY.md` re-checked:
`11.3.0` line still holds (`src/recoverage/__init__.py:184`).
Thirty-second pass at HEAD `2707e3f4` (2026-12-13): the 20 commits
since `8c69a8f0` were re-checked and the live sections corrected where
the code moved; dated pass paragraphs below are history.
`devserver._scoped_bind_address` now SUPPORTS a scoped IPv6 bind,
and the resolver cap is 3 with an undecided `AF_INET` fallback --
never a fail-closed bind -- so the `8` / refused-zone / fails-closed
claims are retired below.
`RECOVERAGE_DEV_API` no longer accepts a bare `host:port`
(`web/vite.config.ts`, `d28a6fe6`); `server._host_key` (`b269f167`)
converges IDN origins by stdlib IDNA 2003 with the `ß`/final-sigma
divergence named; `5af89ce8` binds CSP hashes to the published shell
(`ui._register_published_shell_scripts`); `11e2be0f` serves no stale
memo on a failed config stat; `088150e1` bounds snapshot-index claims
(_SNAPSHOT_INDEX_BUILDING_MAX 64); `2707e3f4` brands the 401 page.
`83569464` names the implied `src/<target>` tree
(`sourceRoot (implied)`) in backup left-out reports.
`e50cc051`/`8f7facf7` log closed pipes, flag-swallowed options, and
cleanup/refusal-send failures. `c5cc04ab` omits a broken-clock
duration on the ops success line instead of logging a false `0`.
`04ef2a5d` names stale/zero-block states in Potato Mode. `SECURITY.md`
was re-checked: `11.3.0` line still holds.
Thirty-first pass at HEAD `e743a2eb` (2026-12-13): the 19 commits since
`17a129f0` were re-checked and the live sections corrected where the code
moved; the dated pass paragraphs that follow are history. `2b2a6bf6` replaces
the CSP `'unsafe-inline'` script spelling with per-shell SHA-256 hashes registered
from the exact spliced bytes (`server.register_script_hash` /
`server.dashboard_csp` / `server.csp_for_path`, emitted by the `after_request`
hook), escaping the same splices against `</script>` / `</style>` breakout, and
`8189a6b9` caps stranded unresponsive-resolver threads
(`devserver._ABANDONED_RESOLVERS_MAX`) and rejects IPv6 zone ids on a bind
(`devserver._scoped_bind_address`). `81d718e1` replays a completed regen to a
duplicate that lost the lock (no second 429, no second pipeline).
`81086fff` logs a successful `ops call` (`ops_ok`, `src/recoverage/ops.py`) and
structures warning fields; `4407cb1e` validates `--allowed-hosts` and exposes
`ops.error_detail`; `7ffff856` refuses present-but-empty
`RECOVERAGE_OPS_ALLOWED_HOSTS` / `RECOVERAGE_OTLP_ENDPOINT` at startup.
Backup hardening lands beside them: read-only snapshots back up instead of
being refused (`2a7f872a`), a published-backup verification failure rolls back
(`backup_verify_failed_rollback`, `28cae3bd`), restore failures surface their
signal path (`28cae3bd`), and staging names are deterministic
(`backup._candidate_name` / `documents` candidate, `b8683156`). `eda71ec4`
answers a missing repo file with the JSON 404 envelope, not an HTML error
page. `6383ce92` reads a 32-bit x86 width from the header
(`disasm._PE_MACHINE_I386`) and scopes IPv6 binds; `75d04640` keys document
memos on `_paths.stat_identity`; `8ddbb1c8` publishes the capstone probe
verdict as one tuple; `9840f05e` skips a binary path resolve on warm cache
hits; `316e97be` reuses `metrics.evict_oldest` for bounded warned caches;
`9e8a9dc1` pins wheel bytes (build-constraints, `--clear`, `tools/normalize_wheel.py`).
No entry point, trust boundary or risk ranking moves except where a live
section says so; the CSP and ops-log items below are corrected from
mitigation claims the old text contradicted. `SECURITY.md` was re-checked:
version, tag and supported line still name `11.3.0` (`src/recoverage/__init__.py:184`).
Thirtieth pass at HEAD `17a129f0` (2026-12-13): the 5 commits since
`e9f8e2b2` were re-checked and the live sections below corrected; the dated
pass paragraphs that follow this one are history and were left as written.
`ec48b76f` envelops every `ops serve`/`ops call` startup refusal through
`ops._refuse` (`src/recoverage/ops.py:347`, keyed on the
`ops._ops_json_output` contextvar at `src/recoverage/ops.py:136`, set from
the global `-o`/`--json` choice in `cli._app_callback`,
`src/recoverage/cli.py:658` (the `.set` at `:705`)), so under `-o json` the refusal lands on
stderr as the `cli error envelope` -- the same channel the prose line
used, now machine-readable -- and the process still exits 2; without it the refusal is the
plain prose line this model already described, now through the one helper.
No entry point, trust boundary or risk ranking moves: the envelope is a
machine-readable spelling of a refusal that already existed, and every
refusal still fails closed before a listener binds or a caller is served.
`17a129f0` promotes seven cross-module helpers to public names
(`server.safe_etag`, `server.contained_source_base`, `server.assets_dir`,
`server.find_dll_path`, `server.db_unavailable_err`, `_paths.stat_identity`,
`ops.encode_wire_value`); no behavior changed, and the live sections name
only the public spellings from here (`server._safe_etag` and kin survive in
the dated pass history below as written). `e0640d43` is SPA accessibility
only (automatic-activation section tabs, a persistent `role=status`
search region, `aria-busy` on Regenerate, label-first Retry) with no new
request, header or trust boundary. `99cb39c6` and `9e04618a` are tests
only. `SECURITY.md` was re-checked against the code: no claim it
contradicts was found, so it is unchanged. The drifted `:LINE` pointers
below were re-anchored to their definitions at HEAD (the handful that
named an ordinal call site rather than a definition now name the
definition; `server.py:219`/`:296`, `server.py:4603`-`:4604`,
`server.py:5736`, `server.py:5928`, `server.py:6251`/`:6254`,
`backup.py:514`/`:977`/`:1160`/`:2943`, `documents.py:432`/`:848`,
`potato.py:247`/`:1147`, `cli.py:1883`/`:1999`, `api.py:1860` are stale
spellings of definitions now at the lines cited beside each).
Twenty-ninth pass at HEAD `e9f8e2b2` (2026-12-13): the 9 commits since
`9a8bec60` were re-checked and the live sections below corrected; the dated
pass paragraphs that follow are history and were left as written. Two
mitigation claims the 28th-pass text stated wrongly are corrected, and the
rest move no entry point, trust boundary or risk ranking: `51d80643` caps
the static-asset memos (`ui._STATIC_CACHE_MAX` 128, `_IDENTITY_ETAG_MAX` 64,
`_UNREADABLE_ASSET_WARNED_MAX` 64, `src/recoverage/ui.py:1163`--`:1165`, evicted
through `metrics.evict_oldest`, `src/recoverage/metrics.py:877`), so the
risk-2 row, the `GET /<asset>` entry and unmitigated 12 no longer describe
`ui._STATIC_CACHE` as the one memo with no count cap -- the cap is a count of
entries, not bytes, so an entry's compressed body still sizes it, and
unmitigated 12a's byte point stands; `c45098df` makes a directory-fsync
failure fail the backup/restore run (`backup._fsync_dir` raises `BackupError`,
`src/recoverage/backup.py:899`; the retention prune keeps log-and-continue
through `backup._sync_pruned_dir`, `:943`), so the backup-integrity
mitigation row no longer says logged-rather-than-swallowed. Smaller moves
named where they land: `e49efa5e` pins wheel member modes/timestamps
(`tools/normalize_wheel.py`, run by `make build` before
`tools/check_wheel_assets.py`, whose mode gate refuses members outside
`0o644` -- a setuid/setgid/world-writable or owner-unreadable member breaks
or widens a system install -- and `package.json`'s `files` allowlist), so
the wheel-reproducibility asset below names it beside the sdist normalizer;
`28d23340` retires a stamp-less `DLL_DATA` entry once a concrete binary
stamp exists (`server._stamp_current`, `src/recoverage/server.py:2692`,
returning at `:2704`), so bytes filed with no provenance no longer serve a
replaced binary forever; `51d80643` also names the in-flight
`webbrowser.open` worker (`cli._WEBBROWSER_WORKER`,
`src/recoverage/cli.py:1421`) so its wedged claim is released before the
caller wakes; `6c3f27a1` shares one 10-minute `AbortController` deadline
across the regen resend (`web/app/api.ts`), so one click cannot hold the
reader 20 minutes with two sends live; `f2822be3` drops `preact/compat` from
the dashboard bundle (supply chain, `NOTICE` / `tests/test_supply_chain.py`);
the rest are locale routing, docs and tests only. `SECURITY.md` was checked
against the code (`__version__` then 11.3.0,
`src/recoverage/__init__.py:184`; supported line `11.x`; loopback/token/
remote-bind, backup and ops claims): no claim the code contradicts was
found, so `SECURITY.md` is unchanged. No risk ranking moves: the caps and
the fail-closed fsync tighten existing bounds inside risks 2 and 13 rather
than opening or closing a boundary.
Twenty-eighth pass at HEAD `9a8bec60` (2026-12-13): the 31 commits since
`23328352` were re-checked and the live sections below corrected; the dated
pass paragraphs that follow are history and were left as written. New
surface, boundary and mitigation moves: `8ed14e2e` adds `og-image.svg` as an
eighth static asset and a fourth ungated asset (`server._UNGATED_ASSETS`,
`src/recoverage/server.py:5928`), so the entry-point list, boundary 1's
ungated set and unmitigated 12 now name eight assets / four ungated, not
seven / three; `b39fdfca` refuses a cross-site browser `/api/events`
request before a slot is reserved (`api._events_refusal`,
`src/recoverage/api.py:1729`, at the head of `handle_api_events`,
`src/recoverage/api.py:1770`), so the abuse case stating any webpage could
hold 32 streams is corrected below -- a non-browser client sending neither
`Origin` nor `Sec-Fetch-Site: cross-site` is still admitted on the
token/`Host` gates alone, as on `regen`; `837a9a37` binds `ops serve`
through `devserver.listen_family` (`ops._ops_server_type`,
`src/recoverage/ops.py:1887`; `devserver.listen_family`,
`src/recoverage/devserver.py:226`) rather than a fixed `AF_INET` class, so
an IPv6 `--host` binds as the dashboard's does; `cf089561` caps abandoned
wedged browser-opener workers (`cli._BROWSER_WEDGED_MAX` 4, `_WEDGED_WORKERS`,
the refusal arm of `cli._webbrowser_open`, `src/recoverage/cli.py:1394`), so
a retry loop against a permanently wedged driver no longer strands one
thread per attempt for the process's life; `92e824c2` treats a blank `?size=`
as absent (defaulting) while a non-blank unreadable slice value still
answers 400, and `bb8c1dd0` refuses a bool where a section int is required
in the file-backed section guard (`api._file_backed_section`,
`src/recoverage/api.py:1148`); `93818219` keeps the JSON error envelope and
a read-only `verify` working with no boundary move; `729afa3a` drops the
`/data` payload's top-level `summary` and per-section `function_stats` keys
the SPA never read (a recorded served-field removal, no new entry point).
The accepted environment set also moved: `RECOVERAGE_REQUIRE_TIDY` joined
`config.KNOWN_VARS` (`src/recoverage/config.py:182`), so the set is thirty
names -- ten serve, eight ops, twelve tool names including eight
`RECOVERAGE_REQUIRE_*` knobs -- not twenty-nine/seven; risk 11, the
environment entry point and boundary 11 below are corrected. Live line
pointers refreshed where they had drifted materially
(`server.folded_row_columns` `:4725`, `folded_va_columns` `:4777`,
`_SNAPSHOT_INDEX_KINDS`/`_MAX` `:4603`/`:4604`, `_evict_spent_peer_window`
`:5736`, `request_is_https` `:3634`, `_get_targets_config` `:2964`,
`_log_config_error` `:2917`, `set_auth_cookie` `:5452`, `configure_security`
`:325`, `configure_startup` `:402`, `_INERT_CSP` `:6251`, `csp_for_path`
`:6254`, `disasm._disassemble_slice` `:651`, `_disassemble_loaded` `:879`,
`api._LIST_TOTAL_CACHE_MAX` `:763`, `handle_api_data` `:2668`,
`handle_api_bytes` `:3759`, `ui._serve_repo_file` `:911`,
`backup.default_backup_dir` `:695`, `_require_outside_coverage_dir` `:1496`);
the private aliases deleted in `b167ae01` are no longer cited as live.
`SECURITY.md` was checked against the code (`__version__` then 11.3.0,
`src/recoverage/__init__.py:184`; supported line `11.x`; loopback/token/
remote-bind and ops claims): no claim the code contradicts was found, so
`SECURITY.md` is unchanged. No risk ranking moves: the cross-site SSE
refusal closes a browser abuse path whose residual (a headerless
non-browser client) already sits inside risk 2's bounds and the 32-client
cap, and the eighth asset is inert package bytes inside the existing
structural bound.
Twenty-seventh pass at HEAD `23328352` (2026-12-13): the 11 commits since
`2ed1f011` were re-checked. One mitigation claim the older text
stated wrongly (`b980522d` corrected the `ops serve` remote-bind guidance:
no `--allow-remote` spelling exists on that command, so the env var is
the only acknowledgement -- `SECURITY.md` now says so, and the
boundary-10 and risk-15 rows below carry the corrected spelling), four
correct gaps the older text missed, and the remaining commits are
tests, CI pinning, visible-log escapes and handle-promptness only; no
entry point, trust boundary or mitigation moved in a way that changes
the risk ranking. `0964f372` keeps absolute paths and raw newlines out
of log lines: the health probe's degradation reasons
(`src/recoverage/api.py:1940`, `:1948`) now name `db.name` (the basename
`db_info` already carried at `src/recoverage/api.py:1874`) instead of
the resolved coverage directory, and `documents` routes every
exception message through `metrics.log_safe`
(`documents._write_cached`'s exception arm, `src/recoverage/documents.py:1013`),
so a stale lock or
a read-only parse-cache directory cannot put a filesystem path or a
line break into the operator log. `7778aca9` hardens the structured log
formatter and the negative-VA search arm: `logging_setup._json_field` /
`_plain_field` (`src/recoverage/logging_setup.py:128`) render a
non-finite float, an oversize int or a non-JSON value as `null` with
`allow_nan=False` instead of raising out of `format` and losing the
record to a "Logging error" traceback, and `server.fold_can_match_decimal`
(`src/recoverage/server.py:3925`) gives the bare-decimal VA arm the
same necessity test `fold_can_match_hex` already gave the hex arm, so a
negative VA (stored `va` plus a cell `start`) is not folded per row for
a term that cannot occur in a decimal spelling. `0afbd6f0` compresses
the HTML error pages and the 401 page (`server._html_error`
`src/recoverage/server.py:5203` and the `_require_auth` 401 arm both
hand the body to `compress_payload` against the request's own
`Accept-Encoding`, `src/recoverage/server.py:5287` and `:5962`): the
same negotiated-encoding rule as the JSON arms, so an error page is
not the one response still answered uncompressed (risk 2's compression
cost now covers it). `23328352` corrects three date/epoch edges with
no boundary move: `format.dateTime` rewrites a date-only stamp carrying
an offset (`2026-12-13Z`, `YYYY-MM-DD+HH:MM`) to its midnight instant
instead of echoing a valid instant raw (`web/app/lib/format.ts`,
`DATE_ONLY_WITH_OFFSET`); `clock._MAX_SPAN_SECONDS` is one Julian year
(31,557,600 s, `src/recoverage/clock.py:108` beside
`replace_with_retry`) rather than `365 * 86_400`, so a span of exactly
one year no longer reads expired in an ordinary year and live in a
leap year; and `tools/normalize_sdist.py` admits a leading `-` on
`SOURCE_DATE_EPOCH` and refuses by the full `datetime` range
(`_MIN_EPOCH`/`_MAX_EPOCH`) rather than the spelling alone, so the two
tools that read the stamp cannot disagree on whether it names an
instant. `3460ad55` unifies the Windows rename retry the
twenty-sixth-pass text named per-module: the one definition is now
`clock.replace_with_retry` (`src/recoverage/clock.py:111`), aliased as
`backup._replace_with_retry` (`src/recoverage/backup.py:1021`) and
`documents._replace_with_retry` (`src/recoverage/documents.py:931`),
with `tools/_publish_lock.py:replace_with_retry` the tools-side copy
`normalize_sdist.py` imports. `da2dce88` fsyncs the restore staging
entry, its `previous/` directory and a forced discard of an
interrupted-restore leftover before the publish replaces any document
(`backup._fsync_dir`, `src/recoverage/backup.py:860`, called at
`:3198`--`:3199` and `:3064`), closing the last ack'd-before-durable window in
the restore path (the mitigation row below), and adds the
`make backup-drill` proof (`tools/backup_drill.py`, in `make all` and
CI): synthetic coverage, a verified archive, a drill-restore and a
loader read-back, so the restore path is exercised on every merge
rather than only when an operator remembers the drill
(`3b1630b4` makes that target phony so it runs unconditionally).
`4f773296` ships the build inputs in the sdist the reproducibility
claim needs (`MANIFEST.in`: `Makefile`, `.python-version`,
`.node-version`, `package.json`, `bun.lock`, `uv.lock`,
`.github/actions/uv-sync/uv_sync.sh`, `tools/_publish_lock.py`,
`tools/check_wheel_assets.py`, `tools/normalize_sdist.py`, `web/`), so
a rebuild from the published archive runs the same `make build` recipe
-- bundle regeneration and asset checks included -- instead of a bare
`uv build` that skips the gates the recipe exists to run (Assets
below). `3c956149` retries a failed index and highlighter load in
place (`web/app/App.tsx`, `web/app/components/HighlightedCode.tsx`,
`web/app/components/SearchResults.tsx`) and `0b363e74` reverses the
map's arrow keys under RTL (`web/app/components/CoverageMap.tsx`,
`web/app/lib/format.ts`); neither moves a boundary. This pass also
re-runs the drifted `:NNNN` pointers against the current definitions
(`folded_row_columns` `src/recoverage/server.py:4621`,
`folded_va_columns` `:4673`, `_SNAPSHOT_INDEX_KINDS` `:4499` /
`_SNAPSHOT_INDEX_MAX` `:4500`, `_evict_spent_peer_window` `:5666`,
`request_is_https` `:3530`, `_get_targets_config` `:2860`,
`_log_config_error` `:2813`, `set_auth_cookie` `:5382`, `_INERT_CSP`
`:6176` with `csp_for_path` `:6179`, `api._LIST_TOTAL_CACHE_MAX`
`src/recoverage/api.py:748`, `disasm._disassemble_slice`
`src/recoverage/disasm.py:640` / `_disassemble_loaded` `:868`,
`devserver._CLIENT_SOCKET_TIMEOUT_SECONDS`
`src/recoverage/devserver.py:683`, `backup.default_backup_dir`
`src/recoverage/backup.py:656`, `server.configure_security`
`src/recoverage/server.py:219` / `configure_startup` `:296`). Security
claims otherwise hold: `SECURITY.md` still names the shipped tag
(`v11.3.0`) and the 11.x line, and no other claim below was found
contradicted by the code in this range; the pass paragraphs below this
one remain dated records of their range.
Twenty-fourth pass at HEAD `3d260b38` (2026-12-13): the changes between
`60ada47e` and HEAD were re-checked against the model below. The range is
thirty-eight commits. Security-relevant moves, named where they land below:
`3d260b38` degrades `/api/health` when the SPA shell assets are unreadable
(`ui.shell_asset_status`, `src/recoverage/ui.py`, registered by
`webapp`, `src/recoverage/webapp.py`; `api.handle_api_health`,
`src/recoverage/api.py`: `shell.assets`, the `spa_shell_unreadable` log
transition, `server.configure_startup`/
`server.startup_config`, `src/recoverage/server.py`) instead of serving
healthy over a shell `/` can no longer build; `37fa87a8` closes log, CSV,
terminal and ETag injection gaps (`metrics._LOG_CONTROL_CHARS`/
`metrics.log_safe`/`metrics.terminal_safe`, `src/recoverage/metrics.py`;
`reporting.csv_safe`, `src/recoverage/reporting.py`, prefixes now
`= + - @ | % TAB CR`; `server.safe_etag`/`server._etag_part_tag`,
`src/recoverage/server.py`, length-prefixed and type-tagged, so two
different requests cannot share a strong validator); `f42927d6` normalizes
the CORS echo (`server._normalize_origin`, `src/recoverage/server.py`:
the normalized request origin is echoed only when it is in the installed
allowlist, never the operator's raw spelling or a reflection) and escapes
bidi controls in log values (the `U+200B..U+200F`, `U+202A..U+202E`,
`U+2060..U+2064`, `U+2066..U+206F`, `U+FEFF` arms of `_LOG_CONTROL_CHARS`,
`src/recoverage/metrics.py`); `95557e34` honours ELF class and IPv6 zone
ids and refuses `killpg` escalation past the opener's own group
(`disasm.binary_width_bits`, `src/recoverage/disasm.py`;
`cli._kill_and_reap`, `src/recoverage/cli.py`); `caa51e94` closes the
absolute-path leak in `documents.relative_text`
(`src/recoverage/documents.py`); `4ac1338a` judges future cache stamps
untrusted in prune and drill (`documents._prune`,
`src/recoverage/documents.py`); `9bb9c941` sweeps orphaned backup staging
candidates (`backup._sweep_stale_candidates`, `src/recoverage/backup.py`);
`d1ad9106` bounds the browser fallback and fails closed on backup
capacity; `60023920` validates the ops log level and the backup `--to`
path (`cli._ops_logging`, `src/recoverage/cli.py`;
`ops._attach_ops_log_handler`/`ops._detach_ops_log_handler`,
`src/recoverage/ops.py`); `07d3b2f3` folds NFD target spellings in the
binary memo gate; `3ac1e829` spells signed hex VAs in Potato Mode;
`0b06c756` trims protocol header tokens with ASCII whitespace only
(`server.strip_ascii_whitespace`, `src/recoverage/server.py`);
`5f42efa8` makes coverage errors catchable as `RecoError`; `27ff7753`
brands every served head; `0de1931a` reports left-out paths on verify and
counts the Potato caches (`metrics.POTATO_CACHE`,
`src/recoverage/metrics.py`). `b3ef53e5` exports `configure_startup` and
`startup_config` at the top level (`src/recoverage/__init__.py`). No entry
point, trust boundary, asset or risk ranking moves in this range except
where named below (the shell-health row, the normalized CORS echo, the
widened log/CSV/terminal sets, the injective ETag fold); the drifted
`:NNNN` pointers in this pass are re-located. `SECURITY.md` still names
the shipped tag (`v11.3.0`, `__version__` then 11.3.0,
`src/recoverage/__init__.py:184`) and the 11.x line.
Twenty-third pass at HEAD `60ada47e` (2026-12-13): the changes between
`ab36e822` and HEAD were re-checked against the model below. The range is
thirteen commits (`cd15bd6b`, `c75c7a6b`, `b653442e`, `6af81917`, `9c428f48`,
`4d359730`, `47cdca8f`, `c67effe4`, `afcd81bf`, `104a6c62`, `1d4243cd`,
`8cdb2ec8`, `60ada47e`). `60ada47e` keeps an explicit backup slot fresh:
a repeat `backup --to` over unchanged documents converges only while the
slot is within `BACKUP_OVERDUE_HOURS` (25,
`src/recoverage/backup.py`); past that bound it republishes fresh
(only the manifest `created` moves), so a nightly schedule over
unchanged coverage cannot exit 0 over a slot `check-backup` already
refuses as overdue (`backup._write_backup`, `src/recoverage/backup.py`).
The same commit changes the documented monthly `restore-drill` schedule
to a fresh dated directory removed on success
(`docs/RECOVERY.md`), because next month's drill restores a different
archive and would refuse as dirty in a reused directory; on failure the
drill copy stays for inspection. `47cdca8f` retires silent error
swallows that defaulted: a failed IPv6 `IPV6_V6ONLY=0` now warns as
`ipv6_v6only_failed` and names that the bind proceeds with the kernel
default, which may be dual-stack
(`devserver._ThreadingWSGIServer6.server_bind`, `src/recoverage/devserver.py`),
instead of continuing silently; an invalid `?limit=`/`?offset=` on the
functions list is a 400 naming the parameter (`api._page_int`,
`src/recoverage/api.py`) instead of the default page; and the ops and
regen paths surface `ops_invalid_input` / `second_coverage_read_failed`
rather than guessing. `cd15bd6b` fetches bytes-pane windows by range
and `b653442e` memoizes per-section bucket and name-count walks
(`server._PAINTED_BUCKET_MAX`/`_SECTION_FN_COUNT_MAX` bounds,
`src/recoverage/server.py`), capping the per-request rows that memo can
hold at 64 sections; `_SNAPSHOT_INDEX_MAX` (2 per kind,
`src/recoverage/server.py`) bounds the snapshot index the same way.
`c75c7a6b` serializes the unlistable-directory warning transition under
its lock (`server._log_config_error`, `src/recoverage/server.py`), and
`9c428f48` fixes the stat identity fallback
(`server._get_targets_config`, `server.request_is_https`,
`server.folded_row_columns`/`folded_va_columns`,
`server._evict_spent_peer_window`, `src/recoverage/server.py`, all
re-located below). `afcd81bf` honors an explicitly chosen output format
on every CLI path (`cli._json_on`, `src/recoverage/cli.py`: `-o text`
wins over `--json`, repeated `-o` follows click's last-value-wins).
`104a6c62` records the typer floor raise and gates raised floors
(`pyproject.toml`); `1d4243cd` attributes brand copies and bars
prerelease floors in the supply-chain records
(`tests/test_supply_chain.py`); `8cdb2ec8` raises inline link targets to
24 px and fixes the tabpanel name (`web/app/App.tsx`). `6af81917`
enables clean lint rules and retires dead type ignores; `4d359730` and
`c67effe4` register the opened-URL ledger bound (600 s claim, 128
entries, `cli._OPENED_URL_TTL_SECONDS`/`_OPENED_URL_MAX_ENTRIES`,
`src/recoverage/cli.py`) in the process-growth inventory
(`tests/test_import_graph.py`). No entry point, trust boundary, asset
or risk ranking moves in this range; the env-var count in risk 11 was
FOURTEEN-instead-of-ELEVEN and is corrected below (29 = 10 dashboard +
8 ops + 11 neither-server). `SECURITY.md` still names the shipped tag
(`v11.3.0`) and the 11.x line. This pass also re-runs the drifted
`:NNNN` pointers and retires two never-merged SHAs cited by earlier passes
to prose, since no reader can verify them; a platform
refusing `IPV6_V6ONLY` no longer keeps its default silently -- it
warns `ipv6_v6only_failed`
(`devserver._ThreadingWSGIServer6.server_bind`,
`src/recoverage/devserver.py`, boundary below).
Twenty-second pass at HEAD `ab36e822` (2026-12-13): the changes between
`81352ce0` and HEAD were re-checked against the model below. The range is
thirteen commits (`3886daa7`, `3b9d0898`, `017b95e1`, `265a9c48`, `ab8c35f7`,
`296705e0`, `849d9842`, `0a5dd18e`, `97f7d38d`, `c7065c27`, `ab6f27f3`,
`2953ecc5`, `ab36e822`) and moves no entry point, trust boundary, asset or
risk ranking; three are docs/test-only (`97f7d38d`, `3886daa7` potato-test
collapse, `3b9d0898` a Potato mono font stack). `c7065c27` bounds backup
convergence by freshness: an identical stamped archive converges only
while it is still the newest AND within `BACKUP_OVERDUE_HOURS` (25) of
now, so a days-later identical retry publishes fresh instead of exiting 0
over an archive `check-backup` refuses as overdue; at capacity the older
identical case still refuses rather than pruning a distinct survivor
(`backup._write_backup`, `src/recoverage/backup.py`) -- see the backup
mitigations rows. `ab6f27f3` makes the workflow's SLSA attestations
partial-fixture-proof and fork-honest: the build and sbom jobs attest
the built artifacts / the SBOM artifacts only on a non-fork run, and a
fork pull request prints a `::warning::` naming the artifact unattested
(`.github/workflows/ci.yml`) -- a fork-PR download carries no provenance,
and the run says so instead of omitting the step silently. `2953ecc5`
refuses a malformed ops environment at startup on both ops paths:
`ops serve` and `ops call` run `config.check_unknown_vars` and
`config.check_snapshot_override` (`src/recoverage/ops.py`), and
`serve_command` reads its env-backed flags through `_flag_or_env` so a
set-but-empty `RECOVERAGE_OPS_HOST`/`_PORT`/`_CONCURRENCY` reaches the
same validation as a flag value instead of silently defaulting.
`296705e0` routes ops dispatch logging through `_attach_ops_log_handler`
(`src/recoverage/ops.py`): recoverage logs on the ops group render on
stderr with the transport request id, trace id, structured fields and
clock stamp instead of falling back to bare `logging.lastResort`; a
successful call still leaves no per-call line (response readiness).
`ab8c35f7` pins `IPV6_V6ONLY` off on the IPv6 listener class where the
platform exposes it (`devserver._ThreadingWSGIServer6.server_bind`,
`src/recoverage/devserver.py`), so a wildcard `::` bind accepts IPv4
peers on BSD-derived kernels too, not only on Linux; a platform refusing
the option binds with its own default. `0a5dd18e` confines the remaining
waits and identities to the seeded seams: `clock.poll` bounds the browser
opener reap on the injected clock (`src/recoverage/clock.py`), and
`_paths._path_identity` (`src/recoverage/_paths.py`) is a fixed
SHA-256 domain-tagged digest over the path bytes -- never the seeded
builtin `hash()` -- so an inode-less Windows stamp is stable across
processes. `265a9c48` gives the CLI and the ops worker one
`reporting.ExportFormat` vocabulary (`src/recoverage/reporting.py`), so
the two surfaces cannot admit different format sets. `849d9842` dedupes
repeated browser opens by URL (`cli._claim_opened_url`,
`src/recoverage/cli.py`: a 600 s claim, bounded at 128 entries), so a
restart/retry within the window does not spawn a second opener.
`017b95e1` names the package origin and purl in the browser SPDX
inventory (`tools/bundled_js_inventory.py`). `ab36e822` dedupes
per-request snapshot scans and the DLL stamp (`src/recoverage/server.py`,
`src/recoverage/_paths.py`) with no boundary moved. Security claims
otherwise hold: `SECURITY.md` still names the shipped tag (`v11.3.0`)
and the 11.x line, and no claim below was found contradicted by the code
in this range except the backup-convergence and `verify-backups`
wording corrected in place; the pass paragraphs below this one remain
dated records of their range.
Twenty-first pass at HEAD `81352ce0` (2026-12-13): the changes between
`5a44b765` and HEAD were re-checked against the model below. The range is
twelve commits (`8c14a1d5`, `284e242e`, `d75ecbb8`, `be3b4b0b`, `d7d4a99c`,
`f700b144`, `1685d380`, `f7a264dd`, `81b64b0e`, `016748a9`, `81352ce0`, and
the docs refresh `85ea8de3` that preceded the last two) and moves no entry
point, trust boundary, asset or risk ranking. `81352ce0` escapes the Markdown
metacharacters a hostile target id or section name could turn into a live
link, image, heading or raw-HTML element in a Markdown viewer (`[]()<>` `` ` ``
`*_#` beside the backslash/pipe escapes and line-terminator folds, in
`reporting._MD_SAFE_TABLE` / `reporting.md_safe`, `src/recoverage/reporting.py`)
and quotes the Windows opener URL at the one shared opener
(`cli.open_browser`, `src/recoverage/cli.py`: `cmd /c start` re-parses its
tail, so the URL is wrapped in doubled quotes there rather than trusted to
every caller to have spelled a bind with no `&`, `|` or quote). `81b64b0e`
makes the uncompressed repo-file arm -- the `/files/<target>/binary` route
included -- revalidate by a streamed content ETag handed to bottle BEFORE
it sees the file (`ui._serve_repo_file`, `src/recoverage/ui.py`), so a
repeat request with a matching `If-None-Match` answers 304 instead of
resending the whole binary; a file that changes mid-hash falls back to no
tag rather than a tag naming half-old bytes. `f700b144` carries the device
beside the inode identity in every config/binary file stamp and falls back
to the path spelling where `st_ino` is 0 on Windows
(`_paths.stat_identity`, `_paths.config_fingerprint`,
`src/recoverage/_paths.py`; `server.binary_stamp` /
`server._binary_stamp_at`, `src/recoverage/server.py`), so two files on
different mounts -- or two Windows files reporting no inode -- can no
longer collide into one unchanged stamp and serve stale targets, config
or binary bytes. `d75ecbb8` distinguishes a missing `vas` field in the
batch lookup from a non-array one (`src/recoverage/api.py`
`_batch_request_vas`: static `"vas is required"` headline, the expected
shape only in `detail`), so the two fault classes do not share one
message. `1685d380` routes the shared log/duration helpers to their
`metrics` owner (`src/recoverage/metrics.py`; `server._log_safe` is now
its alias there) with no rule or wire shape moved; `8c14a1d5` gates the
sbom artifacts on `needs: test` (`.github/workflows/ci.yml`) and
`284e242e` / `be3b4b0b` are docs-only corrections outside this package;
`d7d4a99c` refreshes payload-budget figures, `f7a264dd` the install
example, and `016748a9` tightens test assertions, none of which moves a
boundary. This pass also re-runs the drifted `:NNNN` pointers against the
current definitions (`_SNAPSHOT_INDEX_KINDS` / `_SNAPSHOT_INDEX_MAX`
`src/recoverage/server.py:4427` / `:4428`, `folded_row_columns` `:4536`,
`folded_va_columns` `:4588`, `_evict_spent_peer_window` `:5437`,
`request_is_https` `:3364`, `_get_targets_config` `:2723`,
`_log_config_error` `:2676`, `set_auth_cookie` `:5153`, `csp_for_path`
`:5939` with `_INERT_CSP` `:5936`, `api._LIST_TOTAL_CACHE_MAX`
`src/recoverage/api.py:748`, `disasm._disassemble_loaded`
`src/recoverage/disasm.py:868` -- the risk-9 row named the `_disassemble_slice`
wrapper at `:630`, which still lands but refuses nothing itself).
Security claims otherwise hold: `SECURITY.md` still names the shipped tag
(`v11.3.0`) and the 11.x line, and no claim below was found contradicted
by the code in this range; the pass paragraphs below this one remain
dated records of their range.
Twentieth pass at HEAD `5a44b765` (2026-12-13): the changes between
`e2a78c2e` and HEAD were re-checked against the model below. The range is
twelve commits; `a4ad8812` already refreshed the model to `e2a78c2e`, so this
pass covers the seven commits after it (`7cc129f3`, `9f82dad3`, `f6735161`,
`504dfe8f`, `e2e0712b`, `df71e17a`, `5a44b765`) and moves no entry point,
trust boundary, asset or risk ranking. `7cc129f3` routes every byte sum in
`_section_summary` / `_summary` / `_section_stats` through `_plain`
(`src/recoverage/server.py`), so a hostile document int past `json`'s
4300-digit spelling bound serves as `null` instead of raising out of the
encoder on `/stats`, `/data` and the CLI/ops consumers of those dicts, and
bounds the ops wire `Decimal` spelling at `_WIRE_DECIMAL_FIXED_MAX_DIGITS`
(512, `src/recoverage/ops.py`): past it the same exact value spells in
exponent form, so a 12-byte request value cannot ask the formatter for a
million (or a billion) output digits. `f6735161` makes a stamped-default
backup retry converge without spending a distinct recovery point: an
identical archive that is still the newest returns as the convergent form,
an identical-but-older retry republishes fresh below capacity, and at
capacity it refuses rather than publishing fresh and pruning a distinct
older survivor (`backup._write_backup`, digest-compared under the
archive-directory lock, `src/recoverage/backup.py`); since `c7065c27`
the convergent form additionally requires the identical archive to be
within `BACKUP_OVERDUE_HOURS` (25) of now, so a stale identical retry
publishes fresh rather than exiting 0 over an overdue archive.
`504dfe8f` keeps
caller input out of the batch invalid-VA headline: `error` is the static
`"invalid VA"` and the rejected value sits only in `detail`
(`src/recoverage/api.py`), so a client matches one headline per fault
class instead of parsing its own input back out of the message.
`e2e0712b` preserves backup causes (the staged-candidate and
post-publication failures chain the underlying `BackupError`;
`backup._stage_verified_candidate` / `_verify_published_backup`,
`src/recoverage/backup.py`) and finishes ops shutdown cleanup: every step
-- drain, `server_close`, telemetry stop, signal-handler restore -- runs
even when an earlier one raises, each failure logged as
`ops_shutdown_cleanup_failed` and the first re-raised after the rest ran
(`src/recoverage/ops.py`), so a failed drain cannot leak the listening
socket, its request threads, or the installed stop handlers.
`df71e17a` bounds the ops wire encoder recursion (`dispatch_json` catches
`RecursionError` beside `TypeError`/`ValueError`, `src/recoverage/ops.py`)
and aligns the manifest `created` grammar: `_created_is_instant`
(`src/recoverage/backup.py`) accepts exactly the writer's fixed-width `Z`
plus the `+00:00` isoformat spelling, and freshness ages an archive only
through `_manifest_created_dt` (`src/recoverage/backup.py`), which gates
on the same predicate, so a `strptime`-lenient spelling attests no
instant at either arm. `9f82dad3` is test-only (duplicate-version and
lock-integrity pins in `tests/test_supply_chain.py`); `5a44b765` isolates
`uv` invocations from the ambient environment (`Makefile`,
`.github/actions/uv-sync/uv_sync.sh`), so an inherited variable cannot
steer a sync or a build. This pass also re-runs the drifted `:NNNN`
pointers against the current definitions (`_SNAPSHOT_INDEX_KINDS` /
`_SNAPSHOT_INDEX_MAX` `src/recoverage/server.py:4427` / `:4428`,
`folded_row_columns` `:4536`, `folded_va_columns` `:4588`,
`_evict_spent_peer_window` `:5437`, `default_backup_dir`
`src/recoverage/backup.py:656`, `configure_security`
`src/recoverage/server.py:211` and `configure_startup` `:288` verified in
place; `disasm._disassemble_loaded` `src/recoverage/disasm.py:868` lands). Security claims otherwise hold: `SECURITY.md` still names the
shipped tag and the 11.x line, and no claim below was found contradicted
by the code in this range; the pass paragraphs above this one remain
dated records of their range.
Nineteenth pass at HEAD `e2a78c2e` (2026-12-13): the changes between `84697afd`
and HEAD were re-checked against the model below. The range is five commits
(`a68e13a4`, `c5faa185`, `c1d3af2f`, `0ba9c4c3`, `e2a78c2e`) and moves no
entry point, trust boundary, asset or risk ranking: `a68e13a4` isolates the
SPA search strings (`isolate`, `web/app/App.tsx`) and re-spells Potato's
document stamps per locale, `c5faa185` seeds the Windows lock byte
(`backup._BACKUP_LOCK_BYTE`, `tools/_publish_lock.py`) and pins LF text I/O
(`tools/lint_html.py`, `tools/gen_full_fold.py`), and `e2a78c2e` points empty
Potato panes at the next step. What this pass retires is citation drift in
the live model (below the pass log): the snapshot-index memo bound is 14
kinds / `_SNAPSHOT_INDEX_MAX` 28 (`src/recoverage/server.py:4427`), not the
9 / 18 the risk-2 row and the mitigations table still stated, and the
`:NNNN` pointers re-run against the current definitions (`folded_row_columns`
`src/recoverage/server.py:4536`, `folded_va_columns` `:4588`,
`_disassemble_slice` `src/recoverage/disasm.py:640`, the devserver caps
`src/recoverage/devserver.py:81` and `:643`, `default_backup_dir`
`src/recoverage/backup.py:656`). Security claims otherwise hold:
`SECURITY.md` still names the shipped tag and the 11.x line, and no claim
below was found contradicted by the code in this range; the pass
paragraphs above this one remain dated records of their range.
Eighteenth pass at HEAD `84697afd` (2026-12-13): the changes between `d971b56c`
and HEAD were re-checked against the model below. `75eb49f2` retired two false
claims: a completed restore (and a no-op repeat) now logs INFO
`backup_restored` naming archive, destination and document count
(`backup._restore_backup`, `src/recoverage/backup.py`), so unmitigated 17
narrows from no trail to no operator identity, no persistence and no
`/api/health` counter; and the `/files/`, `/src` and `/original` routes now
name their content type on every arm through `ui._repo_file_type`
(`src/recoverage/ui.py`), never a host mime guess, so a planted `.shtml`,
`.hta` or `.php` cannot arrive as a document or script type (named beside the
inert-CSP row below). `ef0fb7d0` made an explicit `backup --to` destination a
rolling verified slot -- staged and verified, atomically published, previous
verified bytes restored if post-publication verification fails
(`backup._stage_verified_candidate` / `_verify_published_backup`,
`src/recoverage/backup.py`) -- retiring the mitigations row's fail-if-exists
claim for that arm; stamped names still never overwrite. `10464553` made
`/api/health` answer `degraded` for a 5xx inside its recent window
(`metrics.RequestStats.errors_recently`, `src/recoverage/api.py`) and a
missing packaged asset warn once per failure rather than per request
(`ui._unreadable_asset`, `src/recoverage/ui.py`). `c246d4a7` registered the
seven `RECOVERAGE_REQUIRE_*` names in `config.KNOWN_VARS` (already carried at
risk 11). The remaining commits in the range (regen-gauge clock arms
`348c23b2`, metadata-store cache key `336d35c0`, unreadable backup-dir refusal
`df11b0f8`, surrogate and `_plain` hardening `8c67a490` / `7aff15ba`,
JSON-mode CLI envelope `a407957c`, repeat logging configuration `d8dcf602`,
and refactors/perf) move no entry point, trust boundary or risk ranking
beyond those named above.
Seventeenth pass at HEAD `d971b56c` (2026-12-13): the changes between `4fa22ce6`
and HEAD were re-checked against the model below. `d971b56c` made
`check-backup` monitor an explicit-`--to` schedule, not only stamped names
(`backup._newest_unstamped_archive` / `_check_explicit_backup_freshness_locked`,
`src/recoverage/backup.py`): with no stamped archive present it ages the
newest regular `*.tar` by its manifest `created` (never mtime), verifies
that archive, and refuses a corrupt, future-stamped or overdue one by name;
symlinks never count, and a format-matching-but-corrupt archive still counts
as the candidate so the verify pass names it rather than reporting an empty
directory. `docs/REFERENCE.md` / `docs/RECOVERY.md` already describe this arm;
the mitigations row and boundary 9 below now carry it, with the stated limit
that only the newest explicit archive gates (no retained set to re-prove, so
`verify <archive>` remains the proof for other explicit copies). `a1a94b5b`
pinned every JSON read at these boundaries to UTF-8
(`json.loads(raw.decode("utf-8"))` in `src/recoverage/backup.py`
`_manifest_digests` / `_read_archive`, `src/recoverage/documents.py`
`_read_cached`, `src/recoverage/ops.py` `_answer`, beside the dashboard batch
endpoint in `src/recoverage/api.py`): the `json.loads` bytes overload sniffs
a BOM and accepts UTF-16/32, so a UTF-16 body the dashboard refused was
accepted by the ops worker -- one wire, two encodings, now one. `a1a94b5b`
also byte-capped Potato Mode's source panel (`potato._panel_fn_source_text`,
`src/recoverage/potato.py`): it reads `_MAX_RAW_READ + 1` BYTES in binary
mode, so the 1 MiB bound is the unit named rather than characters (a CJK
source held three times the stated bound in text mode), and the truncated
arm decodes the capped prefix through an incremental UTF-8 decoder plus
`reporting.truncate_text`, dropping a lone Regional Indicator rather than
manufacturing a replacement character for a halved sequence. `35f3d5f4`
made stamped-archive ordering deterministic on the name as final tiebreak
(`backup._stamped_archives`, `src/recoverage/backup.py`), so `-02`/`-2`
spellings of one instant cannot order by directory-listing chance.
`6dc8811c` collapsed the per-cell validation loops to one spelling
(`documents._validate_cells`, `src/recoverage/documents.py`) and the cell
serialization to one builder (`server._cell_json` fast arm,
`src/recoverage/server.py`); no rule or wire shape moved. `b14ab5aa` guarded
Potato's hex search arm by `match_hex` (`potato._search_match_label`,
`src/recoverage/potato.py`). No entry point, trust boundary or mitigation
below changed in a way that moves the risk ranking.
Sixteenth pass at HEAD `4fa22ce6` (2026-12-13): the changes between `34fee579`
and HEAD were re-checked against the model below. `c3d0b94b` put the
acknowledgement in front of the ops listener (`serve_command`,
`src/recoverage/ops.py`; `config.allow_remote`, `src/recoverage/config.py`):
a non-loopback `--host` refuses before binding without
`RECOVERAGE_ALLOW_REMOTE=1`, so the boundary-10 / risk-15 / unmitigated-18
"no acknowledgement" claim is retired; the token half was already mandatory.
`62c84fa6` made `check-backup` verify the whole retention set, not only the
newest (`backup._check_backup_freshness_locked`, `src/recoverage/backup.py`),
and `3a46422e` made `_prune_old_archives` verify EVERY survivor before
deleting any stale archive and derived the retention set from the listing
it prunes rather than re-deriving it (`src/recoverage/backup.py`), so the
mitigations-table "retained edge" sentence is widened to every survivor.
`4a7f6a49` bounded the backup file lock at `_BACKUP_LOCK_TIMEOUT_SECONDS`
(300, `src/recoverage/backup.py`) and fsynced the archive directory after a
prune and the restore staging removal (`backup._fsync_dir`); `5151efe9`
made the document parse cache warn once per path on fsync failure
(`documents._warn_fsync_failed_once`, event `document_cache_fsync_failed`,
`src/recoverage/documents.py`) and raised `documents._load` listing/prune
failures from DEBUG to WARNING. `e26676d6` keyed the SPA shell memo on its
asset generation (`ui._INDEX_GENERATION` / `ui._index_generation`,
`src/recoverage/ui.py`: `(size, mtime_ns)` of `index.html`/`style.css`/
`app.js`), so a `web-build` under a running server -- and a degraded build
that inlined an empty `app.js` -- no longer stays pinned until restart;
named at unmitigated 12 alongside `_STATIC_CACHE`. No entry point, trust
boundary or mitigation below changed in a way that moves the risk ranking
beyond the ops acknowledgement (risk 15 / unmitigated 18) and the
whole-retention-set verify (risks 12/13), as noted in those rows.
Fifteenth pass at HEAD `34fee579` (2026-12-13): the changes between `511807e0` and HEAD were re-checked against the model below. `34fee579` closed the src-root symlink escape (`ui._repo_tree_root` / `resolve_repo_root`, `src/recoverage/ui.py`, retaining the fixed `src`/`original` spelling) and added the CSV formula guard (`reporting.csv_safe` / `_CSV_FORMULA_PREFIXES`, `src/recoverage/reporting.py`), named at the `/src` boundary and the mitigations table below. `0579f4c1` made `_section_row` wire ints plain (`server._plain`, `src/recoverage/server.py`) so a hostile huge document int cannot 500 `/data`. `c55d2468` gave `serve`/`export` startup refusals a JSON error envelope under `-o json`/`--json` (`src/recoverage/cli.py`, `src/recoverage/clispec.py`), so a refusal is not a prose line a machine reader misparses. `5b9aefaa` refused padded/empty-where-required path settings and validated the `ops call` environment (`config.check_unknown_vars` in `ops.call_command`, `src/recoverage/ops.py`; `backup` padded-path refusal, `src/recoverage/backup.py`), closing the padded-path silent-ignore class `validate_bind` held. `649b6335` joined Unicode names on NFC and kept grapheme clusters whole (`src/recoverage/server.py`, `src/recoverage/potato.py`). No entry point, trust boundary or mitigation below changed in a way that moves the risk ranking. Fourteenth pass at HEAD `511807e0`: the changes between `4592d39` and HEAD were re-checked against the model below. `2764420` put the dashboard token under the ops worker's 32-byte floor (`config.validate_token`, `config.MIN_TOKEN_BYTES`, `src/recoverage/config.py`), retiring the "no dashboard equivalent" claim in `SECURITY.md` and unmitigated 18 below (the WSGI-mount and empty-token arms stay). `34dc80f` added the ops server's opt-in OTLP/HTTP trace export (`--otlp-endpoint`, `RECOVERAGE_OTLP_ENDPOINT`, `src/recoverage/ops.py`, rebrew's `REBREW_OTLP_ALLOW_HTTP` for plain http), named at the ops entries below. `1d668ea` made `/api/health` answer `degraded` for a started-then-dead DB watcher whether or not an SSE client is connected (`src/recoverage/api.py`), retiring unmitigated 13's silent-healthy claim. `3d611d3` made `disasm.binary_width_bits` honour ELF `EI_DATA` (`src/recoverage/disasm.py`) and made `backup` refuse Windows device names and trailing dot/space member names (`backup._is_windows_safe_member_name`, `src/recoverage/backup.py`). No entry point, trust boundary or mitigation below changed in a way that moves the risk ranking, so the risk ranking stands. Thirteenth pass at HEAD `4592d39` (2026-11-09): the changes between `7621257` and HEAD were re-checked against the model below. `f267142` replaced the four unlocked process-wide security globals with a single `_SECURITY_POLICY` tuple published under `_SECURITY_LOCK` (`src/recoverage/server.py`) and read through `_security_snapshot`; `cors_enabled` and `allowed_hosts` are now functions over that snapshot (`src/recoverage/server.py`), so the boundary-8 "without a lock" claim is retired. `7ce74d4` extended `config.validate_token` to refuse non-ASCII and invisible characters via `_HIDDEN_WHITESPACE`/`_carries_hidden` (`src/recoverage/config.py`), closing the partial-credential class `validate_bind` already covered. `4592d39` bounded `/src` and `/original` reads: `ui._serve_repo_file` now reads via `ui._REPO_MAX_COMPRESS`/`_REPO_MIN_COMPRESS` and `ui.load_dll` reuses those bounds (`src/recoverage/ui.py`), retiring the unbounded-read gap on that route. `bc254c0` made `backup.drill_restore` converge on a rerun (`backup._is_converged_drill`, `backup._drill_into`, `src/recoverage/backup.py`) instead of refusing, and `ece8fa8` moved the stored-status fold to `rebrew.coverage_toml.canonical_fn_status` (`src/recoverage/potato.py`), with `canonical_status` in `src/recoverage/server.py`. `a2a36cb` aligned out-of-bounds/oversize API errors with documented codes (`src/recoverage/api.py`). The twelfth pass at HEAD `7621257` (2026-11-09): the changes between
`9ad3c37` and HEAD were re-checked against the model below. `backup`
grew the two verify refusals at lines 935 and 962 (a listed coverage
document carrying a sibling that is a directory, and a member declaring
size 0), stopped naming stale coverage documents by absolute path in the
restore refusal (`backup.restore_backup`), and signed the refusal's path
(`backup._verify_archive`). `dd0c64a` bounded `_DATA_CACHE_BUILDING` at 64
by `_DATA_CACHE_BUILDING_MAX` (`src/recoverage/api.py`: a concurrent-miss
herd can no longer grow the single-flight claim map without limit while it
waits), and the same commit now files every claim reclaim on
`metrics.REQUESTS.note_stale_claim` (`requests.stale_claims`), so the one
fault that used to be silent when a leader thread was killed is a
`log_fields` line naming target and section. `6c1e580` dropped
`X-Forwarded-Proto` from `server.request_is_https`
(`src/recoverage/server.py:3462`): only `wsgi.url_scheme` answers now, so a
proxy in front of a TLS-terminating deployment must set it itself or run a
proxy-aware WSGI middleware that strips the client-supplied header, per the
function's docstring. `d20e4f8` put `metrics.log_fields` on the backup
rejection, ops engine failure and shutdown-drain arms
(`src/recoverage/backup.py`, `src/recoverage/ops.py`,
`src/recoverage/cli.py`), so a rejected archive, an unlogged successful
`gate`/`export`, and a drain timeout are all named fields rather than
prose. No entry point, trust boundary or mitigation below changed in a way
that moves the risk ranking. Item 12's memo text was already one step
stale here: the module-level `coverage` sample it names moved from the
retired unbounded per-target memo (`_PROJECT_CACHE_LIMIT`, no longer in
the tree) onto `snapshot_from_document`
(`src/recoverage/server.py`, through `server.folded_row_columns`), and
`test_the_public_sample_keeps_one_identity_across_reloads` was deleted
with the memo.
Twelfth pass (review-lane, HEAD `6641f91`, 2026-11-09):
`server.request_is_https` (`src/recoverage/server.py`, `6c1e580`) no longer reads
`X-Forwarded-Proto`: it answers from `wsgi.url_scheme` alone, so a
client-supplied forwarded header over plaintext no longer mints a
`Secure` cookie or an HSTS header; a TLS-terminating proxy must set
`wsgi.url_scheme` itself. `backup._backup_file_lock`
(`src/recoverage/backup.py`, `4117251`) adds a cross-process advisory
lock (`.recoverage-backup.lock` beside the coverage documents, held on
an open descriptor via `fcntl`/`msvcrt`) beside the in-process
`_BACKUP_LOCK`, so a cron retry and a CLI run over the same directory
converge instead of interleaving reads/publish/prune. `regen._project_lock`
(`src/recoverage/regen.py`, `734e057`) adds the same cross-process lock
for refresh (`.recoverage-regen.lock` beside `rebrew-project.toml`,
non-blocking, `RegenBusyError` on contention), so a `recoverage regen`
cron job and a running `serve` no longer run two pipelines at once.
`api._DATA_CACHE_BUILDING_MAX` (64, `src/recoverage/api.py`, `dd0c64a`)
caps the `/data` single-flight claim map: a claimant that finds it full
builds without a claim rather than dropping a live leader's claim.
`documents._parse_toml` (`src/recoverage/documents.py`, `eeb8156`) now
maps `RecursionError` from deeply nested TOML to `CoverageTomlError`
(503 `db_unavailable`), not a 500 on every snapshot-keyed route.
`ops` now refuses a non-integer verification extent at the fold
(`src/recoverage/ops.py`, `67bb247`) rather than raising out of dispatch.
`cli.restore_drill` (`src/recoverage/cli.py`, `1bc9d11`) is a new
operator command: it restores a verified archive into a fresh,
operator-chosen drill directory (never the live snapshot directory,
which is refused), reads the restored set back through
`documents.snapshot_set`, and exits 1 naming the archive or directory
on a corrupt archive, a dirty drill directory, or an unreadable
restored set; it reads no `RECOVERAGE_SNAPSHOTS` and serves nothing
live. `backup._prune_old_archives` now verifies the retained edge
before deleting it (`155731d`). No entry point, trust boundary or
mitigation below changed in a way that moves the risk ranking beyond
the cross-process lock arms (risks 7/12, boundary 7/9), the
`request_is_https` correction (risk 4 / mitigations table), the
`restore-drill` entry point (entry points / boundary 9), and the
`_parse_toml` RecursionError arm (boundary 2), as noted in those rows.
Eleventh pass at HEAD `9ad3c37` (2026-11-09): the changes between `f62d8ad`
and HEAD were re-checked against the model below. `backup._BACKUP_LOCK`
(`src/recoverage/backup.py`, `1e20bee`) serializes `write_backup` and
`restore_backup` in-process, so two threads cannot interleave reads or
double-publish a restore; `backup.write_backup` (`src/recoverage/backup.py`,
`1efad69`) now returns an existing byte-identical archive as a converged
retry (`_find_identical_archive`, digest comparison) and retries a default
stamped name under the next suffix, and the archive `created` stamp is
unified on a `Z` suffix (`ed94489`, `backup._created_stamp`). `metrics`
(`src/recoverage/metrics.py`, `05715b6`) bounds the cache-counter map by a
closed vocabulary: `CacheStats._count` admits only names in `CACHE_NAMES`,
so a caller cannot grow `_by_cache` by inventing a name. The unused
`metrics.percentile` helper was removed (`74c2f77`); the live quantile is
`metrics._quantile`, which already answered 0.0 for a non-finite share.
`documents.cache_dir` (`src/recoverage/documents.py`, `7215596`) now ignores
a Windows-shaped `XDG_CACHE_HOME` on POSIX (drive/UNC via
`PureWindowsPath`), and `cli._open_and_reap` (`src/recoverage/cli.py`,
`7215596`) passes `creationflags` only on Windows. `backup._is_windows_safe_member_name`
(`src/recoverage/backup.py`, `3d611d3`) now refuses Windows device member
names (any extension, any case) and names ending in a dot or space, which
Win32 strips to the neighbouring member, at archive read (`_read_archive`).
`ops.call_command`
(`src/recoverage/ops.py`, `6ad6ca0`) refuses a TTY stdin instead of waiting
for input, and `cli.check`/`cli.regen` (`src/recoverage/cli.py`, `6ad6ca0`)
now emit their JSON to stdout before the failure envelope (`check`) and as
`{"status":"ok"}` on success (`regen`). Potato's `_columns_match` wrapper was
removed in favour of the shared `server.folded_columns_match`
(`src/recoverage/potato.py`, `14a08b8`); the static-asset error path was
deduplicated into `ui._unreadable_asset` (`src/recoverage/ui.py`,
`14a08b8`). No entry point, trust boundary or mitigation below changed in a
way that moves the risk ranking, so the risk ranking stands.
Tenth pass at HEAD `f62d8ad` (2026-11-09): the changes between `8101d4c` and
HEAD were re-checked against the model below. `cli._remote_bind_gate`
(`src/recoverage/cli.py`, `d2523da`) now REQUIRES a token beside
`--allow-remote`: a non-loopback bind refuses at startup (exit 1, shared by
`serve` and `recoverage config`) unless both `--allow-remote` and a token
are present, so risk 1's CLI arm is closed, the WSGI-mount arm
(`recoverage.app` without `configure_security`) is unchanged, and
`--token` then had no length floor (`2764420` closed that, see the
fourteenth pass above). `server.load_dll`
(`src/recoverage/server.py`, `85d6c24`, renamed from `_load_dll` by `feb4841`) now reads the binary in bounded
`_DLL_READ_CHUNK` (1 MiB) chunks capped at `_MAX_DLL_SIZE + 1` through the
opened descriptor, so a file grown between stat and read is never fully
materialised past the cap; risk 9 / unmitigated 7's `read_bytes()` arm is
closed. `server._security_headers` (`src/recoverage/server.py`, `85d6c24`)
drops `Cross-Origin-Embedder-Policy: require-corp` (COEP), keeping COOP and
CORP. `backup._name_key` (`src/recoverage/backup.py`, `62e9f5e`) refuses
NFC/casefold-colliding coverage-document and referenced-file names at
backup time and in `_referenced_files`, so a flat archive cannot carry two
spellings of one file; `backup._read_archive` excludes `manifest.json`
from `_MAX_MEMBER_BYTES`/`_MAX_ARCHIVE_BYTES` (the manifest is bounded by
`config.json_depth_exceeds` instead, `cc76560`), prune order is the stamped
instant not the lexicographic name, and prune runs only after the new
archive's fsync+verify (`cc76560`). Concurrent in-process backup/restore
is serialized by `backup._BACKUP_LOCK` (`1e20bee`), and a stamped-default
retry with identical member digests returns the existing archive instead
of minting a new one (`backup._find_identical_archive`, `1efad69`). The
package root now exports `ConfigError` beside `RecoError`
(`src/recoverage/__init__.py`, `7c42e1a`), a wider mount, not a new
boundary. The `/data` single-flight wait and the deferred-opener timer
park on the injected `clock` (`src/recoverage/api.py`, `f62d8ad`;
`src/recoverage/cli.py`, `6175880`), so both are driven by a patched clock
in tests. Non-finite served numbers render as the zero fallback across the
SPA formatters (`web/app/lib/format.ts`, `0952617`). `tools/ci_clone_rebrew.sh`
now points `core.hooksPath` at an empty directory rather than `/dev/null`
(`62e9f5e`). No entry point or trust boundary below changed in a way that
moves the risk ranking beyond risk 1's CLI arm and risk 9's bounded-read
arm, as noted in those rows.
Ninth pass at HEAD `8101d4c` (2026-11-09): the changes between `c25016c` and
HEAD were re-checked against the model below. The `/data` cache insert now
publishes its entry whole (`api._cache_data_insert`, `src/recoverage/api.py`) and
a cleared entry is rebuilt rather than served half-published
(`api.handle_api_data`); the regen cooldown timestamp is read/written under
`_REGEN_LAST_ATTEMPT_LOCK` (`src/recoverage/api.py`). `cli._is_browser_origin`
rejects `@`, `\`, `%`, C0/C1 controls and unparseable URLs including ValueError
from `urlsplit` (`src/recoverage/cli.py`, `_is_browser_origin`), so an allowed
`RECOVERAGE_CORS_ORIGIN` entry cannot carry userinfo or a percent/backslash
spelling `_normalize_origin` would have dropped, and a percent-encoded or
userinfo-carrying origin cannot name an allowlist entry the browser could never
send. `metrics` gains `error_rate` on `RequestStats.snapshot()`
(`src/recoverage/metrics.py`, `RATE_DIGITS`), so `/api/health`'s request block
gained `error_rate`, a `log_fields` helper for non-request transition lines
(`api._log_health_status`, `api._log_targets_fallback`,
`server._log_config_error`, `documents._rebuild`), and `DISASSEMBLY_CACHE`
counted by `disasm.get_disassembly` (`src/recoverage/disasm.py`), i.e. the
per-slice disassembly memo is counted as a cache. `api._clear_derived_caches_logged`
now logs with `_log.exception` (`src/recoverage/api.py`) instead of a warning.
No entry point, trust boundary or mitigation below changed in a way that moves
the risk ranking.
Eighth pass at HEAD `c25016c` (2026-11-09): the changes between `4d9c307` and
HEAD were re-checked against the model below. The integer-parse and
percentage helpers moved off `server` to their owning modules, `parse_ascii_int`/
`strip_sign` now live in `config` (`src/recoverage/config.py`), `coverage_pct`/
`pct_1dp` in `reporting` (`src/recoverage/reporting.py`), with `api.py`,
`potato.py`, `ops.py` and `cli.py` importing them from there, so every
`server.parse_ascii_int` / `server.coverage_pct` / `server.pct_1dp` citation
below is re-pointed at the new module. `/api/targets` now also serves a
`portable` flag (`src/recoverage/api.py`, `config.snapshot_override() is not
None`) naming whether the served set is portable exports or the live project.
`backup.restore_backup` now removes stale coverage documents the archive does
not hold (`src/recoverage/backup.py`): without `--force` a restore naming
stale documents is refused, and under `--force` they are moved to `previous/`
with the rest of the restored set, so the restored set is the archive's set
rather than a merge, non-coverage files in the directory are untouched.
`regen.RegenError` carries a `precondition` flag (`src/recoverage/regen.py`)
so a portable-mode refresh refusal is answered 400 `Regenerate unavailable`
with a `rejected` counter and WARNING, not a 500 `failed` (`src/recoverage/api.py`
`_do_regen`); `ops` now wraps malformed `verification_records` entries as a
400 invalid request rather than raising out of dispatch (`src/recoverage/ops.py`);
`cli._run_regen` no longer logs `exc_info` tracebacks for routine regen
failures (`src/recoverage/cli.py`); and `cli._check_env_or_exit` now emits
the JSON envelope for config errors on commands run with `--json`
(`src/recoverage/cli.py`). No entry point, trust boundary or mitigation below
changed in a way that moves the risk ranking.
Seventh pass at HEAD `4d9c307` (2026-11-09): the changes between `cf1218a` and
HEAD were re-checked against the model below. `ops._ALLOWED_HOST`
(`src/recoverage/ops.py`, `0208607`) now refuses `:0` and `:99999`, the port
is a real port, not any five digits, so the allowlist cannot name a spelling
no client can legitimately send. The package root now exports `RecoError` and
`app` lazily (`src/recoverage/__init__.py`, `459fe53`; `recoverage.app` is
`recoverage.webapp.app` by reach-through, `src/recoverage/webapp.py`), which
widens the mount in risk 1: `recoverage.app` is now the shortest spelling of
the same unauthenticated-by-default posture and carries no acknowledgement.
The unused `click` dependency is removed from the manifest (`d926909`);
`pyproject.toml` still declares `typer`, which vendors its own
fail-fast integer parsing through `config.parse_ascii_int` (`src/recoverage/cli.py`,
`src/recoverage/ops.py` (`ops._merge_extents` keeps the line reference honest)), so no float/Unicode-digit value reaches a port
or coverage threshold. `backup._referenced_files` collects every
`metadata.paths` reference that resolves inside the snapshot directory
(`src/recoverage/backup.py`), not only `originalDll`, tracked by
`tests/test_fuzz.py` (`2e6df64`, `_referenced_paths` returning `(refs, ok)`).
The `/asm`, `/bytes` and `/files` 404 bodies now use static `error` labels
with the caller-supplied target/section in `detail` (`src/recoverage/api.py`
`_target_not_found` / `_dll_not_found` / `_section_not_found`; `src/recoverage/ui.py`
`_target_file_snapshot`), and the `/data` and `/asm` `section`/`search`/`fmt`
query parameters trim ASCII whitespace only (`server.strip_ascii_whitespace`, `src/recoverage/server.py`; call sites `src/recoverage/api.py`, `src/recoverage/ops.py`),
so a NBSP-named section is no longer read as empty. No entry point, trust
boundary or mitigation below changed in a way that moves the risk ranking.
Sixth pass at HEAD `cf1218a` (2026-11-09): the changes between `91a3264` and
HEAD were re-checked against the model below. `backup._source_root_refusal`
(`src/recoverage/backup.py`, `217badd`) refuses a document naming
`metadata.paths.sourceRoot` at backup time: the flat tar cannot carry a tree,
so the refusal names the exclusion rather than archiving around it and
restoring a map with no source pane. `server._plain` (`src/recoverage/server.py`,
`9c0a4a6`, `fea5e3a`) now sanitizes lone surrogates to U+FFFD and `_plain_key`
keeps dict keys hashable, so a hostile document value cannot 500 a payload
through the strict UTF-8 encode. `_function_store_dir` is memoized on the
config stat (`533cc07`, capped at 64 entries); `api.register_cache_invalidator`
is idempotent per callable and the db-watcher thread is published only after
`start()` succeeds (`9bafc95`); `devserver.listen_family` bounds an abandoned
DNS resolution with a cancel event and logs a `gaierror` fallback (`0884b56`);
`cli.open_browser` catches a webbrowser driver raise (`327fffb`); the dead
`_regen_rejected` helper is removed (`874a1c7`). No entry point, trust
boundary or mitigation below changed in a way that moves the risk ranking,
except the risk-2 memo table now correctly reads `_SNAPSHOT_INDEX_KINDS` is 9
and `_SNAPSHOT_INDEX_MAX` is 18, as the fifth pass already stated and the
table below still mis-stated.
Fifth pass at HEAD `91a3264` (2026-11-09): the changes between `0cc379c` and
HEAD were re-checked against the model below. `config.KNOWN_VARS`
(`src/recoverage/config.py`) gained `RECOVERAGE_OPS_PORT` and
`RECOVERAGE_OPS_HOST` (`src/recoverage/ops.py:serve_command`, `459ec73`), so
the accepted set is now TWENTY-NINE names: EIGHT belong to the ops worker and
the dashboard serve set is unchanged (the seven `RECOVERAGE_REQUIRE_*` test-gate
knobs joined later, for the same reason the fuzz knobs are in the set: `make
test` exports them in the shell a developer runs `recoverage` from). `ops serve` now also runs
`config.check_unknown_vars` at startup (`src/recoverage/ops.py`), so a
misspelled `RECOVERAGE_*` name is a startup error there too, and `--port` is
parsed through `config.parse_ascii_int` rather than click's INT coercion.
`config.json_depth_exceeds` / `MAX_JSON_DEPTH` (256, `src/recoverage/config.py`,
`66b29c2`) refuses a JSON body nesting past the bound before `json.loads`
allocates it, at all three JSON readers: the batch POST body
(`src/recoverage/api.py`), the ops request body (`src/recoverage/ops.py`) and
the backup manifest (`src/recoverage/backup.py`). `backup._read_archive`
now refuses a tar member the manifest never names and a manifest naming no
coverage document (`f50ce8f`), and `_prune_old_archives` only prunes names
whose stamp parses (`b4de22b`); `_archive_stamp_instant` refuses a short or
non-ASCII-digit fraction rather than right-padding it via `strptime %f`.
`server._snapshot_index` gained two kinds, `summary` and
`functions_by_status` (`src/recoverage/server.py`), so `_SNAPSHOT_INDEX_KINDS`
is 9 and `_SNAPSHOT_INDEX_MAX` is 18. `ops.error_body` now carries `code`
beside `error` (`91a3264`), and `open`/`config` refusals emit the JSON error
envelope in `-o json` mode (`f18f02d`). No entry point, trust boundary or
mitigation below changed in a way that moves the risk ranking, so the risk
ranking stands. The `.env.example` and README rows for the two new ops
variables were restored in this pass (their absence was a failing
`TestEnvExample` gate).
Second pass at HEAD `82ba29d`: the `_ServeConfig.render()` sharing
(`src/recoverage/cli.py`) and the `--max-age-hours`/`--min-coverage` overflow
refusals (`src/recoverage/cli.py`, landed in `b4c82a6` and `f7f7c1c`) were
re-checked against the model below; the rendering is one `config.active_config`
call for banner, `recoverage config` and `/api/health`, and an over-wide bound
is refused with exit 2 / a named error rather than compared as infinity. No
entry point, trust boundary or mitigation in this document changed in that
pass, so the risk ranking stands. Third pass at HEAD `4a5cb91` (2026-11-09): the changes between `88062ce` and HEAD were
re-checked against the model below. `config.RecoError`
(`src/recoverage/config.py`) is now the common base of `ConfigError`,
`BackupError`, `OpsError`, `RequestBodyError` and `CapstoneUnavailableError`;
each subclass keeps its builtin base so existing `except ValueError`/`except
RuntimeError` handlers keep working, a catch-shape change, not a new
boundary. `ops.dispatch_json` (`src/recoverage/ops.py`) is a dict-in/dict-out
convenience over `ops.dispatch` for in-process callers; it does not add a
listener or a credential. `server.origin_is_this_dashboard`
(`src/recoverage/server.py`) now answers loopback for a literal IPv4
`127.0.0.0/8` address as well as for the `localhost` spellings, so the regen
same-origin gate is not bypassed by an origin spelled `127.0.0.1` beside
`localhost`. Backup freshness (`backup._archive_stamp_instant`,
`backup.newest_archive_age_hours`, `src/recoverage/backup.py`) is now keyed on
the instant the stamped archive NAME carries rather than the file's mtime, so
an operator's hand-made `coverage-*.tar` never becomes "newest" by carrying a
fresh mtime and a clock step cannot make an older-named archive outrank the
newest one; `_epoch_plus` now clamps non-finite wall-clock values instead of
raising inside `backup`. The CSP path decision (`server.csp_for_path`,
`src/recoverage/server.py`) gained a fuzz campaign
(`tests/test_fuzz.py`, `TestCampaignSeeds`/CSP seeds) over near-miss
spellings of the three project-file prefixes, pinning that a case change, a
doubled slash, a dot segment or a percent-encoded slash does not land a
project file under the dashboard's own `_CSP`. No entry point, trust boundary
or mitigation below changed in this pass, so the risk ranking stands.
Fourth pass at HEAD `0cc379c` (2026-11-09): the changes between `4a5cb91`
and HEAD were re-checked against the model below.
`recoverage verify-backups DIRECTORY [--json]`
(`src/recoverage/cli.py`, `backup.verify_all_backups` in
`src/recoverage/backup.py`) verifies every stamped archive in the retention
set, the same set `check-backup` now reads back (and since `c7065c27`
the unstamped regular archives too, alone or beside the stamped set);
it writes
nothing, needs no `RECOVERAGE_SNAPSHOTS` selection, refuses symlinks,
and exits 1 naming the first archive that fails.
`config._NOT_IN_AN_ADDRESS` (`src/recoverage/config.py`) now also refuses
shell metacharacters (`&|<>^`"' \t;()[]{}!$*~`), closing the `cmd /c start`
path where a bind value carrying `&`, `%` or `"` executed a second command
through `cli.open_browser` (`src/recoverage/cli.py`); no hostname or
address carries them, so no real binding is lost. An unreadable backup
directory now raises `BackupError` from `backup._newest_stamped_archive`
(`src/recoverage/backup.py`) instead of reading as an empty one, so a
permission loss cannot masquerade as "no backup taken". The persisted
parse cache fsyncs its directory after the atomic rename
(`documents._fsync_dir`, `src/recoverage/documents.py`), so a rename
survives a power loss. `metrics._quantile`
(`src/recoverage/metrics.py`) now answers 0.0 for a non-finite share
instead of raising out of a health snapshot. Request-path failure logs
carry the structured `request_log_fields` correlation fields
(`src/recoverage/server.py`). No entry point, trust boundary or mitigation
in this document changed in this pass in a way that moves the risk ranking,
so the risk ranking stands.
The older header note follows.
(`verify`, `schema`, backup/restore hardening and the `ops call` stdio path
re-checked against `src/recoverage/cli.py`, `src/recoverage/ops.py`,
`src/recoverage/backup.py`, `src/recoverage/server.py`; backup retry suffixing, unreadable/symlink
refusal, retention pruning and the fail-closed destination resolution re-checked
against `src/recoverage/backup.py` at `98cf1a7`, and backup-prune WARNING logging and source-path resolve DEBUG logging
re-checked at `992e3c4`, and the following changes since that header was
written were re-checked on 2026-11-09 at HEAD `88062ce`: `documents.snapshot_set`
(`src/recoverage/documents.py`) now returns snapshots, unreadable rows and
content versions from one read of the coverage directory, so `/api/targets`,
`/api/health` and the other snapshot-keyed readers cannot pair one build's
cells with the next build's unreadable list;
`ops serve` startup validation (`src/recoverage/ops.py`) now range-checks
`--port`, validates `--host` through `config.validate_bind`, and caps
`--concurrency` at `MAX_CONCURRENCY` (64), so an out-of-range port, a
`host:port`/URL spelled as host, or a concurrency typo is a named startup
error rather than a `socket.bind()` traceback or thousands of 115 MiB calls
admitted at once; backup stamps (`src/recoverage/backup.py`) no longer call
`datetime.fromtimestamp`, so an out-of-range wall clock cannot crash `backup`
on Windows and clamps to the 0001/9999 extremes instead; `next` restore
convergence (`7a54f35`, rerunning a restore is a no-op rather than a second
publication) is a durability fix on boundary 9, not a change of its trust
assumption; the backup member glob (`src/recoverage/backup.py`,
`backup._is_coverage`) is now matched case-sensitively with `fnmatchcase`, so
a member named `Coverage-X.toml` is refused on every platform rather than
admitted only where the filesystem is case-insensitive; and a tilde spelling
whose home cannot be determined is a named `ConfigError`/`BackupError`
(`src/recoverage/config.py`, `src/recoverage/backup.py`, `src/recoverage/cli.py`)
where `Path.expanduser` raised a bare `RuntimeError` out of startup. The document is maintained for
`__version__ = "12.4.0"` (`src/recoverage/__init__.py`); releases since the
review were not re-reviewed as a whole. For 8.7.1, only the basename-only
health control below was re-checked, against its `/api/health` `config.source` fix.
The historical whole-surface review below was recorded against commit `5fe9ea7` on 2026-10-03.
The ops worker (`recoverage ops serve`, `src/recoverage/ops.py`) and the
security-header, backup-publish and bind-DNS changes landed after that date
are folded in here: the ops HTTP surface is modelled as boundary 10 and risk
15, the cross-origin isolation headers as a mitigation, and the backup
overwrite refusal and the bounded bind-host DNS lookup as durability fixes on
their existing boundaries. Line-number citations are kept only where they
still land on the claim they name; a citation that no longer does is left
without a line number rather than re-anchored to a guess.

The per-commit review log of the 2026-10-03 pass and the passes before it is
archived in [archive/THREAT_MODEL_REVIEW_LOG.md](archive/THREAT_MODEL_REVIEW_LOG.md).

Normal mode is a read-only view of canonical Rebrew project inputs through
`rebrew.coverage_project.load_project_coverage`. `RECOVERAGE_SNAPSHOTS` explicitly
selects portable/offline exports. Changed inputs can cause requests to derive
fresh views; reads and refreshes do not compile, mutate canonical metadata or
write exports. Bottle runs on the threaded listener in `devserver.py`, or a
separately configured WSGI host. The deployment scope is a developer's own project
and the explicitly acknowledged LAN case.

Coverage authority and filesystem/refresh boundaries were re-reviewed on
2026-10-15. The archived commit-review log describes historical versions;
this update does not claim to refresh every older file/line reference below.

## Risk-ranked summary

| # | Risk | Where | Mitigation in code |
|---|------|-------|--------------------|
| 1 | Default deployment is unauthenticated: a loopback bind with no token, and any WSGI host that mounts `recoverage.app` (`recoverage.webapp.app`, `src/recoverage/__init__.py`) and skips `server.configure_security(...)`, serve project sources, original binaries, hex bytes and disassembly to any caller that can reach the socket. The CLI remote path is no longer in this class: `serve`/`config` refuse a non-loopback `--allow-remote` bind without a token | `src/recoverage/cli.py`, `src/recoverage/server.py`, `src/recoverage/api.py`, `src/recoverage/__init__.py`, `src/recoverage/webapp.py` | CLI arm closed (`d2523da`): `cli._remote_bind_gate` (`src/recoverage/cli.py`) answers a hard exit 1 for a non-loopback bind lacking `--allow-remote`, and exit 1 for one lacking a token even with `--allow-remote` (shared by `serve` and `recoverage config`, `src/recoverage/cli.py`). The gate is the CLI's, so it does not follow a mount, and `configure_security`'s own defaults are no token, no CORS and no `Host` allowlist; `recoverage.app` (now also exporting `ConfigError`, `src/recoverage/__init__.py`) carries no acknowledgement either |
| 2 | No request rate limit on the expensive read endpoints; a multi-MB grid build plus brotli/zstd compression is CPU- and memory-bound per request | `src/recoverage/api.py` (`/data`), `src/recoverage/potato.py` (`/potato`), `src/recoverage/api.py` (`/asm`) | Bounded per-process memos with oldest-entry eviction (`server._evict_oldest`, `src/recoverage/server.py`; caps at `src/recoverage/api.py`); the only per-route cap below the process-wide connection cap is on `/api/events` (`src/recoverage/api.py`). Every derived table is capped by a COUNT of entries, and the count is not a count of bytes: the search-fold tables added in 4.2 (`server.folded_row_columns`, `server.folded_va_columns`, `src/recoverage/server.py`) hold one entry per function and per global, folded, so their size follows the document's own function count rather than any constant. `_SNAPSHOT_INDEX_KINDS` is 14, so `_SNAPSHOT_INDEX_MAX` is 28 (`src/recoverage/server.py`), which bounds how many such tables are live at once and not how large one is. The bound was raised from a literal 4 because a page that searches, opens a cell and hits the batch endpoint touches all fourteen kinds, and the old cap evicted the first two on every sweep, so the memo missed on every pass and re-folded every row of a 50k-function array each time; the test that holds the working set is `TestSnapshotIndexHoldsOneSnapshotsWorkingSet` (`tests/test_server.py`). In-flight snapshot-index claims are bounded at `_SNAPSHOT_INDEX_BUILDING_MAX` 64 (`088150e1`, `src/recoverage/server.py`): past the ceiling a caller builds inline without claiming, so a killed builder cannot strand one claim per dead snapshot for the process's life. The static-asset memo `ui._STATIC_CACHE` (`src/recoverage/ui.py`, its declaration) is capped at `_STATIC_CACHE_MAX` 128 entries since `51d80643` (`src/recoverage/ui.py`, evicted oldest-first through `metrics.evict_oldest`, `src/recoverage/metrics.py`), beside `_IDENTITY_ETAGS` at `_IDENTITY_ETAG_MAX` 64 and `_UNREADABLE_ASSET_WARNED` at `_UNREADABLE_ASSET_WARNED_MAX` 64 (`src/recoverage/ui.py`); the cap is a count of entries, not bytes, so one stranded compressed body per stale stat still sizes an entry, and the route-matched filename set grew by one name since the last pass (`og-image.svg`, the `GET /<asset>` allowlist regex in `src/recoverage/ui.py`; `highlight.js` joined it earlier). The SPA shell memo beside it is keyed on its asset generation since `e26676d6` (`ui._INDEX_GENERATION`, `src/recoverage/ui.py`), a freshness key rather than a size bound |
| 3 | The failed-token window is keyed on the requesting peer, and the key is the raw `REMOTE_ADDR` string, so a client that can choose its source address gets a fresh window per spelling: 10 attempts per key per 60 s, not per identity, and every host behind one NAT shares a window | `src/recoverage/server.py` | The window is per peer rather than process-wide, so one client can no longer answer 429 to the operator (`src/recoverage/server.py`); the prune, the cap check and the slot reservation share one lock, so a burst of concurrent bad tokens from one key cannot slip past the cap; the peer map is bounded at 1024 keys, and a window whose NEWEST failure has aged past the 60 s window is evicted before the oldest, so an attacker who cycles source addresses cannot buy fresh windows with spent ones (`_evict_spent_peer_window`, `src/recoverage/server.py`); a verified request clears only its own peer's window (`server._clear_auth_failures`, `src/recoverage/server.py`), so a success is not a reset button for a guesser. See gap 4 below for what the keying does not bound |
| 4 | No transport security. The token travels as `?token=` in a URL and in a cookie, in cleartext on any non-loopback bind | `src/recoverage/ui.py`, `src/recoverage/potato.py`, `src/recoverage/server.py` | `Referrer-Policy: no-referrer` (`src/recoverage/server.py`), `HttpOnly; SameSite=Strict` cookie carrying `Secure` only where the request itself arrived over TLS (`server.set_auth_cookie`, through `server.request_is_https`, which since `6c1e580` reads `wsgi.url_scheme` alone and ignores client-supplied `X-Forwarded-Proto`), constant-time compare (`src/recoverage/server.py`) |
| 5 | Project configuration controls live analysis inputs, which may extend outside HTTP-served file subtrees | `_paths.coverage_source`, `coverage_project.load_project_coverage`, `ui.serve_repo_file` | Operator trust and input validation; route containment does not sandbox project analysis |
| 6 | Thread exhaustion: `ThreadingMixIn` runs one daemon thread per connection, so a flood of ordinary requests, or a set of idle keep-alive connections, spends a thread each while they are held | `src/recoverage/devserver.py` | Connections are admitted against `_MAX_CONNECTIONS` (128, `src/recoverage/devserver.py`) and refused at the cap with a 503 and a `Retry-After`, before a thread is created (`src/recoverage/devserver.py`); a 120 s per-socket deadline on every read and write in flight (`src/recoverage/devserver.py`) and a 15 s idle deadline between requests (`src/recoverage/devserver.py`); `/api/events` carries its own lower cap (`src/recoverage/api.py`) |
| 7 | Requests may trigger expensive read-only analysis of changed project inputs | `regen.run_regen`, `coverage_project.load_project_coverage` | POST loopback/origin checks, cooldown, single-flight and idempotency, plus since `734e057` a cross-process advisory lock (`regen._project_lock`, `src/recoverage/regen.py`) serializing CLI and API refreshes over the same project; GET analysis cost is outside those POST controls |
| 8 | Response `detail` fields carry raw exception and request text (filesystem paths, TOML parser messages, echoed user input) to the client | `src/recoverage/server.py`, `src/recoverage/api.py` | Tracebacks never reach a response body (`src/recoverage/server.py`); only the one-line exception class and a rebuild hint do. The batch endpoint keeps caller input out of the `error` headline itself (static `"invalid VA"`, the rejected value only in `detail`, `src/recoverage/api.py`, `504dfe8f`), so the headline stays matchable per fault class; a MISSING `vas` field is its own static `"vas is required"` headline beside the non-array one (`_batch_request_vas`, `src/recoverage/api.py`, `d75ecbb8`) |
| 9 | Untrusted native binary is parsed in-process by capstone and by the DLL reader | `src/recoverage/server.py`, `src/recoverage/api.py` | `_MAX_DLL_SIZE` (512 MiB, `src/recoverage/server.py`) checked on `stat()` and enforced DURING the read: `server.load_dll` reads in `_DLL_READ_CHUNK` (1 MiB) chunks through the opened descriptor capped at `_MAX_DLL_SIZE + 1` (`src/recoverage/server.py`, `85d6c24`), so a file that grows between stat and read is never materialised past one byte over the cap. On the decode side, a negative VA, file offset or size is refused before a byte is sliced (`disasm._disassemble_loaded`, `src/recoverage/disasm.py`), so a negative index cannot count back from the end of the buffer into unrelated bytes, and the image width comes from a range-checked container header rather than a constant (unmitigated 10) |
| 10 | No per-client identity: every action is attributable only to a shared token, and only to the socket peer | `src/recoverage/server.py` | Rejected-token and rejected-Host events are logged with the peer address (`src/recoverage/server.py`); regen start, replay, completion and failure are logged (`src/recoverage/api.py`) |
| 11 | THIRTY `RECOVERAGE_*` environment variables are accepted under the prefix. Ten select the bind address, the token, the snapshot selection, the log level, the CORS allowlist and the transport bounds, so a compromised parent environment silently republishes the project; `RECOVERAGE_TOKEN=` (set but empty) reads as unset rather than rejected. EIGHT of the thirty belong to the ops worker rather than to the dashboard: `RECOVERAGE_OPS_TOKEN`, `RECOVERAGE_OPS_WORKSPACE`, `RECOVERAGE_OPS_FILESTORE`, `RECOVERAGE_OPS_CONCURRENCY`, `RECOVERAGE_OPS_ALLOWED_HOSTS`, `RECOVERAGE_OPS_PORT` and `RECOVERAGE_OPS_HOST` and `RECOVERAGE_OTLP_ENDPOINT`, the OTLP trace sink `ops serve` reads (`src/recoverage/ops.py`), which `ops serve` reads and nothing `serve` resolves. TWELVE are read by nothing in either server and are accepted only so an operator or a tool that exported one can still run a command: `RECOVERAGE_FUZZ_SEED` and `RECOVERAGE_FUZZ_ITERATIONS` (the test suite), the eight `RECOVERAGE_REQUIRE_*` gate switches `make test`/`test-one`/`test-browser` export (`RECOVERAGE_REQUIRE_BUN`, `RECOVERAGE_REQUIRE_CAPSTONE`, `RECOVERAGE_REQUIRE_CASE_SENSITIVE_FS`, `RECOVERAGE_REQUIRE_CONTRACT`, `RECOVERAGE_REQUIRE_DB`, `RECOVERAGE_REQUIRE_NODE`, `RECOVERAGE_REQUIRE_PLAYWRIGHT`, `RECOVERAGE_REQUIRE_TIDY`; read by `tests/conftest.py` and its siblings, never by a server), `RECOVERAGE_DEV_API` (the origin `web/vite.config.ts:120` proxies `/api`, `/files`, `/src` and `/original` to in `make web-dev`; since `654fd34a` it must be an exact `scheme://host[:port]` origin with no path/query/fragment/userinfo, parsed before any proxy is built, and `make web-build` unsets it), and `RECOVERAGE_BACKUP_DIR` (where `recoverage backup` writes, `src/recoverage/backup.py`). Membership in `config.KNOWN_VARS` (`src/recoverage/config.py`) is therefore NOT a claim that a name is a dashboard setting, and a reader who treats the set as the settings table will miscount the environment. An additional environment input outside the prefixed set, `XDG_CACHE_HOME`, selects where a copy of every parsed document is written, and it sits outside the set entirely: no startup validation, no banner line, and a parse cache in whatever directory the parent environment names | `src/recoverage/config.py`, `src/recoverage/cli.py`, `src/recoverage/backup.py`, `src/recoverage/ops.py`, `web/vite.config.ts` | Every value `serve` resolves is validated at startup before the listener binds, and an unrecognised `RECOVERAGE_*` name is a hard startup error (`config.check_unknown_vars`, `src/recoverage/config.py`); a SET-but-empty value is an error everywhere except `RECOVERAGE_TOKEN`, where it means "auth off" on purpose; the ops and tool knobs are validated by their own readers (`ops.serve_command` requires a token of at least `MIN_TOKEN_BYTES` and an existing `--workspace`, `src/recoverage/ops.py`; since `2953ecc5` both ops paths also run `config.check_unknown_vars` and `config.check_snapshot_override` at startup, and `serve_command` reads its env-backed flags through `_flag_or_env` so a set-but-empty `RECOVERAGE_OPS_HOST`/`_PORT`/`_CONCURRENCY` reaches the same validation as a flag value instead of silently defaulting) and by nothing `serve` resolves. `RECOVERAGE_BACKUP_DIR` was accepted by name but REFUSED by the same gate until `86ef853`, which is the one case where the set and the reader disagreed: a deployment whose crontab exported it had every command exit non-zero as a misspelling |
| 12 | **An offline restore WRITES the selected portable read path from a file the operator supplies, and that file is a tar whose names and sizes the holder chooses.** `recoverage restore` replaces every coverage document the archive names, which is the same path `/api/targets`, `/data`, `/stats` and the Potato map all read, and the dashboard serves the result with no indication that the bytes arrived from an archive rather than from `rebrew coverage export --output <directory>` | `src/recoverage/backup.py` (`restore_backup`, `_read_archive`), `src/recoverage/cli.py` (`restore`), `src/recoverage/backup.py` (`drill_restore`, `1bc9d11`) | Every refusal happens before the first write: the archive is verified in full, every member read, size and digest checked against `manifest.json`, a member absent from the manifest refused, a manifest naming no coverage document refused, and only then is each document replaced through a temp file and an atomic rename, so a restore either lands whole or leaves the previous documents exactly as they were. A member name must be a plain basename AND match the coverage glob (`Path(name).name != name`, `_is_coverage`), so a `../../etc/x` cannot escape the destination. A tar header's declared size is checked against `_MAX_MEMBER_BYTES`/`_MAX_ARCHIVE_BYTES` (1 GiB each) before any member bytes are read, a member that delivers more bytes than its header declares is refused, and a name appearing twice is refused rather than one being picked. The manifest itself is depth-bounded (`config.json_depth_exceeds`, `src/recoverage/config.py`) before `json.loads` allocates it. Since `4117251` `write_backup`/`restore_backup` also take a cross-process advisory lock (`backup._backup_file_lock`, `src/recoverage/backup.py`), and `cli.restore_drill` (`1bc9d11`) exercises the same path against a fresh drill directory rather than the live snapshot directory. The retained-edge prune now verifies before deleting (`155731d`) |
| 13 | Portable backup archives copy exported reverse-engineering facts outside their snapshot directory, without encryption | `backup.write_backup`, `default_backup_dir`, `backup_dir_from_env` | File modes `0o600` and verified manifest; symlink document refusal (`backup._members`) and fail-closed `_require_outside_coverage_dir` (`src/recoverage/backup.py`, `OSError` → `BackupError`), which since `7843b770` also WARNS when the destination lands anywhere in the coverage directory's parent tree (`event=backup_shares_failure_domain`) — the default sibling `backups/` included — because one recursive deletion of that tree removes data and backup together; archive retention prunes to `_RETENTION_COUNT` (30) stamped archives (`backup._prune_old_archives`), with a prune list or delete failure WARNING-logged rather than swallowed (`backup._prune_old_archives`); filesystem access remains a deployment control |

| 14 | Portable-mode parsed-document caches copy exported facts under an operator-selected XDG cache location | `documents._load`, `_read_cached`, `_write_cached` | Content-digest association, schema revalidation, private new directory and best-effort slot pruning. Live reads bypass this cache; existing directory permissions are not rechecked |
| 15 | The ops worker (`recoverage ops serve`, `src/recoverage/ops.py`) is a second HTTP surface with its own credential and its own posture, and nothing in the dashboard model above described it. It answers `POST /<op>` (`recoverage.coverage_gate`, `recoverage.coverage_export` and the plan/map ops) over rebrew's ops server, which takes a bearer token, a host allowlist and a concurrency bound, and it resolves every request's `project_dir` against `--workspace` and reads retained inputs and verification records inside it. A request that names a project outside the workspace, or a digest that matches no target, is refused inside `dispatch` (`src/recoverage/ops.py`), but the token is a second secret with its own lifecycle (risk 10's class) and the surface inherits every unmitigated item below that is about an in-process parser reading attacker-shaped input. The strongest property it has that the dashboard does not is a floor: `ops serve` refuses to start without a token of at least 32 bytes (`MIN_TOKEN_BYTES`, `src/recoverage/ops.py`), and the dashboard's `--token`, required beside a CLI remote bind (`d2523da`), takes the same 32-byte floor (`config.MIN_TOKEN_BYTES`, `config.validate_token`). Since `67bb247` a verification record naming a non-integer extent is refused at the fold rather than raising out of dispatch. Since `c3d0b94b` a non-loopback `--host` also refuses before binding without `RECOVERAGE_ALLOW_REMOTE=1` (`serve_command`, `src/recoverage/ops.py`; `config.allow_remote`, `src/recoverage/config.py`), beside the mandatory token -- the acknowledgement the dashboard's remote bind takes, carried by the env var only because `ops serve` declares no such flag | `src/recoverage/ops.py`, `src/recoverage/config.py` | Bearer token required, remote-bind acknowledgement beside it, host allowlist, concurrency bound (`DEFAULT_CONCURRENCY`, capped at `MAX_CONCURRENCY` 64, `src/recoverage/ops.py`), workspace confinement of every `project_dir` (`ops.project_root`, `src/recoverage/ops.py`), request body capped at `MAX_REQUEST_BYTES` and reply at `MAX_REPLY_BYTES` (`src/recoverage/ops.py`), JSON nesting past `MAX_JSON_DEPTH` (256, `config.json_depth_exceeds`, `src/recoverage/config.py`) refused before the decoder allocates it, engine failures answered with a fixed detail and the cause logged rather than echoed (`src/recoverage/ops.py`) |
| 16 | **A quote or control character in the URL handed to the Windows browser opener breaks out of `cmd /c start`'s re-parsed tail into a second command.** `cmd` re-parses its tail as a command line, and an embedded `\"` toggles quote depth with no escape inside a quoted token, so neither doubling nor backslash-escaping can keep the rest of the URL inside the argument; `&`/`|` at quote-depth zero are command separators. Today `dashboard_url` spells a validated bind and an int port, so the URL cannot carry one, but `open_browser` is the one opener every caller shares and a future caller composing a URL from anything less validated would inherit the breakout | `cli.open_browser` (`src/recoverage/cli.py`) | Since `2a22d940` the Windows arm REFUSES a URL carrying `\"` or any character below `0x20` (warning `event=browser_opener_url_refused`, no browser launched) and wraps the rest once in quotes (`[\"cmd\", \"/c\", \"start\", \"\", f'\"{url}\"']`): the refusal, not an escape, is the control, because `cmd` offers no in-token quote escape (`subprocess.list2cmdline`'s backslash-escaping is invisible to it). A new opener caller does not re-derive quoting; it composes through this one function or inherits the refusal |
Owner and review cadence: not stated in the repository.

The classes below the table are the ones this tree has already fixed once; start a review from that section rather than from a generic checklist.

## Entry points

Transport, before any route runs:

- `devserver._server_class_for` (`src/recoverage/devserver.py`) picks the socket family from the
  bind address through `getaddrinfo`, and `devserver._ThreadingWSGIServer6`
  (`src/recoverage/devserver.py`) is the `AF_INET6` class. On Linux a wildcard `AF_INET6`
  socket also accepts IPv4-mapped peers, which is the case
  `server._peer_is_loopback` (`src/recoverage/server.py`) has to answer correctly for
  `POST /api/regen`.
  Since `ab8c35f7` the class pins `IPV6_V6ONLY` off in `server_bind` where
  the platform exposes it (`devserver._ThreadingWSGIServer6.server_bind`,
  `src/recoverage/devserver.py`), so that dual-stack acceptance is the same
  on BSD-derived kernels whose default is V6ONLY on; a platform refusing
  the option binds with its kernel default and warns
  `ipv6_v6only_failed` naming that the bind may be dual-stack -- the
  refusal is a logged warning, not a silent default (`47cdca8f`,
  `devserver._ThreadingWSGIServer6.server_bind`,
  `src/recoverage/devserver.py`).
- `devserver._ThreadingWSGIServer` (`src/recoverage/devserver.py`): one daemon thread
  per connection, admitted against `_MAX_CONNECTIONS` and refused with a 503
  above it. The ops worker's listener is the same shape through a different
  door: `ops._ops_server_type` (`src/recoverage/ops.py`) returns the
  `AF_INET6` class exactly when `devserver.listen_family`
  (`src/recoverage/devserver.py`) resolves the `--host` to IPv6 only
  (`837a9a37`), so `ops serve --host ::1` binds instead of failing in
  `socket.bind()`; a name offering both families keeps `AF_INET`, as on the
  dashboard.
- `devserver.listen_family` / `devserver._scoped_bind_address`
  (`src/recoverage/devserver.py`): the bind address is resolved without reverse
  DNS; a scoped IPv6 literal (`fe80::1%eth0`) is SUPPORTED
  (`6383ce92`, `devserver._scoped_bind_address`): the kernel needs the
  zone as the fourth `sockaddr_in6` field, a numeric zone passes
  through as the index, a name zone resolves through `if_nametoindex`,
  and a zone neither spelling resolves keeps the `OSError` naming the
  interface -- never a silent unscoped bind. The `ops serve` listener
  takes the same family probe through `ops._ops_server_type`
  (`src/recoverage/ops.py`). An unresponsive resolver strands its probe
  threads, capped at `_ABANDONED_RESOLVERS_MAX` (3,
  `devserver._ABANDONED_RESOLVERS_MAX`): past the cap a new probe is
  refused without spawning and the bind proceeds UNDECIDED on
  `AF_INET` (logged `dns_resolution_abandoned_cap`, memoised
  nowhere) rather than stranding one resolver thread per attempt;
  an IPv6-only name then fails at `bind()` with the resolver's own
  error, never on the wrong family (`8189a6b9`, `8e7cdaad`).
- `devserver._KeepAliveRequestHandler` (`src/recoverage/devserver.py`): HTTP/1.1
  keep-alive, so one connection carries many requests. The 65537-byte request
  line read and the 414 on overflow (`src/recoverage/devserver.py`) are this
  package's own framing limit; the header block's is the standard library's
  (`http.client.parse_headers`: 65536 bytes per line, 100 headers, either over
  answered 431), which this package does not restate and does not need to.
- `devserver._KeepAliveServerHandler` (`src/recoverage/devserver.py`): a response with
  no `Content-Length` and no `Transfer-Encoding` is sent with `Connection:
  close`, which is what keeps the unframed `/api/events` stream from
  misframing the next response on the socket.

Network (all on the single Bottle app, all threaded):

- **A mounted deployment.** `recoverage.webapp.app` (`src/recoverage/webapp.py`) is
  the same Bottle application with every route mounted, and a WSGI host can serve it
  directly instead of running `recoverage serve`. The routes, and therefore every
  boundary and threat below, are identical; what changes is who owns four of the
  controls. `server.configure_security(...)` (`src/recoverage/server.py`) installs
  the bearer token, the CORS allowlist and the `Host` allowlist into a single
  `_SECURITY_POLICY` tuple published under `_SECURITY_LOCK` and read through
  `_security_snapshot` (`src/recoverage/server.py`), with `cors_enabled` and
  `allowed_hosts` as functions over that snapshot, and its DEFAULTS are off in every direction: no token,
  no CORS, and no `Host` allowlist (`allowed_hosts()` is None), which is no `Host` validation at all. A host
  that mounts the app and omits the call serves the whole project to every peer that can
  reach it, because `cli._remote_bind_gate` (`src/recoverage/cli.py`), risk 1's only control
  between a bind address and a published project, goes with the call. The admission cap
  (`devserver._MAX_CONNECTIONS`, `src/recoverage/devserver.py`), the per-connection
  deadline (`devserver._CLIENT_SOCKET_TIMEOUT_SECONDS`,
  `src/recoverage/devserver.py`) and the keep-alive framing live in
  `src/recoverage/devserver.py`, not in the app, so a host enforces its own or none, and
  risks 6 and 2 become the host's to answer. `server.configure_startup`
  (`src/recoverage/server.py`) only publishes what `/api/health` reports: skipping
  it makes that block read `null` and tightens nothing.
- `GET /` and `GET /index.html` - `src/recoverage/ui.py`. Inlines and compresses the
  whole SPA; sets the auth cookie from `?token=` (`src/recoverage/ui.py`,
  `server.set_auth_cookie`).
- `GET /potato` - `src/recoverage/potato.py`, which owns both the route and the
  renderer (`render_potato`, `src/recoverage/potato.py`). Full server-side HTML of the
  entire coverage map.
- `GET /files/<target>/source/<path>`, `GET /files/<target>/binary` -
  `src/recoverage/ui.py`. Validates the target and resolves its source root or
  configured binary, refusing paths outside the project and source paths outside
  that target's root. `GET /src/<path>` and `GET /original/<path>` also serve
  their fixed project subtrees. Every project file response carries inert CSP.
  Since `81b64b0e` the uncompressed arm (`ui._serve_repo_file`,
  `src/recoverage/ui.py`) revalidates by a streamed content ETag handed to
  bottle before it sees the file, so a matching `If-None-Match` answers 304
  instead of resending the whole binary; a file changing mid-hash falls back
  to no tag rather than one naming half-old bytes.
- `GET /<asset>` (allowlist regex) - `src/recoverage/ui.py`, the asset
  route's filename regex. Package-shipped
  JS/CSS/SVG. The matched set is `app.js`, `style.css`, `print.css`,
  `favicon.svg`, `og-image.svg`, `highlight.js`, `archivo.woff2`,
  `archivo-display.woff2`, `national-park.woff2` and `jetbrains-mono.woff2`;
  `highlight.js` joined it with the highlighter's own second bundle
  (`web/vite.config.ts`, `highlighter`), which the SPA loads from
  `web/app/lib/highlight.ts:26` on the first code pane, and `og-image.svg`
  joined it as the committed share-card mark-and-wordmark drawing the shell
  and the 401 page name in `og:image` (`src/recoverage/assets/index.html`,
  `src/recoverage/server.py`; `8ed14e2e`). Each of the ten
  answers from `ui._STATIC_CACHE` (`src/recoverage/ui.py`, its declaration), capped at
  `_STATIC_CACHE_MAX` 128 entries since `51d80643` (unmitigated 12); `app.js` is the bundle the shell inlines
  and `highlight.js` is the one the shell does not, so a request for it is
  expected on a code pane and is nothing else.
- `GET /api/health` `src/recoverage/api.py`, `GET /api/targets` `src/recoverage/api.py`.
- `GET /api/targets/<t>/stats|data|functions|functions/<va>|asm|sections/<s>/bytes`
  - `src/recoverage/api.py`,
  `src/recoverage/api.py`. Since `729afa3a` the `/data` payload no longer
  carries a top-level `summary` or per-section `function_stats` (the SPA
  reads those figures from `/stats`); Potato still reads `load_metadata`
  directly and keeps both.
- `POST /api/targets/<t>/functions` - `src/recoverage/api.py`, the only body-carrying
  endpoint.
- `GET /api/events` - `src/recoverage/api.py`, Server-Sent Events, long-lived.
  A cross-site browser request is refused before a slot is reserved
  (`api._events_refusal`, `src/recoverage/api.py`, at the head of
  `handle_api_events`, `src/recoverage/api.py`): a present `Origin`
  naming any origin other than this dashboard (or a CORS-allowlisted one),
  or a definitive `Sec-Fetch-Site: cross-site` with `Origin` stripped,
  answers 403 and is logged.
- `POST /api/regen` - `src/recoverage/api.py`, the only state-changing endpoint.
- `OPTIONS <path>` - `src/recoverage/server.py`, CORS preflight catch-all.
- `@app.error(500)` - `src/recoverage/server.py`. The response surface for every
  unhandled exception, and the only place `_reclassify_request` is called
  (`src/recoverage/server.py`).
- `GET|POST|PUT|DELETE|PATCH <path>` catch-all - `src/recoverage/webapp.py`, 404/405.
- `@app.error(404)` / `@app.error(405)` - `src/recoverage/webapp.py`, the JSON/HTML
  split by `/api/` prefix.

The one body-carrying endpoint parses the message framing as well as the
payload, and the framing is the part a client chooses freely:
`server.read_request_body` (`src/recoverage/server.py`), its chunked arm
`server._read_chunked_body` (`src/recoverage/server.py`), its declared-length arm
`server._declared_content_length` (`src/recoverage/server.py`) and the `Transfer-Encoding`
sniff `server._body_is_chunked` (`src/recoverage/server.py`). So `Content-Length`,
`Transfer-Encoding`, `Content-Type` and the chunk-size lines are entry points
in their own right, and the framing errors they produce
(`server.RequestBodyError` and its two subclasses, `src/recoverage/server.py`) are
one of the answers a client can elicit before the payload is ever parsed.

Request-controlled values that matter: `Host`, `Origin`, `Sec-Fetch-Site`,
`Authorization`, `Cookie`, `X-Request-ID`, `Accept-Encoding`,
`If-None-Match`, `Content-Length`, `Transfer-Encoding`, `Content-Type` are
headers; `token`, `target`, `va`, `section`, `status`, `search`, `sort`,
`limit`, `offset`, `size`, `format`, `index` (the `/data` flag that omits
`search_index`, a flag of `0`, `1` or absent) are API query values, and Potato
Mode adds `filter`, `idx`, `view` and `page` over the same
`request.query_string` (`src/recoverage/potato.py`); `{"vas": [...]}` is the only
request body.

Non-network entry points:

- `PYTHONHASHSEED` (`src/recoverage/config.py`): pinned at
  every interpreter start so hash-ordered iteration stays stable across
  runs. It is read before any import this tree controls and is not named
  in `config.KNOWN_VARS`, so a stray exported value does not abort
  startup, and the banner does not report it.

- CLI: `serve`, `stats`, `export`, `check`, `regen`, `backup`, `restore`,
  `restore-drill`, `verify`, `verify-backups`, `open`, `config`, `schema`, and the `ops`
  subgroup (`ops call`, `ops serve`) (`src/recoverage/cli.py`,
  `src/recoverage/ops.py`), plus the global `--no-color` / `--version`
  callback (`src/recoverage/cli.py`).
  The operator's shell is the trust source.
  `verify ARCHIVE [--json]` (`src/recoverage/cli.py`) re-reads a backup archive
  through `backup.verify_backup` (`src/recoverage/backup.py`) without
  touching the coverage directory; its positional `ARCHIVE` is an
  operator-supplied path (expanded with `~`), the same trust class as
  `restore`'s positional, and it writes nothing. `verify-backups DIRECTORY
  [--json]` (`src/recoverage/cli.py`) re-reads every stamped archive in the
  retention set through `backup.verify_all_backups`
  (`src/recoverage/backup.py`), the drill `docs/RECOVERY.md` names for a
  logical-corruption restore, which reaches for the oldest archive that
  predates the corruption; it
  skips symlinks, writes nothing, needs no
  `RECOVERAGE_SNAPSHOTS` selection, and exits 1 naming the first archive
  that fails; since `c7065c27` a directory holding only unstamped
  `*.tar` archives verifies those regular archives instead, and a
  directory holding both verifies both (`backup.verify_all_backups`,
  `src/recoverage/backup.py`). Its `DIRECTORY` positional is an operator-supplied path
  (expanded with `~`), the same trust class as `verify`'s. `restore-drill
  ARCHIVE --into DIR [--json]` (`src/recoverage/cli.py`, `1bc9d11`) is the
  standalone proof a scheduled drill runs: it restores a verified archive
  through `backup.drill_restore` (`src/recoverage/backup.py`) into a fresh,
  operator-chosen drill directory, refuses a drill directory that already
  holds files or that is the live snapshot directory, then reads the
  restored set back through `documents.snapshot_set` and exits 1 naming the
  archive or directory on a corrupt archive, a dirty drill directory, or an
  unreadable restored set. It reads no `RECOVERAGE_SNAPSHOTS`, writes only
  under `--into`, and serves nothing live; its `ARCHIVE` and `--into`
  positionals are operator-supplied paths (expanded with `~`), the same
  trust class as `restore`'s. `schema [COMMAND...]`
  (`src/recoverage/cli.py`) prints the clispec 0.3 JSON document built by
  `clispec.build_schema` (`src/recoverage/clispec.py`); it reads no project,
  token or network, and an unmatched command path exits 2. `ops call`
  (`src/recoverage/ops.py`) is the stdio worker: one JSON request on stdin,
  one reply on stdout, dispatched by `ops.dispatch` against the same
  `WorkerConfig` workspace confinement `ops serve` uses, so the stdio path has
  the same project/workspace gates without a socket or token. A TTY stdin is
  refused with exit 2 rather than waited on (`ops.call_command`,
  `src/recoverage/ops.py`). Every startup refusal on either ops command goes
  through `ops._refuse` (`src/recoverage/ops.py`): under the global
  `-o`/`--json` choice it lands on stderr as the `cli error envelope` and
  the process still exits 2, and without it it is the plain prose line, so a
  JSON reader never has to parse prose from the same channel
  (`ec48b76f`; the choice reaches the worker through the
  `ops._ops_json_output` contextvar, `src/recoverage/ops.py`, set in
  `cli._app_callback` (`src/recoverage/cli.py`, the `.set` at `:705`)). `ops serve` is
  the token-gated HTTP worker (boundary 10). Since `34dc80f` the same command
  also carries an opt-in OTLP/HTTP trace export (`--otlp-endpoint` /
  `RECOVERAGE_OTLP_ENDPOINT`, `src/recoverage/ops.py`, added to
  `config.KNOWN_VARS`): rebrew's `telemetry.configure` validates the endpoint
  before the listener binds, a non-loopback plain-`http` endpoint refuses
  unless `REBREW_OTLP_ALLOW_HTTP=1`, and an endpoint carrying credentials
  refuses outright. Export is off when the endpoint is empty; spans leaving
  the process to the named collector are the egress at boundary 10.
  `recoverage config` prints every resolved setting including whether a token
  is set (`src/recoverage/cli.py`), so it reaches the same secret-presence question as
  `serve`. `open` grew a `--bind` of its own in `7d107a7`, validated by
  `config.validate_bind` (`src/recoverage/config.py`) and defaulted from
  `RECOVERAGE_BIND`, which makes the bound address an operator-supplied value on
  a second command rather than one only `serve` reads.
- Environment: the ten `serve` settings `RECOVERAGE_PORT`, `RECOVERAGE_BIND`,
  `RECOVERAGE_ALLOW_REMOTE`, `RECOVERAGE_CORS`, `RECOVERAGE_CORS_ORIGIN`,
  `RECOVERAGE_TOKEN`, `RECOVERAGE_SNAPSHOTS`, `RECOVERAGE_LOG_LEVEL`,
  `RECOVERAGE_MAX_CONNECTIONS` and `RECOVERAGE_CLIENT_TIMEOUT`
  (`src/recoverage/config.py`), plus the eight names the ops
  worker reads (`RECOVERAGE_OPS_TOKEN`, `RECOVERAGE_OPS_WORKSPACE`,
  `RECOVERAGE_OPS_FILESTORE`, `RECOVERAGE_OPS_CONCURRENCY`,
  `RECOVERAGE_OPS_ALLOWED_HOSTS`, `RECOVERAGE_OPS_PORT`,
  `RECOVERAGE_OPS_HOST`, `src/recoverage/ops.py`, and `RECOVERAGE_OTLP_ENDPOINT`,
  the telemetry sink `ops serve` reads), and the twelve names
  the prefix also accepts for a TOOL rather than for either server:
  `RECOVERAGE_FUZZ_SEED`, `RECOVERAGE_FUZZ_ITERATIONS`
  (`tests/test_fuzz.py`), the eight `RECOVERAGE_REQUIRE_*` gate switches
  (`tests/conftest.py` and siblings; exported by `make test`/`test-browser`),
  `RECOVERAGE_DEV_API` (`web/vite.config.ts`, the
  `make web-dev` proxy target) and `RECOVERAGE_BACKUP_DIR`
  (`src/recoverage/backup.py`). `config.KNOWN_VARS` (`src/recoverage/config.py`) is the acceptance set for
  all thirty and is deliberately larger than either settings set;
  `config.check_unknown_vars` (`src/recoverage/config.py`) refuses anything
  else carrying the prefix.
  Flags win over the environment, values are validated before the listener
  binds, an unknown prefixed name is a startup error. `RECOVERAGE_TOKEN` is the
  dashboard secret and `RECOVERAGE_OPS_TOKEN` the ops one; neither is validated
  by the other's reader. `RECOVERAGE_LOG_LEVEL` is the only one that changes what an
  operator can see, since at DEBUG the per-request lines
  (`src/recoverage/server.py`) reach the log; `RECOVERAGE_BIND` gained a
  structural floor since the last pass (`config._NOT_IN_AN_ADDRESS` and
  `config._PERCENT_SIGN`, both read by `config.validate_bind`,
  `src/recoverage/config.py`), so a
  mistyped address now fails at startup rather than inside `socket.bind()`.
  `RECOVERAGE_DEV_API` is read by Node before any of this is importable and
  accepts ONLY an exact `http(s)://host[:port]` origin -- no bare
  `host:port`, no path/query/fragment/userinfo -- parsed in
  `web/vite.config.ts` (`d28a6fe6`) before any proxy is built, and it is
  the one prefixed name no PYTHON startup gate can validate. `RECOVERAGE_BACKUP_DIR`
  joins the set of accepted names that `serve` resolves nothing from: it is read
  by `recoverage backup` alone (`backup.backup_dir_from_env`,
  `src/recoverage/backup.py`), and it is in `config.KNOWN_VARS` so that a cron
  line exporting it is not refused as a misspelling, which is how a deployment
  found out that the documented schedule was broken, at the hour it ran
  (`86ef853`). `XDG_CACHE_HOME` is the
  other non-prefixed environment read and it relocates the persisted parse cache
  (boundary 2, risk 14); `NO_COLOR` and `TERM` (`src/recoverage/cli.py`) are the
  remaining two and are cosmetic.
- `rebrew-project.toml` in the working directory, re-read on mtime+size change
  (`src/recoverage/_paths.py`, `src/recoverage/server.py`).
- The target binary named by `[targets.*].binary`, resolved by
  `_target_filename` / `find_dll_path` (`src/recoverage/server.py`).
- Filesystem: configured live inputs or explicitly selected portable
  `coverage-<target>.toml` (read as UTF-8 text through
  `rebrew.coverage_toml`, `rebrew/coverage_toml.py`, reached at
  `src/recoverage/server.py`; nothing is held open between requests), `<project>/src`,
  `<project>/original`, configured target file roots exposed by `/files/`, and the
  function source files Potato Mode reads directly
  through its own resolve-and-contain check (`src/recoverage/potato.py`).
- **A backup archive, as both a writer and a reader of the coverage directory.**
  `recoverage backup` and `recoverage restore` (`src/recoverage/cli.py`, the two
  commands added in 4.3) read/write explicitly selected portable exports, and `restore` is the only entry point in this list whose bytes were
  not produced by this package or by rebrew. The untrusted input is a whole tar
  (member names, member sizes and payload) named by the operator (`restore`'s
  positional `ARCHIVE`, expanded with `~` and taken as a path, so a value with a
  parent hop in it names another file, which is intended: the operator chooses
  which archive to roll back). `--force` is the one flag that changes what is
  written rather than only what is refused. Output goes to
  `../backups/coverage-<utc-stamp>.tar` by default or to
  `$RECOVERAGE_BACKUP_DIR` (`backup.default_backup_dir`,
  `src/recoverage/backup.py`). Neither command is reachable over HTTP; both
  run as the invoking user with that user's filesystem rights.
- Browser opener subprocess `xdg-open` / `open` / `cmd /c start`
  (`src/recoverage/cli.py`), argv list, own session, killed and reaped on a 10 s
  timeout (`src/recoverage/cli.py`); `creationflags` is passed only on Windows
  (`src/recoverage/cli.py`), since `Popen` raises `ValueError` for it on POSIX.
  The POSIX arm is keyed on
  `os.name == "posix"` with the two exceptions first (`cli.open_browser`,
  `src/recoverage/cli.py`), so every POSIX host launches `xdg-open` rather than
  only the one whose `platform.system()` is `"Linux"`. Since `81352ce0` the
  Windows arm quotes the URL at this one shared opener (`cli.open_browser`,
  `src/recoverage/cli.py`) -- wrapped once in quotes, an embedded
  quote or control character REFUSED outright (`2a22d940`; `cmd` has no
  in-token quote escape, so nothing can be doubled or backslash-escaped
  into safety) -- because `cmd /c start` re-parses its tail as a `cmd` line, so a
  URL carrying `&`, `|` or a quote would otherwise break out into a second
  command; `dashboard_url`'s validated bind already cannot spell one, and
  the quote is here so no future caller has to re-derive that. The argv holds the URL
  this process composed, which is the operator's bind address and port rather
  than request input, and a non-POSIX host still falls through to
  `webbrowser.open`. Since `7d107a7` that URL comes from `cli.dashboard_url`
  (`src/recoverage/cli.py`), one rule read by `serve` and by `recoverage open`,
  so neither can open a different tab for one configuration: an IPv6 literal is
  bracketed, a wildcard bind (asked of `config.bind_names_every_interface`
  rather than a second literal table, `src/recoverage/config.py`) points the
  browser at loopback because it is the one address such a listener accepts on,
  and any other address is opened as itself. `open` takes the address as its own
  `--bind` and validates it through `config.validate_bind`, the same function
  `serve` reads, so a value no address can carry is refused before a browser is
  launched rather than becoming a URL nothing opens. No request input reaches
  either value on either command.
- Startup threads, all daemon and none joined: the coverage watcher
  (`api._ensure_db_watcher`, `src/recoverage/cli.py`) and the SPA shell warm-up
  (`ui.warm_index_cache`, `src/recoverage/cli.py`, which builds 8 compression
  variants before the listener accepts). Both are started before the bind, so
  either can fail after a port is chosen but before anything answers; each logs
  and stays lazy rather than aborting the start.
- **The ops worker over HTTP.** `recoverage ops serve` (`ops.serve_command`,
  `src/recoverage/ops.py`) answers `POST /<op>` (`recoverage.coverage_gate`,
  `recoverage.coverage_export`, plus the plan and map ops) through rebrew's
  ops server (`rebrew.ops.OpsServer`, reached at `src/recoverage/ops.py`),
  which owns the listener, the bearer-token check, the host allowlist, the
  concurrency bound and a `/health` endpoint. The server is given recoverage's
  op table and dispatch (`OpsServer(..., ops=OPS.keys(), answer=...)`,
  `src/recoverage/ops.py`), so this process serves only recoverage's ops, and
  it stops through the server's documented `request_stop` and `drain`, no
  server state of its own. Since `e2e0712b` (`src/recoverage/ops.py`) every
  shutdown step -- drain, `server_close`, telemetry stop, signal-handler
  restore -- runs even when an earlier one raises, each failure logged as
  `ops_shutdown_cleanup_failed` and the first re-raised after the rest ran,
  so a failed drain cannot leak the listening socket or its request threads.
  Request-controlled values here are
  `Authorization: Bearer`, `Host`, and the JSON body, which names
  `project_dir` (an absolute path), a `sha256` digest, and either a coverage
  threshold or an export format. `ops call` (`src/recoverage/ops.py`) is
  the same dispatch over stdin/stdout and is the operator's local transport;
  it carries no token because the shell is the trust source. `--workspace`
  is required by `serve` and optional but confining for `call`
  (`ops.project_root`, `src/recoverage/ops.py`).

Dependency and deployment surface: since `5a44b765` every `Makefile` recipe
  and the CI sync step run `uv` with the ambient environment isolated
  (`env -i` beside the pinned path set, `Makefile`,
  `.github/actions/uv-sync/uv_sync.sh`), so an inherited variable in the
  invoking shell cannot steer a sync or a build out of the lock. `wsgiref`'s
  threading mixin (no TLS;
the connection cap is this package's own, `devserver._MAX_CONNECTIONS` at
`src/recoverage/devserver.py`), Bottle, and rebrew, which is imported
in-process by `src/recoverage/regen.py` (`run_regen` at `src/recoverage/regen.py`) for `recoverage regen`, `serve --regen` and
`POST /api/regen`.

Header framing is bounded by the standard library rather than by this
package, and the model says so rather than leaving it unstated:
`http.client.parse_headers` caps each header line at `_MAXLINE` (65536 bytes)
and the block at `_MAXHEADERS` (100 headers), and
`http.server.BaseHTTPRequestHandler.parse_request` answers either with 431
before any route runs. Those refusals reach no route, so they are counted as
`requests.transport_rejected` and logged as WARNING lines
(`devserver.log_error`, `src/recoverage/devserver.py`), the same as the
over-long request line this package answers 414 itself. The header BLOCK total
is the sum of 100 lines of up to 64 KiB, so the per-connection read ceiling is
the 120 s in-flight deadline (`devserver._CLIENT_SOCKET_TIMEOUT_SECONDS`, `src/recoverage/devserver.py`) rather than a
byte total this package sets.

`recoverage serve` is not the only way in: `python -m recoverage` reaches the
same Typer app (`src/recoverage/__main__.py`), and every command validates the
`RECOVERAGE_*` environment before consuming a setting, not just `serve`
(`src/recoverage/cli.py`). The in-process capstone parse behind `/asm` lives in
`src/recoverage/disasm.py`, reached from the route at `src/recoverage/api.py` and called at
`src/recoverage/api.py`; the JSON branch in the route itself is the only disassembly it
performs. Since 4.2 that parse also reads a CONTAINER HEADER out of the target binary
before it decodes anything: `disasm.binary_width_bits` (`src/recoverage/disasm.py`)
reads the PE `e_lfanew` at a signed 32-bit file offset and the `Machine` field past
the `PE\0\0` signature, or the ELF `e_machine` at `0x12` in the encoding `EI_DATA`
declares (since `3d611d3`, `src/recoverage/disasm.py`: a big-endian ELF is no
longer read as little-endian), over the first
`_CONTAINER_HEADER_BYTES` (4096) bytes. So `e_lfanew` is a second offset read out
of the same attacker-shaped file as the bytes themselves: it is range-checked
against the length of that 4096-byte buffer and the signature at the offset it
names is checked before the `Machine` field is read, and an offset that fails
either check answers `_DEFAULT_WIDTH_BITS` (32) rather than raising, because
`/asm` is contracted to answer. The reach is therefore 4096 bytes rather than
the whole file, and a sample that points the offset anywhere in it reads the
`Machine` field it planted. The width is memoized per binary stat
(`disasm._target_width_bits`, `_WIDTH_MEMO_MAX` 64) and emptied beside the
disassembly memo by `disasm.clear_disassembly_cache`
(`src/recoverage/disasm.py`), which is a cap by entry count and not by bytes, and
is keyed on the stat so a rebuild that changes architecture is not decoded at the
previous one's width.

Three of the decode's own arguments are untrusted NUMBERS rather than bytes: the
VA, the file offset and the size all come from the request on `/asm` and from
the coverage document on Potato Mode's panel, and the document is the one that
also supplies the file offset Potato hands this path. All three are refused
below zero at `disasm._disassemble_loaded` (`src/recoverage/disasm.py`), the
single function both routes arrive at, because a negative index counts back from
the END of the buffer rather than being refused by the length check that follows
it, and a negative VA renders at an address capstone's unsigned `insn.address`
cannot carry. The refusal answers an empty panel beside the bytes it could not
describe, not a wrong one.

## Trust boundaries

1. **Browser or LAN client to the app.** Everything in the request above is
   untrusted. Validation point: the `before_request` hooks in registration
   order - `_start_request`, `_require_auth`, `_reject_broken_project_config`
   (`src/recoverage/server.py`), then the Host allowlist
   (installed from `src/recoverage/cli.py`) - then per-handler
   bounds (`_MAX_BATCH_LOOKUP` / `_MAX_BATCH_BODY_BYTES` at `src/recoverage/api.py`;
   `_MAX_PAGE_OFFSET` at `src/recoverage/api.py`; `_MAX_SLICE_SIZE` at `src/recoverage/api.py`;
   `_MAX_SEARCH_CHARS` at `src/recoverage/api.py`). The body cap is enforced where the
   body is read, not in the handler: `api._batch_request_vas` calls
   `server.read_request_body(_MAX_BATCH_BODY_BYTES)` (`src/recoverage/api.py`), which
   compares the declared `Content-Length` before a byte is read, reads a
   framed body to its declared length and no further, and bounds a chunked
   body on the DECODED bytes (`src/recoverage/server.py`). Auth runs before the Host check, so
   a request with neither is answered 401 and a bad Host on an unauthenticated
   deployment is answered 400. The third hook is a data-source check rather
   than a credential one: a present `rebrew-project.toml` that does not parse
   answers 503 for every route, because the alternative is reporting broken live inputs as healthy emptiness (`server._reject_broken_project_config`,
   `src/recoverage/server.py`). `RECOVERAGE_SNAPSHOTS` is resolved first, so an
   explicit portable selection can serve exported facts without readable project
   configuration. It never claims those are live facts.
   The one request `_require_auth` passes without a credential is a browser CORS
   preflight (`server._is_cors_preflight`: `OPTIONS` carrying both `Origin` and
   `Access-Control-Request-Method`), because a browser sends no credential on
   the handshake and the gate otherwise answered 401 to every one of them,
   leaving the documented `--cors` + `--token` combination unable to send a
   request. It reads nothing: the preflight answers from the same
   `OPTIONS <path>` catch-all that returns an empty body for every path. A bare
   `OPTIONS` carries no `Origin` and stays gated, the request the preflight
   precedes is authenticated by the same hook, and an exempt preflight does not
   clear the failed-token window (only a verified token does).
   The other requests it passes are a `GET` or `HEAD` of three brand fonts,
   `/archivo.woff2`, `/archivo-display.woff2` and `/jetbrains-mono.woff2`, the
   mark `/favicon.svg`, and
   the share card `/og-image.svg` (`server._UNGATED_ASSETS`,
   `src/recoverage/server.py`), which the 401 page and the browser
   error page draw in (the fonts and the mark) and the shell/401 page name
   in `og:image` (the share card). They are OFL files or committed brand
   assets, byte-identical in every wheel and credited in `NOTICE`, none of the
   project assets listed below: a peer fetching one learns only that recoverage is
   listening, which the 401 page already tells it. The fetch neither charges
   nor clears the failed-token window, and every other static asset
   (`style.css`, `app.js`, `print.css`, `highlight.js`, `national-park.woff2`)
   stays gated.
2. **App to coverage inputs.** Live reads use Rebrew's shared project reader,
   which validates configured binary, source, inventory, metadata and link inputs
   and isolates failed targets (`coverage_project.load_project_coverage`,
   `server.coverage_snapshots`). Project analysis runs with the process's OS read
   permissions; HTTP path containment does not sandbox that analysis.
   Offline reads require explicit `RECOVERAGE_SNAPSHOTS` selection and validate
   `coverage-<target>.toml` through `snapshot_from_document`. Corrupt inputs are
   reported separately from absent targets. Portable exports contain facts and
   evidence, not the referenced source or binary files.
   Only portable reads use the persisted JSON parse cache in
   `$XDG_CACHE_HOME/recoverage/documents/` (`documents._load`, `_read_cached`,
   `_write_cached`). `documents._parse_toml` (`src/recoverage/documents.py`,
   `eeb8156`) maps `RecursionError` from deeply nested TOML to
   `CoverageTomlError` (503 `db_unavailable`) rather than letting a 500 hold
   on every snapshot-keyed route; the outer document walk is capped beside
   it. A slot is tied to the document path and content digest;
   cached shapes are revalidated through `snapshot_from_document`, and invalid
   entries fall back to parsing the document. This is derived data, not a signed
   source of truth. A writable cache is an input trust boundary, not executable
   code storage. New cache directories use mode 0700; existing directory access
   and an operator-selected shared XDG location remain deployment responsibilities.

3. **App to project filesystem.** `ui.serve_repo_file` maps `/src/*` to
   `<serving-project>/src/*` and `/original/*` to `<serving-project>/original/*`,
   with resolved-path containment and plain-relative/NUL checks; since `34fee579`
   the fixed roots themselves are symlink-resolved (`ui._repo_tree_root` /
   `resolve_repo_root`, `src/recoverage/ui.py`) before the file containment runs. The target-scoped `/files/<target>/source/*` route and Potato source reads
   contain `paths.sourceRoot` beneath the project (`_contained_source_path`).
   `/files/<target>/binary` uses the same configured, contained binary resolver
   as the byte and disassembly endpoints. Explicit portable mode may resolve
   `paths.originalDll` within the serving project, taking precedence over incidental
   project config so snapshot offsets are applied to the intended binary.
   Unknown targets do not fall back.
   Binary slices and disassembly use configured, contained paths through
   `server.find_dll_path`; native parsing runs in process. A missing file on
   `/src/`, `/original/` or `/files/<target>/source/` answers the JSON 404
   envelope with `Cache-Control: no-store` (`eda71ec4`, `ui._serve_repo_file`,
   `src/recoverage/ui.py`), not the framework HTML error page, so a consumer
   keying on the HTML body for "not found" cannot be confused with a served
   document. Portable exports alone
   do not carry or grant access to their referenced sources/binaries. Replacing
   a readable binary changes cached analysis inputs, not authorization.

4. **App to local process (regen).** The only privilege transition: a POST makes
   the server import rebrew and rebuild the coverage documents, with the
   process's own filesystem authority (`src/recoverage/regen.py`).
5. **Config to runtime.** Project configuration selects live target, source,
   binary, inventory, archive and link-analysis inputs. It no longer selects a
   generated coverage directory. `coverage_source` resolves explicit portable
   selection first, so offline facts can be served without readable project
   configuration. `RECOVERAGE_DB` is removed, with no compatibility alias.
   Live configuration is validated and changed inputs invalidate derived views;
   a failed read is not accepted as a healthy empty project. Configuration remains
   operator-controlled and unsigned. Startup validates the `RECOVERAGE_*` server
   settings (`config.check_unknown_vars`, `check_snapshot_override`).
   `XDG_CACHE_HOME` relocates only the portable parsed-document cache; it is not
   an analysis sandbox. A Windows-shaped absolute (`documents.cache_dir`,
   `src/recoverage/documents.py`) is ignored on POSIX so a value carried over
   from a Windows checkout cannot create a relative `C:\...` directory under
   the cwd. `RECOVERAGE_DEV_API` is a build-time Vite proxy setting,
   validated as an exact origin in `web/vite.config.ts:120` (`654fd34a`);
   `make web-build` unsets it so a builder-local value never reaches the
   shipped bundle. `backup._require_outside_coverage_dir`
   (`src/recoverage/backup.py`) refuses an archive destination inside
   the coverage directory itself and warns when it lands anywhere in that
   directory's parent tree (`7843b770`), where one deletion removes data
   and backup together.

6. **CLI to host.** The browser opener and the bind address are operator
   decisions, not attacker input.
7. **Live refresh inside the web process.** `regen.run_regen` invokes shared
   read-only project analysis with the process's OS read permissions. POST
   admission uses `api._REGEN_LOCK`, cooldown and bounded idempotency replay;
   Rebrew serializes its live caches per project in process. Since `734e057`
   the CLI and API paths also take a cross-process advisory lock
   (`regen._project_lock`, `src/recoverage/regen.py`: `.recoverage-regen.lock`
   beside `rebrew-project.toml`, non-blocking, `RegenBusyError` on contention),
   so a `recoverage regen` cron job and a running `serve` no longer run two
   pipelines at once over the same project; the lock is held on an open
   descriptor, so a killed run releases it. There is still no directory-match
   gate beyond that lock.
   Normal GET reads can also rederive changed inputs, so POST controls neither
   sandbox parsing nor bound all read-analysis cost. Configured archive/compiler
   inputs may lie outside the fixed HTTP file subtrees
   (`coverage_project.load_project_coverage`, `data_ownership.ownership_inputs`).

8. **This app into someone else's WSGI host.** `recoverage.webapp.app`
   (`src/recoverage/webapp.py`) can be mounted directly, and everything the
   bundled listener provides as a SIDE EFFECT of being `serve` becomes the
   mount's to provide or to lose: the bearer token, the CORS allowlist and the
   `Host` allowlist (`server.configure_security`, `src/recoverage/server.py`,
   whose defaults are all off), the admission cap, the per-connection deadline
   and the keep-alive framing (`src/recoverage/devserver.py`). The boundaries
   above are unchanged (the same routes, the same parsers, the same
   documents), but every control named as living in this process is now one a
   differently-written process may not have installed, and nothing in the app
   can tell: there is no handshake, no marker and no refusal for an
   unconfigured mount. The loopback acknowledgement (`cli._remote_bind_gate`)
   is the CLI's and does not travel with the app, which is why this is folded
   into risk 1 rather than ranked apart from it.
9. **An archive into selected portable exports.** Backup/restore require
   `RECOVERAGE_SNAPSHOTS` (`cli.backup`, `cli.restore`), except
   `cli.restore_drill` (`src/recoverage/cli.py`, `1bc9d11`), which restores
   a verified archive into a fresh operator-chosen drill directory
   (`backup.drill_restore`, `src/recoverage/backup.py`), refuses the live
   snapshot directory as its drill target, reads the restored set back
   through `documents.snapshot_set`, and serves nothing live. Since `4117251`
   `write_backup`/`restore_backup` also take a cross-process advisory lock
   (`backup._backup_file_lock`, `src/recoverage/backup.py`:
   `.recoverage-backup.lock` beside the coverage documents, blocking, held on
   an open descriptor via `fcntl`/`msvcrt`) beside the in-process
   `_BACKUP_LOCK`, so two processes over the same directory converge instead
   of interleaving reads/publish/prune. The archive's member
   names, declared sizes and payloads are untrusted. `backup.restore_backup`
   verifies the complete archive and manifest, enforces plain coverage basenames,
   duplicate/size bounds and differing-file refusal before publishing; document
   writes use temporary files and replacement with rollback on failure.
   At backup time `backup._referenced_files` collects every `metadata.paths`
   reference that resolves inside the snapshot directory (one flat file per
   name, `originalDll` included); a document naming `sourceRoot` is a
   backup refusal by key (`backup._source_root_refusal`,
   `src/recoverage/backup.py`), never an omission, so a restored archive can
   never silently drop the source pane it did not carry.
   These writes affect selected offline facts only. They never overwrite live
   Rebrew metadata or roll canonical verdicts/history back. The manifest proves
   archive consistency, not the operator's identity or authenticity of evidence.
   The freshness monitor on this boundary (`backup.check_backup_freshness`,
   `src/recoverage/backup.py`) verifies the whole stamped retention set under
   the archive-directory lock; since `d971b56c` a directory holding only
   explicit-`--to` archives falls back to the newest regular archive aged by
   its manifest `created` and verified by name
   (`backup._newest_unstamped_archive` /
   `_check_explicit_backup_freshness_locked`, `src/recoverage/backup.py`),
   with no retained set behind it -- `verify <archive>` is the proof for any
   other explicit copy.
10. **Backend worker to the ops surface.** `recoverage ops serve`
    (`ops.serve_command`, `src/recoverage/ops.py`) is a second HTTP listener
    in this package, and it is the only one whose credential this package
    requires rather than offers: `RECOVERAGE_OPS_TOKEN` must hold at least
    `MIN_TOKEN_BYTES` (32) bytes or the process refuses to start
    (`src/recoverage/ops.py`). The validation point is rebrew's ops server
    (`rebrew.ops.OpsServer`, reached at `src/recoverage/ops.py`): bearer
    token, host allowlist (`--allowed-hosts`, exact DNS names with optional
    ports, validated before the listener binds), and a concurrency bound
    (`DEFAULT_CONCURRENCY`, `src/recoverage/ops.py`) above which calls are
    refused 503. Inside `dispatch` (`src/recoverage/ops.py`) the request body
    is capped at `MAX_REQUEST_BYTES`, the `project_dir` is confined to
    `--workspace` (`ops.project_root`, `src/recoverage/ops.py`), and the
    target is resolved by binary `sha256` through rebrew's project config,
    so a caller names a project and a digest rather than a target the config
    enumerates. An engine failure is answered with a fixed detail and the
    cause is logged, never echoed (`src/recoverage/ops.py`). Since `34dc80f`
    this boundary also carries the opt-in OTLP/HTTP trace export
    (`--otlp-endpoint` / `RECOVERAGE_OTLP_ENDPOINT`, `src/recoverage/ops.py`):
    rebrew's `telemetry.configure` refuses a credential-carrying endpoint, a
    malformed one, and a non-loopback plain-`http` one unless
    `REBREW_OTLP_ALLOW_HTTP=1`, all before the listener binds; with an empty
    endpoint export is off. A compromised parent environment naming a
    collector is therefore an egress the dashboard listener does not have.
    The trust
    boundary differs from boundary 1 in one respect that matters less than
    it did: since `c3d0b94b` this listener refuses a non-loopback `--host`
    before binding unless `RECOVERAGE_ALLOW_REMOTE=1`
    (`config.allow_remote`, `src/recoverage/config.py`; loopback membership
    is `server.LOOPBACK_HOSTS`, read by value, in `serve_command`,
    `src/recoverage/ops.py`), and the token is already mandatory, so both
    halves of the dashboard's remote-bind gate are met here; the
    acknowledgement is the env var only, `ops serve` declaring no flag.
    Its reply cap
    (`MAX_REPLY_BYTES`, `src/recoverage/ops.py`) is the backend's
    `dispatch.MaxReply`, so a reply too large for the caller is refused here
    rather than truncated there.
11. **Build to runtime.** The Makefile, `bunfig.toml`, `MANIFEST.in` and CI
   are a trust boundary of their own: a builder's ambient `NODE_ENV`,
   `LC_ALL`/`TZ`, home bun config or a package `postinstall` script can
   otherwise change the shipped bytes with no commit touching
   `src/recoverage/`. Since `09d576e5` Vite is pinned to production on
   every entry point (`mode: "production"` plus the `NODE_ENV` define,
   `web/vite.config.ts:47` and `:57`) and `tools/normalize_sdist.py`
   records only tracked executables at `0o755` (`_EXECUTABLE_PATHS`) with
   sorted members; since `c4b1396b` a checked-in `bunfig.toml` restates
   the default registry and `ignore-scripts = true`, so a bare
   `bun install` outside the `--ignore-scripts` recipes cannot run a
   postinstall or be redirected off `bun.lock` by `~/.bunfig.toml`; since
   `740db293` the sbom job pins `LC_ALL: C.UTF-8` / `TZ: UTC`
   (`.github/workflows/ci.yml`) so a runner-image locale flip cannot move
   the uploaded inventory bytes; and the clone lock in
   `tools/ci_clone_rebrew.sh` is bounded by both poll count and a
   wall-clock epoch deadline (`LOCK_TIMEOUT_SECONDS`, default 900,
   `:267`, `5a512d99`), while the Windows tidy gate now `throw`s so a
   failed HTML check fails the step (`ba38e9ae`). A local `make build`
   still trusts the builder's own toolchain and caches; the boundary
   claim is narrower -- no ambient variable silently changes what a
   given commit builds.

## Assets

- Project sources, configuration, inventory, reference binaries, layout and
  canonical function/data/type metadata are authoritative project assets.
  Function verdicts, `status_history` and verification provenance belong to
  Rebrew's owners and project backups, not to Recoverage refresh.
- Portable exports and their backup archives contain exported facts/evidence;
  they omit the source/binary files themselves. Archives are unencrypted and
  expose those exported facts to anyone with filesystem access. Preserve old
  exported transitions through `rebrew coverage import-history` before retiring
  exports; do not assume every legacy `verify_results` entry is reconstructible.

- The `--token` / `RECOVERAGE_TOKEN` bearer value, the only credential the
  dashboard holds, and `RECOVERAGE_OPS_TOKEN`, the second one the ops worker
  holds (`src/recoverage/ops.py`): a longer-lived, higher-value secret, since
  it answers for retained inputs and verification records inside the
  workspace rather than for a read view, and it has no rotation path other
  than a restart, the same as the dashboard's.
- A SECOND copy of the coverage documents, which this list did not name until
  the parse cache was added: every document's full parsed contents are
  written as JSON under `$XDG_CACHE_HOME/recoverage/documents/`
  (`documents._write_cached`, `src/recoverage/documents.py`), so the same
  reverse-engineering output that is the thing worth stealing also sits outside
  the project tree, under a name that is a hash of the path rather than one a
  reader would recognise. It is the one asset here whose exposure is a
  directory mode rather than a control: the directory is created `0o700`
  (`documents.cache_dir`, `src/recoverage/documents.py`) and the files inherit it, nothing
  re-checks it, and an `XDG_CACHE_HOME` pointing at a shared or world-readable
  path defeats it with no byte of this package's code changing.
- Server process availability and the host's CPU, memory and disk, all consumed
  by `/data`, `/potato`, `/asm` and regen.
- The integrity of the coverage documents: a wrong or stale map misdirects hours
  of decompilation work, which is the reputation-shaped asset here.
- The published wheel and sdist bytes, and their reproducibility: a rebuild
  machine that cannot reproduce the shipped bytes cannot attest them. Since
  `4f773296` the sdist carries the build recipe's own inputs (`MANIFEST.in`:
  `Makefile`, `.python-version`, `.node-version`, `package.json`, `bun.lock`,
  `uv.lock`, `.github/actions/uv-sync/uv_sync.sh`, `tools/_publish_lock.py`,
  `tools/check_wheel_assets.py`, `tools/gen_full_fold.py`,
  `tools/normalize_sdist.py`, `tools/normalize_wheel.py`, `bunfig.toml`,
  `uv.toml`, `web/`), so the documented `make build` runs from the published
  archive -- bundle regeneration and asset checks included -- instead of a
  bare `uv build` that skips the gates the recipe exists to run. The wheel
  half moved since `e49efa5e`: `make build` runs `tools/normalize_wheel.py`
  (`normalize_wheel`, `tools/normalize_wheel.py:80`) before
  `tools/check_wheel_assets.py`, pinning
  every regular member to `0o644` and every timestamp to `SOURCE_DATE_EPOCH`,
  and the checker's mode gate refuses a member outside `0o644` (setuid/setgid,
  execute, group/other write, or owner-unreadable, `tools/check_wheel_assets.py:124`)
  -- the bits `bdist_wheel` otherwise records from the builder's umask, so a
  direct `uv build` under umask 002/077 no longer ships a wheel another
  machine cannot install or installs world-writable. `package.json`'s `files`
  allowlist bounds the npm surface the same way. The rest of `tools/` and
  the test suite stay out, on the `prune tests` rationale `MANIFEST.in`
  states.

## Secrets

One secret exists per surface, and neither is shared with the other.

**The dashboard token** has exactly three carriers:

- **Enters** as `--token` on the command line or `RECOVERAGE_TOKEN` in the
  environment (`src/recoverage/cli.py`, `src/recoverage/config.py`). The command-line form is world-readable
  in the process table for the life of the process; the environment form is
  visible to anything that can read the parent environment, which is the same
  trust as every other `RECOVERAGE_*` value.
- **Lives** in `_SECURITY_POLICY`, the policy tuple set once by
  `server.configure_security` (`src/recoverage/server.py`, assigned at `src/recoverage/server.py`,
  called from `src/recoverage/cli.py`) and held for the process lifetime. It is never
  written to disk by this package. It is echoed in neither direction: a
  successful compare and a failed one both answer the same 401
  (`server._require_auth`, `src/recoverage/server.py`), and the log records the peer
  address, never the value (`src/recoverage/server.py`).
- **Leaves** in three forms, all of them places the value is recoverable
  rather than exchanged: the `?token=` query parameter on a share link
  (`src/recoverage/ui.py`, `src/recoverage/potato.py`), the `recoverage_token` cookie
  (`server.AUTH_COOKIE_NAME`, `src/recoverage/server.py`, set `HttpOnly; SameSite=Strict`
  and `Secure` only where `server.request_is_https` reads the request as
  TLS, `src/recoverage/server.py`), and the `Authorization: Bearer`
  header. A wrong value is rate-limited per peer, and the value itself is not
  protected in transit on a non-loopback bind.

Rotation is a restart: `configure_security` is called once from `serve` and
nothing reloads `_SECURITY_POLICY` afterwards, so a rotated token is the new
process's, and the old one stays valid until every client has been given the
new one. The set/unset rendering (`config.active_config`,
`src/recoverage/config.py`, surfaced by `recoverage config` (`src/recoverage/cli.py`) and by the
`config` block of `GET /api/health` (`src/recoverage/api.py`), confirms presence to
anyone who can reach those, and nothing else about the value.

**The ops token** (`RECOVERAGE_OPS_TOKEN`, `src/recoverage/ops.py`) enters
only as an environment variable, never as a command-line flag, so it does not
appear in the process table. It lives in rebrew's ops server for the lifetime
of `ops serve`, and it is refused at startup when it holds fewer than
`MIN_TOKEN_BYTES` (32) bytes (`src/recoverage/ops.py`): the one credential in
this package with a length floor. It leaves only as the `Authorization:
Bearer` header on `POST /<op>`, and rebrew's server never echoes it. Rotation
is likewise a restart, and there is no per-caller identity behind it: every
backend worker that holds the value is the same principal, exactly risk 10's
class on the other surface.

## Threats per boundary

**Client to app.** Spoofing: a page on any origin can drive a loopback browser
at the dashboard; mitigated by the Host allowlist on loopback binds
(`src/recoverage/server.py`, installed at
`src/recoverage/cli.py`) and by the `Sec-Fetch-Site` rejection on regen
(`src/recoverage/api.py`). Tampering: read routes and refresh do not write project evidence; explicit
portable export/restore writers and canonical metadata owners are separate.
Information disclosure: `/files/<target>/source/*` and `/files/<target>/binary` expose configured,
contained target files; `/src` and `/original` expose their fixed project subtrees,
and the byte and asm endpoints serve arbitrary offsets of the original binary
(`src/recoverage/api.py`) with no per-resource authorization. The other arm of
that boundary is where a file reading turns into a browser one: since
`75eb49f2` the project file routes name the content type on every arm through
`ui._repo_file_type` (`src/recoverage/ui.py`) -- `text/plain` except the handful
of suffixes with a narrower inert type -- and never a host mime guess, so an
unlisted `.shtml`, `.hta` or `.php` cannot arrive as a document or script type
from the host database, and an `.html` or `.svg` under those served subtrees is
inert text rather than a renderable document at this origin. `server.csp_for_path`
(`src/recoverage/server.py`) answers `/files/`, `/src/` and `/original/` under `_INERT_CSP`, so
such a file lands in an opaque, scriptless origin; `server.is_plain_relative` is
what keeps the path inside the tree in the first place.
`GET /api/health` additionally hands any authenticated client the process's
resolved deployment: bind address, `allow_remote`, the CORS allowlist, log
level, connection and timeout caps, and whether a token is set
(`src/recoverage/api.py`, `src/recoverage/config.py`; the `config` block drops
`db`, which the `db` block beside it already answers by basename). It also
carries the live counters: request and error rates (`error_rate`,
`metrics.RequestStats.snapshot`, `src/recoverage/metrics.py`), cache hits
(including the per-slice disassembly memo, `metrics.DISASSEMBLY_CACHE`,
`src/recoverage/disasm.py`), the regen
lifecycle (`metrics.REGEN`), stream and connection saturation, and the `auth` block's failed
attempts and `locked_peers` gauge (`src/recoverage/api.py`,
`src/recoverage/metrics.py`). Every field is a setting the operator chose or a
count the process made, and none is the token's value, so this is a
configuration-disclosure read, a `token: set` / `unset` oracle for a client that
does not already know the answer, and a live view of whether someone is
working through the token gate. Denial of
service: no per-client quota anywhere; only `/api/events` and the auth window
are bounded. Repudiation: every action is attributable only to a shared token
and a socket peer, never to a client. Elevation of privilege: an
unauthenticated peer reaching the unauthenticated loopback bind, or a
WSGI mount with no `configure_security` call, gets every read the
operator gets, which is the whole asset set. (A non-loopback `serve`
bind cannot be reached unauthenticated at all since `d2523da`: the gate
refuses it without a token.)

**Client to app, message framing.** Tampering and denial of service both
live here, before the payload exists. A client controls `Content-Length`,
`Transfer-Encoding` and the chunk-size lines, and a naive reader of either is
a request-smuggling primitive; the two answers a second HTTP hop would give
for one connection are the whole prize, and this listener is a
single-`wsgiref` process with no proxy in front of it by default, so a smuggle
has no second parser to disagree with here. A declared length that never
arrives is a handler parked in `read()` until the 120 s in-flight socket
deadline (`src/recoverage/devserver.py`) takes it, and the read is bounded by the frame,
not by EOF, precisely so that stall cannot run to the client. The residual
gap is that the cap is a length comparison and a byte count, not a
concurrent-bytes-per-connection budget: `_MAX_BATCH_BODY_BYTES` is per request
(`src/recoverage/api.py`), so `_MAX_CONNECTIONS` requests of the maximum size are
admitted at once.

**Client to transport.** HTTP/1.1 keep-alive means a client that opens
connections without closing them holds a thread each until the 15 s idle
deadline, which is longer than a slow page load and much shorter than the 120 s
in-flight one (`src/recoverage/devserver.py`). A connection
past the cap is refused before it gets a thread, with a 503, a `Retry-After`
and a WARNING line naming the count (`src/recoverage/devserver.py`, `_MAX_CONNECTIONS`
at `src/recoverage/devserver.py`), so the ceiling on live threads is that cap and the
refusal is visible to the operator rather than a silent stall. A
request line over 65536 bytes is answered 414 and the connection dropped
(`src/recoverage/devserver.py`), which is the only framing resource bound.

**App to coverage documents.** Tampering is bounded by the direction of the
dependency: this server only reads, and portable document writers are explicit `rebrew coverage export` and
`recoverage restore`, each replacing each document whole through a
temporary sibling and an atomic rename (`rebrew/coverage_toml.py` and
`backup._atomic_write`, `src/recoverage/backup.py`), so a reader sees the
previous document or the new one and never a torn write. A document the reader
cannot use is answered 503 rather than half-served. The documents a request
reads are one snapshot, not several reads: `documents.snapshot_set`
(`src/recoverage/documents.py`) returns the snapshots, the unreadable rows and
the content versions from one directory read, and the handlers
(`src/recoverage/server.py`, `src/recoverage/api.py`) build their answer from
that single read, so a rebuild landing mid-request cannot pair one build's
cells with the next build's functions or unreadable list. Denial of service remains: a large
function list with a `search` term is walked per request (`src/recoverage/api.py`),
and the fold those walks did per row per keystroke is now built once per
snapshot (`server.folded_row_columns`, `src/recoverage/server.py`), so the
per-request cost is a substring test per row with a 64-entry total memo beside
it (`api._LIST_TOTAL_CACHE_MAX`, `src/recoverage/api.py`). What moved rather
than vanished is the sizing of that fold, which is unmitigated item 12a above.

**App to filesystem.** Traversal and symlink escape are handled explicitly
(`src/recoverage/ui.py`, `src/recoverage/potato.py`); what remains is that the trees are
served in full, so a `.env` or a key committed under `src/` is published to
every client.

**App to live analysis.** An authorized loopback caller can request read-only
refresh. Origin/fetch-site checks protect the browser-shaped POST path, while
cooldown, single-flight and idempotency bound duplicate POST admission, and
since `734e057` a cross-process advisory lock (`regen._project_lock`,
`src/recoverage/regen.py`) serializes CLI and API refreshes over the same
project. GET requests also rederive changed inputs; expensive input parsing
remains in process and is not sandboxed by POST controls
(`regen.run_regen`, `coverage_project`).

**Config to runtime.** A `rebrew-project.toml` from a cloned or shared project,
or a `RECOVERAGE_SNAPSHOTS` / `RECOVERAGE_BIND` inherited from a parent environment,
silently redirects the configured analysis inputs, portable selection or the listener.
There is no prompt and no warning when a config changes under a running server;
the memoized path just recomputes (`src/recoverage/_paths.py`,
`src/recoverage/server.py`). Since `1991284` the memo caches only a SUCCESSFUL
read, so a config that becomes unreadable costs one `read_config` per request
until it reads again instead of pinning a degraded target list for the life of
the process, and the transition is logged rather than silent
(`server._get_targets_config`, `src/recoverage/server.py`). That is a
durability fix on a boundary whose TRUST is unchanged: the file is still read
from wherever the project root resolves, still unsigned, and still able to name
the served trees.

**Archive to coverage documents (the restore boundary).** This is the only
boundary where the untrusted side supplies a FILE FORMAT rather than a string,
and the classes differ in kind from every one above. Tampering: a tar can name
the same member twice, declare a size that does not match what follows, carry
a name with a parent hop in it, or smuggle a member the manifest never names
carrying a payload that replaces a document the manifest does name, each is
refused before anything is written
(`backup._read_archive`, `src/recoverage/backup.py`: duplicate names refused
rather than one picked, a member delivering more bytes than its header declares
refused, a manifest name that is not a plain basename or does not match the
coverage glob refused, a member absent from the manifest refused, a manifest
naming no coverage document refused). The manifest itself is depth-bounded
(`config.json_depth_exceeds`, `src/recoverage/config.py`) before `json.loads`
allocates it. Denial of service: a tar's size fields are
attacker-chosen integers, and a header claiming 10 GiB is the primitive, so both
a per-member and an archive-wide bound are checked from the HEADERS before any
member bytes are read (`_MAX_MEMBER_BYTES`, `_MAX_ARCHIVE_BYTES`,
`src/recoverage/backup.py`), a check after `extractfile` would already have
allocated the thing it was meant to bound. Elevation of privilege: a restore is
a write to the explicitly selected portable read path. It is a local command,
and the holder of the filesystem is trusted to choose the archive. A mistaken
archive can replace offline facts after the differing-file refusal is explicitly
overridden with `--force`; canonical live metadata and history are unchanged. A
read-only snapshot directory backs up instead of being refused (`2a7f872a`,
`backup._backup_file_lock` read-only arm, `src/recoverage/backup.py`): the lock
degrades to a shared read lock, so the backup reads the existing files without
writing the directory it is protecting.
Repudiation: an archive carries a
`created` stamp and per-member digests, so WHAT was restored and WHEN is
recoverable from the file itself, and since `75eb49f2` a completed restore (and
a no-op repeat) also logs INFO `backup_restored` naming archive, destination
and document count (`backup._restore_backup`,
`src/recoverage/backup.py`); nothing records WHO ran the command, and no
restore count appears in `/api/health`, unmitigated 17. Information disclosure: none beyond the archive's own contents,
since the operator supplies the file and learns its members.

**Where the flow has no audit trail.** Offline restore changes selected exported
facts without a persistent served marker saying they were restored. ETags and
SSE change detection observe changed content, not its operator or provenance.
Offline readers detect restored files; live refresh refuses
`RECOVERAGE_SNAPSHOTS` mode. Canonical live verdicts/history are unchanged.

**Backend worker to the ops surface.** Spoofing: any holder of
`RECOVERAGE_OPS_TOKEN` is the backend; there is no per-caller identity, no
nonce, and no request signature, so a leaked token is a standing capability
until the process restarts (`src/recoverage/ops.py`). Tampering: a request
names `project_dir` and a binary digest, and both are confined, the path to
`--workspace` (`ops.project_root`, `src/recoverage/ops.py`) and the target to
the digest rebrew resolves through that project's own config, so the caller
cannot steer the worker at a tree it was not pointed at. Information
disclosure: a gate or export reply carries the target's coverage verdicts,
and a retained-input reply carries the staged files and binary the backend
staged, so the token reads everything the workspace holds for the projects
the backend names. Denial of service: the concurrency bound refuses the call
above `DEFAULT_CONCURRENCY` with 503 (`src/recoverage/ops.py`), a map call
peaks near 115 MiB, and the reply cap refuses a reply the backend could not
have read rather than truncating it. Elevation of privilege: the worker runs
with the invoking user's filesystem authority inside the workspace, and a
request that names a project the operator did not intend to serve is refused
only by the workspace confinement, not by a per-project allowlist. There is
Since `c3d0b94b` a remote bind on this surface also needs the acknowledgement:
`serve_command` (`src/recoverage/ops.py`) refuses a `--host` outside
`server.LOOPBACK_HOSTS` unless `config.allow_remote`
(`RECOVERAGE_ALLOW_REMOTE=1`, `src/recoverage/config.py`) is set, before the
listener binds and beside the token floor the same command already enforces;
`ops serve` declares no `--allow-remote` flag, so the env var is the only
spelling. The remote posture is therefore the operator's passed `--host` AND
that acknowledgement, and the token length floor is what stands between an
acknowledged bind address and every project in the workspace. An origin
in the CORS allowlist spelled with an invisible character (a BOM or
zero-width mark a browser never sends) is refused at startup by
`cli._is_browser_origin` (`src/recoverage/cli.py`), so it cannot
install as a dead entry matching nothing.

**Stale portable data.** Only explicit portable mode applies
`config.DEFAULT_MAX_DB_AGE_HOURS` to export mtimes. It reports old exports in
health without refusing to serve their facts, and since `ebe3bd75` a
future-stamped export (a negative age, which a hostile or mis-clocked
filesystem can spell as easily as an old one) degrades health the same way
rather than reading as fresh (`src/recoverage/api.py`). Both lines are
overflow-guarded since `9e49c67b`: a stamp whose age in hours is past
the finite float range degrades health with the bound named instead of
raising out of `math.ceil` in the probe (`api.handle_api_health`,
`src/recoverage/api.py`). Unchanged canonical
input mtimes do not make live mode stale; changed inputs rederive the live
view. Failed live targets remain explicit failures.

## Recurrence: the classes this history has already fixed

A vulnerability class that was fixed once here will be fixed again, and a
sec-review pass aimed at this model should start from these rather than from a
generic STRIDE checklist. Each entry names the shipped fix in
`CHANGELOG.md`, the control it added, and the question a re-review asks.

1. **Path traversal and symlink escape out of `/src` and `/original`.** Fixed
   more than once: the containment check itself, then its symlink resolution,
   then the spelling problem (a decomposed macOS filename the request did not
   spell) and the NUL byte (`CHANGELOG.md`, the entries mentioning "traversal",
   "symlink" and "NUL"); `34fee579` added root resolution so a symlinked `src`
   root cannot redirect every file under it. The control is one predicate,
   `server.is_plain_relative`, called by every path that crosses into the
   project (`src/recoverage/server.py`). Ask whether a NEW path route reaches
   that predicate or re-implements the check; the second failure mode in this
   repository is a re-spelling, not a re-implementation.
2. **Log-line injection through an untrusted value.** Fixed repeatedly, and
   each time for a new carrier: the request id, `REMOTE_ADDR` behind a
   reverse proxy, target ids in the DLL loader's warnings, a document's own
   text in a CLI table. The control is `metrics.log_safe` (aliased as `server._log_safe`, `src/recoverage/server.py`) and the rule that
   every record naming an untrusted value calls it. Since `f42927d6` that
   table also escapes the bidi/format set (`U+200B..U+200F`, `U+202A..U+202E`,
   `U+2060..U+2064`, `U+2066..U+206F`, `U+FEFF`, `metrics._LOG_CONTROL_CHARS`,
   `src/recoverage/metrics.py`), so an echoed `X-Request-ID` or logged peer/host
   cannot make the operator read a spoofed value; `metrics.terminal_safe`
   (`37fa87a8`) applies the same table to document text bound for a terminal.
   Ask whether a new log line
   formats an untrusted value without it: the model has no way to see that
   except by reading the call.
3. **A gate that fails OPEN on an absent header.** `POST /api/regen` read an
   `Origin` that arrived EMPTY as the header's absence, so the same-origin
   check passed on it (`CHANGELOG.md`, the `### Security` section of the
   release that fixed it). The control is `server.header_present` for the
   one case where absence and blank must differ. Ask whether a new privileged
   gate treats "no header" as "no claim to check".
4. **A shared mutable window one client could weaponise against the operator.**
   The failed-token window was process-wide, so one hostile client answering
   429 to the operator was possible, and emptying it on every success handed a
   riding-along guesser an unlimited supply. Both fixed; the window is now per
   peer and a success clears only that peer. Ask whether a new throttle or
   limiter is keyed on something one client can move.
5. **A metric that filed nothing because the event happens before the hook.**
   The transport rejections and the token refusals reached no route, so no
   per-request line and no counter named them; both now file into
   `metrics.REQUESTS` and `metrics.AUTH`. Ask whether a new refusal path is
   reachable without passing `before_request`.
6. **An unescaped document value rendered into a table, a page or an export.**
   Fixed for the Potato grid, the function list's empty-result message, the
   Markdown export's cell separator, and the structured log line. The controls
   are `potato._esc_strict` (`src/recoverage/potato.py`, with `_fallback_head` at `src/recoverage/potato.py` substituting U+FFFD for a surviving lone surrogate before a strict-encode surface, `d7234311`), `metrics.log_safe` (`server._log_safe` alias, `src/recoverage/server.py`) and `reporting.md_safe` (`src/recoverage/reporting.py`, metacharacter set widened in `81352ce0`). Ask whether a new
   render interpolates a document-derived string without one.
7. **A cache that made a rebuild look like a change, or the reverse.** Fixed
   twice in the 4.x line: a stat-keyed token invalidated every memo for a
   build that changed nothing, and a content-keyed token left `/asm` and
   `/bytes` serving the previous binary until a document moved. The controls
   are `server._snapshot_db_mtime` (content) and `server.binary_stamp` (the
   binary, which the token does not cover). Since `f700b144` both stamps
   carry the device beside the inode and fall back to the path spelling
   where `st_ino` is 0 on Windows (`_paths.stat_identity`,
   `src/recoverage/_paths.py`), so a cross-mount or inode-less collision
   cannot pin the previous build's stamp as current. Since `0a5dd18e`
   the inode-less fallback is `_paths._path_identity`
   (`src/recoverage/_paths.py`): a fixed SHA-256 domain-tagged digest over
   the path's own bytes at signed-64 width, never the per-process seeded
   builtin `hash()`, so the same file stamps identically across processes
   and a seeded replay cannot diverge on it. This class is a correctness bug
   with a confidentiality and availability edge: see risks 9 and 2 above.
8. **A derived table sized by a count the document controls, where the
   security-relevant bound is bytes.** The `/data` and `/stats` payload memos
   and the function-total memo are all capped by an entry count, which is a
   real bound because one entry is one payload. The search-fold tables
   (`server.folded_row_columns`, `server.folded_va_columns`,
   `src/recoverage/server.py`) are capped the same way, and there one
   entry is one document row, so the cap stops the table growing across
   requests but not from being large once. This is not a shipped fix; it is the
   class the next one lands in, added in the same shape as the earlier memos
   rather than noticed then. Ask whether a new memo's entry is a fixed-size
   payload or a row of untrusted input, and whether the cap answers the growth
   question the code actually has. Unmitigated item 12a is the live instance.
9. **A memo that cached a FAILURE verdict beside its successes.** The same
   shape on two different inputs: a persisted-parse read and the target-config
   read each memoized "this input is bad" under the input's own stat, so a
   transient fault (a half-written file, a `git checkout` mid-rename, a
   permissions blip) pinned a degraded answer until something else cleared the
   cache. `1991284` fixed the config half by memoizing only a SUCCESSFUL read
   (`server._get_targets_config`, `src/recoverage/server.py`) and logging
   the transition through `server._log_config_error`
   (`src/recoverage/server.py`). The class recurs because every memo here
   is keyed on a stat, and a stat moves on a rewrite rather than on a repair.
   Ask of any new memo: does it store the failure too, and what clears it. What
   the fix moved rather than removed is unmitigated 6: the retry is per request,
   and the degraded answer is still served rather than refused.
10. **A credential left where the platform would have kept it out.** The one
    credential here is a bearer value and it travels in a URL, which puts it in
    every place a URL is recorded. Two controls already sit on that: the
    HttpOnly cookie `server.set_auth_cookie` (`src/recoverage/server.py`)
    writes on `/` and `/potato`, and `Referrer-Policy: no-referrer` on every
    response. `e4ce9d8` added the third by deleting `?token=` from
    `window.location` (`web/app/App.tsx`) once that cookie exists, which closes
    the address bar, the history entry and the bookmark. The class is not
    closed: a proxy access log, a pasted chat message and a client that copies
    the URL before the effect runs are all unchanged. Ask of any new page route
    or share link whether it writes the credential anywhere the previous one did
    not already clean up, and whether a copy taken earlier is a credential the
    operator has to rotate.
11. **A signed field from an untrusted file used as a Python index or address.**
    Fixed twice in one function: a document or sample spelling a negative
    `fileOffset` answered with a well-formed decode of bytes counted back from
    the END of the binary, and a negative `va` did the same at addresses
    capstone's unsigned `insn.address` rendered as `0xffffffff…`
    (`cb3f032`, `disasm._disassemble_loaded`, `src/recoverage/disasm.py`).
    The class is that a value read out of a file is checked for a RANGE, not for
    a SIGN, and the language turns the difference into a different region of the
    buffer rather than into an error. It recurs because every reader here walks
    into a document or a sample an adversary may have produced. Ask of any new
    slice, offset or index read out of one: is a negative value refused, and does
    the refusal sit at the function both callers share rather than in each of
    them.
12. **A type the parser accepts but the arithmetic cannot hold.** A verification
    record whose `extent` is a float or string was orderable against an integer
    `va` but the extent arithmetic raised out of dispatch instead of refusing
    the record (`67bb247`, `src/recoverage/ops.py`). The class is that the
    input passes shape validation and fails only when a later arithmetic step
    cannot hold its type. Ask of any new arithmetic over a parsed field:
    is its type checked at the fold, or does it raise raw to a 500.
13. **A depth the parser's own exception does not cover.** A deeply nested TOML
    document raised `RecursionError`, not `TOMLDecodeError`, so every
    snapshot-keyed route answered 500 instead of the 503 `db_unavailable`
    contract (`eeb8156`, `documents._parse_toml`, `src/recoverage/documents.py`).
    The class is that the parser's error taxonomy is narrower than the
    exceptions a hostile structure can provoke. Ask of any new parser call:
    which non-parse exceptions (recursion, memory) can it raise, and which
    contract answers them.
14. **A lock that existed in only one process.** The backup lock
    (`1e20bee`) and the regen admission lock serialized threads in one
    process, but a cron retry and a CLI run over the same directory, or a
    `recoverage regen` cron job and a running `serve`, interleaved reads,
    publish and prune (`4117251` `backup._backup_file_lock`,
    `734e057` `regen._project_lock`). The class is that in-process admission
    is mistaken for cross-process exclusion. Ask of any new shared-file
    writer: what serializes it against another process.
15. **A bounded map with no bound.** The `/data` single-flight claim map
    (`api._DATA_CACHE_BUILDING`) grew by one entry per distinct
    target+section forever, so an attacker spelling targets and sections
    could grow it without limit (`dd0c64a`, `api._DATA_CACHE_BUILDING_MAX`
    64, `src/recoverage/api.py`: a claimant that finds the map full builds
    without a claim rather than dropping a live leader's claim). The class is
    that a memo keyed on attacker-chosen input needs a count cap with a
    non-dropping escalation. Ask of any new map over request input: what
    caps it, and does the full case build or drop.
16. **A script policy that trusted the shell it was meant to contain.** The
    dashboard CSP allowed inline scripts under `'unsafe-inline'`, so any
    markup slip rendering source-derived text executed with the dashboard's
    authority (`2b2a6bf6`, `server.register_script_hash` /
    `server.dashboard_csp`, `src/recoverage/server.py`: each inline script
    named by the SHA-256 of its exact spliced bytes, escaped against
    `</script>`/`</style>` breakout). The class is a policy copied as a
    constant while the served bytes move. Ask of any new inline splice: is
    it hashed from the bytes served, and re-registered on rebuild.
17. **A success with no line, a refusal with no value next to it.** Every
    `ops call` refusal logged and every success was silent, so a healthy run
    was indistinguishable from a hung one (`81086fff`, `ops_ok`,
    `src/recoverage/ops.py`), and an `ops serve` startup believed itself
    configured by set-but-empty env spellings Typer dropped for their
    defaults (`7ffff856`). The class is asymmetric observability at a trust
    boundary. Ask of any new privileged dispatch: are success and refusal
    both one structured line, and does a present-but-empty setting refuse
    rather than read as unset.

## Mitigations present, mapped

| Control | File | Covers |
|---------|------|--------|
| Optional bearer token, constant-time compare, three credential sources | `src/recoverage/server.py` | Spoofing, unauthorized read |
| Ops bearer token with a length floor: `ops serve` refuses to start unless `RECOVERAGE_OPS_TOKEN` holds at least `MIN_TOKEN_BYTES` (32) bytes; the token is environment-only, never a CLI flag, so it never appears in the process table | `src/recoverage/ops.py` (`ops.serve_command`, `TOKEN_ENV`, `MIN_TOKEN_BYTES`) | Spoofing on the ops surface. The dashboard token takes the same floor (`config.validate_token`), and since `d2523da` a remote bind requires one |
| Ops dispatch confinement: `project_dir` resolved inside `--workspace`, target resolved by binary `sha256` through rebrew's project config, body capped at `MAX_REQUEST_BYTES`, JSON nesting past `MAX_JSON_DEPTH` refused before allocation, reply refused above `MAX_REPLY_BYTES`, the request `Decimal` spelling bounded (`_WIRE_DECIMAL_FIXED_MAX_DIGITS` 512, `src/recoverage/ops.py`; past it the same exact value spells in exponent form, so a tiny request value cannot demand a million output digits), encoder recursion answered as a refusal rather than a crash (`dispatch_json` catches `RecursionError`, `src/recoverage/ops.py`, `df71e17a`), engine failures answered with a fixed detail and the cause logged. The body is decoded as UTF-8 explicitly (`ops._answer`, `src/recoverage/ops.py`, `a1a94b5b`), never handed to `json.loads` as bytes, whose overload sniffs a BOM and accepts UTF-16/32 -- the same pin the dashboard batch endpoint (`src/recoverage/api.py`), the backup manifest reader (`backup._manifest_digests` / `_read_archive`, `src/recoverage/backup.py`) and the portable parse cache (`documents._read_cached`, `src/recoverage/documents.py`) carry, so one wire reads one encoding at every JSON boundary | `src/recoverage/ops.py` (`ops.project_root`, `ops.dispatch`, `ops._answer`, `MAX_REQUEST_BYTES`, `MAX_REPLY_BYTES`), `src/recoverage/config.py` (`json_depth_exceeds`), `src/recoverage/api.py`, `src/recoverage/backup.py`, `src/recoverage/documents.py` | Path steering out of the workspace, oversized requests and replies, exception detail reaching the caller, and a UTF-16/32 body accepted at one boundary and refused at another (a body a smuggling peer could shape per-endpoint) |
| Per-peer failure throttle with 429 + `Retry-After` (10 per 60 s, keyed on `REMOTE_ADDR`), prune, cap check and slot reservation under one lock, peer map bounded at 1024 keys with a spent window evicted before the oldest one, a verified request clearing only its own peer's window | `src/recoverage/server.py` | Visibility of online token guessing, not a bound on it: the presented token is compared before the window is read, so a peer whose window is full still has every guess checked (a wrong one answers 429, the right one is served), which keeps a guesser behind the operator's NAT from locking the operator out. The bound is the token's 32-byte floor (`config.MIN_TOKEN_BYTES`). Also check-then-act races under concurrency, an operator locked out by one hostile client, and a guesser reset by the operator's own traffic |
| Host header allowlist on loopback binds, with a warning naming the rejected value and the peer | `src/recoverage/server.py` | DNS rebinding |
| Remote-bind gate, hard exit 1 without `--allow-remote`, and exit 1 without a token even with it: a non-loopback bind requires BOTH (`cli._remote_bind_gate`, `src/recoverage/cli.py`, `d2523da`). The ops listener takes the same acknowledgement since `c3d0b94b` -- a non-loopback `--host` refuses before binding without `RECOVERAGE_ALLOW_REMOTE=1` (`serve_command`, `src/recoverage/ops.py`; `config.allow_remote`, `src/recoverage/config.py`) beside its already-mandatory token; env var only, `ops serve` declaring no `--allow-remote` flag | `src/recoverage/cli.py`, `src/recoverage/ops.py`, `src/recoverage/config.py` | Accidental LAN exposure, and unauthenticated LAN exposure |
| Every request-supplied integer goes through `config.parse_ascii_int`: ASCII digits in the stated base and nothing else, with `api._parse_byte_count` and `api._page_int` on top; a present-but-unreadable `?limit=`/`?offset=` on the functions list is a 400 naming the parameter (`invalid limit`/`invalid offset`, echoing the used default and cap) rather than a silent default page (`47cdca8f`, `src/recoverage/api.py`) | `src/recoverage/config.py`, `src/recoverage/api.py` | Digit-set smuggling: `int(x, base)` also accepts the whole Unicode Nd/Nl/No sets and the `_` separator, so `?size=٤٠٩٦` served a 4096-byte slice and `?page=1_0` opened page 10 |
| Wedged browser-opener workers capped: a `webbrowser.open` call that outlives its wait is abandoned on a worker thread, and at most `_BROWSER_WEDGED_MAX` (4) may be stranded at once -- past the cap the caller's wait is refused and logged `browser-opener-wedged`, rather than stranding one more thread per retry for the process's life (`cf089561`, `cli._webbrowser_open` / `_WEDGED_WORKERS`, `src/recoverage/cli.py`); a retry loop against a permanently wedged driver is itself the denial of service this bounds | `src/recoverage/cli.py` (`_webbrowser_open`, `_BROWSER_WEDGED_MAX`, `_WEDGED_WORKERS`) | Thread exhaustion of the `serve` process by a wedged opener driver, one stranded thread per retry |
| Startup validation of every `RECOVERAGE_*`, unknown name rejected | `src/recoverage/config.py`, `src/recoverage/cli.py` | Misconfigured deployment, misspelled env var |
| Live configuration errors are refused; explicit portable selection is validated independently, including against invisible padding a BOM-prefixed unit file can carry (`config.path_setting_error`, `src/recoverage/config.py`, since `3cd92987`: blank, all-whitespace and all-invisible spellings of a path setting are refused rather than naming a directory nothing can open) | `_paths.coverage_source`, `config.check_snapshot_override`, `config.path_setting_error`, `server._reject_broken_project_config` | A broken live project silently reading as healthy empty coverage; a padded/absent snapshots or backup directory silently ignored while the banner reads as though it were honoured; offline facts may intentionally serve without project configuration |
| `/api/health` degrades when the SPA shell cannot be built (`spa_shell_unreadable`, structured `shell.assets` names, `_log_health_status` transition) rather than reporting healthy over a shell `/` would 500 on (`3d260b38`) | `ui.shell_asset_status` (`src/recoverage/ui.py`), registered by `webapp` (`src/recoverage/webapp.py`) into `api.register_shell_probe` (`src/recoverage/api.py`), read by `api.handle_api_health` (`src/recoverage/api.py`) | A broken or partially deployed asset bundle reading as a healthy service while every page load fails and only the per-request 500 line names it; names only, like the metrics `db` block, because an absolute asset path is a deployment fact |
| Grid lattice width from a document's `columns` clamped to `_MAX_GRID_COLUMNS` (256) before the table is sized | `src/recoverage/potato.py` (`layoutSection`), `web/app/grid/pack.ts` (`MAX_GRID_COLUMNS`) | A document carrying an unbounded `columns` asking the renderer for gigabytes of table. The document's numbers are read as plain ints with no ceiling, so the bound is the only thing between a hostile document and the allocation |
| `Sec-Fetch-Site: cross-site` and same-origin `Origin` gate on regen | `src/recoverage/api.py` | Cross-site POST |
| Cross-site browser `/api/events` refused before a slot is reserved: a present `Origin` naming any other origin (this dashboard's, or a CORS-allowlisted one, passes), or `Sec-Fetch-Site: cross-site` with `Origin` stripped, answers 403 `Forbidden: cross-origin` with a WARNING naming peer and reason (`api._events_refusal`, `src/recoverage/api.py`, since `b39fdfca`); a headerless non-browser client is admitted on the token/`Host` gates alone, as on `regen` | `src/recoverage/api.py` (`_events_refusal`, `handle_api_events:1770`) | SSE slot exhaustion by a visited webpage -- 32 cross-site tabs starving the operator's own SPA, the one client the budget exists for |
| Refresh refuses explicit offline mode and writes no project files; the refusal is a `RegenError(precondition=True)` answered 400 `Regenerate unavailable` with a `rejected` counter and WARNING, not a 500 `failed`, so a portable-mode refresh is not counted as a pipeline failure | `src/recoverage/regen.py`, `src/recoverage/api.py` (`_do_regen`) | A refresh falsely claiming to update portable exports, a view operation mutating canonical evidence, or a refusal counted as a failure that reads as a broken pipeline |
| Single-flight admission + cooldown on refresh | `src/recoverage/api.py` | Duplicate expensive analysis and request floods |
| `Idempotency-Key` ledger: charset-validated (`[A-Za-z0-9._:-]`, 128 chars), 600 s TTL, 128-slot eviction, a completed run replayed and an in-flight run answered 202 with `in_progress` before the cooldown | `src/recoverage/api.py` | Duplicated pipeline runs from retries, double-clicks, proxy replay |
| CSP, `nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy` (empty allowlist: camera, mic, geolocation, payment, USB/serial, fullscreen, web-share, xr-spatial-tracking), `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin` (no COEP: `Cross-Origin-Embedder-Policy` was removed in `85d6c24`, `src/recoverage/server.py`) | `src/recoverage/server.py` (`_security_headers`) | Injection, framing, token leak via Referer, powerful-feature reach, cross-origin embedding and opener severance. The isolation headers cost the SPA nothing: no popups, no cross-origin embeds. `Cross-Origin-Embedder-Policy` was removed (`85d6c24`), so no `SharedArrayBuffer` dependency is claimed. `clipboard-write` is deliberately not listed, so the copy buttons keep working behind the browser's own user-gesture gate |
| The `/files/`, `/src` and `/original` file routes answer under an INERT policy rather than the dashboard's own: `server.csp_for_path` (`src/recoverage/server.py`) picks `server._INERT_CSP` (`default-src 'none'; sandbox; base-uri 'none'; form-action 'none'`, `src/recoverage/server.py`) for any path under `_REPO_FILE_PREFIXES`, and `server.dashboard_csp` -- the `_CSP` template with the registered script hashes substituted -- everywhere else. Since `2b2a6bf6` no inline script rides `'unsafe-inline'`: `ui` registers the SHA-256 of each inline script's exact spliced text through `server.register_script_hash`, and the splices are escaped against `</script>`/`</style>` breakout, so a markup slip renders inert text rather than executing with the dashboard's authority. Since `5af89ce8` the hashes are bound to the PUBLISHED shell (`ui._register_published_shell_scripts`, `src/recoverage/ui.py`): a discarded shell build cannot replace the registered hashes, so the policy always names the bytes actually served. Since `75eb49f2` every arm also names its content type through `ui._repo_file_type` (`src/recoverage/ui.py`: `text/plain` except the handful with a narrower inert type), never bottle's host mime guess | `src/recoverage/server.py`, `src/recoverage/ui.py` | A file the project tree picked up, a vendored `.html`, a generated `.svg`, could render AS a document at this origin, under a policy that until `2b2a6bf6` allowed `'unsafe-inline'` scripts; and an unlisted suffix (`.shtml`, `.hta`, `.php`) could be guessed into a document or script type by the HOST's mime database. Either could read every `/api/*` response, and with `--token` on the auth cookie rides along on those requests even though the script cannot read it. `sandbox` puts the document in an opaque origin with scripting and forms off, `default-src 'none'` denies what is left, and the named type keeps the file itself inert text; the files stay readable, which is what the code panes are for |
| `Secure` on the auth cookie and `Strict-Transport-Security` beside it, both read off the request through `server.request_is_https` (`wsgi.url_scheme` alone; `X-Forwarded-Proto` is NOT read, `6c1e580`, so a TLS-terminating proxy must set `wsgi.url_scheme` itself or run a proxy-aware WSGI middleware that strips the client-supplied header, `src/recoverage/server.py`) | `server.set_auth_cookie`, `src/recoverage/server.py` | A cookie handed to whoever was on the wire when a reader followed an http link to a host that also answers https. A constant `Secure` would instead stop the cookie being stored at all on the plaintext loopback bind the bundled listener serves. A TLS-terminating proxy must set `wsgi.url_scheme` itself (or sit behind proxy-aware middleware that strips client-supplied forwarded headers); trusting the client-supplied header over plaintext made both answers stricter in a way that self-DoSes the legitimate user (a `Secure` cookie a plaintext browser will not store, an HSTS pin a plaintext browser discards) |
| CORS allowlist, no wildcard ever emitted, `Vary: Origin` on every response; origins validated by `cli._is_browser_origin` (`src/recoverage/cli.py`), which rejects `@`, `\`, `%`, C0/C1 controls, whitespace, invisible characters (a BOM or zero-width mark, since `3cd92987`), userinfo, path/query/fragment and unparseable URLs (including `urlsplit` `ValueError`) before `_normalize_origin` stores an entry. `_host_key` (`b269f167`, `src/recoverage/server.py`) folds a Unicode IDN spelling to the punycode (`xn--`) a browser sends, so an operator-written `münchen.de` entry converges on the browser's `xn--mnchen-3ya.de`; the fold is stdlib IDNA 2003, so `ß`/`ss` and final-sigma hosts still diverge -- the punycode spelling an operator copies from the browser always works | `src/recoverage/server.py`, `src/recoverage/cli.py` | Cross-origin reads; an operator allowlist entry carrying userinfo, an invisible character, or a percent/backslash spelling that normalizes to a different origin than written, silently coming up an entry short; an IDN allowlist entry in Unicode form matching no browser origin until folded |
| CORS `Access-Control-Expose-Headers` names exactly `ETag, Retry-After, Idempotent-Replay, X-Request-ID`, and `X-Request-ID` joined `Access-Control-Allow-Headers` | `server._security_headers`, `src/recoverage/server.py` | Without the exposure a `--cors` frontend cannot do the conditional GET the ETag-bearing endpoints are built around, cannot read the `Idempotent-Replay` answer, and cannot read the request id it was told to send, so the preflight refuses the request before the header leaves the browser at all. Every exposed name is a validator or a correlation label, none is the token, and the echoed `Access-Control-Allow-Origin` is the normalized request origin (`server._normalize_origin`, `src/recoverage/server.py`), sent only when that normalized value is itself in the installed allowlist (`f42927d6`) — never the operator's raw allowlist spelling and never an unlisted reflection |
| Symlink-resolving containment plus NUL rejection on `/files/`, `/src`, `/original`; the fixed `src`/`original` roots are themselves symlink-resolved (`ui._repo_tree_root` / `resolve_repo_root`, `src/recoverage/ui.py`, `34fee579`) so a symlinked root cannot redirect the tree outside the project | `src/recoverage/ui.py` | Path traversal, including a symlinked root spelling that passed a lexical check on the root while resolving elsewhere |
| CSV spreadsheet-formula prefix escaped on export (`reporting.csv_safe` / `_CSV_FORMULA_PREFIX_CHARS`, `src/recoverage/reporting.py`, `34fee579`): a cell beginning `=`, `+`, `-`, `@`, tab, CR or LF (after the same whitespace handling as the CSV writer) takes a leading `'` | `src/recoverage/reporting.py` | A hostile section/target name opened as a spreadsheet executing a formula instead of rendering as text |
| Markdown metacharacters escaped on export (`reporting.md_safe` / `_MD_SAFE_TABLE`, `src/recoverage/reporting.py`, `81352ce0`): `[ ] ( ) < > \` * _ #` beside the backslash/pipe escapes and line-terminator folds, in one `translate` pass | `src/recoverage/reporting.py` | A hostile target id or section name (`[x](javascript:...)`, `![x](https://evil/leak)`, `<script>`/`<img onerror>`) becoming a live link, image, heading or raw-HTML element in a Markdown viewer instead of printed text |
| Independent containment check on Potato Mode's source panel, byte-capped at `_MAX_RAW_READ` (1 MiB) read in binary mode (`potato._panel_fn_source_text`, `src/recoverage/potato.py`, `a1a94b5b`): the bound counts bytes, not characters, and the truncated arm decodes the capped prefix incrementally so a halved multi-byte sequence is withheld rather than replaced, then takes the grapheme-safe `reporting.truncate_text` cut | `src/recoverage/potato.py` (`_panel_fn_source_text`, `_MAX_RAW_READ`), `src/recoverage/reporting.py` (`truncate_text`) | Path traversal through a second reader, and a multi-MB or multi-byte source file materialised whole (text-mode `read(_MAX_RAW_READ)` counted characters, so a CJK file held three times the stated bound) and highlighted per request |
| Allowlist regex for package assets | `src/recoverage/ui.py` | Arbitrary file read from the assets dir |
| Bounded request body, VA list, page offset, slice size, search length; a present-but-blank `?index=`/`?cells=` flag is a 400 like any other non-flag value (`server.query_param_present`, `src/recoverage/server.py`, since `168588b9`), not silently `1`; a blank slice `?size=`/`?offset=` reads as the default (`92e824c2`, `api._parse_byte_count`/`_slice_size`, `src/recoverage/api.py`/`:2921`) while a non-blank unreadable value still answers 400 (`invalid size`/`invalid offset`) | `src/recoverage/api.py` (`handle_api_data:2668`), `src/recoverage/server.py` | Memory and CPU exhaustion per request; a blank flag spelling the opposite of the caller's ask (cells/index re-sent) |
| `/data` single flight: one leader builds a cold payload while followers park on its claim, with the claim reclaimed on `_DATA_CACHE_BUILD_WAIT_SECONDS` and a reclaimed stale claim counted as `requests.stale_claims` with a log line naming the target and section | `src/recoverage/api.py` | A herd of simultaneous cold misses paying for the same grid build once each, and an in-flight marker whose owner was killed holding a claim no `finally` will ever release |
| Body read through `server.read_request_body`, never `request.body`: the declared `Content-Length` is compared before a byte is read, a framed body is read to its declared length and no further, a chunked body is bounded on the DECODED bytes, a chunk-size line is capped at 1 KiB and read through `parse_ascii_int` | `src/recoverage/server.py`, `src/recoverage/api.py` | A declared 4 GB body allocated before the endpoint's own cap could look at it; a `read()` to EOF parking the handler until the client hangs up; a chunk line smuggling a length through a non-ASCII digit set or the `_` separator. Bottle's `request.body` drains the whole declared body into a `BytesIO` and spills past 100 KiB into a `NamedTemporaryFile`, so the resource the cap exists to bound was allocated first |
| Every body refusal answers `Connection: close` through `api._body_rejected`, the one helper that puts the header there | `src/recoverage/api.py` | Request smuggling: the reader stops at its cap, so the bytes after the stop point are still in the socket and a keep-alive handler would parse them as the next request |
| Chunked and unframed framing refused rather than guessed: a non-hex chunk size, an unterminated chunk, a missing CRLF or an oversize trailer line is `RequestBodyMalformedError` | `src/recoverage/server.py` | A framing this reader cannot account for, silently accepted as a shorter body |
| `sort` field and direction whitelisted against `_ALLOWED_SORT` and applied as an in-memory sort key | `src/recoverage/api.py` | Arbitrary field access through the sort parameter. The SQLite-era `ORDER BY` interpolation this row used to name is gone with the query builder: the rows are Python objects, so there is no statement for a sort value to reach |
| Search is a folded substring test in Python (`server.fold_match`, or `server.fold_match_folded` against a term folded once) | `src/recoverage/server.py`, `src/recoverage/api.py`, `src/recoverage/potato.py` | Wildcard abuse and non-ASCII misses in search. There is no SQL `LIKE` pattern any more, so the escape helper and the `rc_fold` disjunct beside the ASCII `LIKE` are gone with the SQL. The folded haystacks are memoized per snapshot (`server.folded_row_columns`, `server.folded_va_columns`, `src/recoverage/server.py`, reached at `src/recoverage/api.py` and `src/recoverage/potato.py`), so the comparison is unchanged and only the number of folds per keystroke moved: the same test over the same text, built once. The address arms are still skipped when the term cannot hold a hex character (`server.fold_can_match_hex`), so the memos are built lazily and only for a term that can use them; since `7778aca9` the bare-decimal VA arm carries the same necessity test (`server.fold_can_match_decimal`, `src/recoverage/server.py`), so a stored negative VA is not folded per row for a term a decimal spelling cannot hold. The BROWSER half is a shipped table rather than this function (`format.foldForSearch`, `web/app/lib/format.ts`), so the two surfaces can disagree and did: the hand-written table it carried until `8aa9e88` covered ten ligatures, and a term such as `µ` against a symbol spelled `μ` matched nothing in the SPA while the API listed the row. The table is now generated over every code point where the two folds disagree (`tools/gen_full_fold.py`) and `tests/test_server.py` (`test_the_spa_fold_expansions_cover_every_casefold`) holds it against `str.casefold` over the whole scalar range, so a re-edit of the table cannot re-open the gap. One divergence is left standing on purpose, 28 code points where JavaScript's `toLowerCase` applies a SpecialCasing composition Python's `str.lower` does not: a miss in the SPA only, on a character the browser never presents in the first place |
| `_SSE_MAX_CLIENTS` cap, bounded per-client queue, idempotent unregistering; the cap refusal answers `rate_limited` (the same code `devserver` gives its connection cap), since `168588b9` | `src/recoverage/api.py` (`handle_api_events:1712`, `_SSE_MAX_CLIENTS`), `src/recoverage/devserver.py` | Thread exhaustion via event streams, slow-client memory growth; a client branching on a different code per saturation refusal |
| Connection cap: `_MAX_CONNECTIONS` slots taken before the thread, refused with a hand-written 503 plus `Retry-After` above it, released on every exit including thread-creation failure | `src/recoverage/devserver.py` | Thread and descriptor exhaustion from a flood of stalled peers. Refusing at accept rather than in the handler keeps the bound on the resource: a connection that never got a thread cannot pin one. The refusal is a `WARNING` naming the count, so the ceiling is legible to the operator |
| Per-socket 120 s in-flight deadline and 15 s keep-alive idle deadline | `src/recoverage/devserver.py` | Threads pinned by half-open or non-reading peers, and by idle keep-alive connections |
| 65536-byte request-line cap, answered 414 | `src/recoverage/devserver.py` | Unbounded per-connection read |
| Stranded resolver threads capped and scoped binds supported: `devserver.listen_family` runs `getaddrinfo` on a daemon thread so a never-answering resolver cannot hang `serve` (`8189a6b9`); at most `_ABANDONED_RESOLVERS_MAX` (3) may be stranded at once, past which no probe spawns and the bind proceeds undecided on `AF_INET` (an IPv6-only name then fails at `bind()`, never silently on the wrong family), and `devserver._scoped_bind_address` (`6383ce92`) carries an IPv6 zone id as the fourth `sockaddr_in6` field, a numeric zone passing through as the index and a name zone resolving through `if_nametoindex` | `src/recoverage/devserver.py` (`listen_family`, `_scoped_bind_address`, `_ABANDONED_RESOLVERS_MAX`) | Thread exhaustion of the bind path by an unresponsive resolver (one stranded thread per hostname bind attempt), and a scoped bind failing `EINVAL` or answering on the wrong interface |
| Ops startup refuses empty-but-present env spellings: `RECOVERAGE_OPS_ALLOWED_HOSTS` and `RECOVERAGE_OTLP_ENDPOINT` set-but-empty is a refusal (`7ffff856`, `ops.serve_command`, `src/recoverage/ops.py`), because Typer drops a set-but-empty envvar for its string default and the empty spelling read as unset while the rest of the environment treats set-but-empty as unconfigured; `--allowed-hosts` values are validated to exact DNS names with optional ports (`4407cb1e`) and a refused call names its `detail` to the caller (`ops.error_detail`) | `src/recoverage/ops.py` (`serve_command`, `error_detail`) | An operator believing hosts were allow-listed (or trace export on) while the server silently ran with neither, and an allow-list entry matching nothing the Host gate will ever see |
| Negative VA, file offset and size refused before the slice at the one function both the API and Potato arrive at; container-header width read over a bounded 4096-byte buffer with a range-checked `e_lfanew` and a checked `PE\0\0` signature, a floor rather than an error; per-slice disassembly memo hit/miss counted in `metrics.CACHES` as `DISASSEMBLY_CACHE` (`disasm.get_disassembly`, `src/recoverage/disasm.py`) so a panel that stopped hitting the memo is visible in `/api/health` caches | `src/recoverage/disasm.py` (`_disassemble_loaded`, `binary_width_bits`, `get_disassembly`) | A negative Python index counting back from the END of the binary, which answers a well-formed decode of bytes the reader never selected; an address capstone's unsigned `insn.address` cannot carry, rendered beside the byte dump of the bytes it claims to describe; and a sample steering the width reader to a `Machine` field it planted. The three refusals sit at the callee rather than in either caller, so a fourth route that reaches the decoder inherits them |
| Documents are read as UTF-8 text and are written only whole: by `rebrew coverage export --output <directory>` and by `recoverage restore`, both landing each document through a temporary sibling and an atomic rename. NOTE the reader never writes; the only writers are those two, and this row said "the only writer" until a restore became the second | `src/recoverage/server.py`, `rebrew/coverage_toml.py`, `src/recoverage/backup.py` (`_atomic_write`) | Accidental writes, and a torn read of a document being rebuilt or restored. The restore arm also verifies the whole archive against its manifest before the first write, so a half-restored coverage directory is not reachable |
| Backup archive integrity: every member's size and sha256 recorded in `manifest.json` and re-checked on read; the archive is verified in full before the first document is written, and each document lands by temp file plus `os.replace` (`backup._atomic_write`, `src/recoverage/backup.py`) | `src/recoverage/backup.py` (`_verify_archive`, `restore_backup`, `write_backup`) | A truncated or tampered archive reaching the authoritative read path, and a restore that lands half its members and leaves a directory no reader can distinguish from a rebuild. `write_backup` reads its own output back through `verify_backup` before reporting success, so a reported backup has been parsed once. For a default stamped name the publish is fail-if-exists (`os.link` + unlink) rather than `os.replace`, so a repeat refuses instead of silently replacing the earlier backup: identical bytes verify and return as a converged retry (`backup._find_identical_archive`, `src/recoverage/backup.py`) -- since `f6735161` only while that archive is still the newest, and since `c7065c27` only while it is also within `BACKUP_OVERDUE_HOURS` (25, `src/recoverage/backup.py`) of now, so a days-later identical retry publishes fresh instead of exiting 0 over an archive `check-backup` would refuse as overdue: an identical-but-older or stale retry republishes fresh below capacity, and at capacity it refuses rather than publishing fresh and pruning a distinct older survivor (`backup._write_backup`, digest-compared under the archive-directory lock, `src/recoverage/backup.py`) -- and different bytes retry under the next free suffix (`_default_archive_path`, `src/recoverage/backup.py`). Since `e2e0712b` a failed staged or post-publication verification chains the underlying `BackupError` (`backup._stage_verified_candidate` / `_verify_published_backup`, `src/recoverage/backup.py`), so the refusal names its cause instead of a bare failure. A restore destination that is a dangling symlink is unlinked before the write since `e4a87703` (`backup._restore_backup`, `src/recoverage/backup.py`), so the atomic write cannot follow it out of the coverage directory; an explicit `--to` destination is instead a rolling slot the schedule owns since `ef0fb7d0`: the new archive is staged to a temp name and verified there (`backup._stage_verified_candidate`, `src/recoverage/backup.py`), published by `os.replace` through `_atomic_write(..., overwrite=True)`, then verified at its final name (`backup._verify_published_backup`): a failed verification atomically restores the previous verified bytes (event `backup_verify_failed_restored_previous`), so the slot always holds the newest or the previous verified archive, never a half-published one. A repeat run over unchanged documents converges on the slot only while it is within `BACKUP_OVERDUE_HOURS` (25, `src/recoverage/backup.py`); past that bound it republishes fresh (only the manifest `created` moves), so a nightly schedule cannot exit 0 over a slot `check-backup` already refuses as overdue (`60ada47e`, `backup._write_backup`, `src/recoverage/backup.py`). Retention pruning does not apply to the rolling slot, so it remains a single recovery point -- copy each generation off-host before the next run replaces it. `write_backup` and `restore_backup` both run under `backup._BACKUP_LOCK` (`src/recoverage/backup.py`) and, since `4117251`, under a cross-process advisory lock (`backup._backup_file_lock`, `src/recoverage/backup.py`: `.recoverage-backup.lock` beside the coverage documents, held on an open descriptor), so neither two in-process threads nor two processes can interleave reads or double-publish a restore. Since `3a46422e` `backup._prune_old_archives` verifies EVERY survivor in the retained window before deleting any stale archive (not only the retained edge, `155731d`): a survivor that does not verify skips the prune whole, logged `backup_prune_skipped`, and the freshness monitor surfaces the corruption instead; the retention set is the listing the prune deletes from, not a re-derivation. Both file locks wait at most `_BACKUP_LOCK_TIMEOUT_SECONDS` (300, `src/recoverage/backup.py`; `4a7f6a49`) past which the caller gets a `BackupError` rather than parking a handler thread unbounded. The archive `created` stamp is unified on a `Z` suffix (`backup._created_stamp`, `src/recoverage/backup.py`), and since `df71e17a` only those spellings plus the `+00:00` isoformat are instants at all (`backup._created_is_instant`, `src/recoverage/backup.py`): a lenient-parser spelling attests no instant on either the verify or the freshness arm, which ages only through `_manifest_created_dt` (`src/recoverage/backup.py`) gating on the same predicate. A directory-fsync failure FAILS the run since `c45098df` -- `_fsync_dir` logs `backup_fsync_failed` and raises `BackupError` (`backup._fsync_dir`, `src/recoverage/backup.py`), so no backup or restore reports success over a name a crash could lose; the one log-and-continue arm left is the retention prune, whose deletions already landed, through `_sync_pruned_dir` (`src/recoverage/backup.py`), and a publish that landed but cannot be synced reports `not durable` and leaves the archive on disk for the operator (`backup._atomic_write`, `:1219`--`:1227` and `:1297`) rather than deleting the only copy it just wrote, and `_prune_old_archives` fsyncs the archive directory after a prune and `_restore_backup` after removing restore staging (`62c84fa6`) and, since `da2dce88`, before the publish replaces any document: the staging entry and its `previous/` directory are fsynced where they were created (`backup._fsync_dir`, `src/recoverage/backup.py`, called at `:3340`--`:3341` and `:3356`), and a forced discard of an interrupted-restore leftover fsyncs the coverage directory before the publish (`:3064`), so a crash cannot resurrect pruned names over the retained set, a restore-staging leftover over a completed restore, or lose the `previous/` holding the only copy of the pre-restore documents while the publish reported success. `make backup-drill` (`tools/backup_drill.py`, in `make all` and CI since `da2dce88`/`3b1630b4`) proves the path end to end on every merge -- synthetic coverage, a verified archive, a drill-restore and a loader read-back -- rather than only when an operator remembers the drill. Since `28cae3bd` a
  failed post-publication verification of the rolling slot rolls back to the
  previous verified bytes under `backup_verify_failed_rollback` and a restore
  failure surfaces its signal path instead of a bare refusal, and since
  `b8683156` staging names are deterministic (`backup._candidate_name`,
  `src/recoverage/backup.py`), so a replayed run stages under the same name
  and cannot leave a taken-name collision to guess at |
| Backup refuses unreadable documents and symlinked documents rather than skipping them, and since `e4a87703` refuses a mixed-build source set whole: `backup._document_token` (`src/recoverage/backup.py`) fingerprints every member's stat before the copy and `backup._members` (`:1193`) refuses when the token moved mid-read, so a rebuild landing between documents cannot produce a backup that verifies yet mixes two builds; a successful new backup prunes stamped archives beyond 30 (`_RETENTION_COUNT`, `src/recoverage/backup.py`); prune order is the stamped instant, not the lexicographic name, so same-instant `-2` suffixed archives keep their order (`cc76560`), and pruning runs only after the new archive's fsync and verify; an unreadable backup directory raises `BackupError` rather than reading as empty (`backup._newest_stamped_archive`, `src/recoverage/backup.py`), and `verify-backups`/`backup.verify_all_backups` verifies every stamped archive in the retention set, and since `c7065c27` the unstamped regular archives too when no stamped archive is present (and both sets when both are present, so a corrupt rolling slot cannot hide behind a healthy stamped set), as `check-backup` does since `62c84fa6` (`backup._check_backup_freshness_locked`, `src/recoverage/backup.py`: the whole retention set is read back under the archive-directory lock, not only the newest, so a corrupt oldest retained archive -- the recovery point a logical-corruption restore reaches for -- fails the freshness monitor too). Since `d971b56c` a schedule writing one explicit archive (`backup --to nightly.tar`) is monitored too: with no stamped archive present, `backup._newest_unstamped_archive` ages the newest regular archive by its manifest `created` -- never mtime, which a touch or copy would refresh -- and `_check_explicit_backup_freshness_locked` verifies it and refuses a corrupt, future-stamped or overdue archive by name; a symlink never counts, a format-matching corrupt archive still counts as the candidate so the verify pass names it, and only that newest explicit archive gates (`verify <archive>` proves any other explicit copy), since an explicit destination is one operator-chosen file with no retained set | `src/recoverage/backup.py` (`_members`, `_prune_old_archives`, `write_backup`, `verify_all_backups`, `_newest_unstamped_archive`, `_check_explicit_backup_freshness_locked`) | A silently partial archive that verifies yet restores to a dashboard missing one target; a symlinked document followed out of the coverage directory; unbounded growth of the backup directory filling the volume until backup and dashboard fail; a crash before the new archive's directory entry is durable discarding a previous good one; and a stamped-only freshness monitor refusing a fresh explicit-`--to` schedule until the operator learns to ignore it. Pruning is best-effort (a deletion failure is logged, not raised, so the verified new backup is not reported as failed) and touches only names the module writes (`coverage-*` + `.tar`, not symlinks). The whole-set verify exists because a corrupt older archive, the one a logical-corruption restore reaches for, was invisible until that restore, and a permission loss on the directory cannot masquerade as "no backup taken" |
| Tar hardening on restore: a member name must be a plain basename AND match the coverage glob, matched case-sensitively (`fnmatchcase`, `src/recoverage/backup.py` `_is_coverage`, `fnmatch` lowercases on case-insensitive platforms, so `Coverage-X.toml` was admitted on Windows and refused on Linux for the same archive); per-member and archive-wide byte bounds are checked from the HEADERS before any payload is read (DATA members only: `manifest.json` is excluded from both caps in `backup._read_archive`, `src/recoverage/backup.py`, `cc76560`, since it is the verifier's own metadata and is bounded by `config.json_depth_exceeds` instead); a member delivering more bytes than its header declares is refused; a name appearing twice is refused. At backup time `backup._name_key` (`src/recoverage/backup.py`, `62e9f5e`) refuses two coverage documents or referenced files whose NFC-casefolded names collide, so a flat archive cannot carry two spellings of one file onto a case-insensitive restore target | `src/recoverage/backup.py` (`_read_archive`, `_is_coverage`, `_MAX_MEMBER_BYTES`, `_MAX_ARCHIVE_BYTES`, `_name_key`, `_members`, `_referenced_files`) | Path traversal out of the coverage directory, an allocation bomb from a header claiming gigabytes, a member verified by prefix only, and a member substituted by taking whichever duplicate the map kept |
| | Backup writes refuse case-folded member collisions (`backup._name_key`, NFC + `casefold`, `62e9f5e`): two documents or referenced files whose names differ only by case/NFD spelling are one file on APFS/Windows and would overwrite each other on restore, so they are refused at backup time. Archive caps cover DATA members only; `manifest.json` is excluded and bounded by its JSON-depth check instead (`cc76560`). Retention is ordered by stamped instant (same-microsecond `-2` suffixes share one instant), and pruning runs only after the new archive's fsync+verify, so a crash cannot discard a previous good backup (`cc76560`). Concurrent in-process backup/restore is serialized by `_BACKUP_LOCK` (`1e20bee`), and a stamped-default retry with identical member digests returns the existing archive instead of minting a new one (`_find_identical_archive`, `1efad69`) | `src/recoverage/backup.py` (`_name_key`, `_members`, `_referenced_files`, `_prune_old_archives`, `write_backup`, `_find_identical_archive`, `_BACKUP_LOCK`) | A restore that silently overwrites one member with another on a case-insensitive filesystem, a legitimately-sized archive refused because its manifest pushed it over the total cap, a prune that deletes the previous good backup before the new one is durable, two in-process threads interleaving reads/publishes, and a cron redelivery pruning a distinct older archive |
| Restore refuses differing portable documents and stale coverage documents the archive does not hold unless `--force` is selected; under `--force` stale documents are moved to `previous/` with the rest of the restored set, so the restored set is the archive's set, not a merge, non-coverage files in the directory are untouched; corruption and member bounds remain enforced | `backup.restore_backup` | Silent replacement of selected offline facts, and a target added by a bad build or deleted from the source surviving a restore that claims to re-establish the snapshot. Canonical verdicts/history are outside this operation. A completed restore (and a no-op repeat) is INFO-logged since `75eb49f2` as `backup_restored` naming archive, destination and document count (`backup._restore_backup`, `src/recoverage/backup.py`); backup prune failures remain WARNING-logged (`backup._prune_old_archives`). No operator identity is recorded (unmitigated 17) |
| Document gate: the format `version` must be the one this build reads, every array and table must have its documented shape, and the document's `target` must match its filename; a failure is answered 503 | `src/recoverage/server.py`, `rebrew/coverage_toml.py` | A truncated, foreign or hand-edited document reading as an empty target, and query-time 500s from a document the reader cannot use |
| Restore staging is transactional and refuses a leftover staging directory: all members are staged under a private staging directory inside the coverage directory before any original is moved, originals are kept in `previous/` until publication completes, and a `BaseException` rolls written files back and restores the saved ones, keeping the staging directory (with a logged warning) when rollback itself fails. A pre-existing staging directory from a killed restore is refused rather than overwritten, since its `previous/` files are the only copy of the pre-restore state | `src/recoverage/backup.py` (`restore_backup`) | A restore that lands half its members and leaves a directory no reader can distinguish from a rebuild, and a second restore that would discard the only copy of the pre-restore documents. The staging directory is inside the coverage directory, so it shares that directory's failure domain |
| Backup destination is refused when it resolves inside the coverage directory it archives; an `OSError` resolving either path fails closed (`BackupError`); a destination anywhere in that directory's PARENT warns on every write but is admitted (`7843b770`) | `src/recoverage/backup.py` (`_require_outside_coverage_dir`, `write_backup`) | An archive written into the tree it backs up, where one directory delete destroys data and backup together. An `OSError` resolving either path is a refusal (fail-closed: an unresolvable destination cannot be proven outside, so it is refused rather than admitted). The parent-tree warning (`event=backup_shares_failure_domain`, naming the separate-volume/failure-domain remedy in `docs/RECOVERY.md`) exists because the default sibling `backups/` and the documented `/srv/backups` layout both sit there: refusing it would break every existing schedule, so the shared failure domain is named on every write instead of left to read as covered |
| Windows browser opener refuses a URL carrying `\"` or a control character (`< 0x20`) and otherwise wraps the URL once in quotes; no doubling or backslash-escaping is attempted (`2a22d940`) | `src/recoverage/cli.py` (`open_browser`), `src/recoverage/server.py` (`_plain`-sanitized values feeding composed URLs stay in-domain) | `cmd /c start` re-parses its tail, so an embedded quote toggles quote depth out of the argument and `&`/`\|` at depth zero run a second command; `cmd` has no in-token quote escape, so the only safe spelling is refusal. `dashboard_url`'s validated bind already cannot spell one today; the refusal at the shared opener is what keeps a future caller from re-deriving it wrong |
| Basename-only coverage-directory name in health and SSE payloads | `src/recoverage/api.py` | Home-directory layout disclosure |
| JSON error contract, `Cache-Control: no-store` on errors, no tracebacks in bodies, control-char-escaped logs | `src/recoverage/server.py` | Information disclosure, stale cached errors, log forgery |
| ETag revalidation and `no-store` on the 401 page | `src/recoverage/server.py` | Serving stale data, replaying a pre-auth body from a shared cache |
| `X-Request-ID` on every request and response, capped and log-escaped when client-supplied; request-path and transition failure logs carry structured correlation fields (`server.request_log_fields`, `src/recoverage/server.py`; `metrics.log_fields` for `api._log_health_status` and `api._log_targets_fallback`, `src/recoverage/metrics.py`, `src/recoverage/api.py`; `api._regen_log_fields` for the regen lifecycle) so a counter in `/api/health` pivots to the requests behind it without a regex over prose; the fields render through `logging_setup._json_field`/`_plain_field` (`src/recoverage/logging_setup.py`, `allow_nan=False` since `7778aca9`), so a non-finite float, an oversize int or a non-JSON value renders `null` instead of raising out of the formatter and losing the record to a "Logging error" traceback; `requests.error_rate` is the 5xx share, `None` until the first request (`metrics.RATE_DIGITS`) | `src/recoverage/server.py`, `src/recoverage/metrics.py`, `src/recoverage/api.py`, `src/recoverage/logging_setup.py` | Untraceable incidents; forged log lines; a rising error share invisible without hand-dividing counters |
| Transition and rejection log lines carry named fields (`metrics.log_fields`, `src/recoverage/metrics.py`) for health status, the config-only target fallback, project-config reads and unreadable coverage documents, plus a `DISASSEMBLY_CACHE` counter for the per-slice disassembly memo, and a `backup_fsync_failed`, `backup_cleanup_failed`, `backup_prune_failed`, `backup_list_failed`, `backup_prune_skipped`, `restore_cleanup_failed`, `ops_failed`, `ops_refused`, `ops_invalid_reply` and `ops_shutdown_drain_timeout` event each carrying its reason or counts (`d20e4f8`); the document parse cache's fsync failure warns once per path per process as `document_cache_fsync_failed` (`documents._warn_fsync_failed_once`, `5151efe9`, `src/recoverage/documents.py`) and its listing/prune failures are WARNING, not DEBUG, since the same commit | `src/recoverage/api.py` (`_log_health_status`, `_log_targets_fallback`), `src/recoverage/server.py` (`_log_config_error`), `src/recoverage/documents.py` (`_rebuild`, `_warn_fsync_failed_once`), `src/recoverage/disasm.py` (`get_disassembly`), `src/recoverage/backup.py` (`_verify_archive`, `restore_backup`), `src/recoverage/ops.py` (`dispatch`, `serve_command`) | Untraceable incidents; a silent memo miss |
| Cache-counter map bounded by the closed `CACHE_NAMES` vocabulary: `CacheStats._count` admits only those names, so an unregistered name never enters `_by_cache` and cannot grow the map for the life of the process | `src/recoverage/metrics.py` (`CACHE_NAMES`, `CacheStats._count`) | Unbounded map growth from a caller inventing a cache name; the bound is the closed set, not an eviction |
| Status reclassification inside the 500 handler | `src/recoverage/server.py` | An error rate that silently reads zero. Note the scope: the two call sites are the 503 (coverage documents unavailable) and the 500 itself, both inside `@app.error(500)`; there is no 4xx reclassification path |

## Unmitigated, ranked

1. The WSGI-mount arm of risk 1: a host that mounts `recoverage.app`
   without `server.configure_security(...)` serves unauthenticated with no
   bind gate at all (`src/recoverage/cli.py`'s `_remote_bind_gate` is the
   CLI's, not the app's). The CLI arm is closed: `serve` refuses a
   non-loopback bind without both `--allow-remote` and a token
   (`cli._remote_bind_gate`, `src/recoverage/cli.py`, `d2523da`), so no
   `--bind 0.0.0.0 --allow-remote` can publish sources and binaries
   unauthenticated over `serve`, but a mount bypasses that gate entirely.
   A loopback deployment with no token likewise remains unauthenticated,
   which is the documented deployment assumption (`SECURITY.md`) rather
   than a fixable gap on the CLI path.
2. No per-client rate limiting or quota on the read endpoints; `ThreadingMixIn`
   will serve a flood of `/data` or `/potato` renders, one thread each, until
   the connection cap refuses the next one. The `/data` single-flight claim
   map is now bounded by `_DATA_CACHE_BUILDING_MAX` (64, `dd0c64a`,
   `src/recoverage/api.py`), the concurrent-miss herd can no longer grow it
   without limit while it waits, but the per-request CPU work it gates is
   still unbounded per connection.
3. The connection cap bounds how many threads exist, not how much work each one
   does: 128 connections of concurrent `/data` renders is 128 grid builds, and
   the 15 s idle and 120 s in-flight deadlines are what free the slots
   afterwards. A client that reconnects as fast as the server refuses stays at
   the ceiling rather than above it, which is the intended behaviour, and costs
   the operator a full thread pool for as long as it keeps trying.
4. The token throttle is keyed on the raw `REMOTE_ADDR` string
   (`src/recoverage/server.py`), so the bound is 10 attempts per KEY, not per client. A
   process that can choose its source address (any local process against a
   loopback bind, and the internet behind a proxy that folds a client-supplied
   forwarded address into `REMOTE_ADDR`) walks `127.0.0.0/8`, or the
   IPv4-mapped and plain spellings of one address, for `_AUTH_FAIL_MAX` fresh
   windows apiece (`src/recoverage/server.py`). One window is one key, so it does
   not bound a distributed guessing rate. Requests whose environ carries no
   `REMOTE_ADDR` share the single `_UNKNOWN_PEER` bucket (`src/recoverage/server.py`), which is one shared window for every such client by
   design, so a WSGI harness in front of the app degrades the per-peer property
   back to the process-wide one. Every host behind one NAT also shares one
   window, so 10 failures anywhere on that network answer 429 to the operator
   for the rest of the 60 s.
5. No TLS and no token transport hardening; the token is a URL parameter by
   design, which puts it in browser history, shell history and any proxy log.
   The cookie is `Secure` only on a request that already arrived over TLS
   (`server.set_auth_cookie`, through `server.request_is_https`), so on the
   plaintext non-loopback bind the bundled listener speaks, it crosses
   unflagged.
6. Trusted-by-assumption `rebrew-project.toml` and `RECOVERAGE_*`; the served
   trees follow them with no confirmation. `1991284` made a FAILED config read
   retryable rather than memoized (`server._get_targets_config`,
   `src/recoverage/server.py`), which is the right half of the fix and
   moves the cost: a config that stays unreadable is now re-read and re-parsed
   on every request that reaches it, and it is still SERVED as a degraded
   target list rather than refused. The trust assumption is unchanged, and the
   price of a permanently broken one is now unbounded per-request work with the
   connection cap as the only ceiling on it. The degraded state is logged on
   the transition only (`server._log_config_error`), carrying
   `event="config_read"` with the failure reason or `status="recovered"` when
   the file reads again, so one broken config does not write a WARNING per
   request while still leaving the first failure and the recovery visible.
7. (Closed, `85d6c24`.) `_MAX_DLL_SIZE` now bounds the read it guards:
   `src/recoverage/server.py` (`server.load_dll`, renamed from `_load_dll`
   by `feb4841`) reads in
   `_DLL_READ_CHUNK` chunks capped at `_MAX_DLL_SIZE + 1` through the
   opened descriptor, so a binary that grows between the stat and the read
   is never fully loaded into memory. The in-process parse itself
   (unmitigated 10) is unchanged.
8. No per-resource authorization anywhere: the token is all-or-nothing, so a
   read-only viewer and the operator have identical reach.
9. No audit persistence: the only trail is stderr at INFO and above, request
   logging is DEBUG (`src/recoverage/server.py`), and nothing distinguishes one
   holder of the shared token from another. The counters in
   `GET /api/health` (requests, caches, regen, streams, connections, auth;
   `src/recoverage/metrics.py`, `src/recoverage/api.py`) are a live gauge served
   to anyone who can read the endpoint, not a record: they reset on restart, so
   a brute-force run that finished an hour ago leaves nothing to investigate
   from.
10. Capstone and the DLL reader parse attacker-shaped binaries in-process; a
    crafted target is a worker-level availability and memory-safety risk that
    only the size cap touches, and that cap is post-read. Since 4.2 the
    container header is read off those same bytes before the decode
    (`disasm.binary_width_bits`, `src/recoverage/disasm.py`): `e_lfanew` is a
    signed 32-bit FILE offset the sample chooses, so a target steers which bytes
    of the 4096-byte header buffer the width reader looks at. The offset is
    range-checked against that buffer and the `PE\0\0` signature is checked
    before the `Machine` field is read, and a sample failing either check gets
    the 32-bit floor rather than an error, so this is a wrong-answer surface
    over 4096 bytes and not an out-of-bounds read. Since `6383ce92` an `I386`
    (`0x014C`) machine is a deliberate 32-bit decode rather than the
    unreadable-header floor (`disasm._PE_MACHINE_I386`,
    `src/recoverage/disasm.py`), so a 32-bit sample is named as one instead
    of inheriting the ambiguous-header answer.
    The same in-process parser is what a NEGATIVE offset, length or VA reaches
    (`disasm._disassemble_loaded`, `src/recoverage/disasm.py`), and all
    three are now refused at the one function both the API and Potato arrive at:
    a negative offset is a negative Python index, which counts back from the END
    of the buffer and renders a good-looking decode of bytes the reader never
    selected, and a negative VA renders at an address capstone's unsigned
    `insn.address` cannot hold (`cb3f032`). A fourth such value would reach a
    different reader, so the refusal belongs there rather than in a caller.
11. `CSP` allows `'unsafe-inline'` for styles (`src/recoverage/server.py`),
    which the inlined SPA shell requires; scripts are named by hash instead:
    `script-src 'self'` plus a `'sha256-…'` source per inline script the
    shell serves, registered by `ui._read_index_payload` through
    `server.register_script_hash` and recomputed from the exact spliced
    bytes on every shell build, so an injection sink in the shell would
    render as inert markup rather than execute (`test_csp_hashes_the_served_inline_scripts`
    pins every served script's hash into the policy of the same response).
    The residual is style injection only, which cannot read `/api/*` by
    itself.
12. Count-capped but not byte-capped: `ui._STATIC_CACHE` (`src/recoverage/ui.py`,
    `_STATIC_CACHE` declaration) is capped at `_STATIC_CACHE_MAX` 128 entries since
    `51d80643` (`src/recoverage/ui.py`), evicted oldest-first under `_STATIC_LOCK`
    through `metrics.evict_oldest` (`src/recoverage/metrics.py`), beside
    `_IDENTITY_ETAGS` at `_IDENTITY_ETAG_MAX` 64 and `_UNREADABLE_ASSET_WARNED` at
    `_UNREADABLE_ASSET_WARNED_MAX` 64 (`src/recoverage/ui.py`) -- so it is no
    longer the one memo with no count cap. What stands is the byte gap 12a names:
    the cap counts entries, and an entry is one compressed body per (filename,
    variant, stat), so stranded stats still hold stale bodies up to the count;
    were the allowlisted filename regex ever to widen, the count, not the regex,
    is now what bounds the dict. The
    allowlist is eight names: `highlight.js` (the highlighter's second bundle,
    fetched on the first code pane, `web/app/lib/highlight.ts:26`) and
    `og-image.svg` (`8ed14e2e`, the committed share card named in the shell's
    and the 401 page's `og:image`) joined it after the seven-name set above.
    The growth is by one entry
    per supported-encoding subset (`server.SUPPORTED_ENCODINGS` has three
    members, `src/recoverage/server.py`) and not by request count, so
    nothing about the dict is attacker-drivable while the regex stays a literal.
    Beside it since `e26676d6` sits the SPA shell memo, now keyed on its asset
    generation (`ui._INDEX_GENERATION` / `ui._index_generation`,
    `src/recoverage/ui.py`: `(size, mtime_ns)` of `index.html`, `style.css`
    and `app.js`): a `web-build` under a running server, and a degraded build
    that inlined an empty `app.js`, no longer stay pinned until restart.
    That is a freshness key, not a size bound -- the shell payload and its
    per-encoding variants are still bounded only by the package's own shipped
    assets, the same structural bound as `_STATIC_CACHE`.
12a. No memo in this package is bounded by BYTES, and the search-fold tables
    are where that is visible. `server.folded_row_columns` and
    `server.folded_va_columns` (`src/recoverage/server.py`) build one
    entry per function and one per global for the snapshot's life, so a
    document with an inflated function count turns a per-keystroke CPU cost
    into a resident-memory cost that no constant in this tree bounds. The cap
    that does exist, `_SNAPSHOT_INDEX_KINDS` (14, `src/recoverage/server.py`),
    so `_SNAPSHOT_INDEX_MAX` is `2 * len(_SNAPSHOT_INDEX_KINDS)` (28,
    `src/recoverage/server.py`), answers "how many tables are live", not "how
    large is one". The bound was raised from a literal 4 by `1991284` because a
    page that searches, opens a cell and hits the batch endpoint touches all
    fourteen
    kinds, and the old cap evicted the first two on every sweep, so the memo
    missed on every pass; it is now derived from the kind set, so adding a kind
    without re-reading this item silently reverts that, and
    `TestSnapshotIndexHoldsOneSnapshotsWorkingSet` (`tests/test_server.py`) is
    what fails instead. The rows
    themselves are bounded by what rebrew's own pipeline wrote, and a document
    reaching this table has already passed the reader's shape validation
    (`rebrew.coverage_toml`), so this is a sizing gap on a document the
    operator's own build produced rather than a remotely reachable one. It is
    listed because it is the only entry here whose growth the code does not
    bound at all, and a new derived table over the same rows inherits it. The
    same shape arrived on the binary side in 4.2: `disasm._target_width_bits`
    memoizes one integer per binary stat in `_WIDTH_MEMO`, bounded at
    `_WIDTH_MEMO_MAX` (64) entries and dropped oldest-first
    (`src/recoverage/disasm.py`). An entry there is one small integer and the
    key is a stat triple rather than document content, so the entry size is a
    constant and the class does not bite; it is named here because it is a new
    memo over untrusted input and the question to ask of the next one is the
    same: is the entry a fixed-size payload or a row, and does the cap answer
    the growth question the code actually has.
13. Two daemon threads start before the listener binds and are never joined
    (`src/recoverage/cli.py`). A failure in either is logged and the start continues.
    Since `1d668ea` a started-then-dead coverage watcher answers `degraded`
    from `/api/health` whether or not an SSE client is connected
    (`src/recoverage/api.py`, `watcher_alive` is `False` only after the poller
    started), so the silent-healthy arm is closed; the threads are still
    never joined, so a dead watcher is a visible degradation, not a restart.
14. Portable-mode parse caches create an additional copy of exported facts
    outside the project. Live reads bypass that cache. New directories use mode
    0700, but existing permissions and shared XDG locations are not rechecked.
    Best-effort slot pruning bounds neither total bytes nor retention when
    deletion fails. Backup archives are another external copy, with their own
    retention and filesystem access requirements (`documents.cache_dir`,
    `_read_cached`, `_write_cached`, `_prune`; `backup.write_backup`).
15. Read requests can trigger expensive shared project analysis in the web
    process, with its OS read permissions. There is no parser sandbox. POST
    cooldown/idempotency controls do not bound GET-triggered analysis or total
    CPU/memory consumption (`regen.run_regen`, `load_project_coverage`).
16. Offline restore can replace selected portable facts without a persistent
    served marker saying they were restored. A stale but valid archive can show
    stale offline progress; `--force` acknowledges differing files. This never
    rolls canonical live verdicts or status history back.
17. Backup and restore do not record an operator identity or audit journal.
    The manifest's timestamp and member digests establish archive consistency,
    not who created or restored it. Deployments must retain their own audit trail
    for offline export operations and for canonical project backups separately.
    Restore now leaves a log trail (`backup._restore_backup`,
    `src/recoverage/backup.py`, `75eb49f2`): a completed restore and a no-op
    repeat log INFO `backup_restored` naming archive, destination and document
    count, but it writes no marker into the coverage directory and is counted
    nowhere in `/api/health`, so from the served pages a replaced set is still
    reconstructible only from the archive's own `created` stamp and the log.
18. The ops worker has no token rotation path: a leaked `RECOVERAGE_OPS_TOKEN`
    is a standing capability until a restart. The remote-bind acknowledgement
    it lacked is closed (`c3d0b94b`): `serve_command` (`src/recoverage/ops.py`)
    refuses a non-loopback `--host` before binding unless
    `RECOVERAGE_ALLOW_REMOTE=1` (`config.allow_remote`,
    `src/recoverage/config.py`), beside the mandatory token; `ops serve`
    declares no `--allow-remote` flag, so the env var is the only spelling.
    The 32-byte floor is shared:
    `ops.MIN_TOKEN_BYTES` reads `config.MIN_TOKEN_BYTES` (`src/recoverage/ops.py`),
    and since `2764420` `config.validate_token` refuses a shorter dashboard
    token on either bind (`src/recoverage/config.py`), so the former
    dashboard gap is closed. The remaining credential-strength gaps are the
    empty value (auth off by design) and a token a WSGI host mounts without
    `configure_security` ever reaching `validate_token`.

## Abuse cases

- A hostile but authenticated LAN user with the shared token can scrape the
  whole project: `/files/<t>/source/*` for configured sources, `/files/<t>/binary` and
  `/api/targets/<t>/sections/<s>/bytes?size=4096` for the binary,
  `/api/targets/<t>/data` for the map. Nothing distinguishes browsing from bulk
  extraction; the only bound is the page and slice caps.
- An authorized loopback caller can repeatedly request refresh with fresh
  idempotency keys and consume analysis CPU within POST admission limits. GET
  requests can also rederive changed inputs. Refresh writes no exports or native
  metadata; cooldown and single-flight admission do not bound all read cost.

- A webpage a developer visits could formerly hold 32 `/api/events`
  connections to their own loopback dashboard without any credential,
  starving the operator's own SPA of its stream slot. Since `b39fdfca` a
  cross-site browser request is refused before a slot is reserved
  (`api._events_refusal`, `src/recoverage/api.py`): a present `Origin`
  naming any other origin, or `Sec-Fetch-Site: cross-site` with `Origin`
  stripped, answers 403 and logs `Refused /api/events`. The residual is a
  headerless non-browser client (or a same-origin page, which is the
  operator's own tab), admitted on the token/`Host` gates alone exactly as
  `regen` admits `curl` -- still bounded by the 32-client cap
  (`src/recoverage/api.py`) and the socket deadlines
  (`src/recoverage/devserver.py`).
- The same page can hold the threads without any stream at all: a keep-alive
  connection that sends one cheap request and then goes quiet holds its thread
  for 15 s, and a page that opens a few hundred of them in that window meets
  the connection cap and gets 503s for the rest (`src/recoverage/devserver.py`).
- A deployment that mounts `recoverage.webapp.app` and does not call
  `server.configure_security(...)` has made a business-logic decision without a
  decision point: the token, the CORS allowlist and the `Host` allowlist are all
  absent by default, so a browser on another site can read the project's
  sources and coverage without holding anything at all, and nothing in the
  response says the posture was never set. The dashboard is fully functional and
  every page renders, which is what makes it read as a deliberate
  configuration rather than an omission.
- Client-side enforcement is trusted nowhere except the grid's filter toggles;
  every filter is re-derived server-side in `/data` and `/functions`, so the
  client cannot widen its own view. The server-side `status` and `search`
  filters are the real boundary, and they are unfiltered when the request omits
  them.
- A caller who sets `X-Request-ID` picks its own correlation id
  (`src/recoverage/server.py`), so the log line's id is attacker-chosen. It is
  capped at 64 characters and control-char escaped, which bounds forgery, but
  two different clients can share an id.
- A shared link is the one credential this system has and it is still a bearer
  value in a URL, so the places it can be read are the places a URL can be
  read. `e4ce9d8` (`web/app/App.tsx`) now deletes `?token=` from
  `window.location` after `/` has exchanged it for the HttpOnly cookie
  (`server.set_auth_cookie`, `src/recoverage/server.py`), which takes the
  value out of the address bar, the current history entry and any bookmark a
  reader saves the page under. It does not take it out of the places that made
  risk 4 a risk: the request line that carried it, an upstream proxy's access
  log, the chat history of whoever pasted it, and any navigation the
  `Referrer-Policy` does not cover. The delivery mechanism is unchanged in
  substance; the exposure window on the client side is shorter.
- An operator can restore an old valid archive into selected offline exports
  with `--force`, leaving an offline dashboard showing old facts without a
  persistent restore marker. This is an offline rollback risk, separate from
  canonical live project state and its backups (`backup.restore_backup`).

- A `RECOVERAGE_BACKUP_DIR` inherited from a parent environment redirects where
  portable exported facts are COPIED, the same shape as the trusted-by-assumption
  environment in risk 11: the variable names a directory, nothing `serve`
  resolves reads it, and the archive lands there with `0o600` members and no
  encryption (`backup.backup_dir_from_env`, `src/recoverage/backup.py`). A
  schedule that exports it (the documented one does, and the environment is the
  only channel a cron line has) is running a backup into a path nobody reading
  this file is thinking about.
- A holder of `RECOVERAGE_OPS_TOKEN` can call the gate and export ops for any
  project inside `--workspace` by naming its directory and a binary digest,
  and can stage retained inputs and read them back; the workspace is the only
  confinement, so a workspace that holds more projects than the backend was
  meant to reach is a larger surface than the caller knows about. The
  concurrency bound is the only throttle, and it is a bound on calls in flight,
  not on calls per caller.

## Response readiness

- Security-relevant events that reach the log: rejected token (peer address
  only, never the value, `src/recoverage/server.py`), rejected Host header
  (`src/recoverage/server.py`), unhandled errors with a request id and traceback
  (`src/recoverage/server.py`), coverage-document unavailability (`src/recoverage/server.py`), oversized
  or unconfigured target binary (`src/recoverage/server.py`), regen start, replay,
  completion and failure (`src/recoverage/api.py`), slow requests at WARNING (`src/recoverage/server.py`), and
  health-state transitions (`src/recoverage/api.py`), and since `10464553` a
  5xx inside the recent window (`metrics.RequestStats.errors_recently`,
  `src/recoverage/metrics.py`) holds it at `degraded` even where no reason
  above fires, so a briefly-erroring server cannot read `healthy` between
  polls. Everything else is DEBUG and
  off by default.
- `992e3c4` closed two more: a backup-prune failure to list or delete old
  archives is WARNING-logged by `backup._prune_old_archives`
  (`src/recoverage/backup.py`), and a source root or source path that
  `resolve()` cannot resolve is DEBUG-logged by `server._contained_source_path`
  (`src/recoverage/server.py`), rather than swallowed silently.
- `f276c0b` closed two gaps in that list, and both were "uninvestigable rather
  than unlogged". A document that cannot be parsed now reaches the one
  `recoverage` logger (`src/recoverage/documents.py`), so the warning naming
  WHICH document is broken carries the `rid` of the request that hit the 503 it
  explains rather than rendering `[rid=-]`; and a client that closed its
  `/api/events` stream is now logged when the stream ends
  (`src/recoverage/api.py`) instead of leaving the stream count to fall
  silently. Neither adds an attacker action to the surface; both make an
  existing one readable afterwards.
- The ops surface DOES leave a trail for a SUCCESS on the `ops call` arm:
  since `81086fff` dispatch logs INFO `ops_ok` (`src/recoverage/ops.py`)
  naming the op, status, duration and reply byte count through
  `metrics.log_fields`, beside the engine-failure / refused / invalid-reply
  arms (`ops_failed` / `ops_refused` / `ops_invalid_reply`); since
  `c12ec1eb` every arm's duration reads through `ops._op_duration_ms`
  (`src/recoverage/ops.py:1715`), which omits the field on an overflowing
  or non-finite clock read instead of logging a false `0`, and the
  `serve --regen` elapsed reads close the same way
  (`cli._serve_regen`, `src/recoverage/cli.py:1401`). The `ops serve`
  arm's success line is rebrew's `OpsHandler.log_request` twin, not a line
  this tree writes. What still does not exist is attribution: neither arm
  records WHICH holder of the shared token called, so a leaked token's
  calls are reconstructible as a sequence of ops, not as a caller.
  Since `296705e0` the
  failure arms render through `_attach_ops_log_handler`
  (`src/recoverage/ops.py`) on stderr with the transport request id, trace
  id, structured fields and clock stamp rather than bare
  logging.lastResort, so a failure line joins its metrics series.
- Two classes of event reach no route at all, so no per-request line names
  them. A request the HTTP transport refused (over-long or malformed request
  line, oversized headers, a client stalled past the socket deadline) is
  counted as `requests.transport_rejected`, and a rejected or throttled token as
  `auth.failures` / `auth.throttled` beside the live `auth.locked_peers` gauge
  (`src/recoverage/metrics.py`, filed at `src/recoverage/devserver.py` and
  `src/recoverage/server.py`). Both surface in the `GET /api/health` blocks
  (`src/recoverage/api.py`), which log a state TRANSITION rather than a state, so
  a monitor pointed at a server being scanned sees one line per change instead
  of one per poll.
- Every request carries an `X-Request-ID` from the client or a minted one
  (`src/recoverage/server.py`), echoed on the response, so a
  report of "the export was slow" is matchable to a specific line.
- `SECURITY.md` records the supported version line and the fact that no
  reporting address is defined in the repository.
- **A restore's trail is log-only, and has no counter.** Since `75eb49f2` a
  completed restore (and a no-op repeat) logs INFO `backup_restored` naming
  archive, destination and document count (`backup._restore_backup`,
  `src/recoverage/backup.py`), so the documents ARE replaced with a line
  saying so; but it writes no line into the coverage directory, is counted
  nowhere in `/api/health`, and records no operator identity, so a reader of
  the served pages still cannot distinguish a restore from a rebuild, and
  for the package's ONLY durable state the trail ends at the log (unmitigated
  16 and 17). Backup's prune failures are the exception in the other direction:
  a failure to list or delete old archives is WARNING-logged by
  `backup._prune_old_archives` (`src/recoverage/backup.py`), so a retention
  failure is visible even though a successful backup still leaves no operator
  identity behind. A deployment that schedules `recoverage backup` from cron
  inherits an audit trail from whatever ran it, which is outside this tree
  and outside this model. Named here as a fact about readiness rather than as a
  request: the fix is a log line, and it belongs to whoever reviews findings
  rather than to a threat model.
