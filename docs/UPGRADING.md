# Upgrading recoverage

recoverage follows [Semantic Versioning](https://semver.org/): the HTTP API,
the CLI and the coverage document it reads are frozen from 1.0.0, so a
breaking change takes a major version. This file is the operator's view of
those changes: what was true before, what is true now, and what to change
because of it. The [changelog](../CHANGELOG.md) is the full record, one entry
per change, including the fixes and additions that need nothing of a reader.

Which versions still get fixes is [SECURITY.md](../SECURITY.md)'s answer, not
this file's.

A section below exists for every release whose changelog entry is under
`### Breaking`, plus the pending one. If a major ships with a breaking change
and no section here, `tests/test_release.py` (`TestUpgradeGuideCoversEveryMajor`)
fails: the gap is a release-blocking gap, not a documentation nicety.

## Before upgrading

Run the preflight. It resolves the same environment `serve` resolves, without
binding a listener, and ends the way `serve` ends: exit 2 for a value outside a
documented range or a validation refusal (a `RECOVERAGE_CLIENT_TIMEOUT` under
16, a malformed `RECOVERAGE_TOKEN`, an origin no browser could send), exit 1
for a non-loopback bind with no `RECOVERAGE_ALLOW_REMOTE` acknowledgment, and
warnings on stderr for the rest.

```bash
recoverage config
recoverage config --json   # the same object, for a script to diff
```

So a deployment that upgrades onto a raised floor finds out here rather than at
the next restart.

## [Unreleased]

### Rebrew 6.156.0's reader refuses documents 6.148.2 read

Before: a coverage document loaded with two function or global rows at
one VA (two at VA 0 were allowed), a negative VA, size or `fileOffset`, a
verify result whose `va` was a string, or a key the format does not
define (such as `match` on a verify row).

After: each of these makes the target's document unreadable. The target
answers `503` on its routes, `/api/targets` lists it under `unreadable`
with Rebrew's refusal text (`functions duplicate va 0x1000`,
`verify_results[0] va is '0x1000', expected an integer`), and the other
targets still serve.

Do: re-export the document with the pinned Rebrew (6.156.0), or fix the
hand-edited rows so every VA is a unique non-negative integer and only
the format's keys remain.

### `/data` no longer carries `summary` or `function_stats`

Before: `/api/targets/<target>/data` carried the target-wide `summary` and
`function_stats` beside the section rows.

After: it carries neither. Both are served by
`/api/targets/<target>/stats` (`summary`, `by_status`, `sections`), which
the bundled SPA fetches alongside `/data`; Potato Mode reads them
server-side and is unchanged.

Do: read `summary` and the per-status counts from `/stats`. The section
figures in `/data` (`section_cell_stats`, each section row) are unchanged.

### A cell's default `span` is no longer spelled

Before: every cell in `/api/targets/<target>/data` carried `span`, and the
default was `1`.

After: a cell whose `span` is `1` omits the key. A cell with any other
`span` still spells it.

Do: read a missing `span` as `1` (`cell.span ?? 1`), as the bundled reader
does. A strict schema requiring the key must make it optional.

### `ops serve` refuses a non-loopback bind without the acknowledgment

Before: `recoverage ops serve --host 0.0.0.0` published the token-authenticated
ops endpoint on every interface with no confirmation.

After: it refuses before binding unless `RECOVERAGE_ALLOW_REMOTE=1` is set
(there is no `--allow-remote` flag on `ops serve`).

Do: bind loopback, or set `RECOVERAGE_ALLOW_REMOTE=1` in the environment of
the ops process.

### A repeated-character token is refused at startup

Before: `RECOVERAGE_TOKEN` for `serve` and `RECOVERAGE_OPS_TOKEN` for
`ops serve` were refused only below 32 bytes, so a 32-byte value built
from one repeated character passed.

After: both are also refused when built from fewer than eight distinct
characters, with the same named startup error. An unset or empty
dashboard token is unchanged.

Do: replace the value with a generated token (for example
`openssl rand -hex 32`); a value with eight or more distinct characters
is unchanged.

### Padded snapshot and backup paths are refused

Before: a `RECOVERAGE_SNAPSHOTS` or `RECOVERAGE_BACKUP_DIR` value with
leading or trailing whitespace named a directory with spaces in its path,
which read as a healthy empty dashboard.

After: such a value exits at startup with a named error; an unset or
unpadded value behaves as before.

Do: remove the padding or unset the variable.

### The `capstone` extra floor is 5.0.9

Before: the `capstone` extra declared `capstone>=5.0,<6`.

After: it declares `capstone>=5.0.9,<6`.

Do: upgrade `capstone` to at least 5.0.9 where the extra is used, or install
without the extra.

### The `typer` floor is 0.29.3

Before: the runtime declared `typer>=0.27.2,<1`.

After: it declares `typer>=0.29.3,<1`. The JSON error hook patches the
exceptions in typer's vendored `typer._click` namespace, which first
ships in 0.29.3; below it the hook named the public `click` classes
typer never raises, so JSON-mode parse errors went un-enveloped.

Do: upgrade `typer` to at least 0.29.3, or let the resolver take it.

### A missing repo file answers the JSON 404 envelope

Before: a missing file on `/src/<path>`, `/original/<path>` or
`/files/<target>/source/<path>` answered the web framework's HTML error
page.

After: it answers the `{"error", "code", "detail"}` JSON 404 envelope
with `Cache-Control: no-store`, as every other failure on those routes
already did.

Do: key "not found" on the envelope (status 404, `code` `not-found`)
rather than on the HTML body. A file that exists is served as before.

### `ops serve` refuses a present-but-empty allowed-hosts or OTLP endpoint

Before: `RECOVERAGE_OPS_ALLOWED_HOSTS=""` silently allowed no extra
hosts and `RECOVERAGE_OTLP_ENDPOINT=""` silently left trace export
off; both read the same as unset.

After: either variable set but empty (or only whitespace/commas, for
allowed hosts) exits at startup naming the variable. Unset still
leaves the allowed-hosts list empty and OTLP export off.

Do: unset the variable, or give it a value. The `--allowed-hosts` and
`--otlp-endpoint` flags carry the same refusal when handed an empty
value.

### `backup.verify_archive_command` is removed

Before: `recoverage.backup.verify_archive_command(archive)` verified a
backup archive without restoring it, under the archive-directory lock
when the directory existed.

After: the name is gone. `recoverage.backup.verify_backup(archive)`
does the same verification and takes the same lock; the
`recoverage verify` command is unchanged.

Do: call `verify_backup` in place of `verify_archive_command`. No
argument or return change.

## [11.0.0]

### A source Rebrew refuses is 422 `source-refused`

Before: when Rebrew refused a target source (a metadata tag in a comment, a
malformed address anchor), the ops `coverage_map`, `coverage_gate` and
`coverage_export` answered 400 `invalid-request` on the live path and 500
`engine-error` with a fixed detail on the retained path.

After: both paths answer 422 `source-refused` with "a source cannot be read for
coverage: <file>:<line>: ...".

Do: a client that branched on the 400 or the 500 for this case reads the 422
and its code instead; fix the named source and run the op again. Install with
Rebrew 6.143.0, the release this one requires.

## [10.0.0]

### `summary` holds the `.text` figures only

Before: `summary` in `/api/targets/<target>/stats`, `/data` and the ops
`coverage_map`/`coverage_gate` `stats` carried the `.text` figures and one
object per other section, keyed by the section's name.

After: it carries the `.text` figures only. A section whose name matched a
summary key (`coveredBytes`, `textSize`) used to replace that figure.

Do: read a section's figures from `sections[<name>]` (`covered_bytes`,
`coverage_pct`, the per-state counts) in the same response.

### The dashboard token holds at least 32 bytes

Before: any `RECOVERAGE_TOKEN` or `--token` without whitespace, control
characters or `; , " \ + & # %` was accepted, `a` included.

After: a token shorter than 32 bytes exits 2 at startup (`serve`, `config` and
every command that reads the environment), and
`server.configure_security(auth_token=...)` raises `ConfigError`.

Do: generate a longer token, for example `openssl rand -hex 32`, and run
`recoverage config` before restarting.

### Library cells are served as `library`

Before: `/api/targets/<target>/data` served every cell with the state rebrew
stored, so a cell covered by library code carried its verdict (`stub`,
`exact`) and was counted in that verdict's bucket.

After: a cell whose `functions` name a row with `markerType = "LIBRARY"` is
served as `library`, and `section_cell_stats` (`/data`) and `sections`
(`/stats`) count it under a new `library` key instead. The function row keeps
its `status`. The ops `coverage_map` reply is unchanged.

Do: a client that maps `/data` cell states treats `library` as its own state,
and reads a library function's verdict from its function row.

### The module-level security names are removed

Before: a WSGI host could configure the mounted app by assigning
`recoverage.server.CORS_ENABLED`, `CORS_ALLOWED_ORIGINS`, `ALLOWED_HOSTS` or
`_AUTH_TOKEN`, skipping the origin normalization and token validation
`server.configure_security` applies.

After: the names do not exist; importing one raises `ImportError`, and an
assignment configures nothing.

Do: configure a mounted app with `server.configure_security(...)`, and read
the policy with `server.cors_enabled()`, `server.cors_allowed_origins()` and
`server.allowed_hosts()`.

## [9.0.0]

### A missing or corrupt stored object is a 500, not a 400

Before: a retained op request whose `files` entry, `binary_key` or the object
behind it was missing from the worker's filestore, or no longer hashed to its
key, was refused 400 `invalid-request`.

After: it is refused 500 `engine-error`. Rebrew 6.45.1, now the floor, treats
the filestore as the worker's storage: a well-formed key it cannot serve is a
missing mount or a corrupt object, not a bad request. The op worker logs the
refusal (`ops_refused`).

Do: a caller that read the 400 as "fix the request" reads the 500 as the
worker's storage fault. The relumea backend answers it as 502 `engine-error`.

### Requests up to 16 MiB

Before: a request body over 1 MiB was refused 413.

After: the bound is 16 MiB, the dispatch contract's `max_request_bytes`. The
relumea backend sends a request that large only when the deployment declares
this release (`engines.recoverage.version`, `RELUMEA_DISPATCH_RECOVERAGE_VERSION`).

Do: set that value to this release when the image moves to it.

## [8.12.0]

### `POST /api/targets/<target>/functions` batch lookup rejects unknown top-level fields

Before: `POST /api/targets/<target>/functions` silently ignored any
top-level JSON key other than `vas`.

After: any other top-level key is a 400 with error `Body has unknown fields`
and detail `unknown fields: ...; expected only vas`.

Do: remove extra fields from the request body. A well-formed
`{"vas": [...]}` body is unchanged.

### A non-loopback bind now requires a token as well as acknowledgement

Before: `--allow-remote` alone started an unauthenticated remote server.

After: `cli._remote_bind_gate` refuses a non-loopback bind that lacks a
token (exit 1 from both `serve` and `recoverage config`) even when
`--allow-remote` is given. A remote bind requires BOTH `--allow-remote`
and `--token` / `RECOVERAGE_TOKEN`.

Do: pass `--token` (or set `RECOVERAGE_TOKEN`), or bind a loopback
address (127.0.0.1) instead. An unauthenticated remote deployment no
longer starts.

## [8.6.0]

Requires Python 3.15 or newer. Recreate older virtual environments with
`uv sync --python 3.15.1 --locked --extra dev` before upgrading. This runtime migration ships as a
minor release at the maintainer's request.

## [8.5.0]

Requires Python 3.14 or newer. Recreate older virtual environments with
`uv sync --python 3.14.9 --locked --extra dev` before upgrading. This runtime migration ships as a
minor release at the maintainer's request.

## [8.0.0]

### Live project coverage and optional offline exports

Run Recoverage inside the project to read canonical inputs directly. Remove
`[project].db_dir`; there is no database or required generated coverage directory.
Before retiring old exports, run `rebrew coverage import-history --snapshots db/
--dry-run`, then repeat without `--dry-run`. Retain configured inventory JSON.
`RECOVERAGE_DB` is removed, with no alias. Use `RECOVERAGE_SNAPSHOTS` only for
portable exports created by `rebrew coverage export --output <directory>`.
Refresh writes no coverage files (the only file written is the cross-process regen lock) and refuses offline mode; backup/restore manage
portable exports only. Earlier release notes below describe historical layouts.

### Rebrew 4.1.0 and canonical metadata bindings are required

Before: recoverage ran against Rebrew 2.26.0 or later.

After: it needs Rebrew 4.1.0 or later, with the tested release pinned by
`tools/ci_clone_rebrew.sh`.
Source bindings come from `rebrew.metadata.bindings`; functions and data use
format-2 dedicated stores. Old inline metadata and old store formats are rejected.
Convert existing project records before serving or regenerating their coverage.
No compatibility reader is included.

Do: update the sibling rebrew checkout (`make clone-rebrew`), then
`make setup`. Live reads replace required coverage generation; portable documents
remain available through explicit snapshot mode. The removed environment setting
and source-documentation arguments are named in the release notes.

### Configured file paths

Target source and binary requests use `/files/<target>/source/<path>` and
`/files/<target>/binary`, resolved within the serving project. Portable exports
use a supplied `paths.originalDll` for their contained local binary, even beside
a project config naming different bytes. Config is used only when that snapshot
field is absent. The browser no longer treats document paths as URLs.

## [7.0.0]

### rebrew 2.26.0 is the floor

Before: recoverage ran against rebrew 2.23.0 or later.

After: it needs rebrew 2.26.0. That release moved the annotation parser to
`rebrew.metadata.annotation` and the function store to
`rebrew.metadata.functions` with no aliases, and the server imports both from
there, so an older rebrew fails at import.

Do: update the sibling rebrew checkout (`make clone-rebrew`), then
`make setup`. Coverage documents, the HTTP API and the CLI are unchanged.

## [6.0.0]

The dashboard, the HTTP API and the coverage document are unchanged. Four
pieces of CLI output a script may read changed.

### Section order in `stats`, `export` and `check`

Before: sections were listed alphabetically (`.bss` first).

After: they follow the coverage document, which rebrew writes in load order
with `.text` first, matching the dashboard's tabs. CSV rows follow the same
order.

Do: sort by the `section` column if a script depended on alphabetical rows.

### `NEAR` is named `NEAR` everywhere

Before: `stats` and the Markdown export headed the near-match column "Match".

After: the column is `NEAR`, beside `EXACT`, `RELOC` and `STUB`.

Do: change a script that looks for the "Match" header to `NEAR`.

### `check --json` reason text

Before: the reason separated "no tracked cells" and "coverage is not recorded"
with an em dash.

After: "no tracked cells; coverage is not recorded". Error and completion lines
use a colon or a semicolon the same way.

Do: match on the exit code or the structured fields, not on reason prose.

### Potato Mode's `NEAR` access key

Before: the `NEAR` filter pill was `M` and took the `M` access key.

After: it is `N`. The map header counts it as `N:`.

## [5.0.0]

Three changes break a consumer, and one changes a field's presence on the wire
without changing what the dashboard does with it; everything else in this
release of the changelog is additive or a fix.

### rebrew 2.23.0 is the floor, and its coverage commands live under `coverage`

Before: recoverage ran against rebrew 2.16.0 or later, and its hints named
`rebrew build-db`.

After: it needs rebrew 2.23.0. The function-detail panels read a row's note
and blocker from `rebrew-functions.toml` through an API 2.22.0 added, and
every rebuild hint names `rebrew coverage build`, the command that replaced
`rebrew build-db` in 2.22.0.

Do: update the sibling rebrew checkout (`make clone-rebrew`). Change scripts
that run `rebrew build-db` to `rebrew coverage build`, and `rebrew catalog`
to `rebrew coverage catalog`. `recoverage regen` and `POST /api/regen` call
rebrew's generator in process and need no change. Existing coverage documents
need no migration, and recoverage's CLI and dashboard URLs stay the same.

### `/data`'s `search_index` omits a redundant `symbol`

`GET /api/targets/<target>/data` answers a `search_index` object mapping a name
to `{ "va": ..., "symbol": ... }`. An entry now omits `symbol` when it is a copy
of the name it is keyed on, which is every function whose symbol IS its name
(what rebrew stores for a C symbol) and every global, whose `symbol` was the
empty string.

Before:

```json
"search_index": {
  "_ZN3Foo3barEv": { "va": "0x10001000", "symbol": "_ZN3Foo3barEv" },
  "g_counter":     { "va": "0x10002000", "symbol": "" }
}
```

After:

```json
"search_index": {
  "_ZN3Foo3barEv": { "va": "0x10001000" },
  "g_counter":     { "va": "0x10002000" }
}
```

What to change: read the field through its own fallback, `entry.symbol ?? ""` in
JavaScript and `entry.get("symbol")` in Python. A client that assumed the key
was present lost every search row on such a document; the shipped SPA already
read it that way and is unchanged.

This is a wire-shape change rather than a behaviour change, so it ships in a
minor: the dashboard folds the name and the symbol into one haystack and
labels a result row with the name, so a copy of the name matched nothing and
showed nothing. A demangled symbol, the case that carries what the name does
not, still travels. On a 40,000-function target of mangled C++ names the
response went 180,576 B to 149,921 B compressed; the index rides the first load
whether or not the search box is ever opened.

### `recoverage regen` exits 2, not 1, on an unreadable `rebrew-project.toml`

Before: a missing or unreadable project file was reported as
`Error: rebrew regen failed: ConfigNotFoundError: …` and exited 1. That is the code
this package uses for a rebrew pipeline that ran and failed.

After: the same file exits 2, the code every other command uses for a setting
or a file the operator has to change, with the same one-line message `stats`,
`export` and `check` give and without rebrew's internal class name. Nothing was
rebuilt in either case (rebrew reads the file before any of its own work), so
this is a misconfiguration rather than a failed rebuild.

If a script retried `regen` on any non-zero exit, it now also retries a case
that cannot succeed until the file is fixed:

```bash
recoverage regen
case $? in
  0) ;;                        # documents written, or nothing to write
  2) echo "fix rebrew-project.toml, then retry"; exit 1 ;;
  *) echo "the rebuild failed; retrying is reasonable" ;;
esac
```

`POST /api/regen` is unchanged: it answered 500 for this case already, and a
client cannot tell it apart from a pipeline failure there. This change moves
the distinction to the CLI only.

### `recoverage open` writes its status line to stderr

Before: `Opening <url>` was the command's stdout, so a caller that captured it
got the URL, and an entrypoint that treated "stdout was non-empty" as "a tab
opened" was told the tab was open on a headless run that exits 1.

After: the line goes to stderr and stdout carries nothing. The URL is
unchanged and `open` still exits 0 when a browser was launched and 1 when none
could be.

If you read the URL from stdout, take it from the log line or from
`dashboard_url()`-shaped output instead:

```bash
# before
url=$(recoverage open | awk '{print $2}')
# after
url=$(recoverage open 2>&1 >/dev/null | awk '{print $2}')
```

Only `open` changed. `export` still writes its document to stdout, `regen`
still writes no data at all, and `stats --json` is unaffected.

## [4.0.0]

Seven changes break a consumer; everything else in this release of the
changelog is additive or a fix.

### The dashboard is a Preact bundle, not VanJS

Before: `app.js` and `detail.js`, with `van.min.js`, `hljs*.js` and
`hljs.css` fetched as separate assets, and static markup inside `/`.

After: one built bundle at `/app.js` and one compiled `/style.css`.
`/detail.js`, `/van.min.js`, `/hljs.min.js`, `/hljs-c.min.js`,
`/hljs-x86asm.min.js` and `/hljs.css` are not answered. Only `/app.js`,
`/style.css`, `/print.css` and `/favicon.svg` are served from the assets
directory.

Do: drop any proxy rule, cache key, CSP entry or bookmark that names one of the
removed URLs. A rule left in place answers 404 for every page load.

`/` now carries `<div id="root">` and no static markup, so anything that
scraped the served HTML for a value has to read `/api/targets` instead. The
inlined shell is about 46 KB brotli rather than about 14 KB, so the server's
own congestion-window ceiling (`ui._TCP_CWND_BUDGET`) rose to 90 KB; a proxy
with a small response header buffer may need the same.

### `?sort=` on `/api/targets/<target>/functions` is checked

Before: a column the list does not carry, or a direction other than `desc`,
answered `200` with a full page in the default `va` order and nothing in the
answer to say so. A client that had its own column list, or spelled the
direction its UI label showed, got data in an order it never asked for.

After: the parameter is validated like `?status=`, `?format=` and `?index=`.
An unknown column or a direction outside `:asc`/`:desc` is a `400` with
`{"code": "bad_request", "error": "invalid sort"}` and a `detail` naming every
accepted spelling. A bare column, an empty `?sort=` and an absent parameter are
still the default. Columns are matched case-sensitively; the direction is not.

Do: read the accepted columns from the 400's `detail`, or from the table in
[REFERENCE.md](REFERENCE.md), and spell the direction `:asc` or `:desc`. A client passing
`?sort=` through from a user-supplied field name has to check it first.

### `?index=` on `/api/targets/<target>/data` takes `0`, `1` or nothing

Before: `?index=false` and `?index=no` both read as "on", so a caller asking
for the omitted payload got the whole `search_index` back with nothing in the
answer saying so.

After: anything but `0`, `1` or an absent parameter is a `400` with
`{"code": "bad_request", "error": "invalid index"}`, the same status a bad
`?format=` or `?status=` gives. `?index=0` omits `search_index`; `?index=1` is
the old default.

Do: send `?index=1`, or drop the parameter. A client that sent `true` gets a
400 and no payload.

### The 503 for an unreadable `rebrew-project.toml` changed its `error` string

Before: `{"code": "db_unavailable", "error": "..."}` with a message that
differed from every other coverage-read 503.

After: `error` is the string `"Database unavailable"`, the one every other
coverage-read 503 already carried. `code` is still `db_unavailable`.

Do: nothing, if you match on `code`. A client matching the human-readable
`error` text has to compare the new string.

### Connections past 128 concurrent ones are refused

Before: every accepted connection had a socket deadline, which bounds how long
a handler thread lives but not how many exist. A server could be opened past
its own memory.

After: past `_MAX_CONNECTIONS` (128) a new connection is refused with a 503
and a log line naming the count. The connections already open keep serving.

Do: raise `RECOVERAGE_MAX_CONNECTIONS` (integer `1`-`65536`) if the
deployment really holds more than 128, and read `/api/health`'s `connections`
block (open, max, refused) to see whether it is happening. A server at the cap
answers `degraded` with the count.

## [3.0.0]

### The storage is rebrew's coverage TOML, not `db/coverage.db`

Before: the dashboard read a SQLite database at `db/coverage.db`, and
`RECOVERAGE_DB` named that file.

After: it reads `db/coverage-<target>.toml`, and `RECOVERAGE_DB` names the
*directory* holding those documents. Run `rebrew coverage build` to write them; the
catalog analysis runs inside that command, so there is no step before it. A
directory holding no `coverage-*.toml` is not an error: `serve` warns that the
dashboard will list no targets and every figure reads as a healthy zero, which
is the empty table set the SQLite reader answered from. The 503
`db_unavailable` is reserved for a document that exists and does not parse.

Do: run `rebrew coverage build` once after upgrading, then point `RECOVERAGE_DB` at
the directory. A value that exists and is not a directory used to resolve to a
path no `coverage-*.toml` glob could match, serving an empty target list that
reads as a healthy zero; 8.0.0 removed `RECOVERAGE_DB` and made an existing
non-directory a startup error (see the [8.0.0](#800) section above).

Two served values change with the storage:
`/api/targets/<target>/data`'s `db_version` is the document's own format
version (`"1"`), and `known_schema` lists the format versions this build can
read (`["1"]`) instead of the old SQLite schema numbers. Every other route,
status code, field name and value is unchanged against the same project.

### rebrew 2.16.0 is a hard floor

recoverage reads and writes the documents through `rebrew.coverage_toml`, which
no earlier rebrew release ships, so an older rebrew can neither write a
document nor parse one. rebrew is resolved from a sibling checkout rather than
an index, so this is a checkout to update, not a version to pin.

## [2.0.0]

### `server.resolve_targets()` returns the list

Before: `resolve_targets(c: sqlite3.Cursor) -> tuple[list[str], list[dict[str,
str]]]`, a two-element tuple whose first element was raw database order and
whose second was config-declared first. Every in-tree caller discarded the
first, which is what left a second ordering alive for the SPA and Potato Mode
to agree not to use.

After: `resolve_targets() -> list[dict[str, str]]`, the ordered target list.
The cursor argument is gone with the database, so the function no longer
touches SQLite at all.

Do: drop both the argument and the unpacking. `target_ids, targets =
server.resolve_targets(c)` raises `ValueError: not enough values to unpack` at
call time and passing `c` raises `TypeError`;
`targets = server.resolve_targets()` is the whole change.

### `recoverage check --min-coverage` out of range exits 2

Before: a threshold outside 0-100 exited 1, the same code as a genuine
coverage failure, so a CI job could not tell a mistyped flag from a build that
dropped below the gate.

After: it exits 2, the usage-error code, and the `--json` error object reports
`"exit_code": 2` with it. A real coverage failure still exits 1.

Do: a CI job gating on exit 1 alone now also has to treat 2 as "the job is
misconfigured", which is what it already had to do for a non-numeric value.

### A CORS origin no browser could send is refused at startup

Before: `--cors-origin http://user@host.test` (or the same entry in
`RECOVERAGE_CORS_ORIGIN`) printed a warning and started with an allowlist one
entry short of what was written, so the server refused exactly the reads that
entry was there to allow.

After: it exits 2 with the offending origin named, for the flag and the
variable alike. An origin is checked only while CORS is on, which is the only
case where it would have been installed. A normalizable origin is still stored
normalized.

Do: an allowlist entry must be `scheme://host[:port]` and nothing else. Drop
userinfo, a path, a query and a trailing slash.

### `RECOVERAGE_CORS_ORIGIN` set to an empty value is a startup error

A unit file, a container environment and a CI job all spell "not configured"
as an empty value, and it used to start a server with CORS on and an allowlist
of nothing.

Do: unset the variable rather than setting it empty.
`RECOVERAGE_TOKEN` is the one deliberate exception: empty there means
authentication is off, and that is intended.
