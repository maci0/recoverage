# recoverage

![recoverage mascot: a raccoon detective reading a coverage grid](https://raw.githubusercontent.com/maci0/recoverage/main/docs/mascot.jpg)

A coverage dashboard for binary-matching decompilation projects. It shows which
parts of your C still compile to the original bytes and which stopped matching.

[Install](#installation) · [Quick Start](#quick-start) · [Screenshots](#screenshots) ·
[Potato Mode](#potato-mode) · [Docs](#documentation)

---

## What is recoverage?

recoverage serves a local web dashboard that shows the match status of every
byte in `.text`, `.data`, `.bss` and the other PE sections of a decompilation
project. The map looks like a disk defragmenter: each block covers a range of
the original binary and is colored by how closely your C matches it. Fix the
blocks that stopped matching next. Click a block to read its C, its disassembly
and its raw bytes side by side. A search result or an address in the
disassembly jumps to the block that covers it.

| What | How |
|---|---|
| Coverage map | One lamp per block in a dark glass panel. Proven matches are lit: `EXACT` (green), `RELOC` (cyan), `PROVEN` (pale mint). The rest is tinted glass: `NEAR_MATCHING` (steel blue), `STUB` (gray), `SIZE_MISMATCH` and `PROBLEM` (red), `LIBRARY` (mulberry). `UNDOCUMENTED` bytes are unlit. States with similar hues also carry dots or a hatch |
| Function detail panel | Click any block for its metadata, C source, disassembly and hex dump side by side |
| Light and dark themes | Follows the OS, with a one-click override; both use the relumea brand tokens. The glass panel is the same in both |
| Clickable cross-references | Hex addresses in the disassembly are links that jump to the block at that address |
| Filter by verdict | The map's key is also its filter: one pill per state with its block count. Click one to switch every other block off |
| First draw without a subrequest | HTML, CSS and the JS bundle are inlined and compressed to the smallest of Brotli/Zstd/gzip the client accepts, 45,205 B brotli today (`make payload-budget` re-derives it against the 90,000-byte `ui._TCP_CWND_BUDGET` ceiling) |
| Potato Mode | The same coverage as server-rendered HTML, for a browser without JavaScript |
| Live regen | Refreshes the project view from the browser without restarting the server |

## Screenshots

> [!NOTE]
> The four screenshots show a running `recoverage serve` on a synthetic
> project. The `DEMO` target, its names and its figures are invented: the writer
> in `tests/coverage_fixture.py` wrote its coverage document, and its C files
> and x86 code bytes are generated.

### Main dashboard

![Main dashboard, the coverage map under its key](https://raw.githubusercontent.com/maci0/recoverage/main/docs/recoverage_main.png)

### Function detail

![Function detail panel showing metadata, C source, and disassembly](https://raw.githubusercontent.com/maci0/recoverage/main/docs/recoverage_detail.png)

### Function detail, dark theme

![Dark mode with function detail panel](https://raw.githubusercontent.com/maci0/recoverage/main/docs/recoverage_dark.png)

### Potato Mode

![Potato Mode, the coverage map as a plain HTML table](https://raw.githubusercontent.com/maci0/recoverage/main/docs/recoverage_potato.png)

Potato Mode is server-rendered HTML with no JavaScript, for low-spec machines
and restricted browsers. Its views are HTML tables colored with HTML attributes
(never `style=` attributes) and one small embedded stylesheet. It requests no
external stylesheet and does not load the SPA.

---

## Installation

Install the published GitHub wheel into a virtual environment. Its dependency
metadata fetches the exact hash-pinned Rebrew release archive, so you do not
need a local Rebrew checkout. Tags v8.9.0 through v8.12.0, v8.14.0 and v8.15.0
have no GitHub release, and v10.0.1, v10.0.2, v11.0.0, v11.1.0, v11.2.0, v11.2.1,
v11.2.2, v11.3.0, v12.0.0, v12.1.0, v12.2.0, v12.3.0 and v12.4.0 publish no wheel. v12.5.0 does: the wheel and its sha256 are on
[its release page](https://github.com/maci0/recoverage/releases/tag/v12.5.0). The
example installs the 10.0.0 wheel, pinned by its sha256 so the installer
verifies the bytes it fetches.

```bash
uv venv --python 3.15.2
uv pip install "https://github.com/maci0/recoverage/releases/download/v10.0.0/recoverage-10.0.0-py3-none-any.whl#sha256=6c92fbf2aaae8a2a7f09a51e97f54edc8d717a35263a5117a64437b3657dd4f2"
```

Launch the installed server from the virtual environment. Its bin
directory is `.venv/bin` on Linux and macOS and `.venv\Scripts` on Windows:

```bash
.venv/bin/recoverage serve        # Linux / macOS
.venv\Scripts\recoverage.exe serve  # Windows (PowerShell or cmd)
```

Run the server from your Rebrew project directory to view its canonical coverage.

On glibc Linux x86_64 with CPython 3.15 the dependency pins select a
prebuilt `python-flirt` manylinux wheel. Every other host builds that package
from its maintained sdist. PEP 508 markers cannot tell musl (Alpine) and
free-threaded (3.15t) builds from glibc ones, so such a host can match the
wheel marker, and the glibc extension then fails to import. Build the sdist
there with `uv pip install --no-binary python-flirt ...`.

To work on recoverage itself, start with
[CONTRIBUTING.md](https://github.com/maci0/recoverage/blob/main/CONTRIBUTING.md).

### Optional runtime extras

| Extra | Package | What it does |
|-------|---------|--------------|
| `capstone` | capstone | On-demand disassembly in the detail panel |
| `pygments` | pygments | Syntax highlighting in Potato Mode |
| `playwright` | playwright, pytest-playwright | Browser integration tests (`tests/test_playwright.py`) |

### Upgrading

A change that breaks the HTTP API, the CLI or the coverage document takes a
major version. Run `recoverage config` before upgrading, then read
[docs/UPGRADING.md](https://github.com/maci0/recoverage/blob/main/docs/UPGRADING.md)
for what each breaking major changed and
[CHANGELOG.md](https://github.com/maci0/recoverage/blob/main/CHANGELOG.md)
for the full record.

---

## Quick Start

From anywhere inside an existing Rebrew project:

```bash
recoverage serve
```

The dashboard reads canonical metadata, binaries, sources and discovery inventory
through Rebrew's shared live coverage model. It needs no generated coverage
files and no `db_dir` setting. Input changes refresh the view automatically.
`recoverage regen` refreshes it on demand and writes no coverage files (the only file written is the cross-process regen lock).

For portable, offline viewing:

```bash
rebrew coverage export --output snapshots/
RECOVERAGE_SNAPSHOTS=/absolute/path/to/snapshots recoverage serve
```

Before retiring older generated exports, preserve their history:

```bash
rebrew coverage import-history --snapshots db/ --dry-run
rebrew coverage import-history --snapshots db/
```

The import does not change current verdicts or bindings. Keep configured inventory
files even if they live under `db/`. Canonical function metadata holds the
status transitions, so they survive dashboard restarts and export removal.

---

## Using recoverage as a library

`recoverage` is a Python package with type information (`py.typed`, PEP 561). A
WSGI host can mount the application directly and catch its documented failures
through one base class:

```python
from recoverage import LOOPBACK_HOSTS, RecoError, allowed_hosts, app, configure_security

configure_security(
    allowed_hosts=LOOPBACK_HOSTS
)  # fail-fast: raises RecoError; read back with allowed_hosts()
# ... serve `app` from your WSGI host ...
```

Every error this package raises derives from `RecoError`
(`recoverage.config.RecoError`), so a single `except RecoError` handles any
recoverage failure. Every subclass is importable from the
top level: `ConfigError`, `CoverageDocumentError` (also rebrew's
`CoverageTomlError`, so either handler catches a broken coverage document),
`RegenError` and its subclass `RegenBusyError`,
`BackupError`, `CapstoneUnavailableError`, `OpsError` (with `InvalidRequestError`,
`NotFoundError`, `SourceRefusedError`, `ConflictError`), `RequestBodyError`
(with `RequestBodyTooLargeError`, `RequestBodyMalformedError`) and
`MissingAssetError`. The subclasses that had a documented builtin base keep it,
so existing handlers for those keep working: `ConfigError` is a `ValueError`,
and the regen, backup, disassembly and missing-asset errors are
`RuntimeError`s. `OpsError` and `RequestBodyError` have no builtin base. See [the reference](https://github.com/maci0/recoverage/blob/main/docs/REFERENCE.md#mounting-the-app-in-your-own-wsgi-server)
for transport bounds and the full WSGI mounting steps.

## Documentation

| Document | What it covers |
|---|---|
| [Reference](https://github.com/maci0/recoverage/blob/main/docs/REFERENCE.md) | Every CLI command and flag, the HTTP API, its query parameters, errors and caching, network hosting and WSGI mounting |
| [Design](https://github.com/maci0/recoverage/blob/main/docs/DESIGN.md) | Architecture, data flow, frontend and Potato Mode internals |
| [Design principles](https://github.com/maci0/recoverage/blob/main/docs/DESIGN_PRINCIPLES.md) | The rules the design follows |
| [User stories](https://github.com/maci0/recoverage/blob/main/docs/USER_STORIES.md) | Workflows and their acceptance criteria |
| [Security policy](https://github.com/maci0/recoverage/blob/main/SECURITY.md) | Supported versions, reporting, the deployment assumption |
| [Threat model](https://github.com/maci0/recoverage/blob/main/docs/THREAT_MODEL.md) | Attack surface, trust boundaries, ranked risks |
| [Recovery runbook](https://github.com/maci0/recoverage/blob/main/docs/RECOVERY.md) | Backup, restore and the restore drill |
| [Upgrading](https://github.com/maci0/recoverage/blob/main/docs/UPGRADING.md) | Before and after for every breaking major |
| [Contributing](https://github.com/maci0/recoverage/blob/main/CONTRIBUTING.md) | Bootstrap, the edit-test loop, CI parity |
| [Ideas](https://github.com/maci0/recoverage/blob/main/docs/ideas.md) | Open improvement ideas |
| [Changelog](https://github.com/maci0/recoverage/blob/main/CHANGELOG.md) | Release history |

An installed copy also answers `man recoverage`.

---

## Configuration

`recoverage serve` reads its settings from flags or from `RECOVERAGE_*`
variables; a flag on the command line always wins. Every flag except
`--no-open`, `--regen` and `--no-color` has a variable, so a service can be configured
with nothing in its argv, which keeps the token out of the process listing. Validation, signals and service examples are under
*Environment* in the [reference](https://github.com/maci0/recoverage/blob/main/docs/REFERENCE.md).

| Variable | Default | Accepts |
|----------|---------|---------|
| `RECOVERAGE_PORT` | `8001` | integer `0`-`65535` |
| `RECOVERAGE_BIND` | `127.0.0.1` | an interface address or hostname; no whitespace, no `host:port` (the port belongs to `RECOVERAGE_PORT`), and no character an address or hostname cannot hold. A `0.0.0.0%eth0` interface spec or a URL pasted into the unit file is a startup error naming this variable. A `%` is legal in one place only, the zone of a link-local IPv6 literal (`fe80::1%1`) |
| `RECOVERAGE_ALLOW_REMOTE` | `false` | `1`/`0`, `true`/`false`, `yes`/`no`, `on`/`off` |
| `RECOVERAGE_CORS` | `false` | same booleans |
| `RECOVERAGE_CORS_ORIGIN` | none | comma-separated origin URLs; each must be one a browser could send (`scheme://host[:port]`, no userinfo, path or whitespace). A value naming no origin at all (empty, or only commas and whitespace) is a startup error, because that server would refuse every cross-origin read. To leave CORS unconfigured, unset the variable |
| `RECOVERAGE_TOKEN` | none | the bearer token; set it empty to run unauthenticated, and give it no surrounding or interior whitespace (headers arrive trimmed, so a padded value locks every reader out) and none of `; , " \ + & # %` (they end the auth cookie or change a `?token=` share link); at least 32 bytes, and not a repeated low-variety value (`"x" * 32` is refused) |
| `RECOVERAGE_LOG_LEVEL` | `INFO` | a `logging` level name, or its number (`0`, `10`, `20`, `30`, `40`, `50`; any other number is a startup error, because it could be a threshold above every record, which logs nothing) |
| `RECOVERAGE_MAX_CONNECTIONS` | `128` | integer `1`-`65536`: concurrent client connections admitted, one thread and one descriptor each |
| `RECOVERAGE_CLIENT_TIMEOUT` | `120` | integer `16`-`86400`: per-socket-operation deadline in seconds; a client that cannot absorb a write inside it is cut mid-body |
| `RECOVERAGE_SNAPSHOTS` | unset (live project) | explicit portable snapshot directory; a file path is a startup error |
| `RECOVERAGE_BACKUP_DIR` | a `backups/` in the `RECOVERAGE_SNAPSHOTS` directory's parent | directory `recoverage backup` writes its archive into; no other command reads it. Never point it inside the snapshot directory: the next backup would copy the previous archive as if it were a document. A destination anywhere else in its parent tree warns on every write, because deleting that tree removes data and backup together. Copy the archive to a separate volume or failure domain (see `docs/RECOVERY.md`). Use it for a scheduled job that cannot pass `--to` |
| `RECOVERAGE_FUZZ_SEED` | unset | seed for the mutation campaigns (`make fuzz`); read by the test suite, not the server |
| `RECOVERAGE_FUZZ_ITERATIONS` | unset | round count for those campaigns; same reader |
| `RECOVERAGE_DEV_API` | `http://127.0.0.1:8001` | the running server the `make web-dev` Vite proxy forwards `/api`, `/files`, `/src`, `/original` and `/highlight.js` to; read by `web/vite.config.ts`, not by any subcommand. Like the two fuzz variables, the name is accepted so that exporting it does not make a command fail, and it changes nothing `serve` does |
| `RECOVERAGE_OPS_WORKSPACE` | unset | workspace `recoverage ops serve`/`ops call` confines every request's `project_dir` to; read by `ops.py`, not by `serve` (see `docs/REFERENCE.md` for the ops) |
| `RECOVERAGE_OPS_FILESTORE` | unset | retained object store `recoverage ops serve`/`ops call` stage files and binaries under; read by `ops.py`, not by `serve` |
| `RECOVERAGE_OPS_TOKEN` | unset | bearer token `recoverage ops serve` requires on every request (at least 32 bytes, and not a repeated low-variety value); read by `ops.py`, not by `serve` |
| `RECOVERAGE_OPS_CONCURRENCY` | `2` | calls `recoverage ops serve` answers at once; the next is refused 503 with `Retry-After`; read by `ops.py`, not by `serve` |
| `RECOVERAGE_OPS_ALLOWED_HOSTS` | unset | comma-separated exact additional HTTP `Host` authorities `recoverage ops serve` accepts; read by `ops.py`, not by `serve` |
| `RECOVERAGE_OPS_HOST` | `127.0.0.1` | address `recoverage ops serve` binds to; loopback by default; read by `ops.py`, not by `serve` |
| `RECOVERAGE_OPS_PORT` | unset (required by `ops serve`) | TCP port `recoverage ops serve` binds to; integer `0`-`65535` (`0` picks a free port); read by `ops.py`, not by `serve` |
| `RECOVERAGE_OTLP_ENDPOINT` | unset (export off) | OTLP/HTTP collector base URL for `recoverage ops serve` trace export; `http(s)` URL without credentials (plain `http` to a host other than `localhost`/`127.0.0.1`/`::1` also needs `REBREW_OTLP_ALLOW_HTTP=1`); read by `ops.py`, not by `serve` (see `docs/REFERENCE.md`) |

`.env.example` lists the same variables, commented out, each with its default
and a note on what it accepts. Copy it to draft a `systemd` `EnvironmentFile`
or a container spec. It leaves out `RECOVERAGE_DEV_API`, a frontend dev-server
proxy target, and the eight `RECOVERAGE_REQUIRE_*` variables, which only the
test suite reads. `tests/test_config.py` fails when any other variable in
`config.KNOWN_VARS` is missing from it.

---

## Third-party code in the distribution

`make web-build` builds the `app.js`, `highlight.js` and `style.css` under
`src/recoverage/assets/` from the npm dependencies declared in `package.json`,
so the wheel distributes the library code the build folds into those files. The
grants ship in [`NOTICE`](https://github.com/maci0/recoverage/blob/main/NOTICE), which `license-files` puts in the
distribution metadata next to the MIT license. Amend it when you add a
dependency to `web/`:

| Library | Compiled into | License |
|---------|---------------|---------|
| [Preact](https://github.com/preactjs/preact) (and `preact/compat`) | `assets/app.js` | MIT |
| [Highlight.js](https://highlightjs.org) (core plus the `c` and `x86asm` grammars) | `assets/app.js`, `assets/highlight.js` | BSD-3-Clause |
| [Tailwind CSS](https://github.com/tailwindlabs/tailwindcss) | `assets/style.css` | MIT |
| `clsx`, `class-variance-authority` | `assets/app.js` | MIT |

The dashboard fetches nothing from a CDN at runtime, so it works air-gapped.
The remaining npm packages in `package.json` (vite, oxlint, `@oxlint/plugins`,
`@rikalabs/oxlint-standards`, `@shadcn/lint`, `@biomejs/biome`, `@types/node` and the build plugins)
are build-time tools and are not shipped. `tests/test_supply_chain.py` fails
when a library enters the bundle and NOTICE does not name it. For the Python
packages, `make license-inventory` lists the license of every package the
resolved tree installs and refuses any that is not permissive.

Two pieces of lint config are checked in as copies:

| Path | Origin | License |
|------|--------|---------|
| `tools/oxlint/rikalabs-strict.json` | Generated by `tools/flatten_rikalabs_strict.py` from the `strict` preset of the pinned `@rikalabs/oxlint-standards` 0.8.1; regenerate, do not hand-edit | MIT (the package's `LICENSE` and `license` field); `tools/flatten_rikalabs_strict.py` fails if a bump changes it |
| `tools/oxlint/anti-slop/` | Vendored copy of [dmmulroy/anti-slop](https://github.com/dmmulroy/anti-slop) | MIT (`LICENSE` in that directory) |
| `tools/oxlint/anti-slop.manifest.json` | Generated by `tools/vendor_manifest.py` (`make vendor-manifest`): the upstream, the license, every vendored file with its sha256, and the paths left out | first-party record of the row above |

No registry manifest covers the anti-slop copy, so `anti-slop.manifest.json`
records it, and a re-vendor or a local edit that skips the manifest fails the
test suite. The upstream rule tests are left out, and the manifest names them
as excluded: they import `oxlint/plugins-dev`, a subpath no declared dependency
provides, and nothing here runs TypeScript tests. To re-vendor, replace the
directory from upstream, run `make vendor-manifest`, then
`make web-lint` to confirm the rule set still passes.

---

## License

MIT

The wheel also bundles the third-party code listed above, with its grants in
[`NOTICE`](https://github.com/maci0/recoverage/blob/main/NOTICE).
