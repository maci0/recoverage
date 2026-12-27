# AGENTS.md: recoverage

## Overview

recoverage is a coverage dashboard for binary-matching decompilation projects.
Normal mode reads canonical Rebrew project inputs through
`rebrew.coverage.project.load_project_coverage`; no generated coverage directory
or `db_dir` setting is needed. Source bindings, binary sections, inventory,
metadata, link evidence and durable status history feed one immutable model.

`RECOVERAGE_SNAPSHOTS` explicitly selects portable/offline exports written by
`rebrew coverage export --output <directory>`. Only portable mode uses the document
parse cache and backup/restore. `regen` and `serve --regen` refresh live views
without writing coverage files; portable exports are read-only. For live services, set the
working directory inside the project. Metadata writes always use Rebrew owners;
never hand-edit managed stores or restore snapshots over canonical metadata.

Before retiring old generated snapshots, preview and run
`rebrew coverage import-history --snapshots <directory> --dry-run`, then repeat
without `--dry-run`. Preserve configured inventory files even under `db/`.

## Project structure

```
recoverage/
├── pyproject.toml          # Package config, entry point: recoverage
├── build-constraints.txt   # Exact pin for the PEP 517 backend (uv.lock does not cover it)
├── MANIFEST.in             # What the sdist carries: the backend pin, the man page and the
│                           #   changelog; not the test suite, not the generated egg-info
├── man/recoverage.1       # Man page for the console script; installed by the wheel through
│                           #   [tool.setuptools.data-files] (share/man/man1)
├── README.md               # User-facing docs
├── CHANGELOG.md            # Release history
├── CONTRIBUTING.md         # Bootstrap, edit-test loop, local/CI parity table
├── Makefile                # Contributor targets (`make help`); wraps the CI commands
├── LICENSE                  # MIT
├── NOTICE                   # Grants for the third-party browser assets bundled in the wheel
├── SECURITY.md             # Supported version line and where a report goes
├── package.json            # bun scripts: lint, build:web, dev:web, typecheck:web
├── .env.example            # Every deployment RECOVERAGE_* setting, commented, with the default the
│                           #   server uses; the starting point for a unit file or a container spec.
│                           #   It leaves out the eight RECOVERAGE_REQUIRE_* and DEV_API test settings
│                           #   in config.KNOWN_VARS. tests/test_config.py (TestEnvExample) checks it
│                           #   against config.KNOWN_VARS and the module's defaults
├── web/                    # frontend sources: vite.config.ts + app/ (Preact + Tailwind)
│                           #   app/system/ is a verbatim copy of ai.relumea.brand's src/system
│                           #   (tokens.css, icons/Icon.tsx, icons/paths.ts): never edit it,
│                           #   re-copy after an upstream change
├── components.json         # shadcn config; @shadcn/lint reads the token set from the
│                           #   stylesheet it names (web/app/index.css)
├── .yamllint.yaml          # yamllint config for .github/ (document-start, 100 cols)
├── oxlint.config.ts        # JS/TS lint config (see the tooling notes below)
├── biome.json              # Biome config for the HTML/CSS gate (tools/lint_html.py reads it)
├── brand-source.json       # upstream commit + sha256 for each verbatim relumea-brand copy
│                           #   under web/app/system/ (held by tests/test_supply_chain.py)
├── .github/
│   ├── actions/sibling-rebrew/action.yml  # composite step: caches the sibling checkout, runs
│   │                        #   tools/ci_clone_rebrew.sh
│   ├── actions/uv-sync/action.yml  # composite step: every CI sync runs uv_sync.sh beside it
│   │                        #   (retries; `make setup`/`test-browser` share the script)
│   └── workflows/ci.yml     # lint, web-lint, test matrix, build, smoke, sbom
├── docs/                   # Current docs and the README screenshots
│   ├── DESIGN.md           # Architecture and design decisions
│   ├── DESIGN_PRINCIPLES.md  # Operating philosophies
│   ├── REFERENCE.md        # CLI, configuration, HTTP API and WSGI hosting reference
│   ├── USER_STORIES.md     # User stories with acceptance criteria
│   ├── THREAT_MODEL.md     # Attack surface, trust boundaries, risk ranking
│   ├── UPGRADING.md        # Before/after for every major that broke a consumer
│   ├── ideas.md            # Future improvement ideas
│   ├── RECOVERY.md         # Backup/restore runbook: what state exists, RPO/RTO, the
│   │                        #   restore drill
│   ├── archive/            # Dated logs moved out of current docs (threat model review log)
│   ├── mascot-*.png       # The raccoon detective the README shows, for a light and a dark page
│   ├── mascot.jpg         # The same, for the READMEs of releases up to 12.5.3
│   └── *.png               # Screenshots for the README
├── tools/                  # lint_html.py, smoke.py, payload_budget.py, backup_drill.py,
│                           # _serve_harness.py, oxlint/, ci_clone_rebrew.sh,
│                           # gen_full_fold.py (writes the SPA FULL_FOLD table),
│                           # flatten_rikalabs_strict.py, normalize_sdist.py,
│                           # normalize_wheel.py, check_wheel_assets.py, vendor_manifest.py,
│                           # bundled_js_inventory.py, license_inventory.py,
│                           # summarize_pytest_junit.py (JUnit summary for make test/CI),
│                           # _publish_lock.py (shared publish lock for gen_full_fold.py
│                           #   and flatten_rikalabs_strict.py)
├── tests/
│   ├── conftest.py           # Shared fixtures (WSGI request helpers, session document build)
│   ├── coverage_fixture.py   # Builders for synthetic coverage documents, and the shared
│   │                         #   document set `build_synthetic_coverage` writes
│   ├── test_build.py          # Artifact build: shipped files, the man page, reproducible bytes
│   ├── test_api.py           # API validation, security, injection-spelling tests
│   ├── test_cli.py           # CSV export, formatting, edge case tests
│   ├── test_ops.py           # The backend op worker: gate/export replies, refusals, target
│   │                         #   resolution, workspace confinement, project override
│   ├── test_ops_retained.py  # Retained-input ops: staged files/binary, coverage envelope
│   ├── test_ops_serve.py     # `ops serve`: HTTP dispatch, token, Host allow-list, concurrency
│   ├── test_clispec.py       # clispec 0.3 document for the CLI (`recoverage schema`)
│   ├── test_coverage_input.py # Coverage envelope binds a closed set of staged inputs
│   ├── test_coverage_map_once.py # A block selection reuses the opened file's coverage map
│   ├── test_opened_file_etag.py # An opened source file's ETag is hashed once, until bytes change
│   ├── test_target_files.py  # `/files/<target>/` routes preserve project + per-target containment
│   ├── test_lifecycle.py     # Lifecycle: live refresh, browser-opener reaping
│   ├── test_paths.py         # Coverage directory resolution tests
│   ├── test_documents.py     # Per-document reload, the persisted parse, the cold herd
│   ├── test_backup.py        # Backup/restore: verification, all-or-nothing, the rollback refusal
│   ├── test_config.py        # RECOVERAGE_* env: parsing, precedence, fail-fast
│   ├── test_server.py        # Compression, encoding, snapshot, path helper tests
│   ├── test_serve_harness.py # Shared serve harness (builds the sample coverage, boots the server)
│   ├── test_lint_html.py     # Biome gate diagnostics and runner failures
│   ├── test_potato.py        # Potato Mode unit tests
│   ├── test_perf.py          # Deterministic perf gates (work counters, not wall clock)
│   ├── test_metrics.py       # Request id, RED counters, slow-request log line
│   ├── test_release.py       # Release contract: version, changelog, declared floors,
│   │                         #   the upgrade guide's coverage of the breaking majors,
│   │                         #   the public-surface baseline the removals are read against
│   ├── public_surface.txt    # The package's public module-level surface at the last
│   │                         #   release that shipped with no unrecorded removal
│   ├── public_floors.txt     # Declared dependency floors at that release, read against
│   │                         #   the changelog by test_release.py
│   ├── fixtures/             # Binary fixtures (coverage/, dispatch/, replication/)
│   ├── test_supply_chain.py  # Pin contracts: rebrew tag/SHA, one clone mechanism, preset
│   │                         #   license, declared-vs-imported deps, npm lock pin + integrity,
│   │                         #   bundled-asset grants
│   ├── test_fuzz.py          # Seeded mutation campaigns over the untrusted-input surfaces
│   ├── test_concurrency.py   # Barrier-driven races: /data single flight, cache invalidation
│   │                         #   under load, counter balance, the admission cap, the auth window
│   ├── test_import_graph.py  # In-package import graph: level order + acyclicity
│   ├── test_summarize_pytest_junit.py # JUnit summarizer: declared counts vs testcase elements
│   ├── test_frontend_import_graph.py  # web/app import graph: directory levels + acyclicity
│   └── test_playwright.py    # Browser integration tests
└── src/recoverage/
    ├── __init__.py
    ├── __main__.py          # python -m recoverage
    ├── _paths.py            # Live project or explicit portable snapshot resolution
    ├── documents.py         # Live-project adapter; portable documents use a persisted XDG parse cache
    ├── backup.py            # Verified backup/restore of explicitly selected portable exports
    │                        #   Canonical metadata/history belongs to the Rebrew project;
    │                        #   archived exports retain only the facts/evidence they contain.
    ├── config.py            # RECOVERAGE_* env: flag defaults, validation, startup banner
    ├── devserver.py         # WSGI serving stack serve() binds: threading server + its IPv6
    │                        #   class, keep-alive handlers, admission cap + socket deadline
    │                        #   (RECOVERAGE_MAX_CONNECTIONS/CLIENT_TIMEOUT)
    ├── clock.py             # The one time source (monotonic / wall-clock) the request path reads
    ├── logging_setup.py     # The one log shape: layout, clock-stamped filter, structured
    │                        #   formatter, quiet-once-spent stderr handler (level 0;
    │                        #   cli and ops both read it, so neither reaches into the other)
    ├── logfmt.py            # Compatibility re-export of logging_setup (identical objects)
    ├── clispec.py           # clispec 0.3 document for the CLI (`recoverage schema`)
    ├── status_colors.py     # Shared status colors (relumea-brand copy)
    ├── metrics.py           # In-process counters: RED requests (REQUESTS) + regen (REGEN), read by /api/health
    ├── reporting.py         # Rows, CSV/Markdown escaping, export rendering and gate verdicts,
    │                        #   shared by `export`/`check` and the op worker
    ├── ops.py               # The backend's recoverage ops (`ops call <op>` / `ops serve`):
    │                        #   JSON request on stdin, JSON reply on stdout, target named by
    │                        #   binary SHA-256
    ├── cli.py               # Typer CLI entry point (serve, stats, export, check, ops, regen,
    │                        #   backup, restore, verify, verify-backups, check-backup, restore-drill, open, config, schema)
    ├── server.py            # Bottle app, shared helpers & compression
    ├── disasm.py            # Capstone disassembly (optional extra): loadability probe,
    │                        #   per-thread Cs per image width (read off the PE/ELF
    │                        #   container header), memo
    ├── regen.py             # Read-only live coverage refresh through Rebrew
    ├── api.py               # REST API routes (/api/*)
    ├── ui.py                # UI routes (/, static files)
    ├── potato.py            # Potato Mode renderer + the /potato route
    ├── webapp.py            # Composition root: imports api+ui+potato so app has every route
    ├── py.typed             # PEP 561 marker (empty; ships in the wheel/sdist)
    └── assets/
        ├── index.html       # SPA shell
        ├── style.css        # built Tailwind output, generated, never hand-edited
        ├── print.css        # Print stylesheet
        ├── app.js           # built bundle, generated, never hand-edited
        ├── highlight.js     # the standalone highlighter, a second build (`web/build.ts`):
        │                    #   app.js is an IIFE, so it cannot code-split the grammars out
        ├── archivo.woff2    # brand fonts (OFL, credited in NOTICE), committed as-is
        ├── archivo-display.woff2  # wordmark, titles and the headline figure
        ├── national-park.woff2    # engraved legends
        ├── jetbrains-mono.woff2
        ├── *-ext.woff2      # accented letters for each of the four, fetched only when a page prints one
        ├── og-image.svg     # social-preview image, committed as-is (not a Vite output)
        └── favicon.svg      # the relumea mark
```

Frontend lint (bun and Node.js, see `bun run lint:js` and `bun run lint:html`):
`oxlint.config.ts` is the JS/TS config and `tools/lint_html.py` runs pinned
Biome over the shipped HTML/CSS and rendered pages. The runner verifies the
HTML, CSS and embedded-CSS paths with planted diagnostics, and checks the
doctype, title, and duplicate IDs. The served Potato pages keep their keyboard
shortcuts and graphical links with accessible names. `tools/oxlint/anti-slop/`
is a vendored upstream copy to keep in sync. `@shadcn/lint` runs as an oxlint
plugin and refuses raw colours, arbitrary values, inline styles and classes
outside the relumea token set. The allowlist names hook classes that carry no
style. `tests/test_lint_html.py` verifies checker startup and failure statuses.
`lint:js` runs oxlint with
`--deny-warnings --report-unused-disable-directives`, so an
`oxlint-disable-next-line` whose rule no longer reports fails the run.
`tests/test_supply_chain.py` (`TestFrontendAnalysisIsEnforced`) checks both flags.

`tools/oxlint/rikalabs-strict.json` is generated. Never edit it by hand: bump
`@rikalabs/oxlint-standards`, then run `make regen-oxlint` (which wraps
`tools/flatten_rikalabs_strict.py` and the `bun install` it reads `node_modules`
from). The script's docstring and `oxlint.config.ts` give the reasons for that
preset. No registry manifest covers the vendored plugin, so
`tools/vendor_manifest.py` writes `tools/oxlint/anti-slop.manifest.json`
(upstream, license, every file with its sha256, the excluded paths), and
`tests/test_supply_chain.py` fails when the tree and that record disagree. To
re-vendor, replace the directory, run `make vendor-manifest`, then
`make web-lint`.

## Commands

`make help` lists the contributor targets. Every one wraps the exact command
CI runs; `make all` is the local mirror of the whole pipeline.

```bash
# Bootstrap (clean clone; Rebrew is a hash-pinned public release archive)
make setup                  # uv sync --locked --extra dev
make build                  # wheel + sdist into dist/, reproducibly
uv sync --locked --extra dev --extra playwright   # browser tests: playwright, pytest-playwright

# Checks. Every recipe runs the tool as a module of the locked interpreter
# with the dev extra synced (`uv run --frozen --extra dev python -m <tool>`),
# never the bare name: without the extra, `uv run` installs the runtime
# packages only and `python -m pytest` dies with "No module named pytest",
# while a bare `uv run ruff` falls back to whatever is on PATH. `--locked` on
# the sync, `--frozen` on every run: only the sync re-checks that uv.lock
# matches pyproject.toml, so a dependency edit that skipped `uv lock` fails
# at `make setup` / `make all`; a `--locked` run would re-check on every call
# and revalidate the release-URL artifacts, whose downloads GitHub's release
# storage answers 501 unreliably. `tests/test_supply_chain.py` pins the flags
# in the Makefile and in every ci.yml job. `uv export --frozen` reads the same
# committed lock.
make test                   # uv run --frozen --extra dev python -m pytest tests/ -v --ignore=tests/test_playwright.py
make test-one T=tests/test_api.py  # one file or pytest node id (FLAGS="-k name" narrows it)
make fuzz                  # the seeded fuzz campaigns (SEED=, ITERATIONS= widen one)
make test-browser          # uv sync --locked --extra dev --extra playwright, the
                            #   chromium install, then pytest tests/test_playwright.py
make check-bundle-clean    # rebuild web/ and fail if a tracked asset changed
make lint                   # uv run --frozen --extra dev python -m ruff check src/ tests/ tools/
make type-check             # uv run --frozen --extra dev ty check (src/ + tools/ + the annotated test modules, strict)
make format-check           # uv run --frozen --extra dev python -m ruff format --check src/ tests/ tools/
make format                 # uv run --frozen --extra dev python -m ruff format (writes)
make shell-lint             # shellcheck --severity=style -x tools/*.sh .github/actions/*/*.sh (needs shellcheck 0.9.0 on PATH)
make yaml-lint              # yamllint -c .yamllint.yaml .github/ .yamllint.yaml renovate.json (needs yamllint 1.33.0 on PATH)
make web-build              # bun install --frozen-lockfile && bun run build:web (the dashboard bundle)
make web-dev                # bun install --frozen-lockfile && bun run dev:web (the frontend edit loop)
make web-lint               # bun install --frozen-lockfile && bun run lint
make typecheck-web          # bun install --frozen-lockfile && bun run typecheck:web (bun check)
make smoke                  # uv run --frozen --extra dev python tools/smoke.py
make payload-budget         # the inlined shell's size at each static encoding, which the
                            #   payload budget in docs/DESIGN.md quotes
make smoke-fail             # same, against a deliberately corrupt db: must report itself degraded
make backup-drill           # write a verified archive, drill-restore it, read it back (CI smoke job)
make regen-full-fold        # regenerate the SPA FULL_FOLD table in web/app/lib/format.ts
make browser-sbom           # the npm packages compiled into the shipped browser
                            #   assets, with the version and digest bun.lock pinned
                            #   (the sbom job uploads this as recoverage-browser-sbom)
make browser-sbom-spdx      # the same rows as an SPDX 2.3 document, which is the
                            #   shape a vulnerability scanner ingests
                            #   (recoverage-browser-spdx)
make python-sbom            # the resolved Python tree (uv.lock, every extra, hashed)
                            #   plus the rebrew pin: the sbom job's other artifact
make license-inventory      # the license every package the resolved tree
                            #   installs is under, and a refusal for anything
                            #   not permissive (tools/license_inventory.py)
make all                    # every check CI runs, one command

# Frontend lint detail (requires bun and Node.js on PATH; no Java)
bun run lint                # oxlint (Rika-Labs strict preset + vendored anti-slop) + Biome HTML/CSS
bun run lint:js             # oxlint only (warnings fail, unused directives reported)
bun run lint:html           # Biome: static assets + served pages (SPA shell, Potato Mode)
bun run typecheck:web       # bun check over web/tsconfig.json (strict)

# Runtime (inside the synced env)
uv sync --extra dev --extra capstone
uv run recoverage                     # same as `serve` (main() appends the subcommand to a bare argv)
uv run recoverage serve             # start dashboard on :8001
uv run recoverage serve --port 9000 # custom port
uv run recoverage serve --regen     # refresh live project inputs first
uv run recoverage serve --no-open   # don't auto-open browser
uv run recoverage serve --cors      # enable CORS processing (allowlist origins with --cors-origin)
uv run recoverage config            # print the RECOVERAGE_* settings serve resolves, no listener (same gate as serve)
uv run recoverage regen             # refresh the live view without writing coverage files
RECOVERAGE_SNAPSHOTS=/absolute/path/to/snapshots uv run recoverage backup
RECOVERAGE_SNAPSHOTS=/absolute/path/to/snapshots uv run recoverage restore ARCHIVE
uv run recoverage verify ARCHIVE  # check backup vs manifest, no restore
uv run recoverage verify-backups DIRECTORY  # verify every stamped archive in a directory
uv run recoverage check-backup DIRECTORY    # refuse if no fresh stamped backup (25h default)
uv run recoverage restore-drill ARCHIVE --into DIR  # prove an archive restores into a fresh drill directory
# Archive/restore portable exports; never canonical metadata.
uv run recoverage open              # open the dashboard in a browser
uv run recoverage --install-completion  # shell completion for the CLI
uv run recoverage stats             # print coverage stats
uv run recoverage export --format csv  # export coverage data
uv run recoverage check --min-coverage 60  # CI gate
uv run recoverage schema                  # clispec 0.3 document, no project
uv run recoverage ops call <op>           # backend op worker (JSON on stdin, reply on stdout)
uv run recoverage ops serve               # ops worker over HTTP (token-gated)

# Browser tests
uv sync --locked --extra dev --extra playwright && uv run playwright install chromium
uv run --frozen --extra dev python -m pytest tests/test_playwright.py
```

Normal syncs install the public hash-pinned Rebrew release archive from
`pyproject.toml`. `tools/ci_clone_rebrew.sh` and `make clone-rebrew` are optional
upstream development tooling: the helper verifies the source tag and commit
and refuses to overwrite uncommitted work. To test a chosen local checkout,
use `uv pip install --editable ../rebrew` followed by `uv run --no-sync ...`.
A normal sync restores the public release archive; never commit an editable path override.

On normal GIL CPython 3.15, glibc, linux x86_64, `[tool.uv]
override-dependencies` selects the published python-flirt 0.10.2+relumea.1
manylinux wheel, and `uv sync` reapplies that selection. The marker is
`python_version == '3.15'` plus platform and interpreter, so 3.16 does not
take the cp315 wheel. It cannot name glibc or the free-threaded ABI: musl
and 3.15t are not qualified. Every other resolution uses the maintained
sdist from the same release, not the PyPI 0.10.2 wheels.

## CI

`.github/workflows/ci.yml` runs on pushes to `main` and pull requests
against it. A `concurrency` group cancels superseded PR-branch runs but never a
`main` run, and each job has a `timeout-minutes`, so a hung server test does not
hold a runner for six hours.

Every job uses the same public release archive URL and SHA-256 declared in
`pyproject.toml` and recorded by `uv.lock`; no CI job needs a sibling checkout.
The optional clone helper retains the corresponding source tag/full commit for
upstream development and the source provenance appended to the Python SBOM.
`tests/test_supply_chain.py` checks the wheel URL/hash, lock, source tag/commit,
and the absence of default path or editable dependencies.

The `sbom` job also lists the packages in the browser bundle, which `uv.lock` and
therefore `uv export` do not cover. `make web-build` compiles preact,
highlight.js, tailwindcss, clsx and class-variance-authority into
`src/recoverage/assets/`, which `package-data` globs into the wheel. The job runs
`tools/bundled_js_inventory.py` (standard library only, so it uses `setup-python`
without a synced environment) and uploads the result as
`recoverage-browser-sbom`. That tool's `SHIPPED` list is the one record of which
devDependencies reach a consumer and why. `tests/test_supply_chain.py`
(`TestBrowserBundleInventory`) checks it against `package.json`, `bun.lock`, the
Tailwind version in the committed `style.css` and `NOTICE`'s credit list, and
`make browser-sbom` prints it locally. A dependency that starts reaching the
bundle joins that list, `NOTICE` and the test class in the same change; one that
stops reaching it leaves all three.

The same rows are exported for scanners as an SPDX 2.3 JSON document
(`--format spdx`, uploaded as `recoverage-browser-spdx`). Each entry's license is
on its `Shipped` record beside the reason it ships. `created` comes from
`SOURCE_DATE_EPOCH`, which `make build` exports and the sbom job sets from the
commit's time, so two runs of one commit produce the same bytes. The wall clock is
the fallback, and a `SOURCE_DATE_EPOCH` that is not a timestamp is refused.
`tests/test_supply_chain.py` (`TestBrowserSpdxExport`) checks the fields an SPDX
reader requires, the versions `bun.lock` resolved, the digests it pinned, the
licenses `NOTICE` credits, and the reproducible stamp.

The interpreter is pinned in `.python-version` (3.15.2), which is what uv builds
the local venv from and what the lint, web-lint and smoke jobs run: their
`setup-python` steps take `python-version-file: .python-version`, and `bun`
comes from `package.json`'s `packageManager` through `bun-version-file`. No
job restates either version; `tests/test_supply_chain.py` fails if a literal
comes back. The test matrix uses the selected 3.15 patch; its `include` entries name 3.15.2
because make is not part of the Windows runner's toolchain, so that job spells
out the pytest command instead of calling `make test`.

Every third-party action is a 40-hex commit with a trailing `# vX.Y.Z` naming
the tag it came from. `tests/test_supply_chain.py` (`TestActionsArePinned`) fails
a mutable `@v7` or a bare SHA, because a tag can move and two runs of one commit
could then execute different code. The comment makes a Dependabot bump
reviewable. The same class requires `persist-credentials: false` on every
`actions/checkout`: checkout otherwise leaves the job's token in `.git/config`,
every step in these workflows runs project code, and no job pushes.

Two bots update this tree, one per ecosystem. `renovate.json` reads
`pyproject.toml` and `bun.lock` (Dependabot aborts on both; `bun.lock` has no
`package-lock.json` beside it), and `.github/dependabot.yml` owns the actions.
`tests/test_supply_chain.py` (`TestUpdateBots`) checks the split from both sides,
because an overlap would open two PRs against one pin.

A Linux job names its runner image (`ubuntu-24.04`), never `ubuntu-latest`, and
`tests/test_supply_chain.py` (`TestToolchainPins`) fails the moving label. The
image still supplies `diffoscope`, which the `build` job calls when two builds
disagree, and an image update could otherwise change the pipeline with no commit
to review. The `lint` job fetches `shellcheck` and `yamllint` at versions pinned
by hash. The macOS and Windows matrix entries name `macos-15` and `windows-2025`
for the same reason: a moving label would change the platform under test.

## Releases

`tests/test_release.py` enforces this policy.

- `src/recoverage/__init__.py` `__version__` is the single source of truth;
  `pyproject.toml` reads it via `[tool.setuptools.dynamic]`. Bump it in the
  release commit, never before, and never in a feature commit. The man page's
  `.TH` header repeats it, because `man(1)` prints it and no build step rewrites
  it. The release commit bumps both, and `tests/test_release.py`
  (`TestShippedArtifactsNameTheVersion`) fails when they disagree.
- `CHANGELOG.md` follows Keep a Changelog. Every released version gets a
  `## [X.Y.Z] - YYYY-MM-DD` section directly below `[Unreleased]`, whose entries
  are grouped `Added` / `Breaking` / `Changed` / `Deprecated` / `Fixed` /
  `Removed` / `Security` and written for a user.
- An entry belongs under `[Unreleased]` until the commit that ships it is
  tagged. Adding a later fix to a released section misreports what the tag
  contains.
- A `### Breaking` entry also gets a section in `docs/UPGRADING.md`, written
  while the change is still under `[Unreleased]`: the before, the after, and
  what the reader has to change. `tests/test_release.py`
  (`TestUpgradeGuideCoversEveryMajor`) fails when a major ships a breaking change
  without one. The guide's per-release headings use the changelog's own
  `## [X.Y.Z]` spellings, so the release commit renames `[Unreleased]` to the
  version it ships as and has no second list to update.
- A raised `requires-python` or dependency floor goes in the notes of the
  release that raises it, with the reason. It is a breaking change for whoever is
  still on the old version.
- SemVer: a change to a public HTTP response field, a CLI flag, or a function
  another module imports is breaking and needs a major. A new section or
  endpoint is a minor. Anything else is a patch.
  `tests/test_release.py::TestBreakingEntriesMatchTheVersionBump` fails when a
  shipped section has a `### Breaking` group without the bump, and a self-test in
  the same class runs the check on a synthetic minor. The check reads the
  changelog, so it cannot see a breaking change filed under another group, as
  1.5.0 did when it dropped the `id` key from the served cell objects under
  `Changed`; that entry says so now. The Unreleased section is published verbatim
  under the version, so it holds no release bookkeeping such as "tag this as
  2.0.0".
- An explicitly selected runtime migration is an exception to the major-release
  rule. The maintainer released the Python 3.14 floor as 8.5.0 and the Python 3.15
  floor as 8.6.0, both minor releases.
- `tests/public_surface.txt` lists the package's public module-level names
  (functions, classes and module-level assignments that do not start with `_`) as
  of the last release that shipped with no unrecorded removal.
  `tests/test_release.py::TestPublicSurfaceChangesAreRecorded` fails when a name
  in it is gone and no `Removed` or `Breaking` entry names that symbol. It exists
  because `CONTRIBUTING.md` gives a refactor no changelog entry, so an importer
  could hit an `AttributeError` the release notes do not mention, as with six
  constants removed from `potato.py`. Adding a name needs neither an entry nor a
  baseline edit. The release commit rewrites the baseline, beside the entry that
  records what it dropped. A name that only this tree imports is private whatever
  its spelling, so prefix it with `_` instead of recording it.
- The release commit is `chore: release X.Y.Z` and the tag is `vX.Y.Z`;
  both land together, and neither is re-cut.
- `rebrew` is a hard runtime dependency pinned to a public GitHub wheel with
  its SHA-256 in Requires-Dist. Publish and verify that artifact before
  Recoverage. Release through GitHub assets; a PyPI publisher must first
  replace direct dependencies with resolvable registry requirements.

## API endpoints

| Path | Method | Description |
|------|--------|-------------|
| `/` | GET | Main SPA dashboard (the bundle inlined) |
| `/index.html` | GET | Same document, for a URL that names it |
| `/files/<target>/source/<filepath:path>` | GET | A file under the selected target's configured, project-contained source root |
| `/files/<target>/binary` | GET | The selected target's configured, project-contained binary |
| `/src/<filepath:path>` | GET | A file under the project's fixed `src/` tree |
| `/original/<filepath:path>` | GET | A file under the project's fixed `original/` tree |
| `/<filename:app.js, style.css, print.css, favicon.svg, og-image.svg, highlight.js, archivo.woff2, archivo-display.woff2, national-park.woff2, jetbrains-mono.woff2, or one of those four fonts with -ext>` | GET | The packaged static assets, one-hour `Cache-Control` with a strong `ETag`. `highlight.js` is the second Vite build: the dashboard bundle is an IIFE and cannot code-split |
| `/potato` | GET | Potato Mode (pure-HTML fallback) |
| `/api/health` | GET | Server version, the settings the process resolved, DB info, installed extras, request/regen/stream/connection counters, cache hit-miss |
| `/api/targets` | GET | Configured/readable targets plus `unreadable` entries for failed live targets or unreadable portable documents (ETag-revalidating) |
| `/api/targets/<target>/stats` | GET | Per-section coverage stats (ETag-revalidating) |
| `/api/targets/<target>/data` | GET | Full section + cell data. `?section=` narrows the cells (siblings omit the key); `?index=0` omits `search_index`, which the SPA holds already, so a section switch does not re-send it (`index` is a flag: `0`, `1` or absent, anything else a 400); `?cells=0` omits every section's cells for the index-only request that already holds them (same flag contract) |
| `/api/targets/<target>/functions` | GET | Paginated function list (`?status=` takes rebrew's status vocabulary; anything else is a 400). ETag-revalidating like `/stats` and `/data`: every parameter that shapes the page is in the validator |
| `/api/targets/<target>/functions` | POST | Batch lookup: `{"vas": [...]}` → function/global details in input order (`application/json`, else 415) |
| `/api/targets/<target>/functions/<va>` | GET | Function/global detail (ETag-revalidating: the tag names the snapshot, the target and the requested spelling) |
| `/api/targets/<target>/asm` | GET | Disassembly (requires capstone). `?size=` is capped at `_MAX_SLICE_SIZE` and at what the section holds from `?va=`, so a va at the section's tail cannot read the next section's bytes |
| `/api/targets/<target>/sections/<section>/bytes` | GET | Raw byte slice (`?offset=&size=`; `?size=` is capped at `_MAX_SLICE_SIZE` and at what the section holds from `?offset=`) |
| `/api/events` | GET | Server-Sent Events: `db-updated` when the live view or selected portable exports change (SPA auto-refresh) |
| `/api/regen` | POST | Refresh live project inputs (localhost only, cooldown/single-flight and optional `Idempotency-Key` replay); refuses portable mode and writes no coverage files |

### Search folding

Both sides of a search fold the same way. In Python, `server.fold_text` is NFC
composition plus `str.casefold`, and `server.fold_match` is the substring test the
API list, the Potato list and the name lookup run every column through. The SPA
folds through `format.foldForSearch` (the `foldedIndex` and `matchedNames` memos in
`web/app/App.tsx`): the same NFC composition, `toLowerCase`, and the `FULL_FOLD`
table for the expansions `casefold` has and JavaScript does not.

`tools/gen_full_fold.py` generates that table, and nothing else may write it. It
holds every code point where `toLowerCase` and `str.casefold` disagree; a missing
one is a row the API lists while the SPA reports "0 matches" (`µ`, MICRO SIGN,
against `μ`, GREEK SMALL MU, or `ſ` against `s`, both of which occur in firmware
symbols). `tests/test_server.py`
(`test_the_spa_fold_expansions_cover_every_casefold`) checks the shipped table
against `str.casefold` over every scalar code point, because a check that takes its
cases from the table would pass a half-empty one.

One key is a combining mark: U+0345 COMBINING GREEK YPOGEGRAMMENI, which
`toLowerCase` leaves alone and `casefold` rewrites to U+03B9. After a base
character in a character class it reads as a grapheme cluster, which oxlint's
`no-misleading-character-class` reports, for the escaped spelling too. The
generator therefore emits keys with a nonzero combining class first. A class is a
set, so the order changes no match, and
`test_the_spa_fold_pattern_matches_the_table_exactly` compares it as a set.

One difference remains: at 28 code points JavaScript's `toLowerCase` applies a
SpecialCasing composition that Python's `str.lower` does not (`꟎` U+A7CE lowers to
`꟏` in the browser only). No table entry can repair that, because the browser never
presents the character the key would name.

The rows are folded once per index: `foldedIndex` is keyed on `searchIndex` alone,
and `matchedNames` runs a substring test over the folded rows. A new search column
joins `foldedIndex`, and a new fold goes through `foldForSearch`
(`tests/test_server.py`, `TestSpaSearchFoldsLikeTheServer`).

## Data pipeline

1. Normal project mode calls `rebrew.coverage.project.load_project_coverage`.
   The shared catalog derives functions/data/grid cells directly from canonical
   inputs. Input versions invalidate cached views; failures remain target-scoped.
   Comparison history is stored atomically with STATUS in function metadata.
   `regen` / `POST /api/regen` force a refresh and write no coverage files (the only file written is the cross-process regen lock).
2. `RECOVERAGE_SNAPSHOTS` selects portable exports explicitly; only this mode
   uses TOML parse persistence and backup/restore. No compiler is needed to read
   either mode. Export directories are caller-selected, never project config.

### Buckets and percentages

- `server.bucket_row` is the one mapping from a section's cells to the served
  bucket dict: `total_cells`, the state counts, and `other`, the producer's
  catch-all, always emitted so the buckets add up to `total_cells`. `/stats`,
  `/data` and the Potato map header read it. It returns a `dict()` copy of
  `Section.bucket_counts`, which rebrew derived at load. `server.section_summary`
  reads `Section.buckets`, `Section.covered_bytes` and `Section.bucket_counts`,
  and `_summary` reads the `.text` section's. Walking the cells again would cost
  2-6 ms on a 40k-cell `.text`, once per `/stats`, `/data` and Potato render.
- A cell-state vocabulary change lands in rebrew's
  `rebrew.coverage.toml.BUCKET_OF_STATE` first. `server._BUCKET_FOLD` is grouped
  from it, and the `other` states come from rebrew's public
  `rebrew.coverage.db.KNOWN_CELL_STATES`. Do not copy either by hand: with a copy,
  a state rebrew adds would count in `Section.covered_bytes` and in no bucket. A
  rename in rebrew fails this import. `tests/test_server.py`
  (`TestBucketReconciliation`) checks the counts against an independent per-cell
  walk and the vocabulary against a literal in the test.
- `server.coverage_pct(covered, total)` renders every covered-byte ratio:
  `summary.coveragePercent`, the per-section `coverage_pct` and
  `potato._section_pct`. It floors to two decimals through rebrew's `floor_pct`,
  because these figures must not round up (999,997 of 1,000,000 bytes is not
  100%). `check` compares the unrounded ratio and quotes this one, so a FAIL line
  cannot read "coverage 100.00% < 100.00%". A new percentage over the same counts
  calls the helper and never `round`.
- The `stats` table, the Markdown export and Potato's map header print one decimal
  through `server.pct_1dp`, which floors the two-decimal figure again;
  `"%.1f" % 99.99` is `"100.0"`.
- The SPA's `StatsStrip` (`web/app/components/StatsStrip.tsx`) renders the served
  `summary.coveragePercent` and the section's `coverage_pct`, and never divides its
  own counts. Its pills come from the `STATE_FILTERS` table in
  `web/app/states.ts`. Every number the SPA prints goes through `format.percent1`
  (the counterpart of `pct_1dp`) or `format.count` (`web/app/lib/format.ts`), never
  through `toFixed` or a bare `String(...)`. Both use `toLocaleString`, so a figure
  has the reader's own separators.
- The two similarity figures (`functions.similarity` and
  `verify_results.similarity`) are fractions from 0 to 1. Potato Mode scales and
  floors them through `potato._similarity_pct`, which also leaves a non-finite
  stored value alone, since `pct_1dp` reaches `math.floor`, which raises on NaN.
  The SPA uses `format.similarityPct`, which also refuses a value the document
  spelled as another type: `_plain` passes a string through, and `"87.3" * 100` is
  8730. A new display of either column calls one of the two.
- `server._plain` turns a non-finite float read from a document into `null`,
  because `json.dumps` writes `NaN` and `Infinity`, which the SPA's `JSON.parse`
  rejects along with the whole payload. Every document-derived number in a
  response goes through it. The fuzz campaign in `tests/test_fuzz.py`
  (`TestCoverageDocumentContents`) fails a number served raw.
- The document does not store the catalog's `summary`. `server._summary` rebuilds
  it from the stored cells and functions, and `/stats` and `/data` serve it, so a
  change there changes a served payload. Its byte figures come from
  `Section.buckets` and `Section.covered_bytes`, which rebrew derives in
  `__post_init__`. Do not derive "every state but `none` counts as covered" again
  here: `summary.coveredBytes` and `sections[..].covered_bytes` are in the same
  response and would drift apart. `server.DATA_MARKER_TYPES` likewise comes from
  rebrew's `DATA_KINDS`.
- A target the project config declares but no build has written is served from an
  empty snapshot (`server.coverage_for`). A document that exists but does not parse
  must stay distinguishable: it raises `CoverageTomlError`, which answers 503
  `db_unavailable` (`tests/test_server.py`,
  `TestUnreadableDocumentIsNotAnEmptyTarget`).

### What the dashboard shows

- Globals expose `owners`, `referenced_in`, `declared_in`, `storage_kind` and
  `backing` from Rebrew's shared inventory. Owner may be a source file,
  `library:object`, or linker import; backing views inherit storage ownership.
  Layout spans have no standalone owner. Legacy `files` is declaration
  provenance and must never be presented as owners. Missing roles stay unknown.
- The detail panel links a data or thunk block to its parent function.
- Function documentation in the dashboard and in Potato Mode comes only from
  dedicated Rebrew metadata (`note`/`blocker`). Never parse inline state comments
  or use source comments as a fallback, and never hide stored documentation because
  the source is unavailable.

## Dependencies

Required (`[project].dependencies`; `uv.lock` pins the resolved set):
- `bottle>=0.13,<1` (web server)
- `brotli>=1.1,<2` (Brotli compression)
- `rcssmin>=1.1,<2` (CSS minification)
- Rebrew (public GitHub release archive URL and SHA-256 pinned in `pyproject.toml`): shared
  live accounting, format-3 function metadata, source provenance and portable exports
- `rich>=15.0.0,<16` (terminal tables)
- `typer>=0.29.3,<1` (CLI framework)
- `zstandard>=0.22,<1` (Zstandard compression)

Optional extras:
- `capstone>=5.0.9,<6` (disassembly; floor matches rebrew's own capstone floor, which the extra's resolver intersection already enforced)
- `pygments>=2.21.0,<3` (Potato Mode syntax highlighting)
- `playwright` (browser tests: `playwright>=1.62,<2`, `pytest-playwright>=0.9.0,<1`; `tests/test_playwright.py` is excluded from the default `addopts`)

Dev extra (`.[dev]`, what CI installs): `ty==1.4.0`, `packaging>=26.3,<27`, `pytest>=9.1.1,<10`, `ruff>=0.16.7,<1`.

`src/recoverage/py.typed` is the PEP 561 marker and ships in both artifacts
through `[tool.setuptools.package-data]`, so a consumer's type checker sees the
annotations the ty gate enforces here. Keep it empty: content in it declares a
package partially typed (stubs only). `tests/test_build.py` (`TestTypingMarker`)
checks that it is in the tree and the manifest, because nothing at runtime reads
it and nobody here would notice it missing.

`rebrew` is a runtime import. Both normal uv syncs and the published wheel
resolve its hash-pinned public artifact. A sibling checkout is optional for
explicit upstream development only; it is never the default package source.

## Code style

### Building the distribution

- `make build` is the one command that produces the distribution. Never run a
  bare `uv build`. The result is reproducible: the target sets
  `SOURCE_DATE_EPOCH` (the commit's own date, or `FALLBACK_SOURCE_DATE_EPOCH`
  without git), `LC_ALL=C` and `TZ=UTC` around `uv build`, then runs
  `tools/normalize_wheel.py` and `tools/normalize_sdist.py`. `web-build` is a
  prerequisite that runs in its own shell, so it exports the same three values.
  setuptools stamps the wheel from `SOURCE_DATE_EPOCH`; the sdist normalizer
  fixes the working tree's mtimes, the building user, the archive order and the
  gzip header's wall clock. `tests/test_build.py` (`TestReproducibleBuild`)
  fails when the recipe stops exporting the stamp, when the default is the clock
  instead of the commit, or when a rebuild's bytes change.
- The recipe passes `--build-constraints build-constraints.txt`, because
  `uv.lock` does not cover the isolated PEP 517 environment and
  `setuptools>=84.0.0` in `pyproject.toml` is only a floor. That file has one
  exact `==` per backend; `tests/test_build.py` fails when a pin is not exact or
  is below the floor. `MANIFEST.in` puts it in the sdist, so an sdist rebuild
  uses the same pin, and prunes `tests/`, because distutils would otherwise ship
  `test_*.py` without `conftest.py` and `coverage_fixture.py`.
- The recipe passes `--clear`, because `uv build` does not empty `dist/` and a
  wheel from the previous version would be published beside the new one.
  `make build` also depends on `ensure-rebrew`, a compatibility alias for the uv
  preflight, because its last step syncs the public dependency environment.
- The `build` job in `.github/workflows/ci.yml` is the only CI job that produces
  the artifact, and it `needs: test`, so a failing suite never attaches a wheel.
  It builds twice, the second time from a copy of the tracked tree under a
  different path with `LC_ALL=C.UTF-8` and `TZ=Asia/Tokyo`. When the archives
  differ it fails, prints both hashes and adds `diffoscope`'s breakdown if the
  runner image has it (it does not today). Both builds export
  `SOURCE_DATE_EPOCH` from the commit timestamp, because the copy has no `.git`.
  The step removes every destination under `RUNNER_TEMP` before it extracts or
  links into it: that directory survives a retry or a self-hosted run, and a
  leftover file would show up as a false difference.

### The committed frontend bundle

- The dashboard frontend is `web/` (Vite, Preact, TypeScript, Tailwind CSS 4 and
  shadcn/ui components). `make web-build` builds it into `assets/app.js`,
  `assets/highlight.js` and `assets/style.css`. The built files are committed;
  never edit them by hand. `make build` runs the bundler before `uv build`.
- `make check-bundle-clean` fails when the build changed a tracked file under
  `src/recoverage/assets`. The CI build job runs it after its first build and
  `make all` runs it locally. The two-build comparison cannot find a stale
  commit, because both trees rebuild the same bytes from the same sources. The
  check reads `git status` and refuses a tree git cannot read, where the empty
  output would look like a clean bundle.
- The bundle's bytes depend on the bun version. `ensure-bun` reads the pin from
  `packageManager` in `package.json`, the one place it is written (`ci.yml`'s
  setup-bun reads the same field), and refuses a mismatch.
- `emptyOutDir` is off in `web/vite.config.ts`, because the assets directory
  also holds the hand-written `index.html`, `print.css` and `favicon.svg`.
  Nothing removes a stray file, and `pyproject.toml`'s `assets/*` glob would
  ship it. `BUNDLE_ASSETS` in the Makefile is therefore the list of shipped
  files, and a new file under `assets/` joins it in the same change. `build`
  refuses a file that is missing or not on the list before `uv build` runs.
  `tools/check_wheel_assets.py` gets the same list as `--asset` arguments and
  checks the finished wheel, because the glob, the sdist file list and
  `MANIFEST.in` all sit between the directory and the wheel.

### Python

- Python 3.15+, ruff for linting, ty for types, 100-character lines.
- Module-level imports are `lazy` (PEP 810) unless the module reads the name
  while loading (decorator, base class, default, class body, module statement)
  or imports it only for side effects. Tests stay eager.
- The type gate is `[tool.ty.rules]` in `pyproject.toml` over `src/recoverage`,
  `tools/` and the test modules in `[tool.ty.src] include`. Every stable rule ty
  ships is an `error` except the five that judge `Any`/`Unknown` values from
  untyped boundaries (`unsound-assignment`, `unsound-return`,
  `dynamic-function-decorator-return`, `redundant-condition-strict`,
  `truthiness-test-of-none-union`), which are named there with the reason.
- `unused-ignore-comment` and `unused-type-ignore-comment` are errors, so a
  `# ty: ignore[...]` whose diagnostic is gone fails `make type-check`.
  `blanket-ignore-comment` refuses an unscoped ignore.
- Narrow values from an untyped boundary (bottle's `headers.get` and
  `SimpleTemplate.render`, `brotli.compress`, `json.load`, `socket.getsockname`)
  with an explicit `cast` at the call.
- `tests/conftest.py`, `tests/coverage_fixture.py` and every test module in
  `[tool.ty.src] include` are type checked. The rest (`test_api`, `test_cli`,
  `test_fuzz`, `test_lifecycle`, `test_perf`, `test_playwright`, `test_potato`,
  `test_server`) are named with their reasons in `_UNTYPED_TEST_MODULES` in
  `tests/test_supply_chain.py` until their fixtures have annotations. Their
  `# type: ignore[...]` comments record what needed silencing.
  `TestPythonAnalysisIsEnforced::test_a_new_test_module_cannot_join_untyped`
  fails when a module under `tests/` is in neither list, or when an entry has no
  reason. A module that no longer needs its entry leaves the dict in the same
  change.
- The reason for each selected rule group, each individually named bandit or
  pylint code, and each per-file ignore is beside it in `[tool.ruff.lint]` and
  `[tool.ruff.lint.per-file-ignores]` in `pyproject.toml`. A code in the
  repo-wide `ignore` list stops reporting without any visible sign, so its
  reason is in a dict in `tests/test_supply_chain.py`
  (`TestPythonAnalysisIsEnforced::test_a_new_repo_wide_ignore_cannot_be_added_silently`).
  Edit that dict with the list.
- The bandit group is on for `src/` and `tools/`, including the S1xx checks for
  wildcard binds, hardcoded secrets, `/tmp` and urlopen. `tests/*` ignores them
  only because fixtures there assert the shapes those rules prevent, so a new
  S1xx finding under `src/` is a real one. S101 (assert) is included because
  `python -O` removes an assert from the request path. S603 and S607 (untrusted
  argv, partial process path) are off, with the reason in `pyproject.toml`. S608
  (string-built SQL) is on, since this package issues no SQL.
- Every process in this tree starts with `PYTHONHASHSEED` pinned, because
  CPython otherwise iterates a `set` or `frozenset` in a different order in
  every process and two runs of one seed cannot be compared. The seed is read
  before any import, so a fixture cannot set it. The Makefile exports
  `PYTHON_HASH_SEED`, and `ci.yml` declares it for the two jobs that start an
  interpreter without make: the test job, whose Windows runner has no make, and
  the sbom job, which runs `tools/bundled_js_inventory.py`. The values must
  agree (`tests/test_supply_chain.py`, `TestToolchainPins`, which finds those
  steps by their `python ` line). Pinning does not replace sorting: a collection
  that reaches output still gets `sorted()`.

### Request ids, counters and logs

- Every request has an id (`server._REQUEST_TLS`, sent as `X-Request-ID`,
  stamped on every log record by `server._RequestIdFilter`) and is counted in
  `metrics.REQUESTS` under its route rule. `server._mint_request_id` is a
  counter: nothing authorizes by the id, and a run replayed from its seed has to
  produce the same ones. An id that must not be guessable uses `secrets`.
- Every module logs on the package's `recoverage` logger. The id filter is
  installed there, and `Logger.handle` never runs an ancestor's filters, so a
  line from `getLogger(__name__)` would read `[rid=-]`. `tests/test_metrics.py`
  (`TestRequestId`) fails when a module names itself.
- A new failure path that answers 4xx or 5xx from outside a handler must call
  `server._reclassify_request`. bottle turns an escaped exception into a 500
  only after `after_request` has filed the request as a 200, so the error rate
  would read zero (`tests/test_metrics.py`). `tests/test_concurrency.py`
  (`TestRequestCounters`) checks that the counters balance under concurrent
  requests.
- `p50_ms` and `p95_ms` come from the most recent `metrics.LATENCY_WINDOW` timed
  requests, which bounds the memory and shows a server getting slower.
  `latency_window` reports how many samples they cover, and a new latency figure
  in a snapshot names its window too. Every `by_route` row has the same figures
  over its own window (`_RouteRow.recent_ms`), so a changed p95 can be traced to
  an endpoint. The row is a dataclass, so a new per-route counter does not widen
  a union that every read has to narrow. `docs/DESIGN.md` (*Request
  observability*) has the design.
- Two kinds of event happen outside every request hook and have their own
  counters. A request the HTTP transport refused (an over-long or malformed
  request line, oversized headers, a client that stalled past the socket
  deadline) is counted by `metrics.REQUESTS.note_transport_rejection` as
  `requests.transport_rejected`. A rejected or throttled token is counted in
  `metrics.AUTH` (`auth.failures`, `auth.throttled`), with
  `server.auth_locked_peers()` as the live `auth.locked_peers` gauge. The gauge
  is the one health reason a brute-force attempt can change, and it drops with
  the throttle window, so one typo does not leave the probe `degraded` until a
  restart. A new refusal that happens before `before_request` counts in the
  registry that owns the event, and the health block names it.
- A connection that ends on the close path is not counted as a rejection.
  `devserver._KeepAliveRequestHandler.handle` catches the idle keep-alive
  deadline and a peer that vanished, because `socketserver` would print a
  traceback. Each arm writes one DEBUG line naming the peer, the only trace of a
  client that opened a connection and sent no request line. `_peer()` tolerates
  a handler with no `client_address`.
- A log line about a request also carries its values as fields.
  `server.request_log_fields` builds the `extra=` for the per-request line, the
  500, the 503 `db_unavailable` and the two security rejections;
  `metrics.regen_log_fields` does it for a regeneration.
  `logfmt.StructuredFormatter` prints them as sorted `key=JSON` pairs after the
  message, and prints a record without fields as the plain format does. A new
  line whose values an operator would filter on uses these helpers. Do not add a
  second rendering in a formatter.
- `_log_safe` escapes the characters that end a log line: C0, DEL, the C1
  controls and U+2028/U+2029. It leaves bidi controls alone, because they
  reorder a line and do not split it. Escape an exception message the same way:
  a coverage document is untrusted, and so is its parse error.
- A failure message in the browser quotes the server's `X-Request-ID`, so a
  reader can give the operator something to search for. `refusal()` and
  `postRegen` in `web/app/api.ts` both do this through `describeRefusal`, which
  reads the `Response` body once because a second read throws. A refused
  regeneration returns its own reason. A new client-side failure message follows
  the same pattern.

### Health and degraded states

- Log a degraded resource when its state changes, never per request or per
  probe. `/api/health` runs every check through `api._log_health_status`, which
  warns on the first probe in a state, logs an info line on the first probe
  after it, and says nothing on a repeat. `api._log_targets_fallback` and
  `_clear_targets_fallback` do this for the config-only target list
  `/api/targets` serves when the coverage documents cannot be read; every page
  load requests that route.
- Each health check appends its reason to one list, and the log names all of
  them in one line, so a second fault is not hidden by the first. A new
  degradation reason joins the list and does not log on its own.
- `api._db_watcher_loop` guards the whole loop, including the baseline snapshot,
  so a failure there cannot kill the daemon thread without a log line. A failing
  poll is logged when polls start to fail and again when the cause changes, and
  once more when polling recovers.
- Stale coverage is a health reason because no other signal shows it: the
  documents parse and every route answers 200. `api.handle_api_health` compares
  the newest document's mtime with `config.DEFAULT_MAX_DB_AGE_HOURS`. The age
  comes from the same `stamp` the `db.mtime` block prints and from
  `clock.wall_time()`, so a test can patch the clock (`tests/test_api.py`,
  `TestHealthDbMtime`). The limit is a constant because the build cadence
  belongs to the rebrew project; its docstring explains the number. If it
  becomes a setting, it joins `KNOWN_VARS`, the README table and `.env.example`
  in the same change.
- A refusal at capacity is a 503, a log line and a health field. `/api/events`
  refuses past `_SSE_MAX_CLIENTS` and logs the count, and `/api/health` reports
  `streams` (clients, max, whether the watcher is alive). `watcher_alive` is
  `None` in a process where `serve` has not started the watcher. A watcher that
  started and died answers `degraded` with or without a connected client,
  because pages still render and none will refresh.
- The connection cap (`devserver._MAX_CONNECTIONS`) works the same way. The
  admission path updates `metrics.CONNECTIONS`, so `/api/health`'s `connections`
  (open, max, refused) always agrees with the accept decision. A refusal answers
  `degraded` with the count. `max` is 0 until the first admission, so a mounted
  WSGI app that never reached `serve` reports no cap. The admission check and
  the increment are one critical section, as are the auth window's prune, cap
  check and reservation (`server._auth_throttle`). `tests/test_concurrency.py`
  (`TestAdmissionCap`, `TestAuthThrottle`) drives both from threads released by
  one barrier.
- Count every memo and every conditional GET in `metrics.CACHES`, at the read
  the handler served from: the `/data` checkout (including its follower path),
  the `/stats` lookup, and both arms of the 304 in `server.etag_or_304`. The
  names are the `*_CACHE` constants in `metrics`, such as `DATA_PAYLOAD_CACHE`,
  `STATS_CACHE`, `REVALIDATION_CACHE` and `DOCUMENT_CACHE` (the persisted TOML
  parse in `documents`). A new memo or validator names its cache next to the
  read. A rising `mean_ms` with a falling revalidation hit rate means a cache is
  no longer consulted, and nothing else in the snapshot shows that
  (`tests/test_metrics.py`, `TestCacheCounters`).

### Configuration

- `config.active_config` formats the active configuration, and the startup
  banner and `GET /api/health`'s `config` block both print its result
  (`server.configure_startup`, called from `serve` before the listener binds). A
  new setting `serve` resolves joins it; do not format a setting anywhere else.
  `recoverage config` resolves the environment of the shell that runs it, which
  under a unit file or a container spec is not the server's. The health block is
  `null` in a process that never ran `serve`. It leaves out `db`, because health
  names the coverage directory by basename only.
- `devserver.resolve_listen_port` turns `--port 0` ("bind a free port") into a
  real port before anything prints it. `recoverage config` reports the
  configured value, since a later `serve` picks its own free port. `open`
  refuses port 0 with a message that names the banner.
- `serve` and `recoverage config` run the same checks: the network-bind
  acknowledgment (`cli._remote_bind_gate`) and the CORS warnings
  (`cli._cors_warnings`). `config` is the check a deployment runs first, so it
  must not exit 0 for a configuration `serve` refuses. `cli._ack_warnings` warns
  when the acknowledgment is set for a loopback bind, where it does nothing.
- `config` checks the environment only. `config_cmd` declares no setting flags,
  so a flag given to `serve` is not checked by it. The help and the man page say
  so; do not add a second option table.
- `cli._snapshot_warnings` warns only about an explicitly selected portable
  directory that is absent or empty. `config.check_snapshot_override` rejects an
  existing non-directory at startup; `_ServeConfig.snapshots` carries the
  selection. A live target that fails is reported as a failure, never as zero
  coverage.
- Every `RECOVERAGE_*` value is converted and validated at startup, in
  `config.py`, through a function the matching flag also calls.
  `config.validate_bind` rejects an address with whitespace or a control
  character, and a colon outside an IPv6 literal, because those would fail later
  as a `getaddrinfo` error with the watcher, the cache warmup and the browser
  opener already running.
- A new setting joins `config.KNOWN_VARS`, the README's environment table and
  `.env.example` in the same change (`tests/test_config.py`, `TestEnvExample`).
- Declare an integer or float flag as `str` and parse it with `config`'s reader.
  click's `INT` and `FLOAT` accept every Unicode Nd digit, `_` as a separator,
  and `inf`/`nan`. `--port` goes through `_checked_port` and `--min-coverage`
  through `_checked_min_coverage`.
- Reject a value that is only valid in a narrower form; never drop it.
  `cli._allowed_origins` refuses a CORS origin that no browser could send, with
  a `ConfigError` from inside `_resolve_serve_config`, so `serve` and
  `recoverage config` exit 2. The check is `cli._is_browser_origin`
  (`scheme://host[:port]` and nothing else). Do not validate with
  `server.normalize_origin`: it drops a path and a query and fills in a missing
  scheme, so it would store a different origin from the one the operator wrote.
  `_cors_warnings` reads `_ServeConfig.cors_origins_requested`, the list as
  written, because the installed list is empty when CORS is off.
- A setting that is present but empty is refused too, since unit files,
  container environments and CI jobs write "not configured" that way and an
  empty `RECOVERAGE_CORS_ORIGIN` would allow no origin. `RECOVERAGE_TOKEN` is
  the one exception: empty means auth is off, on purpose
  (`tests/test_config.py`). `config.validate_token`, which `--token` also calls,
  refuses surrounding whitespace, an interior space or a control character:
  requests arrive with the token stripped, so such a value would answer 401 to
  everyone. The error names the class of problem and never the value, because it
  goes to stderr.
- `RECOVERAGE_SNAPSHOTS` selects read-only portable exports, and a refresh
  refuses this mode with a clear error. On the request path the selection
  resolves through `_paths.coverage_source`; `config.snapshot_override` reads
  the environment and `config.check_snapshot_override` validates the path at
  startup. A missing portable directory is allowed. Live mode reads the
  containing project and never falls back to exports.
- A live refresh writes no coverage files. The only file it writes is the
  cross-process lock, `.recoverage-regen.lock` beside `rebrew-project.toml`. The
  live reader serializes rebuilds per project in this process, and the lock
  serializes them across processes.

### Time

- Every time read under `src/recoverage/` goes through `clock`: `monotonic()`
  for elapsed time (cooldowns, retention windows, throttles, heartbeats) and
  `wall_time()` only for a stamp a human reads. A test can then drive a window
  that is minutes wide. `tests/test_server.py` (`TestClockSeam`) drives the
  regen cooldown, the idempotency-key TTL, the failed-token throttle and the
  `db-updated` stamp from one patched clock, and `tests/test_metrics.py` does
  the same for the duration window.
- Waits go through `clock` too. `api._await_build_event` ends a follower's wait
  for the `/data` build on `clock.monotonic()`, so a test can reach the reclaim
  of a killed leader's claim by advancing the clock
  (`tests/test_concurrency.py`,
  `TestDataSingleFlight::test_a_reclaim_releases_the_claim_it_took_over`). A
  live leader wakes its followers on the event; the slice between two clock
  reads only limits how late a dead claim is reclaimed. A poll loop uses
  `clock.sleep`, as `cli._open_when_listening` does (`tests/test_lifecycle.py`,
  `TestOpenAndReap::test_the_probe_polls_on_the_clock`).
- `logging` fills `record.created` from `time.time()`, so
  `logfmt.ClockStampedFilter` sets it again from `clock.wall_time()`. It is a
  filter, attached in `_configure_logging`, so `%(asctime)s` still renders
  `record.created`. A second handler takes the same filter (`tests/test_cli.py`,
  `TestClockStampedFilter`).
- `server.mtime_ns_to_utc` turns an `st_mtime_ns` into an instant. Never use
  `fromtimestamp(ns / 1e9)`: a float second cannot hold a nanosecond, so it
  rounds and can report a rebuild before it happened. The helper also clamps the
  seconds to the range `datetime` covers, because an mtime is filesystem input
  (a restored tree, a bad clock, `touch -d`) and must never fail a health probe
  or a Potato render. Pinned by `tests/test_api.py` (`TestHealthDbMtime`) and
  `tests/test_potato.py` (`TestDbUpdatedLabel`).
- A socket deadline applies to one operation and does not limit a connection's
  lifetime, so it has no relation to the SSE heartbeat: an idle stream waits on
  its queue. Do not add a floor stated as "must outlast the heartbeat"
  (`tests/test_lifecycle.py`,
  `TestClientConnectionDeadline::test_a_deadline_under_the_heartbeat_does_not_close_a_healthy_stream`).
- An instant published to a client is UTC with the offset written out. A log
  stamp is local time with `%z`, because the operator compares it with their own
  clock.
- A document's own stamp (`updated_at`, `last_verify.verified_at`) is shown in
  the reader's zone by `format.dateTime`. `Date` accepts a naive string that
  names no real time, so `dateTime` compares the literal with the parsed value
  and returns the raw string when they differ: a day the calendar does not have
  (`2026-02-30`), or an hour a spring-forward change skipped
  (`2026-03-29T02:30:00` in `Europe/Warsaw`). The check is per zone, so the same
  stamp still renders where the hour exists. A stamp with an offset always
  passes. The repeated autumn hour is ambiguous and is not refused. Pinned at
  `tests/test_server.py` (`TestSpaRefusesAWallTimeTheReadersZoneCannotPlace`),
  under a real `TZ`.

### Snapshots, memos and ETags

- Build each response from one snapshot. A snapshot is frozen (every collection
  is a tuple or a `MappingProxyType`), and `documents.load_all` memoizes each
  document on its own stat, so an unchanged directory returns the same snapshot
  objects. A handler that reads several collections takes them all from one
  snapshot and cannot pair one build's cells with the next build's functions.
  The call sites are `api._target_snapshot` (`/stats`, `/data`, the function
  list, both lookup routes, `/asm`, `/bytes`), `cli._open_targets`
  (`recoverage stats`, `export` and `check`) and the whole of
  `potato.render_potato`. A new reader of several collections takes a snapshot
  or explains why its reads cannot straddle a rebuild. Pinned at
  `tests/test_api.py` (the lookup pin classes) and `tests/test_potato.py`
  (`TestRenderIsPinnedToOneSnapshot`), which run a rebuild from inside the read.
- `server.etag_or_304` folds the release into every tag: the same documents
  answer other bytes after an upgrade (`test_another_release_answers_in_full`).
- Every memo and ETag keys on `server.snapshot_db_mtime`, which hashes each
  document's content digest (`documents.versions`) and not its stat. rebrew
  replaces every document on every build, and a build that wrote the same bytes
  must not invalidate a memo, change an ETag or broadcast `db-updated`
  (`tests/test_api.py`,
  `test_a_rebuild_that_rewrote_the_same_bytes_keeps_the_memo_and_the_etag`).
- Take that token before loading the snapshot. A token taken afterwards already
  describes the rebuild, so the previous build's rows would be stored under the
  new fingerprint, and the event that would clear them has already passed.
  `render_potato` takes it before `coverage_for` and hands it to
  `_load_grid_cells` and `_section_stats_cached`, which check it again before
  publishing. `api.handle_api_data`, `api.handle_api_stats`,
  `api.handle_api_functions_list` and `server.resolve_targets` take it first
  too, and `_function_total` checks it again before publishing. A new
  coverage-derived memo does the same or states why its read cannot straddle a
  rebuild.
- The original binary is outside that token. `server.binary_stamp(target)` is
  part of the `/asm`, `/bytes` and Potato validators, the `disasm` memo key and
  the `DLL_DATA` entry, and a new reader of the binary's bytes uses it the same
  way (`tests/test_server.py`, `TestBinaryIsPartOfTheCacheKey`).
- Every memo derived from `rebrew-project.toml` keys on the file's stat through
  `_paths.config_fingerprint`: `_get_targets_config`, `resolve_targets` (which
  also keys on the coverage-directory snapshot) and the `DLL_DATA` byte cache.
  Editing the config reaches no server code and changes no coverage file, so the
  stat is the only signal (`tests/test_server.py`,
  `TestConfigDerivedMemosFollowTheConfigStat`).

### Binaries

- Read the machine a binary is decoded for from its container header. Never use
  a constant or the host's architecture: a 64-bit image decoded at 32 bits is
  garbage, because a `REX` prefix reads as the start of the next instruction and
  a RIP-relative displacement as a ModRM. rebrew builds x86_64 targets too.
  `disasm.binary_width_bits` reads the PE `Machine` field (little-endian, at the
  offset `e_lfanew` names) or the ELF `e_machine` (in the byte order the file
  declares). It uses the standard library only, since LIEF is rebrew's
  dependency.
- A header it cannot read answers `_DEFAULT_WIDTH_BITS` and logs once per
  distinct header. A machine outside the x86 family answers 0 and is never
  decoded: ARM code read as x86 is a listing of instructions the binary does
  not hold. `/asm` answers it with 422 `machine not supported`,
  `get_disassembly` with `""`, and both panels with "No disassembly:
  recoverage decodes x86 and x86-64 only." (`disasm.machine_is_decodable`,
  `test_only_x86_machines_are_disassembled`). `disasm._target_width_bits` memoizes the width on the header
  bytes it was read from, and `clear_disassembly_cache` empties that memo too,
  so a rebuild that changes the architecture is decoded at the new width. Each
  thread keeps one handle per width, two at most. Pinned at `tests/test_api.py`
  (`TestImageWidthIsReadFromTheContainerHeader`).

### Paths, filenames and addresses

- Judge a path from a document or a URL with `server.is_plain_relative`, which
  follows `PurePath` rules and looks at `anchor` (drive, leading separator,
  UNC), not at `is_absolute()`. Stripping a leading `/` is a POSIX assumption,
  and a document can come from Windows. The rule also covers the source root,
  because the root is the base of the containment check: an anchor or a parent
  hop there would replace the base, and `is_relative_to` would then pass
  anything. The function is in `server` because `potato` and the `/files/`,
  `/src` and `/original` routes in `ui` share it.
- Use a target id exactly as written in every path. rebrew names the tree
  `src/<target>` and `db/coverage-<target>.toml` with the target's own spelling,
  and a lowercased path resolves only on a case-insensitive filesystem. Pinned
  at `tests/test_potato.py` (`TestPathTraversalGuard`) and `tests/test_fuzz.py`
  (`TestRepoFileRoute`).
- `server.match_filesystem_spelling` spells a requested path the way the tree
  does, one segment at a time. macOS stores the decomposed form of a name with
  combining marks, while the document and the SPA's link use the composed one.
  It runs after `is_plain_relative`, so the containment rule judges the spelling
  the request sent. Pinned at `tests/test_api.py`
  (`test_decomposed_filename_is_found_from_the_composed_spelling`) and
  `tests/test_potato.py`
  (`test_decomposed_source_name_found_from_the_composed_spelling`).
- A filename may not be valid text. Python reads it with `os.fsdecode`, so
  `coverage-ca\xff.toml` (legal on ext4) contains U+DCFF. Every digest built
  from a filename goes through `server.fs_text_bytes`, whose `surrogateescape`
  is the exact inverse; a plain encode raises `UnicodeEncodeError` before the
  handler can answer. Two names that differ only in an undecodable byte still
  hash apart (`tests/test_server.py`, `TestDbEtag`).
- Build every URL from a document value, a target id or a filename with
  `server.fs_url_quote` in Python and `format.encodeUrlValue` in the SPA, which
  write the name's own bytes. `urllib.parse.quote` raises on such a name, and
  `encodeURIComponent` throws `URIError`. Read them back with
  `parse_qs(..., errors="surrogateescape")` in `potato.render_potato` and with
  `server.path_param`, so `GAME%FF` resolves to the target the snapshot is keyed
  by. Only U+DC80 to U+DCFF can be recovered; `encodeUrlValue` writes anything
  outside it as `%EF%BF%BD`, never as a masked low byte, which could put a NUL
  in a URL. Pinned at `tests/test_server.py` (`TestDbEtag`, and
  `TestSpaUrlEncodingSurvivesAFilenameOutsideUtf8`, which runs the shipped
  `format.ts` under bun over all 128 code units and fails if a call site uses
  `encodeURIComponent`) and `tests/test_potato.py` (`TestBuildUrl`).
- Print an address with `server.hex_addr` in Python and `format.hex` in the SPA,
  never with a format spec. `Function.va`, `Global.va` and a section's `va` are
  stored ints and can be negative, and `f"{v:08x}"` then prints `0x-0000001`.
  The helpers print a negative as two's complement at the caller's width;
  `format.hex` uses a BigInt, because a `Number` cannot hold every 64-bit
  address exactly. The width is a minimum digit count, so a 64-bit address keeps
  every digit. Pinned at `tests/test_server.py` (`TestHexAddr`,
  `TestSpaNumericBoundaries`).

### Text from a document

- Show a document's value in its own direction, since symbol names can be
  Arabic, Hebrew or mixed. A value alone in an element takes `dir="auto"`: the
  SPA's `MetaItem` value cell and panel title, Potato's `_detail_rows` cell, the
  function-list name cell, the panel's label and parent cells, the section tabs.
  A value inside a sentence the page owns goes through `format.isolate`: the
  map's `describe`, the pending and error lines, the search status. No attribute
  can isolate a run inside a text node, so that case needs the U+2068/U+2069
  pair. Pinned at `tests/test_server.py` (`TestSpaBidirectionalText`) and
  `tests/test_potato.py` (`TestDocumentNamesCarryTheirOwnDirection`).
- The Markdown export cleans every document value through `reporting.md_safe`,
  which turns `\r`, `\n`, U+2028 and U+2029 into a space and escapes the cell
  separator. A section name or target id comes from a PE image, and an unescaped
  line break there would add a table row for a section that does not exist
  (`tests/test_fuzz.py`, `TestCliRendersHostileDocumentValues`). A new CLI
  output format uses the same table of replacements.

### The dashboard

- The cell-state vocabulary is owned by rebrew
  (`rebrew.coverage.db.KNOWN_CELL_STATES`). When rebrew adds a state, extend
  `potato.COLORS` and `LEGEND_ITEMS`, and `STATE_SLOTS`, `PALETTE_VARS` and
  `FILTER_KEY` in `web/app/states.ts`, together. An unmapped state is painted as
  a gap that contradicts `/stats`. `tests/test_potato.py`
  (`TestCellStateVocabularyCoverage`) and `tests/test_server.py`
  (`TestSpaStateVocabulary`) fail on a missing one. Both read the vocabulary
  through `coverage_fixture.known_cell_states`, which imports the public name,
  so a rename fails the import and cannot skip the check.
- Only proof gives off light. `LIT_SLOTS` in `web/app/states.ts` and
  `_LIT_STATES` in `potato.py` hold EXACT, RELOC and PROVEN and nothing else, so
  no other state, control or decoration gets a halo or a glow. A well
  (`panel-*`, `lamp-*`) has the same value in both themes and takes no enamel
  token; the page around it takes no glass token. Two states that share a lamp
  differ in their mark (`MARK_CLASS`, `_LENS_MARKS`), and every state is also
  printed as a word. Draw a repeated shape once: the canvas stamps one sprite
  per state, and Potato Mode keys its rules on `bgcolor`.
- `rebrew.coverage.toml` puts no upper limit on `columns`, `start`, `end` and
  `span`, so the SPA's arithmetic has four rules, which `tests/test_server.py`
  (`TestSpaNumericBoundaries`) checks against the sources:
  - A cell's `end` is exclusive, so `useSelection.cellIndexForVa` compares
    `relative < cell.end`. An inclusive comparison would resolve a function's
    entry address to the block before it.
  - `packSection` stores offsets in `Float64Array`, not `Uint32Array`, whose
    values wrap.
  - It limits `span` to `MAX_SPAN` before writing it to its `Uint16Array`.
  - The grid is at most `MAX_GRID_COLUMNS` wide, the same limit as
    `potato._MAX_GRID_COLUMNS`, because `layoutSection` allocates
    `new Int32Array(rows * cols)`.
- The coverage map is a canvas, so its accessibility is in the elements around
  it in `CoverageMap.tsx`. The wrapper is `role="region"` with an `aria-label`
  (the section) and an `aria-describedby` (the hidden paragraph that lists the
  keys). It is not a listbox, which would promise `option` children a canvas
  cannot have. The hidden `role="status"` paragraph holds the current value.
  `describe` writes it on every cursor move, selection and jump, with the same
  block, address range, state and function name the readout under the map
  prints. A new way to move the cursor calls `setCursor` with `describe`, and a
  new field worth announcing goes in `describe` only.
- A scroll container whose content no other control reaches (the code panes, the
  modal body) has `tabIndex={0}` and `role="region"`, so the keyboard can reach
  it. A modal is one focusable scroll region: `CodeModal`'s body has the
  `role="region"`, and `HighlightedCode`'s `region={false}` keeps the `<pre>`
  from declaring a second one with the same name.
- Every animation stops under `prefers-reduced-motion`, including the scroll
  that follows the map's cursor.
- The top bar's rows wrap and its search column can shrink, because the page
  clips its overflow (`body { overflow-x: clip }`): a row wider than the
  viewport would be cut off with no way to scroll to it. WCAG 1.4.10 asks for
  320 CSS px. A new top bar row takes `flex-wrap`, and the search column keeps
  `min-w-0` (`tests/test_server.py`, `TestSpaTopbarReflowsAtTheNarrowViewport`).
- Every text color clears 4.5:1 on every ground it is printed on, in both
  themes. `tests/test_server.py` (`TestSpaTextTokensClearTheTextFloor`) computes
  the pairs from the token file; the lamps' own test,
  `TestLensesReadOnTheGlass`, requires 3:1 on the well's glass. A new text token
  joins `INKS` and a new ground joins `GROUNDS` in the same change. No verdict
  word is printed on `surface-3`, the pressed control's fill, because the STUB
  word is 4.49:1 there in the dark theme.
- An `aria-labelledby` names an element that exists. The map area is the
  `tabpanel` of the section tabs and is labelled by the selected tab. A target
  without sections has no tab, so `App.tsx` then leaves `aria-labelledby` out
  and gives the panel an `aria-label`.
- A control that changes its visible label changes its accessible name with it
  (WCAG 2.5.3): `web/app/components/ui/copy-button.tsx` shows `Copied!` in place
  of `Copy`. The button also repeats the outcome in its own `role="status"`,
  because a focused screen reader does not read replaced text.
- The frontend is linted with oxlint under the `@rikalabs/oxlint-standards`
  strict preset plus the vendored anti-slop rules, and type checked by
  `bun check` over `web/tsconfig.json` (`strict`, `noUncheckedIndexedAccess`,
  `exactOptionalPropertyTypes` and more). The oxlint preset is flattened with
  `typeAware: false`, so `bun check` alone verifies those type settings.
  `make typecheck-web` is in `make all` and in the web-lint CI job, and
  `tests/test_supply_chain.py` (`TestFrontendAnalysisIsEnforced`) fails when a
  `package.json` analysis script has no Makefile target, or when that target
  runs in neither. Use an `oxlint-disable` comment with a reason where a Preact
  idiom or a platform constraint conflicts with a rule (see `oxlint.config.ts`).

### Potato Mode

- The filter pills have an `aria-label` that names the filter and whether it is
  on, and `aria-current` on the selected one; the section tabs use
  `aria-current="page"` (`tests/test_potato.py`,
  `TestRenderedPageNamesAndStates`). The layout tables are part of the design.
  Keep the page's `lang`, skip link, block `alt` text and the function list's
  `scope="col"` headers.
- Controls claim their `accesskey` letters through `potato._accesskey_attr`, in
  document order (the search box, the section tabs, the filter pills), and a
  control whose letter is taken gets none. `.rdata`, `.rsrc` and the Reloc pill
  all want `r`, and a browser would send a duplicate letter to the first one
  only (WCAG 2.1.4). The footer lists exactly the letters that were claimed
  (`potato._shortcuts_html`). A new control with a shortcut claims it the same
  way, and a new letter is a change to `FILTER_OPTS` or `_section_tab_data`. The
  collision test in `tests/test_potato.py` finds duplicates.

### Search and sorting

- Compare names with `server.fold_match`, never by hand (see Search folding
  above). A non-ASCII term then matches, `ß` matches `ss`, and a pasted NFD
  spelling matches the NFC one rebrew stored. A NULL column folds to the empty
  string, which no non-empty term matches.
- `server.lookup_function` and `server.lookup_global` try the VA first, then
  byte equality on the name, then the folded comparison, so a row the search
  found also opens by name. A new lookup folds too.
- Trim a search term with `config.strip_ascii_whitespace` in Python and
  `format.trimSearch` in the SPA. `str.strip` and `String.prototype.trim` also
  remove U+00A0, U+2000 to U+200A, U+3000 and U+FEFF, so a non-breaking space
  would become an empty term and match every row. Pinned at
  `tests/test_server.py` (`TestSearchColumnGuards`) and `tests/test_api.py`
  (`test_a_unicode_space_is_a_search_term_not_an_empty_one`).
- Skip a column the term cannot match. `server.fold_can_match_hex` and
  `server.fold_can_match_decimal` answer whether a folded term could occur in a
  `0x` address or a bare decimal VA, and `api._filtered_functions` and both
  Potato search readers ask them before formatting two strings per row per
  keystroke. The test may let through a term that then matches nothing. A new
  search column follows the same rule with a `fold_can_match_*` named for its
  own alphabet (`tests/test_server.py`, `TestSearchColumnGuards`).
- `potato._SEARCH_ROW_LIMIT` rows are selected with `heapq.nsmallest`, the
  documented equivalent of `sorted(...)[:limit]`, so a large match set is not
  fully sorted to keep the first 500.
- `server.FUNCTION_SORT_COLUMNS` holds the columns a function list can be
  ordered by, and a list narrows that set and never writes its own. The API list
  uses it whole (`api._ALLOWED_SORT` is a name for it). The Potato table uses
  the columns it renders (`potato.FUNCTION_LIST_COLUMNS`, an intersection), so a
  reader can check the order. `server.FUNCTION_SORT_FIELDS` maps every column to
  its attribute except `size`, whose NULL needs a tuple key.
- The API refuses an unknown `?sort=` with a 400 that names `_ALLOWED_SORT` and
  `_SORT_DIRECTIONS`, as `?status=`, `?format=` and `?index=` do. A bare column,
  an empty `?sort=` and an absent one mean the default. The Potato table falls
  back to its default order instead. Pinned at `tests/test_server.py`
  (`TestSortColumnVocabularyIsShared`) and `tests/test_api.py`
  (`TestApiFunctions::test_invalid_sort_field_is_a_400`).

### Starting and stopping

- The listener's socket family comes from the bind address, because `wsgiref`'s
  `WSGIServer` is always `AF_INET` and `--bind ::1` or `::` would fail in
  `socket.bind()`. `devserver._server_class_for` probes the address with
  `getaddrinfo` and returns `_ThreadingWSGIServer6` when it resolves to IPv6
  only; a name with both keeps `AF_INET` (`tests/test_lifecycle.py`,
  `TestBindAddressFamily`).
- The browser opener is chosen by capability. macOS has `open`, Windows has
  `cmd /c start`, and every other POSIX host has `xdg-open`, so that arm tests
  `os.name == "posix"` after the two exceptions. A test for `"Linux"` would send
  the BSDs, Solaris and illumos to `webbrowser.open`, without the detached
  session, the bounded wait and the reap that `_open_and_reap` gives. A new
  platform branch names the capability that differs. `tests/test_cli.py`
  (`TestBrowserOpenerSelection`) drives the whole table on every host.
- `cli._open_when_listening` opens the browser only after it has reached the
  listener. `Timer.cancel` does not wait for its thread, so cancelling cannot
  stop a callback that already started when the start fails (a second instance
  holding the port, or Ctrl+C in the first 0.5 s). The probe waits up to
  `_OPEN_LISTEN_WAIT_SECONDS` and connects to the address in the URL, since a
  wildcard bind address is not connectable. Never treat `cancel()` as a join
  (`tests/test_lifecycle.py`, `TestOpenAndReap`).
- `systemctl stop`, `docker stop` and a pod eviction send SIGTERM, whose default
  action kills the process before `serve`'s `finally` runs.
  `cli._stop_on_sigterm` installs a handler for the lifetime of the listener
  that raises `KeyboardInterrupt`, so the existing cleanup runs. It returns the
  restore function, which `serve`'s `finally` calls. Install it before the
  `try`, so that a `serve()` in a non-main thread fails cleanly. SIGINT stays
  with the interpreter. Windows has no SIGTERM a handler can see (`os.kill`
  calls TerminateProcess), and its stop signal is `SIGBREAK`; the handler covers
  whichever of the two the platform defines and restores all of them.
  `tests/test_cli.py` (`TestServeStopSignal`) delivers a real signal on POSIX
  and checks the claimed signals on every platform.

### Access control

- There are two principals and no per-object permissions, so a new handler does
  not repeat a check. `server._require_auth` is a `before_request` hook, so
  every route (pages, `/api/*`, `/potato`, static files, the `/src` and
  `/original` trees) is behind the bearer token, and a target, section or VA in
  a path has no owner to authorize against.
- `POST /api/regen` is the only privileged operation, and its handler has the
  gate. The peer must be loopback (`_peer_is_loopback`), and an `Origin`, when
  present, must be this dashboard. `server.origin_is_this_dashboard` compares
  host and port with the request's own `Host` and accepts any loopback origin
  only when there is no `Host`: a page on another loopback port could otherwise
  start a rebuild the operator did not ask for. An `Origin` that is present but
  empty is refused. `server._header` reads it as absent, so the handler asks
  `server.header_present`. Without an `Origin`, a `Sec-Fetch-Site` of
  `cross-site` is refused, since only a browser sends it. A new privileged
  operation copies this gate. The campaign in `tests/test_fuzz.py`
  (`TestRegenOriginSameOrigin`) judges it against `urlsplit`.
- A refusal by a privileged or file-serving route names the reason and the peer,
  escaped with `server._log_safe`. Every refusal by the regen gate goes through
  `api._regen_forbidden`, so the response, the WARNING and the `rejected`
  counter stay together; never write that 403 inline. `ui._repo_file_forbidden`
  does this for a `/files/`, `/src` or `/original` path that leaves the tree,
  because the per-request line is only DEBUG.
- The auth window (`server._auth_throttle`) is keyed on the requesting peer. One
  client that uses up its guesses must not lock out the operator, and a verified
  request clears only its own peer's window. `_AUTH_FAIL_MAX_PEERS` bounds the
  map, and a request without `REMOTE_ADDR` uses the shared `_UNKNOWN_PEER`
  window. When the map is full, `_evict_spent_peer_window` first drops a window
  whose newest failure has aged out, because dropping the oldest key would give
  a guesser with many addresses fresh attempts. When every window is live the
  oldest goes (`tests/test_concurrency.py`, `TestAuthThrottle`).
- `server.set_auth_cookie` is the only place that writes the `?token=`
  share-link cookie, and every page route a share link can reach calls it: `/`
  and `/potato`. Both pages use relative links, so a page without the cookie
  would answer 401 on the next click. The name is `server.AUTH_COOKIE_NAME`.
- The cookie's `Secure` attribute and the `Strict-Transport-Security` header
  depend on `server.request_is_https`, which reads `wsgi.url_scheme` alone. It
  ignores a client's `X-Forwarded-Proto`, so a proxy that ends TLS must set
  `wsgi.url_scheme` itself. The bundled listener speaks plain http on loopback,
  where a constant `Secure` would keep the cookie from being stored, and never
  setting it would expose the token over http on a host that also serves https.
  A new header that depends on the transport uses this helper.

### Regeneration

- A regeneration is counted in `metrics.REGEN`, not in `REQUESTS`, because it
  runs for minutes and per-request numbers cannot show it in progress. Every
  `_do_regen` outcome closes the counters through `api._regen_failed` or the
  success path, so the elapsed time in the log and in `/api/health`'s `regen`
  block are the same. A `BaseException` such as Ctrl+C has to close `in_flight`
  too (`tests/test_api.py`, `TestRegenMetrics`).
- A POST refused by `_REGEN_LOCK`, the cooldown, the security gate or
  `RegenBusyError` counts under `rejected`, never `failures`: a double click or
  an overlapping cron job is not a broken pipeline.
  `RegenStats.finish(None, ...)` closes the gauge for a refusal without filing a
  success or a failure. Each refusal also logs a WARNING with the reason and the
  peer.
- The `Idempotency-Key` names the operation. The SPA makes one key per click
  (`api.newRegenKey`), and `postRegen` sends the same key again after a
  transport failure. A new client takes the key from the place the action starts
  and never from inside the send helper: a key per request would make a lost
  response cost a second full pipeline.
- A key whose run completed replays from `_REGEN_COMPLETED_KEYS`. A key whose
  run is still going is in `api._REGEN_ACTIVE_KEYS` and is answered 202 with
  `in_progress`, because a proxy gives up long before a regeneration ends and a
  429 would make the reader click again. The marker is per key and is cleared in
  the handler's `finally` and after `_REGEN_KEY_TTL_SECONDS`.
- `_REGEN_LOCK`, not either map, prevents two pipelines. Read the completed
  ledger again once the lock is held: a duplicate can reach the lock just after
  its predecessor released it, and the cooldown does not cover that, since it
  counts from the previous run's start. Pinned at `tests/test_api.py`
  (`TestRegenIdempotencyKey`). Refreshes in separate processes take the advisory
  lock in `regen.run_regen`; they read canonical inputs and write no export.
- An in-flight marker whose owner was killed is reclaimed at its deadline. The
  `/data` claim in `api._DATA_CACHE_BUILDING` uses
  `_DATA_CACHE_BUILD_WAIT_SECONDS`. A reclaim by a waiting follower counts in
  `metrics.REQUESTS.note_stale_claim` (`requests.stale_claims`) and logs the
  target and section; a claim dropped by `_prune_stale_claims` was already past
  its deadline and logs nothing. `tests/test_concurrency.py`
  (`TestDataSingleFlight`) releases many cold misses at once and fails when the
  payload is built more than once.

### Request parsing and limits

- Parse every integer a request supplies with `server.parse_ascii_int`
  (`server.strip_sign` and `api._parse_byte_count` build on it): ASCII digits in
  the stated base and nothing else. `int(x, base)` also takes other Unicode
  digits and `_`, so `?page=1_0` would open page 10. The call sites are
  `api._parse_byte_count` (`?size=` on `/asm` and `/bytes`, `?offset=` on
  `/bytes`, decimal or `0x` hex), `api._page_int` (`?limit=` and `?offset=`, no
  sign and no prefix), the batch POST VA list, Potato Mode's `?page=` and
  `?idx=`, and the chunk size line in `server._read_chunked_body`. A new request
  number uses it or explains why not. `config._ASCII_INT` applies the same rule
  to `RECOVERAGE_*` integers, and rebrew's `parse_va_candidates`, which reads a
  VA for `/functions/<va>` and `/asm`, parses the same way. Pinned at
  `tests/test_api.py` (`TestSliceValidationDetail`) and `tests/test_potato.py`
  (`TestBlockPosition`), with the non-ASCII digits in `_NUM_TOKENS` for the fuzz
  campaigns.
- Read a request body with `server.read_request_body(limit)`, never with
  bottle's `request.body`, which reads the whole declared `Content-Length` into
  memory or a temporary file before the handler can apply its limit.
  - It compares the declared length first, so an oversized request costs one
    header comparison.
  - It reads a framed body to its declared length and no further, because a read
    past the last byte blocks on the socket until the client hangs up. A
    `BytesIO` cannot show that, so `tests/test_api.py`
    (`TestFramedBodyIsReadToItsDeclaredLength`) uses a stream that refuses to
    run past the frame.
  - It decodes a chunked body under the same limit on the decoded bytes. Every
    read stops at a named bound, including the trailer section
    (`server._TRAILER_MAX_BYTES`, on the running total), so a peer cannot hold a
    thread by streaming trailers.
  - It refuses a short input, including a stream that ends where the final CRLF
    was due. Accepting one would read the next request's bytes as the rest of
    the body.
- A refused body leaves bytes in the socket, so the answer must have
  `Connection: close`. `api._body_rejected` adds it. A new endpoint that reads a
  body calls it for both `RequestBodyTooLargeError` and
  `RequestBodyMalformedError`.
- Connections have a deadline and a cap. `_CLIENT_SOCKET_TIMEOUT_SECONDS` limits
  how long a handler thread waits, and `_MAX_CONNECTIONS` limits how many there
  are. `_ThreadingWSGIServer.process_request` takes the slot before it starts
  the thread and refuses with a 503; the release wraps `process_request_thread`
  and the thread-creation failure. `_SSE_MAX_CLIENTS` is the same limit for the
  one route that keeps its response open. A new route that holds a connection
  for a long time states how it stays within `_MAX_CONNECTIONS`. Pinned at
  `tests/test_lifecycle.py`
  (`TestClientConnectionDeadline::test_connections_are_capped_and_the_slot_is_released`)
  and `tests/test_api.py` (the body-cap cases in `TestBatchFunctionLookup`,
  which assert the number of reads).

### Fuzzing

`tests/test_fuzz.py` fuzzes everything untrusted: query parameters, the batch
POST body, request headers, the `/potato` query string, the `/src` and
`/original` path segments, the access headers, the `--token` gate, the
`RECOVERAGE_*` readers and `rebrew-project.toml`. It is a seeded mutation engine
over a hand-written corpus, set by `RECOVERAGE_FUZZ_SEED` and
`RECOVERAGE_FUZZ_ITERATIONS`. No coverage-guided fuzzer is a dependency, so a
new input gets a corpus entry there.

- A failure names its seed and round, so it can be replayed. It also raises when
  the shrunk input stops failing, because a stateful endpoint can answer the
  second identical request differently.
- Each round asserts an invariant: no 5xx, the JSON error envelope on a 4xx, no
  traceback in a body, and what the query asked for (a page within `limit`, a
  slice within `size`, only requested VAs).
- An input with its own grammar passes its tokens to
  `_fuzz(struct_tokens=..., num_tokens=...)`, as the `/potato` and repo-file
  campaigns do. Byte mutation alone never produces `idx=99999999999999999999` or
  `%2e%2e%2f`.
- `TestFunctionVaSegment` covers the `<va>` segment of `/functions/<va>`. Its
  oracle is rebrew's `parse_va_candidates` plus a restatement of the four arms
  of `server.lookup_function`.
- `TestCliRendersHostileDocumentValues` renders a document's section and target
  names into a table, JSON, CSV and Markdown. It draws from value pools and
  writes through the fixture writer, so the reader accepts every document. It
  reads `result.output_bytes`, because CliRunner's `result.output` uses
  universal newlines and loses a CR inside a quoted CSV cell.
- `TestRequestLineParser` drives `devserver._KeepAliveRequestHandler` over a
  `socket.socketpair`, with only `_run_wsgi` replaced, since the request line
  and headers arrive before a WSGI environ exists. It asserts that nothing
  escapes `handle` (which catches only `TimeoutError` and `ConnectionError`),
  the answer is framed, an over-long line gets 414 and never reaches the app, no
  attacker byte breaks a log line, and a well-formed line arrives intact. A
  `BytesIO` would not do: the handler calls `connection.settimeout`.
- HTML escaping has two assertions, because the grid view escapes through
  SimpleTemplate and the functions view's empty-result message through
  `potato._esc`.
- `TestProjectConfigDocument` covers `rebrew-project.toml`, which names the
  coverage directory, the target ids `/api/targets` serves and the binary
  `server.load_dll` reads for `/asm` and `/bytes`. Besides mutated bytes and
  drawn values, it asserts that a declared target id reaches `/api/targets` byte
  for byte and that a declared `binary` resolves inside the project tree.
  `find_dll_path` refuses and logs one that does not
  (`TestPathHelpers::testfind_dll_path_refuses_a_binary_outside_the_tree`).
- Four parsers read a file, where a status code cannot show which file was
  opened or what was decoded:
  - `server.match_filesystem_spelling` (`TestFilesystemSpelling`) walks the
    filesystem with a name from a request (`ui.py`) or a document (`potato.py`).
    The campaign asserts containment (the asked name and the answered one get
    the same `is_plain_relative` verdict and stay under the same root), that a
    name the tree holds is found from either normalization and any other comes
    back unchanged, and idempotence. Its fixture builds the two spellings with
    `unicodedata.normalize` and asserts that they differ, because an editor
    could normalize two literals into one.
  - `server.mtime_ns_to_utc` (`TestFreshnessStamp`) reads
    `os.stat().st_mtime_ns`, and an out-of-range one is ordinary: `os.utime`
    writes it on Linux and a restored tree keeps whatever the archive held. The
    campaign asserts an aware answer for every input, the extreme for an
    out-of-range stamp, and a remainder that truncates. It writes the stamp with
    `os.utime` and reads it back. The seeds are the fixed-width big-endian
    field, because a mutated decimal would never reach the values past the
    clamp.
  - `disasm.binary_width_bits` (`TestContainerHeaderWidth`) reads the PE
    `e_lfanew` at a signed 32-bit offset from raw bytes. The campaign compares
    the answer with the two headers restated in the test and passes every 64-bit
    answer to `get_capstone_md`. A header with no defined width answers the
    documented default, and a machine outside the x86 family answers 0. `TestBinaryDecodeWindow` covers the decode: it calls
    `disasm.get_disassembly` with hostile `va`, `size` and `fileOffset`, which
    the Potato panel passes from the document unchecked for sign. A slice past
    the image renders nothing, and every instruction sits inside
    `[va, va + size)` without overlap.
  - `documents._read_cached` (`TestPersistedParseCache`) loads JSON from the
    cache directory under `$XDG_CACHE_HOME` in place of the TOML. The important
    seed is a slot rebrew's schema accepts that describes different coverage
    under a digest naming neither, because serving it would show content the
    repository never wrote.
- The access headers (`Origin`/`Host`, `REMOTE_ADDR`, `X-Request-ID`,
  `Idempotency-Key`) and the `--token` gate (`Authorization: Bearer`, `?token=`,
  the `recoverage_token` cookie) are where a wrong answer is a bypass, so their
  campaigns assert the security property:
  - A normalized origin is a fixed point with no userinfo, escape, control byte
    or whitespace. Only an allowlisted origin is echoed as
    `Access-Control-Allow-Origin`.
  - `_peer_is_loopback` accepts `127.0.0.1`, `::1` and their IPv4-mapped
    spellings and nothing else, judged against `ipaddress`.
  - The request id has no control byte. An accepted idempotency key is within
    the ledger's alphabet and length, and the ledger never exceeds
    `_REGEN_LEDGER_MAX_ENTRIES`.
  - A token is accepted only when the value extracted from its carrier is the
    configured token, by the rules `server._require_auth` documents and with the
    carrier's own grammar as the oracle: `http.cookies` `SimpleCookie` for the
    cookie, percent-decoding for the query, `server._header`'s latin-1/UTF-8
    read for the header. Case folding, trimming or extra decoding in the gate
    fails the campaign. A new credential carrier gets the same kind of oracle.
- The `RECOVERAGE_*` campaigns check that every reader answers a value in its
  documented range or raises `ConfigError`.
- Two kinds of campaign compare answers. The search campaigns rebuild the
  matching set in Python with `server.fold_text` and require the same rows; a
  term is a plain substring, never a pattern. The decoder campaigns compare
  `server.path_param` and `server.decode_query_value` with
  `urllib.parse.unquote` (one pass, never a raise), and a 200 on `/src` or
  `/original` must be byte-identical to the file on disk.

## Python type checking

Use `ty`. Run `uv run --frozen --extra dev ty check` on the relevant paths from
the project root: the `dev` extra pins `ty==1.4.0` in `uv.lock`, so the check
uses the reviewed version.
