# Contributing to recoverage

This page covers the setup, the edit-test loop, and the one command that
reproduces CI before you push. `make help` lists every contributor command.

## Set up a clean clone

You need [uv](https://docs.astral.sh/uv/) 0.14.0 exactly (`UV_VERSION` in the
`Makefile`, the version CI installs). `make setup` and `make build` refuse any
other version. The interpreter is pinned in `.python-version` (3.15.2), and uv
downloads it if necessary.

`make test`, `make test-one` and `make web-lint` also require bun (the version in
`package.json`'s `packageManager`, 1.5.0) and Node.js (the version in
`.node-version`, 22.23.4) on `PATH`. Install both before the first test run (bun:
https://bun.sh; Node.js: https://nodejs.org). The test targets set
`RECOVERAGE_REQUIRE_BUN=1` and `RECOVERAGE_REQUIRE_NODE=1`, so a test that needs
bun or node fails with "bun/node not on PATH; install … and re-run". A bare
`uv run … pytest` without those variables skips those tests. `web-lint` stops at
its `ensure-node` check, before Biome needs node.

Capstone needs no separate step: rebrew depends on it, so the `--extra dev` sync
installs it. `RECOVERAGE_REQUIRE_CAPSTONE=1` still refuses a sync that lacks it.

```bash
make setup          # uv sync --locked --extra dev
make test-one T=tests/test_api.py
```

Normal installs and CI resolve the public Rebrew release archive declared with its SHA-256
in `pyproject.toml`. They never inspect or replace a sibling source checkout.

On Windows, where Make is not preinstalled, run the commands below. They pin
`PYTHONHASHSEED` to the value the Makefile exports and CI sets, so a run cannot
fail on set order that CI would pass:

```powershell
$env:PYTHONHASHSEED = "0"
uv sync --locked --extra dev --config-file uv.toml
$env:RECOVERAGE_REQUIRE_BUN = "1"; $env:RECOVERAGE_REQUIRE_NODE = "1"
$env:RECOVERAGE_REQUIRE_CAPSTONE = "1"; $env:RECOVERAGE_REQUIRE_CONTRACT = "1"
$env:RECOVERAGE_REQUIRE_DB = "1"; $env:RECOVERAGE_REQUIRE_CASE_SENSITIVE_FS = "1"; $env:RECOVERAGE_REQUIRE_TIDY = "1"
uv run --frozen --extra dev --config-file uv.toml python -m pytest tests/ --ignore=tests/test_playwright.py
```

`make` passes `--config-file uv.toml` on every `uv` call too. It points uv at the
empty config in this repository, so an index URL in your own
`~/.config/uv/uv.toml` cannot redirect the sync or the run.

The snippet does not create the case-sensitive temp directory CI uses on Windows
(`fsutil file setCaseSensitiveInfo` + `--basetemp`). On a default
case-insensitive checkout the two target-identity cases fail with these
variables set, and skip without them. Run the snippet from a case-sensitive
directory, or accept those two failures.

`make test` sets the same `RECOVERAGE_REQUIRE_*` variables. Without them the run
succeeds but skips the bun, node, capstone, contract and db tests.

To work on Rebrew itself, `make clone-rebrew` clones it at the tag and commit
pinned in `tools/ci_clone_rebrew.sh`. The script refuses to overwrite uncommitted
work. Install a checkout only when you intend to test it:

```bash
uv pip install --editable ../rebrew
uv run --no-sync recoverage serve
```

Use `--no-sync` for that development session. A normal `uv sync` or `uv run`
restores the public hash-pinned wheel. No path override is committed.

Web lint uses [bun](https://bun.sh) (`packageManager` pins 1.5.0) and
Node.js (`.node-version` pins 22.23.4).
`make web-lint` runs oxlint for JS/TS and pinned Biome for the shipped HTML/CSS
and the rendered dashboard pages, including embedded CSS. The runner also
checks the document doctype, title, and duplicate IDs. Biome checks syntax,
selected HTML accessibility rules, and unknown CSS names. Its coverage differs
from validator.nu's full HTML conformance and CSS property-value validation.

`make test` needs HTML Tidy 5 on `PATH` (`tidy -version` reports 5.x), and its
`ensure-tidy` check refuses a missing or older one. `make test-one` needs it only
when the selection includes `tests/test_potato.py`. Install 5.8.0 from the
htacg/tidy-html5 release (`tidy-5.8.0-Linux-64bit.deb`, `tidy-5.8.0-win64.zip`;
Ubuntu 24.04's apt serves 5.6.0) or with `brew install tidy-html5` (macOS's
bundled Apple tidy is not version 5). The CI test job installs the upstream
release on Linux and Windows and the Homebrew package on macOS.

With `RECOVERAGE_REQUIRE_TIDY=1` set and no tidy, the HTML validity check in
`test_potato.py::test_rendering_paths` fails. A bare `pytest` run without the
variable marks that check as an INCONCLUSIVE xfail and still runs the render
assertions.

`make shell-lint` and `make yaml-lint` need `shellcheck` 0.9.0 and
`yamllint` 1.33.0 on `PATH` (the `SHELLCHECK_VERSION`/`YAMLLINT_VERSION` pins
in the `Makefile`). Each target refuses a wrong version and names the tool that
is missing. They cover the sources ruff does not read: the `tools/*.sh` scripts
and the `.github/` Actions definitions. CI fetches both at the pinned version and
checks their hashes. Linux jobs name their runner image (`ubuntu-24.04`) and do
not follow `ubuntu-latest`, so a runner update cannot change a result without a
commit to review. Bump the label in `.github/workflows/ci.yml` the way you bump
an action pin, and bump the Makefile pins with it.

## The edit-test loop

```bash
make test                              # full suite
make test-one T=tests/test_api.py      # one file
make test-one T=tests/test_api.py::TestApiFunctions  # one class
make test-one T=tests/test_api.py FLAGS="-k functions"
make build                            # wheel + sdist into dist/
```

Always build the distribution with `make build`. It stamps the artifacts with the
commit's own date and a fixed locale and timezone, pins the build backend through
`build-constraints.txt`, clears `dist/` first, and normalizes the sdist, so two
builds give identical hashes. A bare `uv build` does not. The sdist then carries
your mtimes, your uid and the clock, and the build takes whatever setuptools the
index serves: `uv.lock` does not cover it, because uv resolves PEP 517 build
requirements in a separate environment. To rebuild an artifact from a tree with
no git, set the stamp with `make build SOURCE_DATE_EPOCH=<unix seconds>`.

Run tools through `uv run`, as the Makefile does, and not from a global install.
`uv.lock` pins the tool versions, and an older global ruff formats and lints
differently. The Makefile calls `uv run --frozen --extra dev python -m pytest`
and `... -m ruff`: the module form runs the locked interpreter, and `--extra dev`
installs pytest and ruff, so `make test-one` works on a clean clone before
`make setup`.

The sync in `make setup` uses `--locked`, and every `uv run` uses `--frozen`.
Neither rewrites `uv.lock`, but only the sync checks that the lock matches
`pyproject.toml`. If you edit a dependency and do not run `uv lock`, `make setup`
and `make all` fail. `uv run` does not use `--locked` because it would check the
release-URL artifacts (rebrew, python-flirt) again on every call, and GitHub's
release storage sometimes answers those requests with 501. After changing a
dependency, run `uv lock` before the next `make`, and bump
`REBREW_REF`/`REBREW_SHA` in `tools/ci_clone_rebrew.sh` if rebrew moved.

`make fuzz` runs the seeded campaigns `make test` already runs, from the seed and
round count in `tests/test_fuzz.py`. `make fuzz SEED=7 ITERATIONS=200000` runs
more rounds from another seed. A campaign that fails under a default `make fuzz`
also fails under `make test`.

One `SEED` determines the whole run. Each campaign derives its own mutation
stream from the seed and its name, so adding a campaign does not change another
campaign's inputs. A failure names the seed its own campaign drew from, and

```bash
RECOVERAGE_FUZZ_SEED=<that seed> \
  make test-one T=tests/test_fuzz.py FLAGS="-k <campaign>"
```

replays that campaign alone. Always pass pytest options through `FLAGS=`. Make
parses a bare leading-dash argument as its own, and its `-k` is `--keep-going`,
so a bare `-k <campaign>` never reaches pytest and the whole file runs (or the
entire suite, for a campaign named `test`). `make --` does not change that.

The suite builds its own synthetic coverage documents (see `tests/conftest.py`)
and needs no project workspace, compiler toolchain or network. `tests/test_playwright.py` is excluded by default (`addopts` in
`pyproject.toml`) and no CI job runs it; `make test-browser` syncs the
`playwright` extra, installs the pinned chromium, and runs it.

The browser tests also need a server to talk to. `BASE_URL` defaults to
`http://localhost:8787`, while `recoverage serve` defaults to port 8001, so
start the server on the port the tests ask for (or point `BASE_URL` at the one
you started):

```bash
uv run --frozen --extra dev --config-file uv.toml recoverage serve --port 8787 --no-open   # in another shell
make test-browser
```

Running the module directly (`make test-one T=tests/test_playwright.py`)
without that setup fails at collection and names `make test-browser`. A
whole-suite run skips it. Install the browser with `make test-browser` only: it
puts the pinned chromium in `.playwright-browsers/` in the tree (`make clean`
removes it), while a bare `uv run playwright install chromium` installs into
`$HOME` and the tests may launch a browser this tree did not install.

### The frontend loop

`web/` has its own dev server, which shows a change without a build.
`make web-dev` (`bun install --frozen-lockfile`, then `bun run dev:web`) serves
`web/index.html` on `127.0.0.1:5173` and proxies
`/api`, `/files`, `/src`, `/original` and `/highlight.js` to a running dashboard on
`http://127.0.0.1:8001` (`RECOVERAGE_DEV_API` points it elsewhere). It needs a
`recoverage serve` in another shell for the API half:

```bash
uv run --frozen --extra dev --config-file uv.toml recoverage serve --no-open   # 127.0.0.1:8001, the proxy's default
make web-dev                        # http://127.0.0.1:5173
```

Without the dev server, a `web/` change is visible only after `make web-build`
rewrites the committed `app.js`, `style.css` and `highlight.js`: the Python
server inlines the first two and serves `highlight.js` as a standalone asset. A
frontend change must also pass `make web-lint` and `make typecheck-web`.

## Before you push

```bash
make all
```

`make all` runs the commands of `.github/workflows/ci.yml` locally. CI runs on
every push to `main` and every pull request against it. A new push to a PR
branch cancels the run in progress on that branch. Runs on `main` are never
cancelled. Each target runs the command CI runs:

| Target | CI job | Command |
|--------|--------|---------|
| `make format-check` | lint | `ruff format --check src/ tests/ tools/` |
| `make lint` | lint | `ruff check src/ tests/ tools/` |
| `make type-check` | lint | `ty check` (paths and settings in `pyproject.toml [tool.ty]`) |
| `make shell-lint` | lint | `shellcheck --severity=style -x tools/*.sh .github/actions/*/*.sh` |
| `make yaml-lint` | lint | `yamllint -c .yamllint.yaml .github/ .yamllint.yaml renovate.json` |
| `make test` | test | `pytest tests/ -v --ignore=tests/test_playwright.py` (plus `pyproject.toml` addopts: `-rs --durations=25`, so skip reasons and per-test times print on every full-suite run) |
| `make web-lint` | web-lint | `bun install --frozen-lockfile && bun run lint` |
| `make typecheck-web` | web-lint | `bun install --frozen-lockfile && bun run typecheck:web` (`bun check`) |
| `make web-build` | build | `bun install --frozen-lockfile && bun run build:web` (rebuilds `src/recoverage/assets/app.js`, `style.css` and `highlight.js`) |
| `make build` | build | `make web-build`, then `uv build` (reproducible), `tools/normalize_wheel.py` and `tools/normalize_sdist.py` |
| `make check-bundle-clean` | build | `git status --porcelain -- src/recoverage/assets` |
| `make smoke` | smoke | `python tools/smoke.py` |
| `make smoke-fail` | smoke | `python tools/smoke.py --expect-failure` |
| `make payload-budget` | smoke | `python tools/payload_budget.py` (exit 1 over the inlined-shell budget) |
| `make browser-sbom` | sbom | `python tools/bundled_js_inventory.py` |
| `make python-sbom` | sbom | `uv export --frozen --all-extras --hashes`, then the rebrew tag and commit read from `tools/ci_clone_rebrew.sh` |
| `make license-inventory` | lint | `python tools/license_inventory.py` |

The `sbom` job reads the lockfiles without installing from them: `uv export` over
`uv.lock` gives the Python inventory and `tools/bundled_js_inventory.py` over
`bun.lock` gives the browser one. Neither needs a sibling `../rebrew`. The job
runs `make python-sbom` and `make browser-sbom`, so you can print the files a
release ships without CI.

The built bundle is committed, so a change under `web/` is not served until
`make web-build` rewrites `src/recoverage/assets/app.js`, `style.css` and `highlight.js`. The
`build` job copies the tracked tree and rebuilds in both copies, so a stale
bundle fails that job.

`make build` rebuilds those three files from `web/` before it packages, so a
commit with an out-of-date bundle still produces a good artifact and passes every
other check. `make check-bundle-clean` catches that commit: it fails when the
build changed a tracked file under `src/recoverage/assets`, and names the file.

Only the `build` CI job produces and uploads the artifact. It waits for `test`, so
a commit whose tests fail never gets a wheel. It builds twice, the second time in
a copy of the tree under a different path with a different locale and timezone. If
the two disagree it fails, prints both hashes, and adds `diffoscope`'s
field-by-field breakdown when the image has it.

Only the `test` row runs on the whole matrix (Linux, macOS, Windows). Every other
job is Linux-only. Windows and a bare Git for Windows shell have no `make`, so run
the command from the table there.

`make clone-rebrew` is optional. The script holds the source tag, full commit and
clone URL, and verifies that the tag resolves to that commit. On Windows, run
`bash tools/ci_clone_rebrew.sh ../rebrew` from Git for Windows. It does not
change the dependency used by `uv sync`.

## Adding to the tree

- Backend modules live in `src/recoverage/`. `webapp.py` imports `api.py`,
  `ui.py` and `potato.py`, so the app has every route.
- Tests live in `tests/`, one module per source module, and reuse the
  `tests/conftest.py` fixtures for the synthetic coverage documents.
- A change a user of the dashboard or the CLI can see gets a `CHANGELOG.md`
  entry under `[Unreleased]`, in one of the groups `Added` / `Breaking` /
  `Changed` / `Deprecated` / `Fixed` / `Removed` / `Security`. A refactor, a
  test and a doc change do not. `tests/test_release.py` fails on a group
  outside that set, on a group that repeats, and on a `Breaking` marker the
  release has to answer with a major.
- Deleting a public module-level name needs a changelog entry, even in a
  refactor, because code that imports it gets an `ImportError`.
  `tests/public_surface.txt` lists the package's public names as of the last
  release that shipped with no unrecorded removal, and `tests/test_release.py`
  (`TestPublicSurfaceChangesAreRecorded`) fails when a listed name is gone and
  no `Removed` or `Breaking` entry records it. Adding a name needs no entry and
  no baseline edit.
- `pyproject.toml` sets `filterwarnings = ["error"]`, so a new
  `ResourceWarning` (unclosed socket, file, or connection) fails the build.
  Close the resource. Do not filter the warning.
- `tools/oxlint/rikalabs-strict.json` is generated. After bumping
  `@rikalabs/oxlint-standards`, regenerate it with `make regen-oxlint` and
  re-run `make web-lint`. The target runs the `bun install` the script reads
  `node_modules` from, so it works on a checkout that has only run
  `make setup`.
- `tools/oxlint/anti-slop.manifest.json` is generated the same way. Re-vendoring
  `tools/oxlint/anti-slop/` means replacing the directory from upstream and
  running `make vendor-manifest`, then `make web-lint`.

The inventory targets `make python-sbom`, `make browser-sbom` (and `-spdx`),
and `make vendor-manifest` need no synced environment. Their stdlib-only tools
run through `uv run --no-project`; `python-sbom` reads and exports the lock
with `uv export --frozen`. `make web-lint` also imports the application and
therefore uses the normal public dependency environment.

Conventions, the project layout, architecture, and the design rules are in
`AGENTS.md`.
