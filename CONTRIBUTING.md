# Contributing to recoverage

`make help` lists every contributor command. This page is the path: bootstrap,
edit-test loop, and the one command that reproduces CI before you push.

## Bootstrap (clean clone)

Needs [uv](https://docs.astral.sh/uv/) 0.13.10 exactly (`UV_VERSION` in the
`Makefile`, the version CI installs; `make setup` and `make build` refuse
any other version). The interpreter is pinned in `.python-version`
(3.15.2); uv downloads it if necessary.

`make test`, `make test-one` and `make web-lint` also require bun (the version in
`package.json`'s `packageManager`, 1.4.5) and Node.js (the version in
`.node-version`, 22.23.4) on `PATH`: they set
`RECOVERAGE_REQUIRE_BUN=1` / `RECOVERAGE_REQUIRE_NODE=1`, so the bun- and
node-driven proofs fail with "bun/node not on PATH; install … and re-run"
instead of skipping green, and `web-lint` refuses at its `ensure-node`
preflight before Biome needs node. Install both before the first test run (bun:
https://bun.sh; Node.js: https://nodejs.org); a bare `uv run … pytest` without those variables skips
instead. Capstone needs no separate step: it arrives transitively via
rebrew, so the `--extra dev` sync already carries it (the
`RECOVERAGE_REQUIRE_CAPSTONE=1` gate still refuses a sync that somehow
lacks it).

```bash
make setup          # uv sync --locked --extra dev
make test-one T=tests/test_api.py
```

Normal installs and CI resolve the public Rebrew release archive declared with its SHA-256
in `pyproject.toml`; they never inspect or replace a sibling source checkout.
On Windows, where Make is not preinstalled, run (the seed pins `PYTHONHASHSEED`
to the same value the Makefile exports and CI sets, so set-order flakes cannot
appear locally on a run CI would pass):

```powershell
$env:PYTHONHASHSEED = "0"
uv sync --locked --extra dev --config-file uv.toml
$env:RECOVERAGE_REQUIRE_BUN = "1"; $env:RECOVERAGE_REQUIRE_NODE = "1"
$env:RECOVERAGE_REQUIRE_CAPSTONE = "1"; $env:RECOVERAGE_REQUIRE_CONTRACT = "1"
$env:RECOVERAGE_REQUIRE_DB = "1"; $env:RECOVERAGE_REQUIRE_CASE_SENSITIVE_FS = "1"; $env:RECOVERAGE_REQUIRE_TIDY = "1"
uv run --frozen --extra dev --config-file uv.toml python -m pytest tests/ --ignore=tests/test_playwright.py
```

`--config-file uv.toml` is what `make` spells on every `uv` invocation: it
pins config discovery to the checked-in empty config, so a per-user
`~/.config/uv/uv.toml` index-url cannot redirect the sync or the run.
Without it this snippet resolves through whatever the shell inherited,
which is the divergence `make test` exists to prevent. The snippet does
not set up the case-sensitive temp directory CI creates on Windows
(`fsutil file setCaseSensitiveInfo` + `--basetemp`): on a default
case-insensitive checkout the target-identity cases skip loudly (the gate
env above makes them fail rather than skip), so run this snippet from a
case-sensitive directory or accept those two cases failing by name.

(`RECOVERAGE_REQUIRE_*` is what `make test` sets; without it the same run
succeeds but skips the bun/node/capstone/contract/db proofs instead of
refusing them.)

For explicit upstream development, `make clone-rebrew` uses the guarded
`tools/ci_clone_rebrew.sh` tag/commit pin. The helper refuses to overwrite
uncommitted work. Install a chosen checkout only when you intend to test it:

```bash
uv pip install --editable ../rebrew
uv run --no-sync recoverage serve
```

Use `--no-sync` for that development session. A normal `uv sync` or `uv run`
restores the public hash-pinned wheel. No path override is committed.

Web lint uses [bun](https://bun.sh) (`packageManager` pins 1.4.5) and
Node.js (`.node-version` pins 22.23.4).
`make web-lint` runs oxlint for JS/TS and pinned Biome for the shipped HTML/CSS
and the rendered dashboard pages, including embedded CSS. The runner also
checks the document doctype, title, and duplicate IDs. Biome checks syntax,
selected HTML accessibility rules, and unknown CSS names. Its coverage differs
from validator.nu's full HTML conformance and CSS property-value validation.

HTML Tidy 5 (`tidy -version` reporting 5.x) on `PATH` is required by the
gate: `make test` depends on `ensure-tidy` (which refuses a
missing or non-5 tidy at the door), and `make test-one` invokes it only
when the selection includes `tests/test_potato.py` (every other single
file runs without it), and the CI test job installs it per OS
(the upstream release on Linux and Windows, Homebrew on macOS). On a gate run (`RECOVERAGE_REQUIRE_TIDY=1`)
the tidy arm of `test_potato.py::test_rendering_paths` fails rather than
xfails INCONCLUSIVE without it, so the HTML-validity verdict is never
reported covered while never running; a bare `pytest` probe without the
knob keeps the loud INCONCLUSIVE xfail (the render assertions still run).
Install 5.8.0 from the htacg/tidy-html5 release (`tidy-5.8.0-Linux-64bit.deb`,
`tidy-5.8.0-win64.zip`; Ubuntu 24.04's apt serves 5.6.0) or `brew install tidy-html5`
(macOS's bundled Apple tidy is not version 5).

`make shell-lint` and `make yaml-lint` need `shellcheck` 0.9.0 and
`yamllint` 1.33.0 on `PATH` (the `SHELLCHECK_VERSION`/`YAMLLINT_VERSION` pins
in the `Makefile`); each target refuses a wrong version and names the one
tool that is missing, as CI's image supplies the former and CI installs the
pinned latter ahead of its image copy. They cover the two non-Python source
sets ruff does not see: the `tools/*.sh` scripts and the `.github/` Actions
definitions. A Linux job names its runner image (`ubuntu-24.04`) rather than
following `ubuntu-latest`: the image is where shellcheck comes from, and a
fleet update that added or dropped a rule would change what `make lint`
accepts with no commit to review. Bump the label in
`.github/workflows/ci.yml` the way you bump an action pin, and bump the
Makefile pins with it.

## The edit-test loop

```bash
make test                              # full suite
make test-one T=tests/test_api.py      # one file
make test-one T=tests/test_api.py::TestApiFunctions  # one class
make test-one T=tests/test_api.py FLAGS="-k functions"
make build                            # wheel + sdist into dist/
```

`make build` is the only way to produce the distribution. It stamps the
artifacts with the commit's own date and a fixed locale and timezone, pins the
build backend through `build-constraints.txt`, clears `dist/` first, and
normalizes the sdist, so building twice gives two identical hashes. A bare
`uv build` does not: setuptools stamps the wheel from `SOURCE_DATE_EPOCH` but
leaves the sdist carrying your mtimes, your uid and the clock, and it takes
whatever setuptools the index serves, which `uv.lock` does not cover because
uv resolves PEP 517 build requirements in an environment of its own. Override
the stamp with `make build SOURCE_DATE_EPOCH=<unix seconds>` when rebuilding an
artifact from a tree with no git.

Run tools through `uv run` (which the Makefile does) rather than a globally
installed copy: the suite's assertions and the ruff rules are pinned in
`uv.lock`, and an older global ruff formats and lints differently. That is why
the Makefile calls `uv run --frozen --extra dev python -m pytest` /
`... -m ruff` instead of `uv run pytest` / `uv run ruff`: the module form runs
the locked interpreter, and `--extra dev` is what installs pytest and ruff
when a target is the first command you run on a clean clone, so `make test-one`
works without `make setup` ahead of it.

`--locked` on the sync (`make setup`), `--frozen` on every `uv run`: both refuse
to rewrite `uv.lock`, but only the sync re-checks that the lock matches
`pyproject.toml`, so editing a dependency without running `uv lock` fails at
`make setup` / `make all` instead of silently testing the old tree. A `--locked`
`uv run` would re-check on every call and revalidate the release-URL artifacts
(rebrew, python-flirt), whose downloads GitHub's release storage answers 501
unreliably; `make all` runs the locked sync first, so a stale lock still fails.
After changing a dependency, run `uv lock` (and bump `REBREW_REF`/`REBREW_SHA`
in `tools/ci_clone_rebrew.sh` if rebrew moved) before the next `make`.

`make fuzz` runs the same seeded campaigns `make test` already runs, from the
run seed and round count in `tests/test_fuzz.py`; `make fuzz SEED=7 ITERATIONS=200000`
widens one from the environment. A campaign that fails under `make fuzz`
reproduces under `make test`, so the default is not a separate corpus.

`SEED` is the one knob for a whole run: every campaign's mutation stream is
derived from it by the campaign's own name, so one value determines the run,
each surface explores independently, and adding a campaign cannot shift another
surface's inputs. A failure names the seed its own campaign drew from, and

```bash
RECOVERAGE_FUZZ_SEED=<that seed> \
  make test-one T=tests/test_fuzz.py FLAGS="-k <campaign>"
```

replays that campaign alone. The `FLAGS=` is not optional: a pytest option
handed bare on the make command line never reaches pytest, because make parses
a leading-dash argument as one of its own. `-k` is make's `--keep-going`, so
`-k <campaign>` runs `test-one` and then whatever make finds for the campaign
name: the whole `tests/test_fuzz.py` file when it matches no target, and the
`test` target (the entire suite) when the campaign is named `test`. Either way
the narrowing is silently dropped, and `make --` does not rescue it either: a
goal list after `--` is still make's, not pytest's.

The suite is hermetic. It builds its own synthetic coverage documents (see
`tests/conftest.py`) and needs no project workspace, compiler toolchain, or
network. `tests/test_playwright.py` is excluded by default (`addopts` in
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
without that setup fails at collection naming `make test-browser`, because
that is the run whose exit code gates merges; a whole-suite run keeps the
skip. `make test-browser` is the only documented install path: it pins
chromium to `.playwright-browsers/` in the tree (removed by `make clean`),
so a bare `uv run playwright install chromium` into `$HOME` can leave the
tests launching a browser this tree did not install.

### The frontend loop

`web/` has a dev server of its own, and it is the fast way to see a change:
`make web-dev` (which is `bun install --frozen-lockfile` then `bun run
dev:web`) serves `web/index.html` on `127.0.0.1:5173` and proxies
`/api`, `/files`, `/src`, `/original` and `/highlight.js` to a running dashboard on
`http://127.0.0.1:8001` (`RECOVERAGE_DEV_API` points it elsewhere). It needs a
`recoverage serve` in another shell for the API half:

```bash
uv run --frozen --extra dev --config-file uv.toml recoverage serve --no-open   # 127.0.0.1:8001, the proxy's default
make web-dev                        # http://127.0.0.1:5173
```

Without the dev server a `web/` change is only visible after `make web-build`
rewrites the committed `app.js`, `style.css` and `highlight.js`, because the Python server
inlines `app.js` and `style.css` rather than serving the sources (and serves `highlight.js` as a standalone asset). `make web-lint` and
`make typecheck-web` are the gates a frontend change still has to pass either
way.

## Before you push

```bash
make all
```

That is the local mirror of `.github/workflows/ci.yml`, which runs on every
push to `main` and every pull request against it. A new push to a PR branch
cancels the run in flight on that branch; runs on `main` are never cancelled.
Each target is the command CI runs:

| Target | CI job | Command |
|--------|--------|---------|
| `make format-check` | lint | `ruff format --check src/ tests/ tools/` |
| `make lint` | lint | `ruff check src/ tests/ tools/` |
| `make type-check` | lint | `ty check` (paths and settings in `pyproject.toml [tool.ty]`) |
| `make shell-lint` | lint | `shellcheck --severity=style -x tools/*.sh .github/actions/*/*.sh` |
| `make yaml-lint` | lint | `yamllint -c .yamllint.yaml .github/ .yamllint.yaml renovate.json` |
| `make test` | test | `pytest tests/ -v --ignore=tests/test_playwright.py` (plus `pyproject.toml` addopts: `-rs --durations=25`, so skip reasons and per-test times print on every full-suite run) |
| `make web-lint` | web-lint | `bun install --frozen-lockfile && bun run lint` |
| `make typecheck-web` | web-lint | `bun install --frozen-lockfile && bun run typecheck:web` (`tsc --noEmit`) |
| `make web-build` | build | `bun install --frozen-lockfile && bun run build:web` (rebuilds `src/recoverage/assets/app.js`, `style.css` and `highlight.js`) |
| `make build` | build | `make web-build`, then `uv build` (reproducible), `tools/normalize_wheel.py` and `tools/normalize_sdist.py` |
| `make check-bundle-clean` | build | `git status --porcelain -- src/recoverage/assets` |
| `make smoke` | smoke | `python tools/smoke.py` |
| `make smoke-fail` | smoke | `python tools/smoke.py --expect-failure` |
| `make payload-budget` | smoke | `python tools/payload_budget.py` (exit 1 over the inlined-shell budget) |
| `make browser-sbom` | sbom | `python tools/bundled_js_inventory.py` |
| `make python-sbom` | sbom | `uv export --frozen --all-extras --hashes`, then the rebrew tag and commit read from `tools/ci_clone_rebrew.sh` |
| `make license-inventory` | lint | `python tools/license_inventory.py` |

The `sbom` job is the only one that reads a lockfile without installing from
it: the Python half comes from `uv export` over `uv.lock` and the browser half
from `tools/bundled_js_inventory.py` over `bun.lock`, and neither needs a
sibling `../rebrew`. `make python-sbom` and `make browser-sbom` print the two
halves locally, so the artifact a release ships can be reproduced without CI.
The `sbom` job runs those commands rather than spelling the export out again,
so the file it uploads and the one a contributor prints are the same command.

The built bundle is committed, so a change under `web/` is not served until
`make web-build` rewrites `src/recoverage/assets/app.js`, `style.css` and `highlight.js`. The
`build` job copies the tracked tree and rebuilds in both copies, so a bundle
left stale fails that job rather than shipping.

`check-bundle-clean` is the one target here that is not a linter: `make build`
rebuilds `src/recoverage/assets/app.js`, `style.css` and `highlight.js` from `web/` before
packaging, so a commit whose committed bundle is out of date still produces a
good artifact and would pass every other check. It fails when the build changed
a tracked file under `src/recoverage/assets`, and names the file.

The `build` job is the only CI job that produces the artifact, and it waits for
`test`, so a commit whose suite fails never attaches a wheel for anything to
download. It builds twice, the second time in a copy of the tree under a
different path with a different locale and timezone, and fails when the two
disagree, printing both hashes and adding `diffoscope`'s field-by-field
breakdown when the image carries it. That is what makes the reproducibility
claim tested rather than asserted, and it uploads the artifacts it built.

Every target is a wrapper around the third column. Only the `test` row runs on
the whole matrix (Linux, macOS, Windows); every other job is Linux-only. `make` itself
is not: it is not preinstalled on Windows or in a bare Git for Windows shell,
so run the command from the table directly there.

`make clone-rebrew` is optional upstream development tooling. The script owns
the source tag, full commit and clone URL, verifies the tag resolves to that
commit, and refuses to overwrite uncommitted work. On Windows it can be run as
`bash tools/ci_clone_rebrew.sh ../rebrew` from Git for Windows. It does not
change the dependency used by `uv sync`.

## Adding to the tree

- Backend modules live in `src/recoverage/`; `webapp.py` is the composition
  root that imports `api.py`, `ui.py` and `potato.py` so the app has every
  route.
- Tests live in `tests/`, one module per source module, and reuse the
  `tests/conftest.py` fixtures for the synthetic coverage documents.
- A change a user of the dashboard or the CLI can see gets a `CHANGELOG.md`
  entry under `[Unreleased]`, in one of the groups `Added` / `Breaking` /
  `Changed` / `Deprecated` / `Fixed` / `Removed` / `Security`. A refactor, a
  test and a doc change do not. `tests/test_release.py` fails on a group
  outside that set, on a group that repeats, and on a `Breaking` marker the
  release has to answer with a major.
- A refactor that deletes a public module-level name is not a refactor as far
  as the changelog is concerned: anything importing it gets an `ImportError`,
  which is a release note. `tests/public_surface.txt` is the package's public
  surface as of the last release that shipped with no unrecorded removal, and
  `tests/test_release.py`
  (`TestPublicSurfaceChangesAreRecorded`) fails when a name in it is gone and
  no `Removed` or `Breaking` entry records the removal. Adding a name needs no
  entry and no baseline edit; removing one is legal once it is written down.
- `filterwarnings = ["error"]` in `pyproject.toml` means a new
  `ResourceWarning` (unclosed socket, file, or connection) fails the build.
  Close the resource instead of filtering the warning.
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
