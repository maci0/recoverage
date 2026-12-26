# web-build is in this list like every other target: it produces no file named
# after itself, but a stale `web-build` directory or script in the tree would
# otherwise make make consider it up to date and skip the bundle rebuild, which
# is the one step that keeps the committed assets matching web/.
.PHONY: help setup clean build check-bundle-clean web-build web-dev test test-one test-browser fuzz lint format format-check web-lint smoke smoke-fail \
	shell-lint yaml-lint type-check all ensure-uv ensure-rebrew warn-uv-version clone-rebrew ensure-shellcheck ensure-yamllint \
	ensure-bun ensure-node ensure-tidy regen-oxlint vendor-manifest regen-full-fold typecheck-web payload-budget backup-drill browser-sbom browser-sbom-spdx python-sbom license-inventory

# Force POSIX sh for recipes (ignore a caller-exported SHELL=bash).  Version
# compares use ``sort -t. -k…n`` (POSIX), not GNU ``sort -V``.
SHELL := /bin/sh

# Strict mode for every multi-line recipe.  `set -eu` alone still lets a failed
# stage of a pipeline hide behind a succeeding last one; pipefail is not POSIX,
# so probe it once and enable it where the shell has it (bash, including
# /bin/sh on macOS) instead of failing under dash.
SET_STRICT = set -eu; if (set -o pipefail) 2>/dev/null; then set -o pipefail; fi;

# Every target here shares one .venv, one node_modules and one dist/, and
# `all` chains work that mutates all three in the order it declares them:
# `build` rewrites src/recoverage/assets/ and dist/, `check-bundle-clean` is
# the gate over what `build` just wrote there, and `format` rewrites the
# sources `test` is reading. Make orders a prerequisite list under `-j` by
# nothing at all, so `make -j8 all` could run the gate against a bundle
# mid-write and `format` against a test mid-read, and the answer would depend
# on the scheduler. Serial for the whole file rather than per target, because
# the shared state is the reason.
.NOTPARALLEL:

# A recipe that fails partway leaves its target file (dist/, a generated
# record) behind, and the next run reads it as up to date: the stale artifact
# the reproducibility gates exist to refuse. Delete a target whose recipe
# does not finish instead of shipping the partial one.
.DELETE_ON_ERROR:

.DEFAULT_GOAL := help

# Lockfile-pinned deps, exactly as every CI job installs them.  Override with
# `make setup UV_SYNC_FLAGS=` to add an extra (e.g. `--extra capstone`).
# --locked, not --frozen: both refuse to write a new lockfile, but --frozen
# installs uv.lock even when pyproject.toml no longer matches it, so a
# dependency edit that skipped `uv lock` would test a tree the manifest does
# not describe.  --locked fails the run instead, which is what "a stale lock
# fails the build" means.
UV_SYNC_FLAGS ?= --locked --extra dev

# Every recipe that runs a tool out of the project environment.  `--extra dev`
# is what makes the edit-test loop work on a clean clone without `make setup`
# first: `uv run` installs the environment from uv.lock either way, and without
# the extra it installs the 30 runtime packages and leaves pytest and ruff
# missing, so `make test` dies on "No module named pytest" instead of running.
# Same install as `make setup` and every CI job, so a local pass and a CI pass
# still mean the same thing.  `--frozen`, not `--locked`: a `--locked` run
# re-checks the lock, which revalidates every release-URL artifact (the rebrew
# wheel, python-flirt) on each call, and GitHub's release storage sometimes
# answers that with its 501 error page.  The lock check is `make setup`'s
# (`$(UV_SYNC)`, which retries a failed download), and `make all` runs it first.
# The ambient environment `make` is invoked from carries uv settings of its
# own: UV_PYTHON chooses the interpreter, UV_NO_SYNC stops the sync `--frozen`
# runs rely on, UV_PROJECT_ENVIRONMENT and an activated venv redirect the
# environment, UV_ENV_FILE and a project `.env` inject variables no lockfile
# names, and the UV_* spellings of the flags above (UV_FROZEN, UV_LOCKED,
# UV_NO_CACHE, ...) can contradict them. None of that is this tree's
# configuration, so every uv invocation the Makefile makes runs with `env -u`
# over the set rather than inheriting it: a recipe's interpreter, environment
# and sync behaviour are the ones this block declares, whichever shell called
# make. `env -u`, not `VAR=`: uv parses a boolean variable's empty value as a
# parse error (`UV_NO_SYNC=` is "expected a boolish value"), an enum's as an
# invalid value, and an unset variable reads as the flag's own default, which
# is the neutral value wanted. The recipe's own flags still outrank any
# variable the recipe spells out. UV_STDLIB needed the same treatment for the
# same reason its `--python` spells the pin (below), and `uv build`/
# `uv export`, which spell `--python` and `--no-env-file` out in their recipes,
# carry the prefix inline beside the recipe's own pins. `uv_sync.sh` unsets
# the same set for the CI action, which reaches `uv sync` without the Makefile.
# The set covers every resolver-affecting UV_* spelling `uv <cmd> --help`
# names (index selection UV_INDEX/UV_DEFAULT_INDEX/UV_INDEX_URL/
# UV_EXTRA_INDEX_URL/UV_FIND_LINKS/UV_NO_INDEX, sources, build isolation,
# binary/build toggles, malware check, certs, exclude-newer, fork/link
# strategy, install toggles, working-dir/project/config/cache redirects):
# an ambient index URL is a dependency-confusion redirect (a lock-time
# resolution against an attacker index), and ambient no-build/no-binary
# toggles silently change what a sync installs.
# UV_CONFIG_FILE is deliberately not unset: every uv invocation spells
# `--config-file uv.toml` (the checked-in empty config), which outranks
# the variable and also stops uv discovering `~/.config/uv/uv.toml`,
# whose index-url redirected the PEP 517 backend fetch under `uv build`
# (measured). `[tool.uv]` resolution is unaffected: `--config-file`
# replaces uv.toml discovery, not the project manifest.
UV_HERMETIC_ENV = env -u UV_PYTHON -u UV_NO_SYNC -u VIRTUAL_ENV -u UV_INDEX -u UV_DEFAULT_INDEX -u UV_INDEX_URL -u UV_EXTRA_INDEX_URL -u UV_FIND_LINKS -u UV_NO_INDEX -u UV_PROJECT_ENVIRONMENT -u UV_ENV_FILE -u UV_NO_ENV_FILE -u UV_FROZEN -u UV_LOCKED -u UV_NO_CACHE -u UV_OFFLINE -u UV_ISOLATED -u UV_NO_PROJECT -u UV_MANAGED_PYTHON -u UV_NO_MANAGED_PYTHON -u UV_PYTHON_DOWNLOADS -u UV_NO_DEFAULT_GROUPS -u UV_NO_DEV -u UV_INDEX_STRATEGY -u UV_INSECURE_HOST -u UV_PRERELEASE -u UV_RESOLUTION -u UV_CONSTRAINT -u UV_OVERRIDE -u UV_HERMETIC_ENV_EXCLUDES -u UV_KEYRING_PROVIDER -u UV_NO_SOURCES -u UV_NO_SOURCES_PACKAGE -u UV_NO_BUILD_ISOLATION -u UV_NO_BUILD_ISOLATION_PACKAGE -u UV_NO_BUILD -u UV_NO_BUILD_PACKAGE -u UV_NO_BINARY -u UV_NO_BINARY_PACKAGE -u UV_MALWARE_CHECK -u UV_SYSTEM_CERTS -u UV_EXCLUDE_NEWER -u UV_EXCLUDE_NEWER_PACKAGE -u UV_FORK_STRATEGY -u UV_LINK_MODE -u UV_COMPILE_BYTECODE -u UV_NO_EDITABLE -u UV_NO_EDITABLE_PACKAGE -u UV_NO_INSTALL_PROJECT -u UV_NO_INSTALL_WORKSPACE -u UV_NO_INSTALL_LOCAL -u UV_NO_INSTALL_PACKAGE -u UV_NO_PROGRESS -u UV_WORKING_DIR -u UV_PROJECT -u UV_NO_CONFIG -u UV_CACHE_DIR -u UV_REQUIRE_HASHES -u UV_NO_VERIFY_HASHES -u UV_BUILD_CONSTRAINT -u UV_NO_GROUP -u UV_PYTHON_PREFERENCE -u UV_SYSTEM_PYTHON -u UV_EXCLUDE -u UV_UPGRADE -u UV_NATIVE_TLS -u UV_GIT_LFS -u UV_PYTHON_DOWNLOADS_JSON_URL -u UV_PYTHON_INSTALL_MIRROR -u UV_CONCURRENT_DOWNLOADS -u UV_CONCURRENT_BUILDS -u UV_CONCURRENT_INSTALLS -u UV_HTTP_RETRIES -u UV_HTTP_TIMEOUT
UV_RUN = $(UV_HERMETIC_ENV) uv run --frozen --extra dev --no-env-file --config-file uv.toml
UV_SYNC = $(UV_HERMETIC_ENV) bash .github/actions/uv-sync/uv_sync.sh

# Stdlib-only inventory tools need no project environment or dependency sync.
# `--python $(PYTHON_VERSION)` spells the interpreter the `.python-version`
# file (read below) pins: without it, `--no-project` relies on uv discovering
# that file, and an ambient UV_PYTHON in the caller's environment overrides
# the discovery, so the same recipe ran under whatever interpreter the shell
# happened to carry. Deferred (`=`, not `:=`) because PYTHON_VERSION is read
# further down; every recipe using this runs through `ensure-uv` so a missing
# uv is named by the preflight, not by `uv: not found`.
UV_STDLIB = $(UV_HERMETIC_ENV) uv run --no-project --no-env-file --config-file uv.toml --python $(PYTHON_VERSION)
PYTHON := python

# The hash seed every Python process in this tree starts with.  CPython
# randomizes `hash()` of a str per process, so `set` and `frozenset` iterate in
# a different order in every run: a value that reaches an assertion, a served
# payload or a log line through an unsorted collection is then a coin flip, and
# two runs of one seed cannot be diffed against each other.  Pinning it to 0
# makes the order a function of the values alone, so a replayed run produces
# the same bytes.  It has to be in the ENVIRONMENT of the interpreter, not in
# conftest.py: the seed is read once, at startup, before any import this tree
# controls.  The value is overridable so a developer chasing an
# order-dependent failure can re-run under a different seed; the default is
# what CI uses, so a local run and a CI run agree.
PYTHON_HASH_SEED ?= 0
export PYTHONHASHSEED := $(PYTHON_HASH_SEED)


# uv, the local toolchain `make setup` and the `build` job resolve and
# install through. CI installs this exact version (setup-uv has no
# version-file input, so ci.yml carries the literal and
# tests/test_supply_chain.py fails when the two disagree; bump both
# together), and a local `make setup` refuses any other version rather
# than warning: a warned-about uv syncs a lockfile whose resolution and
# cache layout a different uv wrote differently, so the bytes it installs
# are not the ones CI installed from the same lock. Same refusal shape as
# ensure-bun. Override only to reproduce a known-good checkout:
# `make setup UV_VERSION=<installed>`. `build` carries the same gate, for
# the same reason `ensure-bun` does: it ships the artifact, so a floating
# uv there resolves the PEP 517 backend and writes the archives, and a
# refusal only at `setup` leaves the one target that publishes unguarded.
UV_VERSION ?= 0.14.0

# The node pin, read from the file that owns it (`.node-version`, which
# ci.yml's setup-node steps read with `node-version-file:`) rather than
# restated here, so the two cannot disagree. Node runs the Biome launcher
# and the suite's locale proofs; an
# image-inherited node was a build tool the tree never named.
NODE_VERSION := $(shell cat .node-version 2>/dev/null)

# The interpreter pin, read from the file that owns it rather than restated
# here, so `make help` cannot name a version .python-version no longer has.
PYTHON_VERSION := $(shell cat .python-version)

# The rebrew tag/commit pin lives in tools/ci_clone_rebrew.sh and nowhere
# else, so the Makefile does not restate it: `make clone-rebrew
# REBREW_REF=<tag> REBREW_SHA=<commit>` reaches the script as environment
# variables, which the command-line assignment already exports.  The commit
# must be one whose dependency metadata still matches uv.lock, or
# `uv sync --locked` fails on the lock check.
REBREW_DIR := $(abspath $(CURDIR)/../rebrew)

# Required Rebrew metadata reader version, pinned by the public artifact URL.
REBREW_FLOOR ?= 6.190.0

# Timestamp the built artifacts are stamped with, so two builds of one commit
# agree byte for byte. The commit's own date, which is what a release wants and
# what setuptools bdist_wheel and tools/normalize_sdist.py both read; override
# it to rebuild a published artifact from a tree with no git (an sdist
# unpacked on a build machine, say). FALLBACK_… is fixed, never the clock, so
# a tree without git still produces the same bytes on every run. The fallback
# fires only when `git log` fails or prints nothing (status checked, not text
# matched), and targets that stamp their output say so when they take it:
# `build`/`web-build` print which stamp a tree with no readable HEAD commit
# builds under, so a release from an sdist unpack is never silently stamped
# 1980-01-01T00:00:00Z.
FALLBACK_SOURCE_DATE_EPOCH = 315532800
# An empty SOURCE_DATE_EPOCH is "set but empty" -- how a unit file, a
# container env and a CI job spell "not configured" -- and `?=` treats it as
# set, exporting '' to setuptools, whose `int(os.environ["SOURCE_DATE_EPOCH"])`
# raises ValueError out of bdist_wheel (measured: a traceback, no artifact) and
# to normalize_sdist.py, which refuses '' the same way. Treat empty exactly as
# unset so the git/fallback logic below runs, in both spellings.
ifeq ($(strip $(SOURCE_DATE_EPOCH)),)
SOURCE_DATE_EPOCH := $(shell if out=$$(git log -1 --format=%ct) && [ -n "$$out" ]; then printf '%s' "$$out"; else printf '%s\n' 'WARNING: git log -1 --format=%ct failed or printed nothing (see any git error above); stamping artifacts with FALLBACK_SOURCE_DATE_EPOCH=$(FALLBACK_SOURCE_DATE_EPOCH) (1980-01-01T00:00:00Z), not the HEAD commit date.' >&2; printf '%s' '$(FALLBACK_SOURCE_DATE_EPOCH)'; fi)
endif

# Single-file / nodeid override for the edit-test loop:
#   make test-one T=tests/test_api.py
#   make test-one T=tests/test_api.py::TestX
#   make test-one T=tests/test_api.py FLAGS="-k functions"
T ?= tests/test_api.py
FLAGS ?=

help:
	@printf '%s\n' \
		'Contributor targets:' \
		'  make setup              # uv sync (locked, dev extra): the one bootstrap command' \
		'  make build              # build the wheel + sdist reproducibly into dist/' \
		'  make clone-rebrew       # optional upstream source checkout into ../rebrew' \
		'  make test               # full pytest suite (CI test job, minus the matrix)' \
		'  make test-one T=<node>  # one file or nodeid, e.g. T=tests/test_api.py::TestX' \
		'                           # pytest options go in FLAGS="-k name", never bare on' \
		'                           # the command line: make eats a leading-dash argument' \
		'  make test-browser       # browser tests: needs a live server (see CONTRIBUTING); installs playwright + chromium, then runs them' \
		'  make fuzz              # the seeded fuzz campaigns (SEED= / ITERATIONS= widen one)' \
		'  make lint               # ruff check src/ tests/ tools/ (CI lint job)' \
		'  make type-check         # ty over src/, tools/ and the shared fixtures (CI lint job)' \
		'  make format             # ruff format (writes)' \
		'  make format-check       # ruff format --check src/ tests/ tools/ (CI lint job)' \
		'  make web-lint           # oxlint + pinned Biome HTML/CSS (CI web-lint job)' \
		'  make typecheck-web      # bun check over web/ (CI web-lint job)' \
		'  make web-build          # rebuild the committed bundle in src/recoverage/assets' \
		'  make web-dev            # vite dev server for web/ on 127.0.0.1:5173 (see CONTRIBUTING)' \
		'  make regen-oxlint       # regenerate tools/oxlint/rikalabs-strict.json after a preset bump' \
		'  make vendor-manifest    # regenerate tools/oxlint/anti-slop.manifest.json after a re-vendor' \
		'  make regen-full-fold    # regenerate the SPA FULL_FOLD table in web/app/lib/format.ts' \
		'  make shell-lint         # shellcheck over tools/*.sh + action scripts (CI lint job)' \
		'  make yaml-lint          # yamllint over .github/ (CI lint job)' \
		'  make smoke              # boot the dashboard against a sample db and probe it' \
		'  make smoke-fail         # the same probe against a corrupt db: must degrade, not lie' \
		'  make payload-budget     # re-derive the inlined shell size at each static encoding' \
		'  make backup-drill       # write a verified archive, drill-restore it, read it back (CI smoke job)' \
		'  make browser-sbom       # list the npm packages compiled into the shipped browser assets' \
		'  make browser-sbom-spdx  # the same list as an SPDX 2.3 document a scanner reads' \
		'  make python-sbom        # print the resolved Python tree (uv.lock, every extra, hashed)' \
		'  make license-inventory  # the license every resolved Python package is under, and refuse the rest' \
		'  make all                # every check CI runs, in one command' \
		'  make check-bundle-clean # fail when the committed web bundle is stale (make all runs it)' \
		'  make clean              # remove caches and build artifacts' \
		'' \
		'Bootstrap (clean clone):' \
		'  1. Install uv $(UV_VERSION) (https://docs.astral.sh/uv/getting-started/installation/); Python $(PYTHON_VERSION) is pinned in .python-version' \
		'  2. make setup           # installs the public hash-pinned Rebrew release archive' \
		'  3. Install bun $(BUN_PIN) (package.json packageManager) and Node.js $(NODE_VERSION) (.node-version) on PATH:' \
		'     make test/test-one/web-lint require them (RECOVERAGE_REQUIRE_BUN/NODE=1 and' \
		'     RECOVERAGE_REQUIRE_TIDY=1 via HTML Tidy 5) and refuse with "bun/node/"' \
		'     html5 tidy not on PATH" until present; capstone arrives transitively' \
		'     via rebrew, so --extra dev already carries it.' \
		'  4. make test-one T=tests/test_api.py' \
		'  Before a PR: make all (also needs shellcheck $(SHELLCHECK_VERSION) and yamllint $(YAMLLINT_VERSION) on PATH)' \
		'' \
		'Web lint uses bun $(BUN_PIN) and Node.js $(NODE_VERSION) on PATH.'

# Every recipe that shells out to ``uv run``; without this a contributor who
# skipped `make setup` gets ``uv: not found`` and no pointer at the cause.
ensure-uv:
	@$(SET_STRICT) \
	if ! command -v uv >/dev/null 2>&1; then \
	  echo "ERROR: uv not on PATH (required for setup/test/lint; uv $(UV_VERSION) is the pinned version)."; \
	  echo "Install it from https://docs.astral.sh/uv/ then re-run 'make setup'."; \
	  exit 1; \
	fi

# Compatibility target for recipes that need the public dependency environment.
# uv resolves the hash-pinned wheel; a sibling checkout is never inspected.
ensure-rebrew: ensure-uv

warn-uv-version: ensure-uv
	@$(SET_STRICT) \
	uv_ver=$$(uv --version | awk '{print $$2}'); \
	if [ "$$uv_ver" != "$(UV_VERSION)" ]; then \
	  echo "ERROR: uv $$uv_ver is not the pinned uv $(UV_VERSION) (Makefile UV_VERSION; ci.yml installs the same)."; \
	  echo "A different uv resolves and caches the lockfile differently, so 'make setup' here"; \
	  echo "installs bytes CI never verified from the same uv.lock. Install uv $(UV_VERSION)"; \
	  echo "from https://docs.astral.sh/uv/getting-started/installation/ (that version, not latest), or override deliberately: make setup UV_VERSION=$$uv_ver"; \
	  exit 1; \
	fi

clone-rebrew:
	@$(SET_STRICT) \
	bash tools/ci_clone_rebrew.sh "$(REBREW_DIR)"

setup: ensure-rebrew warn-uv-version
	$(UV_SYNC) $(UV_SYNC_FLAGS)

# The shipped artifact. SOURCE_DATE_EPOCH reaches setuptools (which stamps
# the wheel from it) and the sdist normalizer, LC_ALL and TZ keep a locale or
# a timezone out of the build, and the normalizer does what setuptools' sdist
# does not: pin the mtimes, owner, permissions, entry order and gzip header a
# rebuild would otherwise differ on. Run it twice and `sha256sum dist/*` to
# see both artifacts hold their hash.
#
# umask too, and for the wheel alone: `bdist_wheel` records every member with
# the mode it finds on disk, and unlike the sdist there is no normalizer to pin
# them afterwards, so a shell exporting `umask 077` produced a wheel whose
# package files were 0o600. The CI job's two builds agreed only because both
# inherit the runner's default 022. The sdist's modes are normalized after the
# fact either way, so this costs the wheel nothing and fixes the one archive
# whose bytes still followed the builder's own environment.
#
# The final uv run syncs the public dependency environment.
#
# --build-constraints pins the build backend by hash. uv build does not read uv.lock (uv
# resolves PEP 517 build requirements in an isolated env of its own), so
# without it `uv build` installs whatever setuptools PyPI serves that day, and a
# backend release can change the artifact bytes under a fixed
# SOURCE_DATE_EPOCH. --clear drops artifacts from an earlier version, which
# would otherwise sit in dist/ beside the new ones and be published together.
# The recipe also drops build/ and the egg-info tree before `uv build`:
# setuptools copies refreshed products into build/lib but never deletes a
# member whose source was removed or renamed, so a stale tree rides into
# the next wheel while --clear only ever cleared dist/. CI never sees it
# because both its trees are clean copies.
#
# check_wheel_assets.py reads BUNDLE_ASSETS back off the wheel the build just
# produced. The two loops below judge the bundle DIRECTORY, and three lists sit
# between that directory and the shipped members (the `assets/*` package-data
# glob, the sdist file list, MANIFEST.in), so an asset that stops being packaged
# passes every other gate here and is found by whoever installs the wheel.
build: ensure-rebrew ensure-uv warn-uv-version web-build
	@$(SET_STRICT) \
	umask 022; \
	export SOURCE_DATE_EPOCH="$(SOURCE_DATE_EPOCH)" LC_ALL=C TZ=UTC UV_CACHE_DIR="$(CURDIR)/.uv-cache"; \
	mkdir -p "$(CURDIR)/.uv-cache"; \
	rm -rf "$(CURDIR)/build" "$(CURDIR)/src/recoverage.egg-info"; \
	for f in $(BUNDLE_ASSETS); do \
	  if [ ! -f "$(BUNDLE_DIR)/$$f" ]; then \
	    echo "ERROR: $(BUNDLE_DIR)/$$f is missing from the asset directory."; \
	    echo "Run 'make web-build'; a wheel built from a partial bundle serves nothing."; \
	    exit 1; \
	  fi; \
	done; \
	for f in "$(BUNDLE_DIR)"/* "$(BUNDLE_DIR)"/.[!.]*; do \
	  [ -e "$$f" ] || continue; \
	  base=$${f##*/}; \
	  case " $(BUNDLE_ASSETS) " in \
	    *" $$base "*) ;; \
	    *) echo "ERROR: $(BUNDLE_DIR)/$$base is not one of the shipped assets."; \
	       echo "pyproject.toml's package data is the glob 'assets/*', so every file that"; \
	       echo "lands here rides into the wheel. Remove it, or add it to BUNDLE_ASSETS."; \
	       exit 1;; \
	  esac; \
	done; \
	$(UV_HERMETIC_ENV) uv build --config-file uv.toml --python $(PYTHON_VERSION) --out-dir dist --build-constraints build-constraints.txt --clear; \
	assets=""; for f in $(BUNDLE_ASSETS); do assets="$$assets --asset $$f"; done; \
	$(UV_RUN) python tools/normalize_wheel.py dist; \
	$(UV_RUN) python tools/check_wheel_assets.py dist $$assets; \
	$(UV_RUN) python tools/normalize_sdist.py dist

# The dashboard bundle is committed because a wheel built on a host with no
# bundler must still carry a frontend, and `build` regenerates both files from
# web/ before packaging. That leaves the committed bytes unverified: a
# contributor who edits web/ and ships a stale app.js gets a build that passes
# every other gate here. A rebuild that changes a tracked asset is the signal,
# so the check names the asset directory rather than the whole tree, and a
# contributor with unrelated work in progress can still run it. The CI build
# job runs this after its first build for the same reason: the two-build
# comparison would pass on a tree that was already out of date.
BUNDLE_DIR = src/recoverage/assets

# Exactly what the wheel is allowed to pick up from BUNDLE_DIR. pyproject.toml's
# package data is the glob `assets/*`, so the directory's contents ARE the
# shipped file list, and Vite cannot police it: `emptyOutDir` is off (the
# directory also holds the hand-written index.html, print.css, favicon.svg and
# og-image.svg, which Vite does not emit), so a scratch file, an editor backup or a leftover
# from a renamed output stays where it was dropped. The `build` recipe refuses a
# directory holding anything else, and a missing member, so a contaminated
# bundle fails the build instead of shipping.
BUNDLE_ASSETS = app.js archivo-display-ext.woff2 archivo-display.woff2 archivo-ext.woff2 archivo.woff2 favicon.svg highlight.js index.html jetbrains-mono-ext.woff2 jetbrains-mono.woff2 national-park-ext.woff2 national-park.woff2 og-image.svg print.css style.css

check-bundle-clean: web-build
	@$(SET_STRICT) \
	if ! git rev-parse --is-inside-work-tree >/dev/null 2>&1; then \
	  echo "ERROR: check-bundle-clean compares the rebuilt bundle against the"; \
	  echo "committed one, and that is a git comparison: $(BUNDLE_DIR) is not a work tree."; \
	  echo "Run it from a checkout; the copy of the tracked tree a CI rebuild makes is"; \
	  echo "compared by building it twice instead."; \
	  exit 1; \
	fi; \
	if [ -n "$$(git status --porcelain -- $(BUNDLE_DIR))" ]; then \
	  echo "ERROR: the committed frontend bundle does not match web/:"; \
	  git status --porcelain -- $(BUNDLE_DIR); \
	  echo "Run 'make web-build' and commit the result."; \
	  echo "Rebuilt with bun $$(bun --version 2>/dev/null || echo unknown), the pinned"; \
	  echo "version is bun@$(BUN_PIN) (package.json packageManager): a different bun is the"; \
	  echo "one cause of bytes that differ with no change under web/."; \
	  exit 1; \
	fi

# The dashboard bundle. It is committed (src/recoverage/assets/app.js and
# style.css) because the CI build job copies the tracked tree and builds it
# twice, and a wheel built without a bundler on the host must still carry a
# frontend. Rebuilding here is what makes the committed bytes reproducible
# rather than merely present: the build job's second tree rebuilds and compares.
#
# LC_ALL and TZ, the same two the `build` recipe exports: this target is a
# prerequisite of it, so it runs in its own shell, and the two files it writes
# are packaged inputs rather than a by-product. A contributor whose shell
# exports a non-C locale or a non-UTC timezone therefore produced a bundle no
# CI run ever byte-compared, and `check-bundle-clean` would report the
# committed one as stale.
#
# NODE_ENV=production on the same line: Vite reads the ambient NODE_ENV to
# pick its mode, so a shell exporting NODE_ENV=development bundled the
# dashboard at 147.15 kB against 129.90 kB in production (measured) and
# `make build` shipped whichever the builder's shell happened to spell.
# Pinning it makes the bundle a function of web/ and the lockfile alone.
web-build: ensure-bun ensure-node
	@$(SET_STRICT) \
	export SOURCE_DATE_EPOCH="$(SOURCE_DATE_EPOCH)" LC_ALL=C TZ=UTC NODE_ENV=production; \
	export BUN_INSTALL_CACHE_DIR="$(CURDIR)/.bun-cache" UV_CACHE_DIR="$(CURDIR)/.uv-cache"; \
	mkdir -p "$(CURDIR)/.bun-cache" "$(CURDIR)/.uv-cache"; \
	umask 022; \
	env -u RECOVERAGE_DEV_API bun install --frozen-lockfile --ignore-scripts --no-env-file --registry=https://registry.npmjs.org/; \
	env -u RECOVERAGE_DEV_API bun run --no-env-file build:web

# The frontend edit loop. CONTRIBUTING describes it, but as prose the
# contributor has to reassemble: `bun install` on its own, then `bun run
# dev:web` from the worktree root, against a `recoverage serve` in another
# shell. Every other bun target here runs the install first, and a checkout
# that has only run `make setup` has no node_modules, so the raw pair dies on
# a module vite cannot resolve. Same install, same pin as the gates; the dev
# server itself is a long-lived process the contributor stops with ^C.
web-dev: ensure-bun
	@$(SET_STRICT) \
	export BUN_INSTALL_CACHE_DIR="$(CURDIR)/.bun-cache"; \
	mkdir -p "$(CURDIR)/.bun-cache"; \
	bun install --frozen-lockfile --ignore-scripts --no-env-file --registry=https://registry.npmjs.org/; \
	bun run --no-env-file dev:web

# Match CI's invocation so a local pass and a CI pass mean the same thing.
# `python -m`, never the bare tool name: with the dev extra installed a bare
# `uv run pytest` would still fall back to whatever `pytest` happens to be on
# the contributor's PATH, testing the tree against an unpinned global. The
# module form runs the locked interpreter or fails loudly.
test: ensure-rebrew ensure-bun ensure-node ensure-tidy
	RECOVERAGE_REQUIRE_BUN=1 RECOVERAGE_REQUIRE_CAPSTONE=1 RECOVERAGE_REQUIRE_NODE=1 RECOVERAGE_REQUIRE_CONTRACT=1 RECOVERAGE_REQUIRE_DB=1 RECOVERAGE_REQUIRE_CASE_SENSITIVE_FS=1 RECOVERAGE_REQUIRE_TIDY=1 $(UV_RUN) python -m pytest tests/ -v --ignore=tests/test_playwright.py --junitxml=test-results/pytest.xml; \
	status=$$?; \
	$(UV_RUN) python tools/summarize_pytest_junit.py; \
	summary_status=$$?; \
	if [ $$status -eq 0 ] && [ $$summary_status -ne 0 ]; then \
	  echo "ERROR: pytest passed but its JUnit report was missing or refused, so the run kept no per-test times to check; failing instead of passing on an unrecorded suite."; \
	  exit $$summary_status; \
	fi; \
	exit $$status

# -rs prints each skip's reason. tests/test_playwright.py skips at module
# level when playwright, the pinned chromium or a live server at BASE_URL is
# missing, and CONTRIBUTING promises the skip names the command that fixes it.
# Without -rs pytest reports only "1 skipped", so the promise was invisible and
# the run ended in make's bare "Error 5" with nothing above it to explain.
# Tidy is required only when the selection includes the potato rendering
# paths (`tests/test_potato.py`): every other single file runs the render
# assertions without the tidy arm, so a fresh clone without HTML Tidy 5 can
# still run `make test-one T=tests/test_api.py`. The knob is set
# unconditionally in the recipe shell when the target names that file (or
# is empty, the whole suite), matching the test's own demand. A static
# conditional (not a shell sub-make) keeps `make -n` honest: GNU make
# executes recipes containing `$(MAKE)` even under `-n`.
ifeq ($(filter %test_potato.py %test_potato.py::%,$(T) $(FLAGS)),)
ifeq ($(T),)
TEST_ONE_REQUIRE_TIDY := 1
else ifeq ($(T),tests)
TEST_ONE_REQUIRE_TIDY := 1
else ifeq ($(T),tests/)
TEST_ONE_REQUIRE_TIDY := 1
else
TEST_ONE_REQUIRE_TIDY := 0
endif
else
TEST_ONE_REQUIRE_TIDY := 1
endif
ifeq ($(TEST_ONE_REQUIRE_TIDY),1)
TEST_ONE_TIDY_DEP := ensure-tidy
else
TEST_ONE_TIDY_DEP :=
endif
test-one: ensure-rebrew ensure-bun ensure-node $(TEST_ONE_TIDY_DEP)
	RECOVERAGE_REQUIRE_BUN=1 RECOVERAGE_REQUIRE_CAPSTONE=1 RECOVERAGE_REQUIRE_NODE=1 RECOVERAGE_REQUIRE_CONTRACT=1 RECOVERAGE_REQUIRE_DB=1 RECOVERAGE_REQUIRE_CASE_SENSITIVE_FS=1 RECOVERAGE_REQUIRE_TIDY=$(TEST_ONE_REQUIRE_TIDY) $(UV_RUN) python -m pytest $(T) $(FLAGS) -v -rs --tb=short --junitxml=test-results/test-one.xml; \
	status=$$?; \
	$(UV_RUN) python tools/summarize_pytest_junit.py test-results/test-one.xml; \
	summary_status=$$?; \
	if [ $$status -eq 0 ] && [ $$summary_status -ne 0 ]; then \
	  echo "ERROR: pytest passed but its JUnit report was missing or refused, so the run kept no per-test times to check; failing instead of passing on an unrecorded suite."; \
	  exit $$summary_status; \
	fi; \
	exit $$status

# The browser tests need the playwright extra (not in the dev extra), the
# chromium build that extra pins, and a server on the port BASE_URL names.
# `make all` and CI leave them out, so the three steps live in one target
# rather than in prose a contributor has to reassemble.
# `--locked`, like every other install here: the extra is declared in
# pyproject.toml and locked, and `--frozen` would install uv.lock even after a
# playwright dependency edit skipped `uv lock`, so the browser tests would
# pass against a package the manifest does not describe.
# PLAYWRIGHT_BROWSERS_PATH pins the chromium download to a tree-local,
# `make clean`-removed directory, like .bun-cache/.uv-cache above: the
# default is a per-user cache under $HOME, so a contributor's browser-test
# pass could silently run a chromium some other project (or a stale
# playwright version) left there, and no target ever removed it.
# The preflight probes 127.0.0.1:<port> from BASE_URL. The port is read
# with urlsplit -- the same resolution tests/test_playwright.py makes --
# because an authority sed yields no port for an IPv6 literal
# (`http://[::1]:8001` read its inner colon). The probe stays loopback-only:
# BASE_URL is the operator's own local server (the test file's default is
# http://localhost:8787), and a remote BASE_URL is pointed at by running
# the suite directly, as the file's own skip message says.
test-browser: ensure-rebrew
	@$(SET_STRICT) \
	port=$$( $(UV_RUN) python -c "import os,sys; from urllib.parse import urlsplit; u=urlsplit(os.environ.get('BASE_URL','http://localhost:8787')); sys.stdout.write(str(u.port or ''))" 2>/dev/null ); \
	if [ -z "$$port" ]; then \
	  echo "ERROR: BASE_URL=$${BASE_URL:-http://localhost:8787} names no port, so the preflight cannot tell which server to probe."; \
	  echo "Name one explicitly, e.g. BASE_URL=http://localhost:8787 make test-browser (serve defaults to 8001)."; \
	  exit 1; \
	fi; \
	if ! $(UV_RUN) python -c "import socket,sys; s=socket.socket(); s.settimeout(2); sys.exit(0 if s.connect_ex(('127.0.0.1', int(sys.argv[1]))) == 0 else 1)" "$$port" 2>/dev/null; then \
	  echo "ERROR: no server listening on 127.0.0.1:$$port (BASE_URL=$${BASE_URL:-http://localhost:8787})."; \
	  echo "tests/test_playwright.py needs a live dashboard; start one in another shell:"; \
	  echo "  uv run --frozen --extra dev --config-file uv.toml recoverage serve --port $$port --no-open"; \
	  echo "Checking before the playwright sync/install below so a missing server fails"; \
	  echo "in seconds instead of after a Chromium download."; \
	  exit 1; \
	fi
	$(UV_SYNC) --locked --extra dev --extra playwright
	PLAYWRIGHT_BROWSERS_PATH="$(CURDIR)/.playwright-browsers" $(UV_RUN) playwright install chromium
	PLAYWRIGHT_BROWSERS_PATH="$(CURDIR)/.playwright-browsers" RECOVERAGE_REQUIRE_PLAYWRIGHT=1 $(UV_RUN) python -m pytest tests/test_playwright.py -v -rs --tb=short

# A campaign over the same seeded harnesses `make test` already runs.  With no
# SEED or ITERATIONS given, neither variable is exported, so the corpus is the
# one test_fuzz.py's module constants name and `make test` already runs: a
# campaign that fails here reproduces with `make test`, and a Makefile that
# defaulted them would be a second copy of two constants CI never reads.
# `make fuzz SEED=7 ITERATIONS=200000` widens it from the environment instead.
SEED ?=
ITERATIONS ?=

fuzz: ensure-rebrew
	env $(if $(SEED),RECOVERAGE_FUZZ_SEED=$(SEED),) \
		$(if $(ITERATIONS),RECOVERAGE_FUZZ_ITERATIONS=$(ITERATIONS),) \
		$(UV_RUN) python -m pytest tests/test_fuzz.py -v --tb=short

lint: ensure-rebrew
	$(UV_RUN) python -m ruff check src/ tests/ tools/

format: ensure-rebrew
	$(UV_RUN) python -m ruff format src/ tests/ tools/

format-check: ensure-rebrew
	$(UV_RUN) python -m ruff format --check src/ tests/ tools/

# The type gate.  The paths are the gate's [tool.ty.src] include list, not
# a restatement of it: tests/ joins that list when its fixtures are
# annotated, and a second copy of the list here is one that drifts.
# --error-on-warning: a warning ty accepts (a deprecated rule spelling, a
# severity demotion) exits 0 by default and scrolls by in CI; the tree runs
# clean under it, so a warning is a failing verdict rather than advice.
type-check: ensure-rebrew
	$(UV_RUN) ty check --error-on-warning

# shellcheck and yamllint cover the tree's non-Python sources: the CI clone
# script and the Actions definitions. Both ship on the ubuntu runner image CI
# uses; name the missing one rather than letting the recipe fail on a bare
# "not found". Each target preflights only the tool it runs: it names one
# missing tool and lints with the other absent.
#
# The versions are pinned here, the one place the tree writes them, and
# CI installs both pins rather than inheriting the runner image's: a
# fleet update that added or dropped a rule changed what these targets
# accept with no commit to review. The image's yamllint drifted past
# 1.33.0, so the lint job fetches the pinned wheel and verifies it
# against YAMLLINT_SHA256 below; shellcheck is not on PyPI, so the lint
# job fetches the release tarball and verifies it against
# SHELLCHECK_SHA256 below (the .linux.x86_64.tar.xz of the same
# release; bump both together). A version pin alone lets an index serve
# different bytes under the same version, so both fetches are
# hash-checked: the version names the release, the sha256 is the bytes.
# yamllint's own dependencies ride the same rule: the lint job installs
# them with `--require-hashes` against a constraints file written from
# the three pins below (pathspec, the one yamllint names; pyyaml, which
# the project lock already pins and the job reads out of uv.lock), so a
# resolve at install time cannot drift past them either. A bump of any
# of the three moves its pin here and nothing else.
YAMLLINT_WHEEL_URL ?= https://files.pythonhosted.org/packages/32/96/3edfe8f713e7ce29cceb73f505a21ba702d0ac98acf7298ef6bbc35dbff8/yamllint-1.33.0-py3-none-any.whl
PATHSPEC_VERSION ?= 1.1.1
PATHSPEC_WHEEL_URL ?= https://files.pythonhosted.org/packages/f1/d9/7fb5aa316bc299258e68c73ba3bddbc499654a07f151cba08f6153988714/pathspec-1.1.1-py3-none-any.whl
PATHSPEC_SHA256 ?= a00ce642f577bf7f473932318056212bc4f8bfdf53128c78bbd5af0b9b20b189
# Locally each target preflights only the tool it runs and names its pin;
# ensure-shellcheck's override spells the deliberate escape.
SHELLCHECK_VERSION ?= 0.9.0
SHELLCHECK_SHA256 ?= 700324c6dd0ebea0117591c6cc9d7350d9c7c5c287acbad7630fa17b1d4d9e2f
YAMLLINT_VERSION ?= 1.33.0
YAMLLINT_SHA256 ?= 28a19f5d68d28d8fec538a1db21bb2d84c7dc2e2ea36266da8d4d1c5a683814d

ensure-shellcheck:
	@set -eu; \
	if ! command -v shellcheck >/dev/null 2>&1; then \
	  echo "ERROR: shellcheck not on PATH (required by 'make shell-lint')."; \
	  echo "Install shellcheck $(SHELLCHECK_VERSION) from the pinned release tarball (sha256 $(SHELLCHECK_SHA256)): download it from the shellcheck v$(SHELLCHECK_VERSION) GitHub release, or use a package manager only if it serves exactly $(SHELLCHECK_VERSION) (brew/apt may lag or lead the pin)."; \
	  exit 1; \
	fi; \
	have=$$(shellcheck --version 2>/dev/null | awk 'NR==2 {print $$2}'); \
	if [ "$$have" != "$(SHELLCHECK_VERSION)" ]; then \
	  echo "ERROR: shellcheck $$have is not the pinned shellcheck $(SHELLCHECK_VERSION) (Makefile SHELLCHECK_VERSION)."; \
	  echo "A different shellcheck reports different findings for the same scripts, so"; \
	  echo "'make shell-lint' here would accept bytes CI rejects (or the reverse)."; \
	  echo "Install shellcheck $(SHELLCHECK_VERSION), or override deliberately:"; \
	  echo "  make shell-lint SHELLCHECK_VERSION=$$have"; \
	  exit 1; \
	fi

ensure-yamllint:
	@set -eu; \
	if ! command -v yamllint >/dev/null 2>&1; then \
	  echo "ERROR: yamllint not on PATH (required by 'make yaml-lint')."; \
	  echo "Install yamllint $(YAMLLINT_VERSION) with its hashes into a venv with uv pip install --require-hashes, as the ci.yml lint job does (brew/apt may serve a different version, which ensure-yamllint refuses)."; \
	  exit 1; \
	fi; \
	have=$$(yamllint --version 2>/dev/null | awk '{print $$2}'); \
	if [ "$$have" != "$(YAMLLINT_VERSION)" ]; then \
	  echo "ERROR: yamllint $$have is not the pinned yamllint $(YAMLLINT_VERSION) (Makefile YAMLLINT_VERSION)."; \
	  echo "A different yamllint reports different findings for the same workflows, so"; \
	  echo "'make yaml-lint' here would accept bytes CI rejects (or the reverse)."; \
	  echo "Install yamllint $(YAMLLINT_VERSION), or override deliberately:"; \
	  echo "  make yaml-lint YAMLLINT_VERSION=$$have"; \
	  exit 1; \
	fi

shell-lint: ensure-shellcheck
	shellcheck --severity=style -x tools/*.sh .github/actions/*/*.sh

# No --list-files: that flag makes yamllint print the paths and exit, so the
# gate passed on every workflow it was pointed at and linted none of them.
# The root YAML (`.yamllint.yaml` itself and `renovate.json`, which is YAML's
# superset sibling the bot reads) joins `.github/`: a config file the gate
# cannot read is one nobody can break by editing.
yaml-lint: ensure-yamllint
	yamllint -c .yamllint.yaml .github/ .yamllint.yaml renovate.json

# HTML lint imports recoverage through a locked Python environment.
# ensure-node: `lint:html` runs tools/lint_html.py, which launches Biome
# under `node` (node_modules/@biomejs/biome/bin/biome); without the
# preflight a checkout with bun but no node passes oxlint, then dies deep
# in the Python runner with "[Errno 2] 'node'" and no pin named.
web-lint: ensure-bun ensure-node ensure-rebrew
	@$(SET_STRICT) \
	export BUN_INSTALL_CACHE_DIR="$(CURDIR)/.bun-cache"; \
	mkdir -p "$(CURDIR)/.bun-cache"; \
	bun install --frozen-lockfile --ignore-scripts --no-env-file --registry=https://registry.npmjs.org/; \
	bun run --no-env-file lint

# The TypeScript gate. web/tsconfig.json is strict plus noUncheckedIndexedAccess,
# exactOptionalPropertyTypes and the rest, so a `bun run lint` that never runs
# bun check leaves every one of those settings unverified: oxlint runs without type
# information (the Rika preset is flattened with typeAware: false), so nothing
# else in the pipeline checks a type. Its own target, run by `make all` and by
# the CI web-lint job, so a frontend type error blocks a merge.
typecheck-web: ensure-bun
	@$(SET_STRICT) \
	export BUN_INSTALL_CACHE_DIR="$(CURDIR)/.bun-cache"; \
	mkdir -p "$(CURDIR)/.bun-cache"; \
	bun install --frozen-lockfile --ignore-scripts --no-env-file --registry=https://registry.npmjs.org/; \
	bun run --no-env-file typecheck:web

# The bun the bundle is built with builds a committed artifact, so a different
# bun produces different bytes for the same sources: `check-bundle-clean` then
# reports the committed app.js as stale and the cause is the tool rather than
# web/. Read the pin out of package.json (the one place it is written; ci.yml's
# setup-bun reads the same field) and refuse on a mismatch. A refusal rather
# than a warning, unlike the uv floor above: `make build` runs web-build
# first, so a warning let an unpinned bun bundle a wheel no pinned checkout
# reproduces, and `check-bundle-clean` runs too late to keep it out.
BUN_PIN = $(shell sed -n 's/.*"packageManager"[[:space:]]*:[[:space:]]*"bun@\([^"]*\)".*/\1/p' package.json)

ensure-bun:
	@$(SET_STRICT) \
	if ! command -v bun >/dev/null 2>&1; then \
	  echo "ERROR: bun not on PATH (package.json's packageManager field pins the version)."; \
	  echo "Install that bun (https://bun.sh), then re-run the make target you just ran."; \
	  echo "The targets that need it: web-build, web-dev, web-lint, typecheck-web,"; \
	  echo "regen-oxlint, test, test-one and build (which runs web-build)."; \
	  exit 1; \
	fi; \
	have=$$(bun --version 2>/dev/null || echo unknown); \
	if [ -z "$(BUN_PIN)" ]; then \
	  echo "ERROR: could not read the pinned bun version from package.json (packageManager)."; \
	  echo "An unreadable pin is no pin: the version check below cannot say whether"; \
	  echo "bun $$have is the one the committed bundle was built with. Fix package.json's"; \
	  echo "packageManager field (bun@<version>) before committing a bundle."; \
	  exit 1; \
	fi; \
	if [ "$$have" != "$(BUN_PIN)" ]; then \
	  echo "ERROR: bun $$have is not the pinned bun@$(BUN_PIN) (package.json packageManager)."; \
	  echo "The dashboard bundle is built by bun and committed, so a different bun bundles the"; \
	  echo "same web/ sources to different bytes, and 'make build' would ship a bundle no"; \
	  echo "other checkout reproduces. Install bun $(BUN_PIN) before building or committing."; \
	  exit 1; \
	fi

# Node's version, the same shape as ensure-bun: the pin lives in
# `.node-version` (ci.yml's setup-node steps read that file), and a
# different node runs the Biome launcher and the locale proofs
# differently. `make web-build`, `make web-lint` and the test targets
# that require node depend on this; overriding NODE_VERSION deliberately is the escape
# hatch, spelled in the refusal. NODE_VERSION is read from
# `.node-version` above, so the override is a make variable assignment
# on the command line, not an environment spelling.
ensure-node:
	@$(SET_STRICT) \
	if ! command -v node >/dev/null 2>&1; then \
	  echo "ERROR: node not on PATH (.node-version pins the version)."; \
	  echo "Install node $(NODE_VERSION) (https://nodejs.org), then re-run the make target you just ran."; \
	  exit 1; \
	fi; \
	have=$$(node --version 2>/dev/null | sed 's/^v//'); \
	if [ -z "$(NODE_VERSION)" ]; then \
	  echo "ERROR: could not read the pinned node version from .node-version."; \
	  echo "An unreadable pin is no pin: the version check below cannot say whether"; \
	  echo "node $$have is the one CI tests with. Fix .node-version before committing."; \
	  exit 1; \
	fi; \
	if [ "$$have" != "$(NODE_VERSION)" ]; then \
	  echo "ERROR: node $$have is not the pinned node $(NODE_VERSION) (.node-version)."; \
	  echo "The Biome launcher and the suite's locale proofs run under node, so a"; \
	  echo "different node bundles and checks differently. Install node $(NODE_VERSION),"; \
	  echo "or override deliberately: make <target> NODE_VERSION=$$have"; \
	  exit 1; \
	fi

# HTML Tidy 5.8.0 is the validity arm of test_potato.py::test_rendering_paths:
# without it the arm decides nothing, so the gate targets refuse a missing
# or non-5.8.0 tidy at the door (RECOVERAGE_REQUIRE_TIDY=1 then fails the
# cases rather than xfail-reading-covered) instead of discovering it as 24
# INCONCLUSIVE xfails after the suite runs. Apple tidy (macOS) reports no
# version 5 and rejects <main>, so it is refused by name. Exact, not a
# floor: 5.6.0 and 5.8.0 report different diagnostics for the same markup,
# so "any 5.x" let the validity verdict follow whichever tidy the OS
# repository happened to serve that run. CI installs the same pin, each
# gated on the exact version string: on Linux and Windows the upstream
# release .deb and win64 zip (htacg/tidy-html5 release 5.8.0, hashed below
# against the digests the release publishes beside them; Ubuntu 24.04's
# apt serves only 5.6.0 and Chocolatey has no 5.8.0), on macOS the
# Homebrew `tidy-html5` formula. tests/test_supply_chain.py holds the three
# in step.
TIDY_VERSION ?= 5.8.0
TIDY_DEB_SHA256 ?= 59e594312207234f5a17455683c13c6bc47a89cb7bf994d493acfffb591d9830
TIDY_WIN_ZIP_SHA256 ?= ffb2f86484c66e70e6a6da369cb8f0f459ad2ffec7c7ca80d09a13445ee51a40
ensure-tidy:
	@$(SET_STRICT) \
	if ! command -v tidy >/dev/null 2>&1; then \
	  echo "ERROR: html5 tidy not on PATH; install HTML Tidy $(TIDY_VERSION) (the htacg/tidy-html5 $(TIDY_VERSION) release package, or brew install tidy-html5), then re-run the make target you just ran."; \
	  echo "Without it the tidy arm of test_rendering_paths decides nothing and a gate run fails those cases as INCONCLUSIVE instead of passing silently."; \
	  exit 1; \
	fi; \
	have=$$(tidy -version 2>&1 || true); \
	case "$$have" in \
	  *"version $(TIDY_VERSION)"*) ;; \
	  *) echo "ERROR: $$have is not HTML Tidy $(TIDY_VERSION); the validity arm needs exactly that tidy (brew install tidy-html5 on macOS, not the bundled Apple tidy)."; exit 1 ;; \
	esac

# tools/oxlint/rikalabs-strict.json is generated from the installed
# @rikalabs/oxlint-standards and is review-blocking, so the install of the
# package it reads is part of the command: the script looks under node_modules,
# which a checkout that has only run `uv sync` does not have.
#
# LC_ALL and TZ, the same two `build` and `web-build` export. This target
# writes a committed JSON through the same recipe shape as those two, so a
# contributor whose shell exports a non-C locale regenerated the file with
# whatever collating and line-ending behaviour that locale implies, and CI
# would then report the committed preset as differing from a regeneration.
regen-oxlint: ensure-rebrew ensure-bun
	@$(SET_STRICT) \
	export LC_ALL=C TZ=UTC BUN_INSTALL_CACHE_DIR="$(CURDIR)/.bun-cache"; \
	mkdir -p "$(CURDIR)/.bun-cache"; \
	umask 022; \
	bun install --frozen-lockfile --ignore-scripts --no-env-file --registry=https://registry.npmjs.org/; \
	$(UV_RUN) python tools/flatten_rikalabs_strict.py

# The other generated record a re-vendor leaves stale, for the vendored plugin
# rather than the preset.  It hashes the checked-in tree, so it needs neither
# bun nor node_modules: `make vendor-manifest && make web-lint` is the whole
# re-vendor, and the bare `uv run python tools/vendor_manifest.py` the README
# used to spell is the one place a contributor ran outside the locked env.
#
# This stdlib-only tool needs no environment bootstrap, but it writes a committed
# file, so it pins the same locale/timezone and umask 'build' and 'web-build' do:
# a non-C locale or a restrictive umask regenerated the manifest with bytes no
# CI run ever byte-compared.
vendor-manifest: ensure-uv
	@$(SET_STRICT) \
	export LC_ALL=C TZ=UTC; \
	umask 022; \
	$(UV_STDLIB) $(PYTHON) tools/vendor_manifest.py

# The SPA's full-fold table is GENERATED from the running interpreter's
# `str.casefold` (tools/gen_full_fold.py), and `format.ts` is the file the
# generator rewrites in place. The two sibling generated records above ride
# a make target because the bare `python tools/gen_full_fold.py --write` a
# contributor ran from memory was the one regeneration that ran outside the
# locked interpreter: this tree's tests pin the lock's Python (3.15.x,
# Unicode 17) but the host `python3` is whatever the machine carries
# (measured here: 3.12, Unicode 15), and the table it emitted was stale the
# moment it landed. An interpreter whose Unicode version disagrees with the
# locked one's has no business writing the table, so this rides the locked
# env like regen-oxlint does, and pins locale/timezone for the same reason.
regen-full-fold: ensure-rebrew
	@$(SET_STRICT) \
	export LC_ALL=C TZ=UTC; \
	umask 022; \
	$(UV_RUN) python tools/gen_full_fold.py --write

smoke: ensure-rebrew
	$(UV_RUN) python tools/smoke.py

smoke-fail: ensure-rebrew
	$(UV_RUN) python tools/smoke.py --expect-failure

# The backup that was never restored is a hypothesis (docs/RECOVERY.md):
# write a verified archive of the sample coverage in a scratch tree, drill-
# restore it into a fresh directory, and read the restored set back through
# the coverage loader. Synthetic and self-contained -- it never reads or
# writes the live RECOVERAGE_SNAPSHOTS selection, so it runs beside a
# serving instance.
backup-drill: ensure-rebrew
	$(UV_RUN) python tools/backup_drill.py

# The numbers docs/DESIGN.md and docs/USER_STORIES.md quote about the inlined
# shell move with every bundle rebuild, so the document points here rather than
# at a hand-copied figure.
payload-budget: ensure-rebrew
	$(UV_RUN) python tools/payload_budget.py

# The npm packages `make web-build` compiles into the shipped browser assets.
# The sbom job uploads it as an artifact; this is the same inventory to read
# without CI, and it needs no network and no environment, only bun.lock.
#
# No `ensure-rebrew` and no UV_RUN, like `python-sbom` below and for the same
# reason: the sbom job runs this tool with a bare `python` and no sibling
# checkout, because tools/bundled_js_inventory.py imports nothing outside the
# stdlib. Carrying the preflight said the opposite of the comment above it and
# made the target unreachable on exactly the checkout the job runs on: a
# Windows contributor bootstraps through uv and has no ../rebrew beside the
# tree, so `make browser-sbom` refused to print an inventory of bun.lock.
browser-sbom: ensure-uv
	@$(SET_STRICT) \
	export LC_ALL=C TZ=UTC; \
	umask 022; \
	$(UV_STDLIB) $(PYTHON) tools/bundled_js_inventory.py

# The same rows as an SPDX 2.3 document, which is the shape a vulnerability
# scanner takes. The line-per-package text above is the one a reader opens;
# this is the one a tool ingests, and it is uploaded beside it as
# recoverage-browser-spdx. SOURCE_DATE_EPOCH is exported for the same reason
# `build` does: the document carries a `created` stamp, and an artifact that
# differs between two runs of one commit cannot be diffed.
browser-sbom-spdx: ensure-uv
	@$(SET_STRICT) \
	export SOURCE_DATE_EPOCH="$(SOURCE_DATE_EPOCH)" LC_ALL=C TZ=UTC; \
	umask 022; \
	$(UV_STDLIB) $(PYTHON) tools/bundled_js_inventory.py --format spdx

# The other half of the sbom job's output: the resolved Python tree, every
# extra, with the hashes a scanner needs. `browser-sbom` is the same job's
# browser half, and until this target existed the Python half was the one
# artifact a contributor could not reproduce without CI.
#
# Export the validated lock plus the source tag/commit of its public Rebrew release archive.
#
# LC_ALL/TZ/umask, the same three `build` and `web-build` pin: this target
# writes the sbom job's uploaded Python half, so its bytes are an artifact a
# consumer diffs between runs of one commit. `uv export`'s ordering is its
# own today, but a non-C locale's collation or a 077 umask on a redirected
# file made the recipe's output a function of the caller's shell, exactly
# what `browser-sbom`/`browser-sbom-spdx` above already guard against.
python-sbom: ensure-uv warn-uv-version
	@$(SET_STRICT) \
	export LC_ALL=C TZ=UTC; \
	umask 022; \
	$(UV_HERMETIC_ENV) uv export --frozen --config-file uv.toml --python $(PYTHON_VERSION) --all-extras --format requirements-txt --hashes; \
	ref=$$(sed -n 's/^REBREW_REF="$${REBREW_REF:-\(.*\)}"$$/\1/p' tools/ci_clone_rebrew.sh); \
	sha=$$(sed -n 's/^REBREW_SHA="$${REBREW_SHA:-\(.*\)}"$$/\1/p' tools/ci_clone_rebrew.sh); \
	if [ -z "$$ref" ] || [ -z "$$sha" ]; then \
	  echo "ERROR: could not read the rebrew pin out of tools/ci_clone_rebrew.sh." >&2; \
	  exit 1; \
	fi; \
	printf '\n# rebrew public-artifact source pin\n# rebrew==%s @ %s\n' "$$ref" "$$sha"

# The license the resolved Python tree is under, which `python-sbom`'s hashes
# do not say. Unlike that target this one reads the INSTALLED environment
# rather than uv.lock alone, because the licenses live in the distributions'
# own metadata: the walk starts at [project].dependencies and follows
# Requires-Dist, so it covers the transitive tree, which is much wider than the
# eight declared names (rebrew alone brings certifi, lief, numpy, tree-sitter
# and python-flirt). It exits 1 naming any license that is not permissive or
# is undeclared, so a copyleft package reaching the tree is a decision somebody
# makes rather than one the run waves through.
license-inventory: ensure-rebrew
	$(UV_RUN) python tools/license_inventory.py

# Everything CI checks, in one local command, so nothing fails only after push.
all: setup format-check lint type-check shell-lint yaml-lint test web-lint typecheck-web \
	build check-bundle-clean browser-sbom browser-sbom-spdx python-sbom license-inventory smoke smoke-fail payload-budget backup-drill
	@printf '%s\n' 'all checks passed (CI: lint, web-lint, test, build, smoke, sbom)'

clean:
	rm -rf .pytest_cache .pytest-tmp test-results .pyre_configuration .ruff_cache .mypy_cache .scratch \
		.bun-cache .bun-tmp .uv-cache .playwright-browsers node_modules build dist src/recoverage.egg-info \
		recoverage-python-sbom.txt recoverage-browser-sbom.txt recoverage-browser-spdx.json
	find src tests tools -type d -name __pycache__ -prune -exec rm -rf {} +
