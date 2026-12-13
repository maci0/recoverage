#!/usr/bin/env bash
# Run `uv sync "$@"`, retrying a failed attempt. The uv-sync action,
# `make setup` and `make test-browser` run it.
#
# uv reads a remote wheel's METADATA with a suffix range request, which GitHub's
# release storage answers 501 with an XHTML page; uv then streams the whole
# wheel. Now and then the bytes uv reads for a release-URL wheel (python-flirt)
# start with that page ("\n<?x", "unexpected header (actual:
# 0x783f3c0a)") and the sync fails without a retry of its own. A retry cannot
# install wrong bytes: uv.lock records every artifact's hash, and --locked
# refuses a lock that does not match pyproject.toml. tests/test_supply_chain.py
# holds the policy.
set -euo pipefail

# The caller's environment carries uv settings of its own: UV_PYTHON chooses
# the interpreter, UV_PROJECT_ENVIRONMENT and an activated venv redirect the
# environment, UV_ENV_FILE and a project env file inject variables no lockfile
# names, and the UV_* spellings of the flags the caller passes (`--locked`,
# `--extra`, ...) can contradict them. The Makefile unsets the same set before
# reaching this script (its UV_HERMETIC_ENV), but the CI action reaches `uv
# sync` without the Makefile, so the unsetting happens here too: the sync that
# installs the environment is the one the lockfile describes, whichever shell
# started it. Unsetting, not blanking: uv parses a boolean variable's empty
# value as a parse error, and an unset variable reads as the flag's default.
# UV_CONFIG_FILE is deliberately not unset: the sync below spells
# `--config-file uv.toml` (the checked-in empty config), which outranks
# the variable and also stops uv discovering `~/.config/uv/uv.toml`.
unset UV_PYTHON UV_NO_SYNC VIRTUAL_ENV UV_INDEX UV_DEFAULT_INDEX UV_INDEX_URL UV_EXTRA_INDEX_URL UV_FIND_LINKS UV_NO_INDEX UV_PROJECT_ENVIRONMENT UV_ENV_FILE UV_NO_ENV_FILE UV_FROZEN UV_LOCKED UV_NO_CACHE UV_OFFLINE UV_ISOLATED UV_NO_PROJECT UV_MANAGED_PYTHON UV_NO_MANAGED_PYTHON UV_PYTHON_DOWNLOADS UV_NO_DEFAULT_GROUPS UV_NO_DEV UV_INDEX_STRATEGY UV_INSECURE_HOST UV_PRERELEASE UV_RESOLUTION UV_CONSTRAINT UV_OVERRIDE UV_HERMETIC_ENV_EXCLUDES UV_KEYRING_PROVIDER UV_NO_SOURCES UV_NO_SOURCES_PACKAGE UV_NO_BUILD_ISOLATION UV_NO_BUILD_ISOLATION_PACKAGE UV_NO_BUILD UV_NO_BUILD_PACKAGE UV_NO_BINARY UV_NO_BINARY_PACKAGE UV_MALWARE_CHECK UV_SYSTEM_CERTS UV_EXCLUDE_NEWER UV_EXCLUDE_NEWER_PACKAGE UV_FORK_STRATEGY UV_LINK_MODE UV_COMPILE_BYTECODE UV_NO_EDITABLE UV_NO_EDITABLE_PACKAGE UV_NO_INSTALL_PROJECT UV_NO_INSTALL_WORKSPACE UV_NO_INSTALL_LOCAL UV_NO_INSTALL_PACKAGE UV_NO_PROGRESS UV_WORKING_DIR UV_PROJECT UV_NO_CONFIG UV_CACHE_DIR UV_REQUIRE_HASHES UV_NO_VERIFY_HASHES UV_BUILD_CONSTRAINT UV_NO_GROUP UV_PYTHON_PREFERENCE UV_SYSTEM_PYTHON UV_EXCLUDE UV_UPGRADE UV_NATIVE_TLS UV_GIT_LFS UV_PYTHON_DOWNLOADS_JSON_URL UV_PYTHON_INSTALL_MIRROR UV_CONCURRENT_DOWNLOADS UV_CONCURRENT_BUILDS UV_CONCURRENT_INSTALLS UV_HTTP_RETRIES UV_HTTP_TIMEOUT

MAX_ATTEMPTS=3
RETRY_BASE_DELAY_SECONDS=5

for ((attempt = 1; attempt <= MAX_ATTEMPTS; attempt++)); do
  if uv sync --config-file uv.toml "$@"; then
    exit 0
  fi
  if ((attempt == MAX_ATTEMPTS)); then
    echo "uv sync failed after ${attempt} attempts" >&2
    exit 1
  fi
  echo "uv sync failed (attempt ${attempt}/${MAX_ATTEMPTS}); retrying" >&2
  sleep $((attempt * RETRY_BASE_DELAY_SECONDS))
done
