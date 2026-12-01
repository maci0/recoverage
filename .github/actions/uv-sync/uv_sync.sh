#!/usr/bin/env bash
# Run `uv sync "$@"`, retrying a failed attempt. The uv-sync action,
# `make setup` and `make test-browser` run it.
#
# uv reads a remote wheel's METADATA with a suffix range request, which GitHub's
# release storage answers 501 with an XHTML page; uv then streams the whole
# wheel. Now and then the bytes uv reads for a release-URL wheel (python-flirt,
# the rebrew wheel) start with that page ("\n<?x", "unexpected header (actual:
# 0x783f3c0a)") and the sync fails without a retry of its own. A retry cannot
# install wrong bytes: uv.lock records every artifact's hash, and --locked
# refuses a lock that does not match pyproject.toml. tests/test_supply_chain.py
# holds the policy.
set -euo pipefail

MAX_ATTEMPTS=3
RETRY_BASE_DELAY_SECONDS=5

for ((attempt = 1; attempt <= MAX_ATTEMPTS; attempt++)); do
  if uv sync "$@"; then
    exit 0
  fi
  if ((attempt == MAX_ATTEMPTS)); then
    echo "uv sync failed after ${attempt} attempts" >&2
    exit 1
  fi
  echo "uv sync failed (attempt ${attempt}/${MAX_ATTEMPTS}); retrying" >&2
  sleep $((attempt * RETRY_BASE_DELAY_SECONDS))
done
