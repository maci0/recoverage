#!/usr/bin/env bash
# shellcheck shell=bash
# The directive as well as the shebang: this file is not executable, every
# caller runs it as `bash <script>` (the composite action, `make
# clone-rebrew`, CONTRIBUTING), and without a dialect declared shellcheck
# reports SC2148 and fails `make shell-lint` on the array and pipefail below.
#
# Optional source checkout for upstream Rebrew development. Normal installs
# and CI use the hash-pinned public release archive declared in pyproject.toml.
# This helper never changes which package uv sync installs.
#
# REBREW_REF and REBREW_SHA default to the tag this repository was developed
# against; override either in the environment to pin a different rebrew.
# The clone fails unless REBREW_REF resolves to REBREW_SHA: tags are mutable,
# so a moved tag must not silently change the path dependency.
# REBREW_FORCE=1 overwrites a destination checkout that has uncommitted work.
set -euo pipefail

REBREW_REF="${REBREW_REF:-v6.143.0}"
REBREW_SHA="${REBREW_SHA:-e6029dd2e4367225e2b8cb58d070092acd9eb6dd}"
REBREW_URL="${REBREW_URL:-https://github.com/maci0/rebrew.git}"
dest="${1:-../rebrew}"

# Refuse anything but a rebrew destination: this script rm -rf's dest first.
if [ "$(basename "${dest}")" != "rebrew" ]; then
  echo "refusing dest whose basename is not 'rebrew': ${dest}" >&2
  exit 1
fi

# Never block on a credential prompt (no TTY in CI).
export GIT_TERMINAL_PROMPT=0
export GIT_LFS_SKIP_SMUDGE=1

# -c outranks repo config and the clone template.  core.hooksPath is pointed at
# an empty directory so git runs no hooks, and protocol.ext.allow=never refuses
# ext:: remotes that would execute a helper.  The spelling is a directory that
# exists on every platform this script runs on (POSIX, and Git Bash on
# Windows): a /dev/null path is a file on POSIX and a drive-relative path on
# Windows, where git warns that it is not a directory and may still run
# hooks.  An empty hooks directory is the portable 'no hooks' value.
HOOKS_EMPTY="$(mktemp -d)"
trap 'rm -rf -- "$HOOKS_EMPTY"' EXIT
git_safe=(
  -c core.fsmonitor=
  -c core.hooksPath="$HOOKS_EMPTY"
  -c protocol.ext.allow=never
  -c core.sshCommand=ssh
  -c gpg.program=gpg
  -c filter.lfs.smudge=
  -c filter.lfs.process=
  -c filter.lfs.required=false
)

# A destination already holding the pinned commit is left as it is.  Every
# installing CI job restores it from a cache keyed on this file, and re-running
# `make clone-rebrew` finds the tree the previous run fetched: re-cloning is a
# network round trip (and three more, with a retry) for a commit already on
# disk.  The test is the same one a fresh clone is held to below, so a restored
# or stale tree is accepted only when it is that exact commit with nothing
# uncommitted in it; anything else falls through to the clone.
if [ -e "${dest}/.git" ]; then
  have_sha="$(git "${git_safe[@]}" -C "${dest}" rev-parse HEAD 2>/dev/null || true)"
  if [ "${have_sha}" = "${REBREW_SHA}" ] &&
     [ -z "$(git "${git_safe[@]}" -C "${dest}" status --porcelain)" ]; then
    exit 0
  fi
fi

# The loop below clones into a fresh temp sibling per attempt, so a retry
# starts from a clean tree without ever exposing a partial one at dest.
# On a workstation that directory is
# often a real rebrew checkout someone is working in, so stop rather than
# throw that work away.  A CI runner reaches this only through a restored cache
# that is not the pinned commit, and a workstation through a checkout that has
# moved off it.  The status probe runs under
# git_safe so a repository's own core.fsmonitor cannot execute on checkout.
if [ -e "${dest}/.git" ] && [ -n "$(git "${git_safe[@]}" -C "${dest}" status --porcelain)" ]; then
  if [ "${REBREW_FORCE:-0}" != "1" ]; then
    echo "refusing to overwrite ${dest}: the checkout has uncommitted changes." >&2
    echo "Commit, stash or move them, or re-run with REBREW_FORCE=1." >&2
    exit 1
  fi
fi

# Clone into a temp sibling and rename into place: two runs aimed at the same
# dest (a second `make clone-rebrew`, a parallel CI step) must not interleave
# a `rm -rf` with another clone's partial tree, which left a destroyed or
# half-cloned checkout that the next `uv sync` reads as the pin.
dest_dir="$(dirname -- "${dest}")"
mkdir -p -- "${dest_dir}"
for attempt in 1 2 3; do
  stage="$(mktemp -d "${dest_dir}/.rebrew-clone.XXXXXX")"
  rm -rf -- "${stage}"
  if git "${git_safe[@]}" clone --depth 1 --branch "${REBREW_REF}" -- \
      "${REBREW_URL}" "${stage}"; then
    got_sha="$(git "${git_safe[@]}" -C "${stage}" rev-parse HEAD)"
    if [ "${got_sha}" != "${REBREW_SHA}" ]; then
      echo "rebrew ${REBREW_REF} resolves to ${got_sha}, expected ${REBREW_SHA}" >&2
      exit 1
    fi
    rm -rf -- "${dest}"
    mv -- "${stage}" "${dest}"
    exit 0
  fi
  rm -rf -- "${stage}"
  if [ "${attempt}" -eq 3 ]; then
    echo "git clone rebrew (${REBREW_REF} -> ${dest}) failed after ${attempt} attempts" >&2
    exit 1
  fi
  sleep $((attempt * 5))
done
