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

REBREW_REF="${REBREW_REF:-v6.190.0}"
REBREW_SHA="${REBREW_SHA:-b413dfd021d024e0b631ab84aeb256ef3225356b}"
REBREW_URL="${REBREW_URL:-https://github.com/maci0/rebrew.git}"
dest="${1:-../rebrew}"

# These three reach git as argv (the clone URL/branch, the checkout target).
# A value from the environment or `make REBREW_REF=...` must not become a git
# option or a non-https transport: an `--upload-pack=...` branch value, an
# ssh URL whose host starts with `-oProxyCommand` (CVE-2017-8386 class), or
# an `ext::` URL executes a command at clone time, before the SHA check
# below can refuse anything. So the URL is https-only with no leading dash
# and no whitespace, the ref is a plain ref name, and the SHA is 40 hex.
case "$REBREW_REF" in
  -*|''|*[!A-Za-z0-9._/-]*)
    printf 'error: REBREW_REF %s is not a plain ref name\n' "$REBREW_REF" >&2
    exit 2
    ;;
esac
case "$REBREW_SHA" in
  *[!0-9a-f]*)
    printf 'error: REBREW_SHA %s is not a hex commit\n' "$REBREW_SHA" >&2
    exit 2
    ;;
esac
if [ "${#REBREW_SHA}" -ne 40 ]; then
  printf 'error: REBREW_SHA %s is not a 40-hex commit\n' "$REBREW_SHA" >&2
  exit 2
fi
case "$REBREW_URL" in
  https://github.com/*|https://gitlab.com/*|https://bitbucket.org/*)
    ;;
  *)
    printf 'error: REBREW_URL %s is not an allowed https host\n' "$REBREW_URL" >&2
    exit 2
    ;;
esac
case "$REBREW_URL" in
  -*|*[\'\"[:space:]]*|*@*)
    printf 'error: REBREW_URL %s carries an option, whitespace or userinfo\n' "$REBREW_URL" >&2
    exit 2
    ;;
esac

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
# The clone lock and steal-mutex paths, named before either is taken. The
# *_HELD flags, not the paths, say whether this process holds them: set only
# by the mkdir that took the directory, cleared by its release. The trap
# releases only a held lock -- releasing by path alone renamed aside a
# successor's live lock whenever a waiter exited (lock timeout) while
# another process held it, and the pid mismatch then dropped the claim
# copy, leaving the holder lockless mid-clone. A killed holder leaves its
# lock behind like the clone lock, and the acquire loop steals a dead
# holder's mutex the same way.
LOCK_DIR=""
LOCK_HELD=0
STEAL_LOCK_DIR=""
STEAL_HELD=0
# The staging directory of the clone attempt in flight, set by the clone loop
# below and cleared once its tree is moved into place or removed. Tracked here
# so the EXIT trap removes it on every path out -- a sha-mismatch `exit`, a
# signal, a failed rev-parse -- instead of only the success and clone-failure
# paths that happened to spell the removal out: a leaked stage beside dest is
# a half-cloned tree the next run's lock cannot tell from a live attempt's.
STAGE_DIR=""
# Restore a claimed lock directory to its path, or drop the claim.
# `mkdir` is the absence test: it succeeds only while the path is absent, so
# a holder that recreated the lock makes it fail atomically and the claim is
# dropped -- never `mv`'d onto the recreated path, which would nest this
# claim inside the live holder's lock and leave the path naming a directory
# whose pid file is the claim's. The check-then-mv spelling (`[ ! -e path ]`
# then `mv claim path`) reopened exactly that window between the check and
# the move, for a releaser that by design runs without the steal mutex. The
# placeholder this mkdir leaves needs only the pid file moved into it: the
# lock directories here hold nothing else, and a waiter that finds the path
# with no pid yet reads it as a live acquirer mid-flight, never a steal.
restore_lock() {
  local lock_path="$1"
  local claim="$2"
  if mkdir -- "${lock_path}" 2>/dev/null; then
    if mv -- "${claim}/pid" "${lock_path}/pid" 2>/dev/null && rmdir -- "${claim}" 2>/dev/null; then
      return 0
    fi
    # The placeholder mkdir'd above is ours alone (it succeeded only while
    # the path was absent, and no stealer takes a pid-less lock), so removing
    # it here cannot delete a successor's lock; leaving it would wedge every
    # waiter behind a pid-less directory until the lock timeout.
    rm -rf -- "${lock_path}" "${claim}"
    return 0
  fi
  rm -rf -- "${claim}"
}
# Claim a lock directory by renaming it to a fresh mktemp directory path.
# The claim path must not already exist: `mv` onto an existing directory
# nests the source inside it instead of replacing it, so a pid-suffixed
# claim left behind by a SIGKILLed holder (and reused by a later process
# with the recycled pid) made the release/steal read the STALE claim's pid
# file and delete -- or restore -- the wrong lock, admitting two holders.
# `mktemp -d` creates the empty claim directory atomically, so the name is
# exclusively ours; the rename target is then that empty directory's path,
# and `mv` onto an empty directory replaces it on POSIX and Git Bash.
claim_lock_dir() {
  local lock_path="$1"
  local claim
  claim="$(mktemp -d "${lock_path}.claim.XXXXXX")" || return 1
  rmdir -- "${claim}" || return 1
  if mv -- "${lock_path}" "${claim}" 2>/dev/null; then
    printf '%s\n' "${claim}"
    return 0
  fi
  return 1
}
# Release one lock/mutex directory this process holds, by atomic rename-aside.
# Takes the directory path; the caller clears its *_HELD flag first, so a
# re-entrant trap never releases twice. Exactly one side -- this release or a
# stealer that claimed the path first -- moves the directory this process
# created, and the pid re-read inside the claimed copy then decides: ours is
# removed, another's is put back only while the path is still absent
# (restore_lock's mkdir makes that test atomic; `mv` onto a recreated path
# would nest, not restore) and otherwise only the copy moved here is
# dropped, never the live holder's directory. A plain
# `rm -rf` at the path is never safe for either lock: the steal-mutex release
# inside the acquire loop runs without holding any mutex, so a stealer can
# claim a dead-seeming mutex, reacquire a live one at the same path between a
# holder's pid check and its `rm -rf`, and the delayed rm then deletes the
# LIVE mutex -- two waiters inside the steal sequence at once, and the third
# entrant the mutex exists to exclude. Renaming aside closes that window for
# the mutex exactly as it already did for the clone lock in cleanup.
# Read a lock directory's pid file without forking `cat` per poll: the
# acquire loop below polls once per second for up to LOCK_TIMEOUT_SECONDS
# (900 s by default), and `cat` forked a process per poll on both lock
# paths. `read` is a shell builtin, so the poll is one open/read; a
# missing or empty pid file reads as empty, exactly as the `cat ... ||
# true` spelling did, and a multi-line pid file reads its first line as
# `cat`'s whole content but that is the only line ever written here.
read_lock_pid() {
  local lock_path="$1"
  local pid=""
  { IFS= read -r pid <"${lock_path}/pid"; } 2>/dev/null || pid=""
  printf '%s' "${pid}"
}
release_held_lock() {
  local lock_path="$1"
  local claim
  if claim="$(claim_lock_dir "${lock_path}")"; then
    if [ "$(read_lock_pid "${claim}")" = "$$" ]; then
      rm -rf -- "${claim}"
    else
      restore_lock "${lock_path}" "${claim}"
    fi
  fi
}
cleanup() {
  rm -rf -- "$HOOKS_EMPTY"
  if [ -n "${STAGE_DIR}" ]; then
    rm -rf -- "${STAGE_DIR}"
  fi
  # Release by atomic rename-aside, never by verify-then-rm at the lock path:
  # a pid check followed by `rm -rf LOCK_DIR` is two actions, and the second
  # lands wherever the path points when it runs. A stealer can claim this
  # (dead-seeming) lock, drop it, and reacquire a live one at the same path
  # between the check and the rm, so the delayed rm deletes the LIVE lock
  # and a third run enters the clone alongside its holder. Renaming aside
  # is atomic: exactly one side -- this release or a stealer -- moves the
  # directory this process created, and the pid re-read inside the claimed
  # copy then decides. A mismatch means the path was already replaced:
  # put the claim back only while the path is still absent (restore_lock's
  # mkdir makes that atomic; mv onto a recreated path would nest, not
  # restore) and otherwise drop only the copy moved here, never the live
  # holder's directory. The steal mutex
  # gets the same release: its holder releases without the mutex, so the
  # identical window applied one level down.
  if [ "${STEAL_HELD}" = "1" ]; then
    STEAL_HELD=0
    release_held_lock "${STEAL_LOCK_DIR}"
  fi
  if [ "${LOCK_HELD}" = "1" ]; then
    LOCK_HELD=0
    release_held_lock "${LOCK_DIR}"
  fi
}
trap cleanup EXIT
# An untrapped INT/TERM/HUP kills bash where it stands -- mid-clone, with the
# stage half-written and no cleanup at all -- so route each through `exit`,
# which runs the EXIT trap above and takes the stage and the lock with it.
# Bash defers a trapped signal until the foreground git finishes, which is
# the bounded wait a clone already is; 128+signo is the exit the untrapped
# signal would have reported. SIGKILL cannot be trapped: the sweep under the
# lock below is what reclaims a stage a killed holder left behind.
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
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

# Serialize every run aimed at this dest before any of it reads or replaces
# dest. The staged clone below narrows the exposure -- a reader never sees a
# half-cloned tree -- but staging alone did not serialize the replace: two
# runs could both pass the checks, both verify, then interleave `rm -rf dest`
# with the other's `mv stage dest`, failing `rm` ("Directory not empty" /
# "Is a directory") or nesting one stage inside the other's dest (mv onto an
# existing directory), leaving a dirty checkout the next `uv sync` reads as
# the pin. Clone into a temp sibling and rename was never, on its own, a
# lock. `mkdir` is the lock: it is atomic on POSIX and on Git Bash/Windows,
# unlike `flock`, which neither of those targets guarantees. A waiter polls
# for the lock to vanish; the winner's trap removes it (guarded by the pid
# file, so a stealer's lock is never removed by its predecessor). A killed
# run leaves the directory behind, so a waiter also steals a lock whose
# recorded pid is dead -- the pid file is written immediately after mkdir,
# and a lock with no pid yet is a live acquirer mid-flight, never stolen.
# The lock names this dest, so sibling dests never block each other, and it
# lives beside dest so no path outside dest_dir is ever named by it.
dest_dir="$(dirname -- "${dest}")"
mkdir -p -- "${dest_dir}"
LOCK_DIR="${dest_dir}/.rebrew-clone-$(basename -- "${dest}").lock"
STEAL_LOCK_DIR="${LOCK_DIR}.steal"
# Bound on the lock-acquire polls below: a live holder is a clone (three
# attempts with backoff), so an unbounded wait converts a wedged or
# never-releasing holder into a CI job that burns its whole timeout
# instead of a refusal naming the lock it could not take. The bound is
# generous beside a clone's own retries and refuses rather than decides
# nothing: past it, no verdict about the clone is possible, so exit 1
# instead of parking forever (review section 4: runs accepted though
# they never did the work). REBREW_LOCK_TIMEOUT_SECONDS overrides it.
LOCK_TIMEOUT_SECONDS="${REBREW_LOCK_TIMEOUT_SECONDS:-900}"
case "${LOCK_TIMEOUT_SECONDS}" in
  ''|*[!0-9]*)
    echo "refusing REBREW_LOCK_TIMEOUT_SECONDS=${LOCK_TIMEOUT_SECONDS}: not a non-negative integer" >&2
    exit 1
    ;;
esac
# The poll counter below counts `sleep 1`s, which is elapsed time only
# while each sleep actually takes a second: a suspended laptop or a
# stopped (SIGSTOP) waiter resumes with the counter still counting the
# polls it made, so the "900s" bound stretched to however long the
# suspend lasted and the job burned its CI timeout instead of the named
# refusal. The wall-clock deadline is the second bound: either one
# refusing ends the wait, so a forward clock step can only refuse early
# (the fail-safe direction for a lock wait) and a backward step leaves
# the counter's bound untouched. `date +%s` is available on every host
# this helper runs on (POSIX hosts and the CI runners); a host without
# it keeps the counter alone rather than guessing an epoch.
lock_deadline_epoch=""
lock_start_epoch="$(date +%s 2>/dev/null || printf '')"
case "${lock_start_epoch}" in
  ''|*[!0-9]*)
    lock_start_epoch=""
    ;;
  *)
    lock_deadline_epoch=$((lock_start_epoch + LOCK_TIMEOUT_SECONDS))
    ;;
esac
# True once either bound has passed. The epoch arm re-reads the clock on
# every poll, so a step that lands mid-wait is seen at the next poll; an
# unreadable clock (empty) decides nothing and the counter alone binds.
lock_wait_timed_out() {
  if [ "${lock_waited}" -ge "${LOCK_TIMEOUT_SECONDS}" ]; then
    return 0
  fi
  if [ -n "${lock_deadline_epoch}" ]; then
    local now_epoch
    now_epoch="$(date +%s 2>/dev/null || printf '')"
    case "${now_epoch}" in
      ''|*[!0-9]*)
        ;;
      *)
        if [ "${now_epoch}" -ge "${lock_deadline_epoch}" ]; then
          return 0
        fi
        ;;
    esac
  fi
  return 1
}
# Serialize the steal under a second mkdir mutex, held across the whole
# read-pid / rename-aside / verify / remove-or-restore sequence AND across
# every `mkdir LOCK_DIR` attempt. The rename-aside claim alone was not
# enough: a waiter that read a dead pid, then lost the race to steal+reacquire,
# renamed the LIVE replacement lock aside; during the window before it
# renamed it back, LOCK_DIR was absent, so a third waiter mkdir'd it and
# proceeded alongside the live holder -- two runs in the clone below, the
# interleaving the lock exists to prevent. Restoring afterwards could not
# undo the third waiter's entry, and `mv` back onto a recreated LOCK_DIR
# silently nests the claimed directory inside the live lock instead of
# restoring it. Under the steal mutex no other waiter can mkdir LOCK_DIR
# while a claim is in flight, so the directory renamed aside is still the
# one whose pid was read: the verify either confirms a dead holder (remove
# the claim, then loop to mkdir) or finds LOCK_DIR already gone or holding
# a live pid (nothing was moved that anyone else can observe; put a moved
# claim back only while LOCK_DIR is still absent -- restore_lock's mkdir
# makes that atomic -- and drop it if a holder that never needed the
# mutex -- the trap release -- recreated it, which
# the pid check in cleanup already prevents from being deleted by us).
# The mutex itself is a directory whose holder's pid is written immediately
# after mkdir; a waiter steals a mutex whose recorded pid is dead by the
# same rename-aside claim, and a mutex with no pid yet is a live acquirer
# mid-flight, never stolen. A killed mutex holder therefore cannot wedge
# every later run. The release of either lock does not take the mutex
# (release_held_lock):
# it claims the lock by rename-aside and removes it only while the claimed
# copy's pid file still names this process, and a stealer holding the
# mutex re-reads the claimed pid before deleting, so a release racing a
# steal removes only the still-owned directory. A pid check at the path
# followed by rm would not: the rm lands on whatever a successor recreated
# at that path between the two actions. Restore is restore_lock's atomic
# mkdir, never a check-then-mv.
lock_waited=0
while :; do
  if lock_wait_timed_out; then
    echo "refusing to clone ${dest}: timed out after ${LOCK_TIMEOUT_SECONDS}s waiting for the clone lock ${LOCK_DIR} (holder pid: $(cat -- "${LOCK_DIR}/pid" 2>/dev/null || echo unknown)); refusing an unbounded wait that decides nothing" >&2
    exit 1
  fi
  # Take the steal mutex (stealing it from a dead holder the same way).
  while ! mkdir -- "${STEAL_LOCK_DIR}" 2>/dev/null; do
    if lock_wait_timed_out; then
      echo "refusing to clone ${dest}: timed out after ${LOCK_TIMEOUT_SECONDS}s waiting for the steal mutex ${STEAL_LOCK_DIR} (holder pid: $(cat -- "${STEAL_LOCK_DIR}/pid" 2>/dev/null || echo unknown)); refusing an unbounded wait that decides nothing" >&2
      exit 1
    fi
    steal_pid="$(read_lock_pid "${STEAL_LOCK_DIR}")"
    if [ -n "${steal_pid}" ] && ! kill -0 "${steal_pid}" 2>/dev/null; then
      steal_claim="$(claim_lock_dir "${STEAL_LOCK_DIR}")" || steal_claim=""
      if [ -n "${steal_claim}" ]; then
        if [ "$(read_lock_pid "${steal_claim}")" = "${steal_pid}" ]; then
          rm -rf -- "${steal_claim}"
        else
          restore_lock "${STEAL_LOCK_DIR}" "${steal_claim}"
        fi
      fi
      # Charge this poll to the bound like the live-holder arm below:
      # a dead holder whose mutex keeps being recreated (pid reuse,
      # contention churn) loops here without ever sleeping or counting,
      # so the timeout above never fires and the job burns its whole
      # CI timeout instead of the named refusal.
      sleep 1
      lock_waited=$((lock_waited + 1))
      continue
    fi
    sleep 1
    lock_waited=$((lock_waited + 1))
  done
  printf '%s\n' "$$" >"${STEAL_LOCK_DIR}/pid"
  STEAL_HELD=1
  if mkdir -- "${LOCK_DIR}" 2>/dev/null; then
    printf '%s\n' "$$" >"${LOCK_DIR}/pid"
    LOCK_HELD=1
    STEAL_HELD=0
    release_held_lock "${STEAL_LOCK_DIR}"
    break
  fi
  lock_pid="$(read_lock_pid "${LOCK_DIR}")"
  if [ -n "${lock_pid}" ] && ! kill -0 "${lock_pid}" 2>/dev/null; then
    # Dead holder: claim its lock by renaming it aside, never by
    # verify-then-rm. The pid re-read before `rm -rf` was a check-then-act
    # two waiters could both pass: both saw the dead pid, one removed the
    # lock and took a fresh one, and the other's delayed `rm -rf` then
    # deleted that LIVE lock, so both proceeded into the clone below.
    # A rename is atomic: exactly one waiter claims the directory, and it
    # re-checks the pid inside the claimed copy before deleting anything.
    # A mismatch means the directory was already replaced under us -- put
    # it back only while the lock path is still absent (restore_lock's
    # mkdir makes that atomic; a recreated path is a live holder's, and
    # `mv` onto it would nest rather than restore);
    # otherwise drop the claim, which deletes only the directory this
    # waiter renamed aside, never the live holder's.
    dead_claim="$(claim_lock_dir "${LOCK_DIR}")" || dead_claim=""
    if [ -n "${dead_claim}" ]; then
      if [ "$(read_lock_pid "${dead_claim}")" = "${lock_pid}" ]; then
        rm -rf -- "${dead_claim}"
      else
        restore_lock "${LOCK_DIR}" "${dead_claim}"
      fi
    fi
    STEAL_HELD=0
    release_held_lock "${STEAL_LOCK_DIR}"
    # Charge this poll to the bound like the live-holder arm below: a
    # dead holder whose lock keeps being recreated loops here without
    # ever sleeping or counting, so the timeout never fires.
    sleep 1
    lock_waited=$((lock_waited + 1))
    continue
  fi
  STEAL_HELD=0
  release_held_lock "${STEAL_LOCK_DIR}"
  sleep 1
  lock_waited=$((lock_waited + 1))
done

# Sweep stages a SIGKILLed holder left behind: no trap can run for it, so its
# stage (and its lock, stolen above) outlived it, and every killed run would
# otherwise add one more half-cloned tree beside dest for ever. Safe here
# and nowhere else: this process holds LOCK_DIR, so no live attempt owns a
# stage -- the only `.rebrew-clone.*` siblings are the dead holder's. The
# glob stays literal when nothing matches, which the existence test refuses,
# and `.rebrew-clone-rebrew.lock` never matches the `.rebrew-clone.` prefix
# a stage carries.
for stale_stage in "${dest_dir}"/.rebrew-clone.*; do
  if [ -e "${stale_stage}" ] || [ -L "${stale_stage}" ]; then
    rm -rf -- "${stale_stage}"
  fi
done

# The old-tree asides the swap below leaves when a holder is SIGKILLed
# between its two renames. Same ownership argument: this process holds
# LOCK_DIR, so no live swap owns an aside; the only `.rebrew-old.*`
# siblings are a dead holder's, and deleting one cannot free a tree a
# live run is about to rename into place. `.rebrew-old.` never matches
# a stage or a lock path, which carry the `.rebrew-clone.` prefix.
for stale_aside in "${dest_dir}"/.rebrew-old.*; do
  if [ -e "${stale_aside}" ] || [ -L "${stale_aside}" ]; then
    rm -rf -- "${stale_aside}"
  fi
done

# A destination already holding the pinned commit is left as it is.  Every
# installing CI job restores it from a cache keyed on this file, and re-running
# `make clone-rebrew` finds the tree the previous run fetched: re-cloning is a
# network round trip (and three more, with a retry) for a commit already on
# disk.  The test is the same one a fresh clone is held to below, so a restored
# or stale tree is accepted only when it is that exact commit with nothing
# uncommitted in it; anything else falls through to the clone.
dest_status=""
if [ -e "${dest}/.git" ]; then
  have_sha="$(git "${git_safe[@]}" -C "${dest}" rev-parse HEAD 2>/dev/null || true)"
  dest_status="$(git "${git_safe[@]}" -C "${dest}" status --porcelain)"
  if [ "${have_sha}" = "${REBREW_SHA}" ] && [ -z "${dest_status}" ]; then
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
if [ -n "${dest_status}" ]; then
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
for attempt in 1 2 3; do
  # No `rm -rf` of the fresh stage before cloning into it: git accepts an
  # existing empty directory, and removing the mktemp-created directory
  # first opened a window in which another writer to dest_dir could plant a
  # symlink at that name and have the clone follow it outside dest_dir.
  # Cloning into the directory mktemp created, still owned by this process,
  # closes the window entirely. STAGE_DIR is the trap's copy (see cleanup);
  # `stage` stays the loop's own name.
  stage="$(mktemp -d "${dest_dir}/.rebrew-clone.XXXXXX")"
  STAGE_DIR="${stage}"
  if git "${git_safe[@]}" clone --depth 1 --branch "${REBREW_REF}" -- \
      "${REBREW_URL}" "${stage}"; then
    got_sha="$(git "${git_safe[@]}" -C "${stage}" rev-parse HEAD)"
    if [ "${got_sha}" != "${REBREW_SHA}" ]; then
      echo "rebrew ${REBREW_REF} resolves to ${got_sha}, expected ${REBREW_SHA}" >&2
      exit 1
    fi
    # Swap by rename, never `rm -rf dest` then `mv`: the rm takes seconds
    # on a full checkout and deletes file by file, so a concurrent reader
    # (`uv sync` against this checkout, another CI step) watches dest go
    # torn -- present but missing files -- for that whole span, and
    # reads a half-tree as the pin. Renaming dest aside is atomic (the
    # old tree stays whole at the aside path), the stage rename puts the
    # verified tree at dest in one step, and only then is the old tree
    # deleted, off to the side where no reader looks. The aside name is
    # renamed into a directory claimed with `mktemp -d`, never to a
    # `mktemp -u` name: `-u` only prints a name, so another writer to
    # dest_dir could create it (a directory, or a symlink outside
    # dest_dir) in the window before the rename, and `mv dest aside`
    # then nests the old tree inside that directory -- or follows the
    # symlink -- instead of renaming aside, after which the deletion
    # below misses the old tree at its real path. The claimed directory
    # is this process's exclusive parent (`mktemp -d` creates it 0700),
    # so the child name inside it cannot be planted by anyone else and
    # the rename into it is atomic. The trap already removes STAGE_DIR if a
    # signal lands between the two renames... it cannot remove the
    # aside, so the sweep below owns it: a crash here leaves dest absent
    # with the old tree at the aside path, which the next run's sweep
    # deletes before re-cloning (dest absent is the refused state the
    # caller fixes by re-running, never a torn tree read as the pin).
    aside_dir="$(mktemp -d "${dest_dir}/.rebrew-old.XXXXXX")" || exit 1
    aside="${aside_dir}/tree"
    if [ -e "${dest}" ] || [ -L "${dest}" ]; then
      if ! mv -- "${dest}" "${aside}"; then
        echo "refusing to replace ${dest}: could not rename the old tree aside to ${aside}; the stage is left at ${stage}" >&2
        exit 1
      fi
    fi
    if ! mv -- "${stage}" "${dest}"; then
      echo "refusing to delete the old tree at ${aside_dir}: could not rename the verified stage ${stage} into place at ${dest}" >&2
      exit 1
    fi
    STAGE_DIR=""
    if [ -e "${aside}" ] || [ -L "${aside}" ]; then
      rm -rf -- "${aside_dir}"
    fi
    exit 0
  fi
  rm -rf -- "${stage}"
  STAGE_DIR=""
  if [ "${attempt}" -eq 3 ]; then
    echo "git clone rebrew (${REBREW_REF} -> ${dest}) failed after ${attempt} attempts" >&2
    exit 1
  fi
  sleep $((attempt * 5))
done
