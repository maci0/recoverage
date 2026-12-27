"""API routes for the recoverage dashboard.

``/api/*``: the coverage reads the SPA and Potato Mode are built from, the
health probe, the SSE rebuild broadcast and the regen endpoint.  Routes mount on
``recoverage.server.app`` at import time and share the kernel there (snapshot
access, ETags, auth and the JSON error envelope); nothing in this module is a
cross-route edge, and the one sibling wiring it needs — dropping Potato Mode's
grid memo on a rebuild — is registered through :func:`register_cache_invalidator`
by the composition root.
"""

from __future__ import annotations

import contextlib
import logging
import re
import threading
lazy import json
lazy import math
lazy import queue
lazy from collections.abc import Callable, Generator, Mapping, Sequence
lazy from datetime import datetime
lazy from heapq import nlargest, nsmallest
lazy from pathlib import Path
lazy from typing import Any

from rebrew.workspace.status import COVERAGE_DB_STATUSES
lazy from rebrew.coverage.toml import CoverageSnapshot, CoverageTomlError, Function, Global
lazy from rebrew.workspace import VA_MAX, parse_va_candidates

from recoverage import server as _server
from recoverage.server import (
    CACHE_NO_STORE,
    CACHE_REVALIDATE,
    HAS_PYGMENTS,
    HTTPResponse,
    _best_encoding,
    _format_hex_dump,
    _get_targets_config,
    _header,
    _json_bytes,
    _json_ok,
    _json_ok_precompressed,
    _peer_is_loopback,
    _target_filename,
    app,
    canonical_fn_status,
    clear_target_cache,
    compress_payload,
    config_fingerprint,
    etag_or_304,
    fold_match_folded,
    header_present,
    json_err,
    load_dll,
    origin_is_this_dashboard,
    path_param,
    query_param,
    query_param_present,
    request,
    resolve_targets,
    response,
    snapshot_db_mtime,
)
lazy from recoverage import __version__, clock
lazy from recoverage import config as _config
lazy from recoverage import metrics as _metrics
lazy from recoverage import reporting as _reporting
lazy from recoverage._paths import coverage_source
lazy from recoverage._paths import project_dir as _project_dir
lazy from recoverage.disasm import (
    _target_width_bits,
    capstone_unavailable_reason,
    clear_disassembly_cache,
    disassembly_available,
    get_capstone_md,
    get_disassembly,
    machine_is_decodable,
)
lazy from recoverage.logging_setup import log_safe as _log_safe
lazy from recoverage.regen import (
    RegenBusyError,
    RegenError,
    run_regen,
)

__all__ = [
    "handle_api_asm",
    "handle_api_bytes",
    "handle_api_data",
    "handle_api_events",
    "handle_api_function",
    "handle_api_functions_batch",
    "handle_api_functions_list",
    "handle_api_health",
    "handle_api_stats",
    "handle_api_targets",
    "handle_regen",
    "register_cache_invalidator",
]

_log = logging.getLogger("recoverage")


def _retry_after_seconds(seconds: float) -> int:
    """Whole seconds a client must wait, ceiled — never truncated.

    ``Retry-After`` is a delay value and ``retry_after`` its JSON twin, and a
    delay the client is told is SHORTER than the server's own window is a lie
    it acts on: ``int(2.5)`` tells it to retry at 2s while the poll/cooldown
    still has half a second to run, and ``int(0.04)`` tells it zero — retry
    now — for a wait that has not elapsed.  The cooldown arm already ceils
    its true remainder (``wait = math.ceil(remaining)`` below); the fixed
    arms spelled the same constants with ``int()``, which agrees only while
    the constants stay integral.  One helper so a fractional constant can
    never silently change what any arm below promises, and ``max(1, ...)``
    keeps a positive sub-second window from reading as no wait at all.
    A non-finite window answers the 1-second floor rather than raising:
    ``math.ceil`` raises ``OverflowError`` on infinity and ``ValueError``
    on NaN, which would turn a refused request into a 500.  A finite
    window past a day answers the same floor: a broken clock read at
    ``-1e308`` against a finite last attempt leaves a finite remainder
    near ``1e308``, whose ceiling is a 309-digit ``Retry-After`` header
    naming a wait no client can act on (``10**400`` spells the same
    through ``float()`` at the callers that pass a remainder).  Every
    real window here is a named constant of seconds (cooldown 5s, auth
    60s, SSE poll 2s), so the day cap sits orders of magnitude past all
    of them and only the broken-read class reaches it.
    """
    # ``math.isfinite``/``ceil`` raise on a non-number or an int past the
    # float range (a patched clock's ``10**400`` remainder) instead of
    # answering False: the same broken-read class that reads as already
    # expired in ``clock.wait_event``, so it answers the 1-second floor
    # here instead of turning a refusal into a 500 beside the arms that
    # already collapse it.  A bool is an int subclass: ``True`` read as a
    # 1-second window by ``ceil(True)`` just below, which is no window
    # anyone named, so it takes the floor too.
    if isinstance(seconds, bool) or not isinstance(seconds, (int, float)):
        return 1
    try:
        value = float(seconds)
    except OverflowError:
        return 1
    if not math.isfinite(value) or value > 86_400:
        return 1
    return max(1, math.ceil(value))


def _finite_clock_read(value: object) -> bool:
    """True when *value* is a finite clock read that decides something.

    ``math.isfinite`` raises ``OverflowError`` on an int past float
    range (``10**400`` from a patched clock) — the same broken-read
    class ``_retry_after_seconds`` already refuses by ``float()``
    conversion first.  The regen cooldown stamps a last attempt only
    on a finite ``now`` (a NaN stamp would disable the cooldown for
    the life of the process); spelling that guard through this helper
    keeps the prompt's admit-and-don't-stamp verdict for every broken
    shape instead of a 500 out of the guard itself.  A bool is an int
    subclass and no clock read names one, so it decides nothing."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    try:
        return math.isfinite(float(value))
    except OverflowError:
        return False


def _clock_span(started_at: float) -> float:
    """``clock.clock_span`` under this module's name (see ``clock``)."""
    return clock.clock_span(started_at)


# ── Cache invalidation ─────────────────────────────────────────────

#: Invalidators for caches this module does not own.  ``_clear_derived_caches``
#: is the one entry point every rebuild path calls, but a sibling route module's
#: state is that module's to drop, and importing it here would be a
#: route-to-route edge: the two sit at the SAME level, so the level table in
#: ``tests/test_import_graph.py`` cannot see it and the graph ``webapp``
#: documents would be prose rather than structure.  The composition root
#: registers each one instead (see :func:`register_cache_invalidator`).
_EXTRA_INVALIDATORS: list[Callable[[], None]] = []

#: Guards ``_EXTRA_INVALIDATORS``: registration (check-then-append) and the
#: broadcast's iteration both run on whichever thread reaches them, so an
#: unguarded append racing the loop could duplicate a registration or be
#: seen half-applied by the watcher thread.
_EXTRA_INVALIDATORS_LOCK = threading.Lock()


def register_cache_invalidator(invalidate: Callable[[], None]) -> None:
    """Run *invalidate* inside :func:`_clear_derived_caches`.

    Called by ``recoverage.webapp`` at import time, which is the one place
    that already imports every route module to mount its routes: the wiring
    lands beside the mounting, not in a consumer of it.

    Idempotent per callable: the composition root imports ``webapp`` once,
    but test harnesses and ``importlib.reload`` re-run the import, and the
    list is process-lifetime — appending again would run the same
    invalidation on every rebuild forever, once per reload.
    """
    with _EXTRA_INVALIDATORS_LOCK:
        if invalidate not in _EXTRA_INVALIDATORS:
            _EXTRA_INVALIDATORS.append(invalidate)


#: Probes /api/health consults for the dashboard's own page.  ``ui`` owns
#: the SPA shell assets and ``api`` cannot import it (same route level),
#: so the composition root registers ``ui.shell_asset_status`` here, the
#: same wiring :func:`register_cache_invalidator` uses for invalidation.
_SHELL_PROBES: list[Callable[[], tuple[str, ...]]] = []
_SHELL_PROBES_LOCK = threading.Lock()


def register_shell_probe(probe: Callable[[], tuple[str, ...]]) -> None:
    """Consult *probe* in /api/health for the SPA shell's completeness.

    Idempotent per callable, like :func:`register_cache_invalidator`:
    the composition root imports ``webapp`` once, but reloads re-run the
    import, and the list is process-lifetime.  A probe that raises is
    swallowed by the caller (health answers degraded, never a 500 over
    its own probe), so registration promises availability, not safety.
    """
    with _SHELL_PROBES_LOCK:
        if probe not in _SHELL_PROBES:
            _SHELL_PROBES.append(probe)


def _clear_derived_caches() -> None:
    """Drop every cache derived from the coverage documents or the binaries.

    ONE invalidation entry point, shared by the SSE ``db-updated`` broadcast
    and both regen paths (in-app POST /api/regen): resolved targets + TOML
    config, memoized /data payloads (including the SPA search index they
    carry), Potato cells, DLL bytes, and cached disassembly must all go
    together, or one endpoint serves post-rebuild data while another is
    still stale.

    The SPA shell cache (ui.CACHED_INDEX_PAYLOAD) is deliberately NOT
    invalidated here: it is built solely from static package assets and has
    no dependence on the coverage documents.  Clearing it would make
    the next / request re-read the assets, re-minify, and redo the three
    full-strength budget compressions under INDEX_LOCK for zero staleness
    benefit.  It keys on its own asset stat generation instead
    (ui._INDEX_GENERATION), so a web-build under a running server is picked
    up the same way by-named assets are, without a rebuild coupling the two.
    """
    clear_target_cache()
    _clear_data_cache()
    _clear_stats_cache()
    _clear_list_total_cache()
    _clear_function_cache()
    with _EXTRA_INVALIDATORS_LOCK:
        invalidators = tuple(_EXTRA_INVALIDATORS)
    for invalidate in invalidators:
        invalidate()
    # Disassembly bytes reflect the original binary and section layout,
    # both of which change with a rebuild, so the disassembly memo goes
    # with the derived caches. The DLL bytes and their stamps/fingerprint
    # already went with clear_target_cache() above, which owns that memo:
    # restating the clear here would need a write to server's private
    # _DLL_CONFIG_MTIME, and a second owner for one invalidation is how
    # the two drift (the fingerprint arm was added here after the first
    # clear left it naming the previous project).
    clear_disassembly_cache()


def _clear_derived_caches_logged(where: str) -> None:
    """:func:`_clear_derived_caches`, reporting rather than propagating.

    Callers are the ``db-updated`` broadcast and the two ends of a regen, the
    last of which may run inside a ``finally``.  A failed invalidation is the
    worst outcome here: clients are told the database changed and the server
    keeps serving payloads derived from the old one, and an exception raised
    out of a ``finally`` would replace the regen failure the operator needed
    to see with a cache error they cannot act on.
    """
    try:
        _clear_derived_caches()
    except Exception:
        _log.exception(
            "Cache invalidation %s failed; derived data may be stale",
            where,
            extra=_metrics.log_fields(
                event="cache_invalidation_failed",
                location=where,
            ),
        )


# Server-side regen cooldown (seconds): the UI throttles Regenerate clicks, but
# direct API calls must not be able to trigger repeated catalog analysis runs.
_REGEN_COOLDOWN_SECONDS = 5.0
# Guards _regen_last_attempt: read/written while _REGEN_LOCK is held, and
# reset directly by tests.
_REGEN_LAST_ATTEMPT_LOCK = threading.Lock()
# clock.monotonic() of the last accepted regen POST, or None before the first
# one.  None, never 0.0: on Linux the monotonic clock counts from boot, so a
# process started seconds after a reboot would read now < 5.0 and reject the
# very first POST as "cooling down" for the length of the cooldown window.
_regen_last_attempt: float | None = None
_REGEN_LOCK = threading.Lock()  # serializes regen (check + run, TOCTOU)

# Idempotency-Key ledger for POST /api/regen.  A regen is a whole-pipeline
# rebuild, so a duplicate that arrives after the first one finished answers
# from the ledger instead of running catalog-and-coverage a second time: a client
# retry (proxy replay, a lost response, a double-clicked Reload) re-sends the
# request it never saw answered, and re-running it is minutes of duplicated
# work for an identical result.
#
# Key -> monotonic completion time.  Only completed runs are recorded, so a
# run that failed retries for real, and only the outcome is stored: the
# success body is a constant, and rebuilding it per request keeps the
# response's Content-Encoding matched to that request's Accept-Encoding.
# Bounded on both axes so the ledger cannot grow without limit: a key only has
# to outlive the client's retry horizon, and the count cap keeps a client
# that mints a fresh key per attempt from pinning memory.
_REGEN_KEY_TTL_SECONDS = 600.0
#: The entry cap is a memory backstop, never the binding retention rule: the
#: cooldown admits at most _REGEN_KEY_TTL_SECONDS / _REGEN_COOLDOWN_SECONDS + 1
#: = 121 completions inside any single retention window, so 128 slots always fit
#: them all.  A tighter cap silently shortened the documented window below: a
#: client regenerating more often than the cap held slots lost an unexpired key
#: and paid a second pipeline run for a retry the ledger was meant to absorb.
_REGEN_LEDGER_MAX_ENTRIES = 128
#: Longest Idempotency-Key this server accepts, in characters.  Separate from
#: the entry cap above: both happen to be 128, and one name for both had the
#: count cap quoted in the client's "expected 1-128 characters" error.
_REGEN_KEY_MAX_CHARS = 128
# A key is an opaque client nonce; anything outside this set is a client bug
# or an attempt to fill the ledger with junk, and is rejected rather than
# stored.
_REGEN_KEY_RE = re.compile(rf"[A-Za-z0-9._:-]{{1,{_REGEN_KEY_MAX_CHARS}}}")
_REGEN_COMPLETED_KEYS: dict[str, float] = {}
_REGEN_COMPLETED_KEYS_LOCK = threading.Lock()

# The IN-FLIGHT half of the same key space.  A key whose run is still going is
# a retry that arrived before its answer existed, which is the common case: a
# regen runs for minutes while the proxy or the browser gives up long before
# that, so the client's re-send lands while the first run still holds the lock.
# The 429 the lock gives is true (this server is busy) and useless (it reads as
# "your regenerate failed", and the reader's next click mints a NEW key and
# pays for a second full pipeline), so a key that matches the run in flight is
# answered with that run's own state instead of a refusal.
#
# Key -> monotonic start.  Bounded by the same count cap as the completed
# ledger, so it cannot grow without limit.  It is NOT pruned by age: a regen
# runs for minutes and may run past _REGEN_KEY_TTL_SECONDS, and pruning a
# still-running key by age would answer its retry 429, sending the client
# to mint a new key and pay for a second pipeline.  The marker is cleared
# by the handler's finally when the run ends, so a live run's key never
# expires from under it; a marker abandoned by a dead process is reclaimed
# when the lock is free (see _regen_in_progress).  That reclaim can never
# let two pipelines run, because _REGEN_LOCK (not this dict) serializes runs.
_REGEN_ACTIVE_KEYS: dict[str, float] = {}


def _prune_expired(ledger: dict[str, float], now: float) -> None:
    """Drop *ledger* entries past the retention window. Caller holds the lock.

    A non-finite stamp prunes as expired, for the reason
    ``server._auth_throttle``'s prune gives a NaN failure stamp: a key
    recorded under a NaN clock read otherwise replays (completed) or
    blocks (active) forever, because ``now - nan >= TTL`` is False at
    every later ``now`` -- including every real one.  A non-finite stamp
    names no instant inside the retention window, so dropping it is the
    undecidable-age reading, never a second pipeline: ``_REGEN_LOCK``,
    not either ledger, serializes runs.
    """
    for key, stamp in list(ledger.items()):
        if not math.isfinite(stamp) or now - stamp >= _REGEN_KEY_TTL_SECONDS:
            del ledger[key]


def _regen_in_progress(key: str) -> bool:
    """True when *key* is the run happening right now.

    A marker is reclaimed by age only when no run holds the lock: the
    handler clears it in its finally, so a surviving marker past the
    retention window names a run that died with the process, and the key
    must be free again.  While the lock is held the marker names a live
    run however old it is, and must not expire from under it.
    """
    now = clock.monotonic()
    with _REGEN_COMPLETED_KEYS_LOCK:
        if not _REGEN_LOCK.locked():
            _prune_expired(_REGEN_ACTIVE_KEYS, now)
        return key in _REGEN_ACTIVE_KEYS


def _record_active_key(key: str) -> None:
    """Remember that *key*'s regen is running; cleared when the run ends."""
    now = clock.monotonic()
    with _REGEN_COMPLETED_KEYS_LOCK:
        _REGEN_ACTIVE_KEYS.pop(key, None)
        _metrics.evict_oldest(_REGEN_ACTIVE_KEYS, _REGEN_LEDGER_MAX_ENTRIES)
        _REGEN_ACTIVE_KEYS[key] = now


def _regen_replayed(key: str) -> bool:
    """True when *key* already completed a regen inside the retention window."""
    now = clock.monotonic()
    with _REGEN_COMPLETED_KEYS_LOCK:
        _prune_expired(_REGEN_COMPLETED_KEYS, now)
        return key in _REGEN_COMPLETED_KEYS


def _regen_replay_response(key: str) -> bytes:
    """The answer a retry of an already-completed *key* gets.

    One function because the check runs twice, before and after the lock is
    taken, and a duplicate that reached the second read (below) must get the
    same body and the same log line as one that reached the first.
    """
    _log.info(
        "Regen %s already completed; answering the retry without re-running",
        key,
        extra=_metrics.log_fields(event="regen_replayed", key=key),
    )
    return _json_ok({"ok": True}, Idempotent_Replay="true")


def _regen_in_progress_response(key: str) -> HTTPResponse:
    """The answer a retry of the run already in flight for *key* gets.

    One function because the check runs twice: once before the lock is taken,
    and once on the far side of a failed acquire, where the duplicate that
    raced its own predecessor arrives.  A key in the in-flight map means a run
    for that key holds the lock, so the 202 cannot be a lie about work that is
    not under way.
    """
    _log.info(
        "Regen %s is still running; answering the retry as in progress",
        key,
        extra=_metrics.log_fields(event="regen_in_progress", key=key),
    )
    return _server.json_accepted(
        {"ok": True, "in_progress": True},
        Idempotent_Replay="in-progress",
        Retry_After=str(_retry_after_seconds(_REGEN_COOLDOWN_SECONDS)),
    )


def _record_completed_key(key: str) -> None:
    """Remember that *key*'s regen completed, so its retry is answered, not re-run."""
    now = clock.monotonic()
    with _REGEN_COMPLETED_KEYS_LOCK:
        _prune_expired(_REGEN_COMPLETED_KEYS, now)
        # Re-insert (rather than refresh in place) so the eviction order stays
        # completion order.
        _REGEN_COMPLETED_KEYS.pop(key, None)
        _metrics.evict_oldest(_REGEN_COMPLETED_KEYS, _REGEN_LEDGER_MAX_ENTRIES)
        _REGEN_COMPLETED_KEYS[key] = now


# Memoized /api/targets/<t>/data payloads: the endpoint materializes every
# cell for the target plus every function/global for the search index on each
# cache-missing request.
# The ETag gives 304s to repeat clients, but N fresh clients each rebuilt
# the multi-MB payload.  Keyed by the document snapshot + target + section so
# a rebuild (which the SSE watcher detects and funnels through
# clear_target_cache) invalidates it.
# Each value maps encoding name ("zstd"/"br"/"gzip"/"" for identity) to the
# FINAL response body for that encoding, plus "raw" (the uncompressed JSON)
# so a first request with an unseen Accept-Encoding can mint its variant
# without re-serializing.  Compressing the multi-MB payload on every memo hit
# dominated repeat-request cost (~30-70 ms CPU).
#
# The section filter, the search-index opt-out and the cells opt-out are all
# part of the key, so the payload shapes never share a memo entry (and,
# further down, a validator) even though they are built from the same
# snapshot.
_DataKey = tuple[tuple[int, int] | None, str, str | None, bool, bool]
_DATA_CACHE: dict[_DataKey, dict[str, bytes]] = {}
_DATA_CACHE_LOCK = threading.Lock()
# Upper bound on retained payloads: a long-running server across many rebuilds
# must not accumulate one multi-MB payload per fingerprint forever.
_DATA_CACHE_MAX = 8
# Single-flight build coordination: fingerprint -> claim held while one thread
# serializes that key.  A rebuild broadcast clears the memo and wakes every
# connected SSE client, which all refetch /data at once; without this, each of
# those cold misses materializes its own multi-MB payload.
#
# A claim is the Event a follower waits on plus the monotonic instant it stops
# being answerable, because a leader that is KILLED between checkout and its
# finally never sets the Event and never releases the claim.  Duplicate
# execution safety for that leader is the whole reason the deadline is in the
# value: an unbounded claim is one that outlives its owner, so a later request
# for the same key parks on an Event nobody will ever set, pays the full wait
# again, and the entry itself is never released.  The deadline bounds that
# (a claim past it is dropped on the next checkout, whether or not a follower
# ever arrives for that key), and the follower that times out on it reclaims
# the claim instead of leaving the dead owner registered.
_DataClaim = tuple[threading.Event, float]
_DATA_CACHE_BUILDING: dict[_DataKey, _DataClaim] = {}
#: Hard cap on claims registered at once.  A claim is one in-flight build,
#: so the count is bounded by the connection cap in practice, but the cap
#: keeps a burst of DISTINCT keys (many targets/sections after a rebuild)
#: from growing the map without limit between the moment a claim is taken
#: and the moment its 30 s deadline lets _prune_stale_claims reclaim it.
#: A claimant that finds the map full builds without a claim (the accepted
#: duplicate cost) rather than dropping a live leader's claim on size, which
#: would run a second build beside it.
_DATA_CACHE_BUILDING_MAX = 64
#: How long a follower waits on the leader's build Event, and how long a claim
#: stays answerable after it was taken.  The leader's finally always sets the
#: Event and releases the claim, so this only bounds the case where it does not
#: (a thread killed mid-build).  Comfortably longer than a cold /data build on
#: a large target, so a follower that gives up here has genuinely lost its
#: leader, and a live leader is never mistaken for a dead one.
_DATA_CACHE_BUILD_WAIT_SECONDS = 30.0
#: How long the follower parks between two reads of the clock that ends its
#: wait (see :func:`_await_build_event`).  It bounds nothing about the leader:
#: the wait still ends the instant the leader's finally sets the Event, so this
#: only decides how late a reclaim of a DEAD leader's claim lands past its
#: deadline, and a live build wakes its followers on the set, not on the slice.
_DATA_BUILD_WAIT_SLICE_SECONDS = 0.05


def _await_build_event(event: threading.Event, deadline: float) -> bool:
    """Wait for the leader's *event*, bounded by *deadline* read from the clock.

    The bound comes from :func:`recoverage.clock.monotonic`, the seam every
    other elapsed-time read in the package uses, so the wait is answerable
    without the wall-clock seconds it used to park for: a test (or a
    simulation driving one clock) reaches the expired-Event branch by
    advancing the clock past *deadline* rather than by shrinking the
    production constant, and a run replayed from its seed waits exactly as
    long as the first did.  The wait itself is :func:`clock.wait_event`, the
    same seam: an ``Event.wait(timeout=)`` takes a real duration, so a
    patched clock's deadline was never reached and a dead leader's claim was
    reclaimed only after real seconds had passed.

    A patched clock must advance, or a leader that never comes back never ends
    the wait: real time advances on its own and this does not.
    """
    return clock.wait_event(event, deadline, _DATA_BUILD_WAIT_SLICE_SECONDS)


def _prune_stale_claims(now: float) -> None:
    """Drop claims whose owner never released them. Caller holds the lock.

    A non-finite deadline prunes as stale: a claim registered under a
    NaN clock read has ``expires_at`` NaN, and ``now >= nan`` is False
    at every later ``now``, so its followers would park on an Event
    nobody sets for the life of the process -- the killed-leader case
    this prune exists to reclaim, with no deadline left to reach it.
    """
    for key, (_event, expires_at) in list(_DATA_CACHE_BUILDING.items()):
        if not math.isfinite(expires_at) or now >= expires_at:
            del _DATA_CACHE_BUILDING[key]


def _clear_data_cache() -> None:
    # Deliberately leaves _DATA_CACHE_BUILDING alone: each claim is owned by
    # the thread that took it and is released in that thread's finally, so
    # waiters always wake.  Clearing here could strand a waiter on an Event
    # nobody will ever set.  A waiter that wakes to a cleared memo simply
    # builds the (post-clear) payload itself.  A claim whose owner was killed
    # is the one entry here that no finally will ever release, and that is
    # what _prune_stale_claims reclaims, on its own deadline rather than here.
    with _DATA_CACHE_LOCK:
        _DATA_CACHE.clear()


def _data_cache_checkout(
    key: _DataKey,
) -> tuple[dict[str, bytes] | None, threading.Event | None]:
    """Return ``(memo_entry, owned_event)`` for *key*.

    - Memo hit: ``(<entry>, None)`` — serve it.
    - No entry, no live claim: ``(None, <event>)`` — caller builds and MUST pass
      *owned_event* to :func:`_data_cache_build_done` in a finally.
    - Build already running: waits for it, then returns whatever the memo
      holds now (None when the leader failed or short-circuited with a 404 —
      the caller then builds its own payload).
    - Leader that never came back: the wait expires, the caller takes the claim
      over and builds (the same answer as the failed-leader case above, from a
      claim that is actually released afterwards).
    - ``(None, None)``: a live leader registered between the wait expiring and
      the reclaim. The caller builds beside it, unclaimed.
    """
    now = clock.monotonic()
    with _DATA_CACHE_LOCK:
        # A claim past its deadline belongs to a leader that was killed
        # between checkout and its finally: it never published a payload and
        # never released the claim, so leaving it registered would park every
        # later request for this key on an Event nobody will ever set.  Drop
        # it here, before the lookup below, so the caller below becomes the
        # new leader rather than a second follower of a dead one.
        _prune_stale_claims(now)
        entry = _DATA_CACHE.get(key)
        # Counted inside the same critical section as the read, so the
        # `caches` block in /api/health cannot report more hits than the memo
        # ever served.
        if entry is not None:
            _metrics.CACHES.hit(_metrics.DATA_PAYLOAD_CACHE)
            _metrics.touch(_DATA_CACHE, key)
            return entry, None
        _metrics.CACHES.miss(_metrics.DATA_PAYLOAD_CACHE)
        claim = _DATA_CACHE_BUILDING.get(key)
        if claim is None:
            if len(_DATA_CACHE_BUILDING) >= _DATA_CACHE_BUILDING_MAX:
                return None, None
            event = threading.Event()
            _DATA_CACHE_BUILDING[key] = (event, now + _DATA_CACHE_BUILD_WAIT_SECONDS)
            return None, event
        event = claim[0]
    # Follower path (outside the lock): the leader's finally always sets the
    # event — success, error, or 404 short-circuit alike — and only then
    # releases the claim, so a set event is the leader's own answer and
    # whatever it published (or did not) is what this request reads.
    released = _await_build_event(event, now + _DATA_CACHE_BUILD_WAIT_SECONDS)
    with _DATA_CACHE_LOCK:
        if released:
            # A follower the leader's build answered: the memo miss above was
            # the checkout, not the answer, so the published entry counts as
            # the hit it is.
            entry = _DATA_CACHE.get(key)
            if entry is not None:
                _metrics.CACHES.hit(_metrics.DATA_PAYLOAD_CACHE)
            return entry, None
        # The wait expired on an Event nobody set.  Reclaim the claim rather
        # than build beside it: a duplicate build is the accepted cost here,
        # but leaving the dead leader registered is not — every later request
        # for this key would pay the same full wait again, and the entry would
        # outlive the process.  The `is event` guard means a leader that
        # released (or was superseded by an earlier reclaim) is left alone —
        # and the same guard has to decide the install.  A claim registered in
        # between (an earlier follower already reclaimed and a later request
        # became the leader) belongs to a LIVE builder, and overwriting it would
        # disarm its single-flight: its _data_cache_build_done identity check
        # would no longer match, so the claim would never be released and a
        # third request would start a second build beside it.  Building
        # without a claim is the accepted duplicate cost; displacing a live
        # leader is not.
        current = _DATA_CACHE_BUILDING.get(key)
        if current is not None and current[0] is not event:
            return None, None
        _DATA_CACHE_BUILDING.pop(key, None)
        reclaimed = threading.Event()
        _DATA_CACHE_BUILDING[key] = (
            reclaimed,
            clock.monotonic() + _DATA_CACHE_BUILD_WAIT_SECONDS,
        )
        # The claim outlived the thread that took it, so a leader was killed
        # between checkout and its finally.  Reclaiming recovers THIS request
        # and leaves nothing behind, which is exactly why the fault is silent:
        # no error is raised, no line is written, and the only trace is a
        # follower that waited the full window and built anyway — which reads
        # as a slow dashboard rather than as a dead thread.  One line per
        # reclaim, with the key that identifies what the killed build was
        # serving.  The values are caller-chosen, so they ride as JSON-encoded
        # fields rather than in the prose.  Logged and counted AFTER the lock
        # is released: both take their own locks (logging's, the counter's),
        # so emitting them here held _DATA_CACHE_LOCK across a logging lock
        # acquisition that every health/targets path inverts (logging ->
        # package lock).
        woke = (key[1], key[2])
    _log.warning(
        "Reclaimed a /data build claim for %r after %.0fs: the leader never "
        "released it, so this request is rebuilding the payload",
        _log_safe(woke[0]),
        _DATA_CACHE_BUILD_WAIT_SECONDS,
        extra={
            _metrics.LOG_FIELDS_ATTR: {
                "event": "data_claim_reclaimed",
                "target": woke[0],
                "section": woke[1],
                "wait_s": _DATA_CACHE_BUILD_WAIT_SECONDS,
            }
        },
    )
    _metrics.REQUESTS.note_stale_claim()
    return None, reclaimed


def _data_cache_build_done(key: _DataKey, event: threading.Event) -> None:
    """Release followers of *key* (owner only — see :func:`_data_cache_checkout`)."""
    with _DATA_CACHE_LOCK:
        current = _DATA_CACHE_BUILDING.get(key)
        if current is not None and current[0] is event:
            del _DATA_CACHE_BUILDING[key]
    # Set after the claim is released, not before: a follower that wakes on a
    # set event takes the memo as this build's answer, so the claim must
    # already be gone by then or a second checkout would hand the same key to
    # two builders.  Identity-checked above, so a leader whose claim a
    # reclaiming follower already took over cannot delete the new owner's.
    event.set()


def _cache_data_insert(
    key: _DataKey,
    raw: bytes,
    encoding: str,
    body: bytes,
) -> None:
    """Insert a memoized payload (raw + this request's encoded form), evicting
    the oldest entries past the cap.

    *key*'s snapshot was taken before the payload was built, so a rebuild
    that committed in between leaves the PRE-rebuild rows under a key naming
    the POST-rebuild fingerprint.  Publishing that payload poisons the memo:
    the db-updated broadcast has already cleared the cache and nothing clears
    it again until the next rebuild, so the refetch herd behind the broadcast
    would be served the data it was woken to replace.  Re-stat the documents
    and drop the write when the watermark moved (same contract as
    ``potato._load_grid_cells``).
    """
    if key[0] is not None and _snapshot_db_mtime() != key[0]:
        return
    with _DATA_CACHE_LOCK:
        _metrics.evict_oldest(_DATA_CACHE, _DATA_CACHE_MAX)
        # Build the entry off to the side and publish it whole: a concurrent
        # checkout must never see an entry whose "raw" is set but whose
        # variant is still unwritten, or vice versa.  The existing entry
        # (a duplicate build beside a live leader) keeps its variants;
        # only the raw payload is refreshed.
        prepared = {"raw": raw, encoding: body}
        entry = _DATA_CACHE.setdefault(key, prepared)
        if entry is not prepared:
            entry["raw"] = raw
            entry.setdefault(encoding, body)


# Memoized /stats results, keyed by the document snapshot + target.
# handle_api_stats re-walks every cell of the target on every miss; a polling
# consumer must not re-pay that walk while the documents are unchanged.  Same
# self-invalidation contract as the /data payload memo: a rebuild changes the
# snapshot, so stale entries miss.  Lives HERE, not in server.section_stats,
# because only this module knows which documents the answer was built from.
_STATS_CACHE: dict[tuple[tuple[int, int] | None, str], dict[str, Any]] = {}
_STATS_CACHE_LOCK = threading.Lock()
_STATS_CACHE_MAX = 16


def _clear_stats_cache() -> None:
    """Drop memoized /stats results (called on DB rebuild)."""
    with _STATS_CACHE_LOCK:
        _STATS_CACHE.clear()


# Memoized `total` for the paginated function list.  The count is a pass over
# every row of the target's functions, and the SPA re-requests the list on
# every filter, status and page change, paying it again for a number the
# documents have not changed.  Keyed by the same snapshot as the other memos
# plus the exact filter triple the count depends on, so a rebuild or a
# different filter misses; capped like the rest.
_LIST_TOTAL_CACHE: dict[tuple[tuple[int, int] | None, str, str | None, str | None], int] = {}
_LIST_TOTAL_CACHE_LOCK = threading.Lock()
_LIST_TOTAL_CACHE_MAX = 64


# The function-detail body, keyed by the snapshot, the target, the requested
# spelling and the function store's own change token.  The token is in the
# key because the body's `note`/`blocker` come from that store, a write path
# that moves neither coverage document: without it an edit stays invisible
# behind this memo (and behind the route's ETag, which carries the same
# token) until the next rebuild.  A cell click encodes `function_json` plus
# the verify record and the documentation attachment, then `json.dumps` it;
# clicking back to a cell already open did that again. The ETag answers a
# repeat from the SAME browser with 304, and this answers a repeat from any
# client. Bounded, and dropped with the other snapshot-derived memos.
_FUNCTION_CACHE: dict[tuple[tuple[int, int] | None, str, str, Any], bytes] = {}
_FUNCTION_CACHE_LOCK = threading.Lock()
_FUNCTION_CACHE_MAX = 64


def _clear_function_cache() -> None:
    with _FUNCTION_CACHE_LOCK:
        _FUNCTION_CACHE.clear()


def _store_function_body(
    key: tuple[tuple[int, int] | None, str, str, Any],
    body: bytes,
) -> bytes:
    """Store *body* under *key* and return the body a caller should serve.

    A rebuild can clear the cache between the build and this store, and the
    store would then put the pre-rebuild bytes back under the old snapshot
    for the refetch the broadcast just woke. The data memo drops that write
    (`_cache_data_insert`); this one does too. A body built for the snapshot
    the documents still name is stored, and a concurrent store of the same
    key keeps the first one.  The caller re-checks the store token it built
    under before filing, so a store edit that landed mid-build is never
    filed under the fresh token the next reader computes."""
    if key[0] is not None and _snapshot_db_mtime() != key[0]:
        return body
    with _FUNCTION_CACHE_LOCK:
        _metrics.evict_oldest(_FUNCTION_CACHE, _FUNCTION_CACHE_MAX)
        return _FUNCTION_CACHE.setdefault(key, body)


def _clear_list_total_cache() -> None:
    """Drop memoized function-list totals (called on DB rebuild)."""
    with _LIST_TOTAL_CACHE_LOCK:
        _LIST_TOTAL_CACHE.clear()


def _function_total(
    snap_fingerprint: tuple[int, int] | None,
    target: str,
    status_filter: str | None,
    search: str | None,
    rows: Sequence[Function],
) -> int:
    """*rows* count, memoized per snapshot.

    The count is served from the memo only when the filter and the coverage
    directory both match; otherwise it is taken and the memo repopulated.  A
    None fingerprint (no coverage document) never memoizes — the endpoint is
    about to 503 and a value derived from that state must not outlive it.

    *rows* is the caller's own ``_filtered_functions`` result for the same
    filter.  The list endpoint needs the count and the page from the same pass
    (that is what pins the count to the rows it paginates), so it filters once
    and hands the result here rather than having the count re-derive a second
    full list it would throw away.
    """
    key: tuple[tuple[int, int] | None, str, str | None, str | None] | None = (
        (snap_fingerprint, target, status_filter, search) if snap_fingerprint is not None else None
    )
    if key is not None:
        with _LIST_TOTAL_CACHE_LOCK:
            cached = _LIST_TOTAL_CACHE.get(key)
            if cached is not None:
                _metrics.touch(_LIST_TOTAL_CACHE, key)
        if cached is not None:
            _metrics.CACHES.hit(_metrics.FUNCTION_LIST_CACHE)
            return cached
        _metrics.CACHES.miss(_metrics.FUNCTION_LIST_CACHE)
    total = len(rows)
    # The watermark re-check every other coverage-derived memo publishes
    # through: a rebuild that committed after the caller took its token moved
    # the fingerprint, so these rows were not read from the build the key
    # names and nothing files them.
    if key is not None and _snapshot_db_mtime() == snap_fingerprint:
        with _LIST_TOTAL_CACHE_LOCK:
            _metrics.evict_oldest(_LIST_TOTAL_CACHE, _LIST_TOTAL_CACHE_MAX)
            _LIST_TOTAL_CACHE[key] = total
    return total


#: The columns the list endpoint can sort by: the package's one vocabulary
#: (`server.FUNCTION_SORT_COLUMNS`), which this endpoint takes whole, since it
#: carries every one of them.  A field outside it is a rejected query, like the
#: `?status=`, `?format=` and `?index=` values the sibling endpoints refuse.
_ALLOWED_SORT = _server.FUNCTION_SORT_COLUMNS

#: The directions `?sort=field:dir` accepts, empty included: a bare field
#: carries none, and that is the ascending default rather than a bad value.
_SORT_DIRECTIONS = frozenset({"", "asc", "desc"})

#: What the refusal names, so the answer tells a caller which spellings work
#: instead of only that the one they sent does not.
_SORT_SYNTAX_HINT = (
    f"{', '.join(sorted(_ALLOWED_SORT))}, each optionally suffixed with ':asc' or ':desc'"
)


def _filtered_functions(
    functions: Sequence[Function],
    status_filter: str | None,
    search: str | None,
    folded: Mapping[int, tuple[str, str, str, str]] | None = None,
    snapshot: CoverageSnapshot | None = None,
) -> list[Function]:
    """The functions the list endpoint would serve, before paging.

    The data-marker rows (server.DATA_MARKER_TYPES) are data, not functions
    (rebrew ADR 023 widened the legal marker set), so they are dropped for the
    count, the page and the by-status filter alike — by the caller, through
    ``server.function_rows``, which memoizes that drop per snapshot.  This
    function filters what it is handed and drops nothing itself: the marker
    predicate is a per-row test, and the search box is a request per keystroke,
    so running it here put one pass over every function of a 40,000-function
    target on every character typed for a set that cannot change until the next
    build.  *functions* is therefore already the marker-free set.

    Search folds BOTH sides through :func:`server.fold_match`, over four
    columns: the name, the symbol, the decimal VA text and the ``vaStart``
    hex spelling Potato Mode matches.  One folding in Python matches what
    the SPA highlights, which is the guarantee the fuzz campaigns assert.

    *folded* is :func:`server.folded_row_columns` for *functions*, the three
    name columns already folded for this snapshot.  A search re-folding them
    per row is what the fold is not free for, and the rows do not change while
    the term does, so the caller holding the snapshot passes the table in and
    the loop pays a substring test per column.  It is optional because the
    filter is also callable on a list the snapshot was never shown, and there
    the per-row fold is the only way to the same answer.  The decimal VA
    column is built and folded per row either way, and only when the term can
    hold one (``server.fold_can_match_decimal``). *snapshot* also supplies the
    memoized padded and bare hexadecimal VA columns when the term can match
    an address, as Potato Mode does.
    """
    # One pass when a status filter or a search applies; the unfiltered arm
    # still copies, because the caller paginates and sorts the result and must
    # not reorder the snapshot's own array.  Copying first and then filtering
    # copied the whole list twice for every keystroke.
    rows: list[Function] = list(functions) if status_filter is None and not search else []
    # With a snapshot, ``status_rows`` has every row's canonical status folded
    # once per build, so a status filter reads its subset off that grouping
    # instead of re-canonicalizing every row on every keystroke.  Without one
    # the rows are the caller's own sequence and the per-row fold below is the
    # only way to the same answer.  The search pass then runs over the subset
    # alone, in the same document order the single-pass form returned.
    if status_filter is not None and snapshot is not None:
        functions = _server.status_rows(snapshot).get(status_filter, ())
        # The subset is already status-filtered, so the search pass below
        # drops its per-row canonical test: clearing the filter keeps the
        # comprehensions from re-canonicalising every subset row on every
        # keystroke for a test the grouping already answered.  The
        # no-snapshot arms keep their test, the only way to the same answer
        # on a bare sequence.
        status_filter = None
        if not search:
            rows = list(functions)
    elif status_filter is not None and not search:
        rows = [fn for fn in functions if canonical_fn_status(fn) == status_filter]
    if search:
        needle = _server.fold_needle(search)
        # `str(va)` is built and folded per row, so a term holding a character
        # no decimal number can hold skips the arm outright
        # (server.fold_can_match_decimal).
        match_decimal = _server.fold_can_match_decimal(needle)
        addresses = None
        if _server.fold_can_match_hex(needle):
            addresses = (
                _server.folded_va_columns(snapshot, snapshot.functions)
                if snapshot is not None
                else _server._folded_va_table(functions)
            )
        if folded is None:
            rows = [
                fn
                for fn in functions
                if status_filter is None or canonical_fn_status(fn) == status_filter
                if fold_match_folded(fn.name, needle)
                or fold_match_folded(fn.symbol, needle)
                or (match_decimal and fold_match_folded(str(fn.va), needle))
                or fold_match_folded(fn.vaStart, needle)
                or (
                    addresses is not None
                    and (needle in (spellings := addresses[id(fn)])[0] or needle in spellings[1])
                )
            ]
        elif addresses is None:
            # The snapshot-folded arm, branched on the two loop-invariant
            # guards so a row that misses pays no helper call and no
            # re-indexed table lookups beyond the one column tuple it
            # needs: `folded_columns_match` / `folded_decimal_match` are
            # these same substring tests (pinned against the raw fold at
            # test_server.TestSearchColumnGuards), spelled out here where
            # the walrus binds the row's tuple once. Arm order is the
            # helpers' order, so short-circuiting is unchanged.
            if match_decimal:
                rows = [
                    fn
                    for fn in functions
                    if status_filter is None or canonical_fn_status(fn) == status_filter
                    if needle in (columns := folded[id(fn)])[0]
                    or needle in columns[1]
                    or needle in columns[2]
                    or needle in columns[3]
                ]
            else:
                rows = [
                    fn
                    for fn in functions
                    if status_filter is None or canonical_fn_status(fn) == status_filter
                    if needle in (columns := folded[id(fn)])[0]
                    or needle in columns[1]
                    or needle in columns[2]
                ]
        elif match_decimal:
            rows = [
                fn
                for fn in functions
                if status_filter is None or canonical_fn_status(fn) == status_filter
                if needle in (columns := folded[id(fn)])[0]
                or needle in columns[1]
                or needle in columns[2]
                or needle in columns[3]
                or needle in (spellings := addresses[id(fn)])[0]
                or needle in spellings[1]
            ]
        else:
            rows = [
                fn
                for fn in functions
                if status_filter is None or canonical_fn_status(fn) == status_filter
                if needle in (columns := folded[id(fn)])[0]
                or needle in columns[1]
                or needle in columns[2]
                or needle in (spellings := addresses[id(fn)])[0]
                or needle in spellings[1]
            ]
    return rows


def _function_page(
    rows: list[Function], sort_field: str, sort_dir: str, offset: int, limit: int
) -> list[Function]:
    """The *offset*..*offset*+*limit* window of *rows* in their sorted order.

    A page is a window on the ORDERED match set, and the window is the only
    part that is served, so the set is selected rather than sorted: ordering
    6000 rows to answer a page of 50 costs the O(n log n) comparisons of the
    whole set on every keystroke, and `heapq` is the documented equivalent of
    ``sorted(rows)[:k]`` (stable, ties in document order) at O(n log k).  The
    key is built for every row either way; only the comparison count falls.

    The `nlargest` arm is the descending half: `nsmallest` has no reverse
    spelling, and reversing the key to select the largest would break the
    ordering on the very column the reader asked to reverse.  A window that
    reaches past the end of the set has nothing to select, and sorts.
    """
    key = _server.function_sort_key(sort_field)
    wanted = offset + limit
    if wanted >= len(rows):
        rows.sort(key=key, reverse=sort_dir == "DESC")
        return rows[offset : offset + limit]
    select = nlargest if sort_dir == "DESC" else nsmallest
    return select(wanted, rows, key=key)[offset:]


def _target_not_found(target: str) -> HTTPResponse:
    """JSON 404 for a target-scoped endpoint referencing an unknown target."""
    return json_err(
        404,
        {
            "error": "Target not found",
            "detail": f"no such target {target!r}",
        },
    )


def _dll_not_found(target: str) -> HTTPResponse:
    """JSON 404 for a target whose original binary is missing or unconfigured."""
    hint = (
        f" add [targets.{target}].binary to rebrew-project.toml"
        if target not in _get_targets_config()
        else ""
    )
    return json_err(
        404,
        {
            "error": "DLL not found",
            "detail": f"original binary for target {target!r} not found;{hint}",
        },
    )


def _section_not_found(target: str, section: str) -> HTTPResponse:
    """JSON 404 for a target-scoped endpoint referencing an unknown section.

    A static ``error`` label, like :func:`_target_not_found` and
    :func:`_dll_not_found`: the section name is caller-supplied and untrusted,
    and every other 404 in the family keeps it in ``detail`` so a client
    matching on the headline sees one spelling rather than one per section.
    """
    return json_err(
        404,
        {
            "error": "Section not found",
            "detail": f"target {target!r} has no section {section!r}",
        },
    )


def _require_target(target: str, targets: Sequence[Mapping[str, str]]) -> HTTPResponse | None:
    """Return a 404 response if *target* is absent from *targets*, else None.

    *target* is valid when the last build wrote a document for it or when the
    project config declares it (a configured-but-not-yet-built target is still
    addressable).  A coverage directory with nothing readable in it is not
    "unknown target" — :func:`server.resolve_targets` raises for that, and the
    endpoint's own 503 path runs.

    *targets* is the caller's already-resolved list: re-resolving here would
    re-walk the coverage directory, which is a directory scan per document plus
    a hash, on the path of every target-scoped request.

    The membership test folds both sides through ``server.target_key``, so an id
    reaches its data whatever case the config and the document spelled it in.
    Without the fold the two disagree on a case-insensitive filesystem, where
    the coverage directory's glob returns one file and only one of the two
    spellings is ever listed — so a request for the other passed the check the
    resolved list could not answer, and the handler served a snapshot with no
    sections: HTTP 200 with every figure zero for a target whose coverage was on
    disk.
    """
    wanted = _server.target_key(target)
    # Folded keys of the resolved list, built once per call: the walk is
    # O(n) NFC+casefold either way, but a set lookup replaces a linear chain
    # of folds-and-compares with one build plus O(1) probe, and lets the
    # caller pre-build when it holds several targets.
    if wanted in {_server.target_key(str(t.get("id", ""))) for t in targets}:
        return None
    return _target_not_found(target)


@contextlib.contextmanager
def _target_snapshot(
    target: str, snap: tuple[int, int] | None = None
) -> Generator[CoverageSnapshot]:
    """Yield *target*'s frozen snapshot with *target* validated.

    ONE shared tail for every /api/targets/<target>/* endpoint: fails the
    request with the standard JSON contract (503 ``db_unavailable`` when the
    coverage directory holds nothing readable, 404 ``not_found`` for an unknown
    target) by raising the HTTPResponse, so handlers are straight-line code
    instead of repeating the read/validate boilerplate.

    The snapshot IS the read pin `server.read_snapshot` used to provide: it is
    frozen, so every field a handler reads comes from one build.

    *snap* is the caller's already-taken token, forwarded to
    :func:`resolve_targets` so the request derives it once (its ETag/memo
    key) instead of again inside the target validation.  ``None`` is the
    unreadable token, not a missing argument: a caller with no token to
    pass re-derives, exactly as before.
    """
    try:
        resolved = resolve_targets(snap)
    except CoverageTomlError as exc:
        # Logged + detailed by the shared helper — a swallowed reader error
        # here would make a missing or malformed document invisible in the log.
        raise _server.db_unavailable_err(exc) from None
    not_found = _require_target(target, resolved)
    if not_found is not None:
        raise not_found
    yield _server.coverage_for(target)


def _file_backed_section(snap: CoverageSnapshot, section: str) -> dict[str, Any]:
    """Fetch *snapshot*'s *section* row and require the three file-backed ints, else raise.

    ONE shared guard for the endpoints that do pointer arithmetic on a
    section (asm, bytes): an unknown section raises the shared JSON 404,
    and a section with no file backing raises this endpoint family's JSON 422
    contract instead of letting the arithmetic raise TypeError and surface as
    an HTML 500.

    The absence test is any of the three ints the arithmetic below needs: a
    section the catalog could not place in the image has no VA, and a `.bss`
    has no file offset at all, so a section missing any of them has nothing on
    disk to slice and both endpoints answer their JSON 422 contract instead of
    letting the addition raise TypeError into an HTML 500.  The document
    spells an absent value as ``""`` and the reader keeps it as ``None`` — a
    stored 0 is a real offset and is NOT the same answer.
    """
    # Folded once: ``section_key`` NFC+casefolds, and re-folding the request
    # spelling per section made this O(sections) normalizations of one
    # invariant string on every /asm and /bytes call.
    wanted_key = _server.section_key(section)
    found = next(
        (sec for name, sec in snap.sections.items() if _server.section_key(name) == wanted_key),
        None,
    )
    if found is None:
        raise _section_not_found(snap.target, section)
    sec = {
        "va": found.va,
        "size": found.size,
        "fileOffset": found.file_offset,
    }
    # ``bool`` is an ``int`` subclass: ``True`` as a size/offset is 1, not
    # file backing -- the same exclusion every other document-value funnel
    # here applies (``potato._count``, the batch VA arm below).
    if any(isinstance(value, bool) or not isinstance(value, int) for value in sec.values()):
        raise json_err(
            422,
            {
                "error": "section has no file backing",
                "detail": f"section {section!r} has no va/size/fileOffset; "
                "raw bytes are only served for file-backed sections",
            },
        )
    return sec


# ── Server-Sent Events (live DB change notifications) ─────────────
#
# A single background watcher thread polls the coverage documents' mtime and
# broadcasts a `db-updated` SSE frame to every connected client.
# Each /api/events connection gets its own bounded queue; the route drains it
# and streams frames.  With no client connected the watcher does not wait on
# the poll interval.  The first subscriber wakes that wait, and a connected
# client keeps the interval.  The last disconnect ends an interval already in
# progress.  Client disconnects remove the queue when the stream generator is
# closed (wsgiref closes the iterator on abrupt socket teardown, which
# propagates GeneratorExit into the generator's ``finally``).

_SSE_POLL_INTERVAL_SECONDS = 2.0
_SSE_HEARTBEAT_SECONDS = 15.0
# How long a stream blocks on an empty client queue before it re-reads the
# clock.  Below the heartbeat interval so a ping is never more than one
# poll late, and a named constant so a test can shorten the wait.
_SSE_QUEUE_POLL_SECONDS = 1.0
# How long a patched-clock wait parks between clock reads.  With the real
# clock the deadline is handed to the blocking wait whole (the wake is
# prompt on a frame, a subscriber or a stop); with a patched clock the
# ``remaining`` is in simulated seconds, so parking on it would wait real
# seconds for a deadline the simulation may already have passed (a frozen
# patched clock parks real seconds, an advancing one expires late), and
# the wait slices instead -- 0.05 s, the quantum ``clock.wait_event`` and
# ``_await_build_event`` already use.  A set queue frame or a watcher notify
# still wakes the first slice it lands in.
_SSE_CLOCK_SLICE_SECONDS = 0.05
# close() queues this object so a handler blocked in Queue.get returns when
# the stream stop event is set.  The frame loop matches it by identity.
_SSE_STOP_FRAME = b"\x1e"
_SSE_QUEUE_MAX = 32  # per-client buffer; slow clients drop events, not memory
_SSE_MAX_CLIENTS = 32  # cap on concurrent /api/events streams (thread DoS guard)

#: Connected streams, queue -> peer that opened it.  A MAP, not a set: a
#: dropped frame is only diagnosable if the line names the dashboard it was
#: dropped for, and the peer is known once, where the stream is registered.
#: Membership, ``len`` and the cap all read the same way off a dict.
_SSE_CLIENTS: dict[queue.Queue[bytes], str] = {}
_SSE_CLIENTS_LOCK = threading.Lock()
# Same lock as the client map. The watcher waits on it: no timeout while the
# map is empty, ``_SSE_POLL_INTERVAL_SECONDS`` while it is not. Notify only
# under the lock, on the empty/non-empty transition and on stop.
_SSE_WATCHER_WAKE = threading.Condition(_SSE_CLIENTS_LOCK)
_DB_WATCHER_THREAD: threading.Thread | None = None
_DB_WATCHER_STOP = threading.Event()
_DB_WATCHER_LOCK = threading.Lock()
# Grace period stop_db_watcher gives a wedged watcher before giving up on
# the join (must comfortably exceed _SSE_POLL_INTERVAL_SECONDS).
_DB_WATCHER_JOIN_TIMEOUT = 5.0


def _broadcast_db_updated(snapshot: tuple[int, int] | None) -> None:
    """Push a db-updated SSE frame to every connected client queue.

    Also invalidates every derived cache (see :func:`_clear_derived_caches`)
    — an external metadata edit or portable ``rebrew coverage export`` must refresh
    the target dropdown, any cached data, and the disassembly derived from
    the original binary, not just the in-app /api/regen path.
    """
    _clear_derived_caches_logged("during db-updated broadcast")
    db: dict[str, str | int] = {"path": coverage_source().name}
    payload: dict[str, Any] = {
        "event": "db-updated",
        # Basename only — the absolute path leaks the user's home-directory
        # layout to any LAN/browser client (docs/THREAT_MODEL.md).
        "db": db,
        "timestamp": clock.wall_time(),
    }
    if snapshot is not None:
        # Opaque change token over the coverage documents (see
        # snapshot_db_mtime), NOT an mtime; named so clients cannot misread
        # it as wall-clock data.
        db["fingerprint"] = snapshot[0]
        db["size_bytes"] = snapshot[1]
    # The payload carries ``coverage_source().name``, a filename read with
    # os.fsdecode, so a coverage directory whose name holds a byte that is not
    # valid UTF-8 (legal on ext4, and what a checkout, an archive or a copy
    # from a Windows tool produces) hands this line a lone U+DCFF surrogate.
    # The encode below would raise UnicodeEncodeError on it and take every
    # rebuild broadcast down with it.  It does not, and that is worth knowing
    # rather than rediscovering: the json.dumps default is ensure_ascii=True,
    # which escapes the surrogate to the seven ASCII bytes of its JSON escape,
    # so what reaches .encode() is already pure ASCII.  Left as the ambient
    # encoding rather than named because ruff's UP012 holds the whole package
    # to UTF-8-as-default; pinned by test_api's
    # test_broadcast_frame_encodes_with_a_coverage_dir_name_outside_utf8, so
    # the day an explicit ensure_ascii=False reaches this call the ASCII
    # assertion fails here instead of a rebuild raising out of the broadcast.
    frame = f"event: db-updated\ndata: {json.dumps(payload)}\n\n".encode()
    with _SSE_CLIENTS_LOCK:
        clients = list(_SSE_CLIENTS.items())
    for client, peer in clients:
        try:
            client.put_nowait(frame)
        except queue.Full:
            # A dropped frame is not recoverable for that client: it is the
            # only notice that the documents moved, so the tab goes on
            # rendering the previous build with nothing to say why.  The queue
            # is full because the client stopped reading, which is a wedged
            # stream an operator can act on (the socket deadline reaps it), so
            # the line is a warning rather than a debug breadcrumb.  One per
            # wedged client per rebuild, bounded by _SSE_MAX_CLIENTS.  The peer
            # is on it because without it N wedged streams produce N identical
            # lines and no way to tell which dashboard to go reload.
            _log.warning(
                "SSE client %s queue full (%d frames); dropping db-updated event; "
                "that dashboard will not refresh until it is reloaded",
                peer,
                _SSE_QUEUE_MAX,
                extra=_server.request_log_fields(503, peer=peer),
            )


def _db_watcher_wait(stop: threading.Event) -> bool:
    """Block until the next poll is due, or until *stop* is set.

    Returns True when one poll interval elapsed with a client still connected.
    Returns False when *stop* is set.

    An empty client set waits with no timeout, so ``_SSE_POLL_INTERVAL_SECONDS``
    cannot wake the watcher while nobody is listening. The first subscriber
    notifies that wait. While a client is connected the wait is that interval.
    The last disconnect notifies too, which ends an interval wait already in
    progress instead of leaving it to fire with nobody connected.

    The interval is read through :func:`recoverage.clock.monotonic`, so a
    patched clock ends the wait without real seconds passing, and the
    slice between reads is only how late a subscriber or stop is noticed.

    The wait computes its own ``remaining`` rather than handing the
    deadline to :func:`recoverage.clock.wait_event` -- ``wait_event``
    parks on an Event, and this wait must also wake when the client set
    itself changes under the lock, which is exactly the Condition's
    ``notify_all``.  So the expiry read borrows ``wait_event``'s refusal
    instead of re-deriving it: a non-finite, non-numeric or past-float-range
    clock read makes ``deadline - monotonic()`` a NaN/raise, ``remaining
    <= 0`` reads False on NaN forever, and the old loop spun on
    ``wait(nan)`` -- hung past its poll interval, answering neither a
    poll nor a stop.  ``finite_duration`` is that refusal: a refused read
    answers as expired (poll due while connected), one read, no spin.

    The park is sliced under a patched clock for the same reason
    ``wait_event`` slices: ``remaining`` is then in simulated seconds,
    and handing it whole to ``Condition.wait`` waits real seconds for a
    deadline the simulation may already have passed.  With the real clock
    the whole ``remaining`` is parked: the Condition wake is prompt and
    the read after it decides.  :data:`_SSE_CLOCK_SLICE_SECONDS` is the slice.
    """
    with _SSE_WATCHER_WAKE:
        while not stop.is_set():
            if not _SSE_CLIENTS:
                _SSE_WATCHER_WAKE.wait()
                continue
            try:
                deadline = float(clock.monotonic()) + _SSE_POLL_INTERVAL_SECONDS
            except OverflowError, TypeError, ValueError:
                deadline = float("nan")
            while not stop.is_set():
                try:
                    remaining = deadline - float(clock.monotonic())
                except OverflowError, TypeError, ValueError:
                    remaining = float("nan")
                if _metrics.finite_duration(remaining) is None:
                    if _SSE_CLIENTS:
                        return True
                    break
                if remaining <= 0:
                    if _SSE_CLIENTS:
                        return True
                    break
                park = (
                    remaining
                    if clock.monotonic is clock._REAL_MONOTONIC
                    else _metrics.finite_duration(
                        min(remaining, _SSE_CLOCK_SLICE_SECONDS),
                    )
                )
                if park is None:
                    return _SSE_CLIENTS != {}
                if _SSE_WATCHER_WAKE.wait(park):
                    break
            if stop.is_set():
                return False
        return False


def _db_watcher_loop(stop: threading.Event) -> None:
    """Poll the coverage documents' mtime and broadcast changes.

    The first snapshot is the baseline; any later change (including the file
    appearing or disappearing) broadcasts an event.  Runs until ``stop`` is
    set.  A connected client waits ``_SSE_POLL_INTERVAL_SECONDS``.  An empty
    client set waits with no timeout, and the first subscriber wakes it.

    Each iteration is guarded: this is a daemon thread nobody joins, so an
    unguarded exception would kill live-reload silently for the remaining
    lifetime of the process.  The guard is the WHOLE loop, baseline snapshot
    included: the baseline read sat outside it, so a failure there (a
    coverage directory that cannot be walked raises rather than returning
    None) killed the thread with its traceback going to a stream nobody
    reads.  ``/api/health`` reports a started-but-dead poller as
    ``degraded`` whether or not a client is connected (``watcher_alive``
    is ``None``, not ``False``, before the first start, so a never-started
    watcher is not a fault).  Both exits name themselves, so a dead poller is one grep away:
    the ``except`` arm logs at exception level and re-raises, and a stop the
    event asked for falls through to the debug line under it.

    A failing poll logs its cause, traceback included, once: when polls start
    failing and again only when the cause changes (exception type and text).
    The first poll that succeeds after them logs once that the watcher
    recovered.  A missing workspace or an unreadable coverage directory fails
    every poll the same way, and one line each poll would flood the log for as
    long as the deployment stays broken.
    """
    try:
        last = _snapshot_db_mtime()
        failing: str | None = None
        while _db_watcher_wait(stop):
            try:
                snapshot = _snapshot_db_mtime()
                if snapshot != last:
                    # Advance the baseline only after a successful broadcast:
                    # a failed iteration retries the same change on the next
                    # poll (at-least-once) instead of silently dropping the
                    # event.
                    _broadcast_db_updated(snapshot)
                    last = snapshot
            except Exception as exc:
                cause = f"{type(exc).__name__}: {exc}"
                if cause != failing:
                    failing = cause
                    _log.exception(
                        "DB watcher iteration failed; continuing to poll, and logging "
                        "again only when the cause changes or polling recovers",
                        extra=_metrics.log_fields(
                            event="db_watcher_iteration_failed",
                        ),
                    )
                continue
            if failing is not None:
                failing = None
                _log.info(
                    "DB watcher recovered; polling succeeds again",
                    extra=_metrics.log_fields(event="db_watcher_recovered"),
                )
    except BaseException:
        _log.exception(
            "DB watcher stopped after an unhandled error; live reload is off "
            "until the server restarts",
            extra=_metrics.log_fields(
                event="db_watcher_stopped",
                error="unhandled",
            ),
        )
        raise
    _log.debug("DB watcher stopped on request")


def ensure_db_watcher() -> None:
    """Start the watcher thread on first use (idempotent, thread-safe)."""
    global _DB_WATCHER_THREAD
    with _DB_WATCHER_LOCK:
        if _DB_WATCHER_THREAD is not None and _DB_WATCHER_THREAD.is_alive():
            return
        _DB_WATCHER_STOP.clear()
        watcher = threading.Thread(
            target=_db_watcher_loop,
            args=(_DB_WATCHER_STOP,),
            name="recoverage-db-watcher",
            daemon=True,
        )
        # Publish only after start() succeeds: a RuntimeError under thread
        # exhaustion must not leave a never-started thread referenced, or
        # every later ensure returns early (is_alive() is False for it, so
        # it would replace it — but a retained dead reference also makes
        # stop_db_watcher join a thread that never ran, masking the real
        # failure).  The caller in handle_api_events already rolls back
        # its SSE registration on BaseException; this keeps the watcher
        # half of that pair from leaking too.
        watcher.start()
        _DB_WATCHER_THREAD = watcher


def _db_watcher() -> threading.Thread | None:
    """The watcher thread, or None when none is registered.

    Read under the lock :func:`ensure_db_watcher` and :func:`stop_db_watcher`
    both take, so a caller reporting the thread's state reads the reference its
    writers published rather than a bare module global.  The pair
    ``/api/health`` reports (stream count, watcher liveness) is meant to be one
    reading; taking one lock for the count and racing the global for the thread
    is what let the two describe different moments.
    """
    with _DB_WATCHER_LOCK:
        return _DB_WATCHER_THREAD


def stop_db_watcher() -> None:
    """Stop the watcher thread and wait for it (``serve``'s exit, and tests).

    The stop event is set under _DB_WATCHER_LOCK so stop and
    :func:`ensure_db_watcher` are mutually exclusive: set-then-lock let a
    concurrent ensure observe the still-alive thread and return, after which
    the join here retired it: a stopped watcher with SSE clients registered
    and nothing left to restart it.

    A join that times out KEEPS the reference. Nulling it would let the next
    ensure clear the (still set) stop event and start a SECOND poller beside
    the wedged one, which then un-wedges, sees stop cleared, and keeps
    broadcasting duplicates as an untracked thread forever. With the
    reference retained, ensure returns early while the thread is alive and
    stop stays set. The wedged loop retires itself at its next loop check,
    and a later stop retries the join.

    The stop event is not enough on its own to finish the join. An empty
    client set parks on ``_SSE_WATCHER_WAKE`` with no timeout, so the notify
    under the client lock is what lets that wait return and see the event.
    Nothing takes ``_DB_WATCHER_LOCK`` while holding the client lock: the
    stream handler releases the client lock before ``ensure_db_watcher``.
    """
    global _DB_WATCHER_THREAD
    with _DB_WATCHER_LOCK:
        _DB_WATCHER_STOP.set()
        with _SSE_CLIENTS_LOCK:
            _SSE_WATCHER_WAKE.notify_all()
        thread = _DB_WATCHER_THREAD
    # Join and log OUTSIDE _DB_WATCHER_LOCK: holding it across a 5 s join
    # parked every ensure_db_watcher (i.e. every new SSE client) behind a
    # wedged poller, and the warning inside it took a logging lock in the
    # order every health/targets path inverts.  The reference is cleared only
    # when it still names the thread just joined, re-checked under the lock,
    # so a concurrent ensure that observed the still-alive thread and left
    # the reference alone is not clobbered.
    if thread is None:
        return
    # On the clock seam, like the DNS resolve join in ``devserver``: a
    # patched clock ends this join at the simulated bound instead of
    # after real seconds (see :func:`recoverage.clock.join_thread`).
    clock.join_thread(thread, _DB_WATCHER_JOIN_TIMEOUT)
    if thread.is_alive():
        _log.warning(
            "DB watcher did not stop within %.1fs; leaving it referenced "
            "so no second poller starts alongside it",
            _DB_WATCHER_JOIN_TIMEOUT,
            extra=_metrics.log_fields(
                event="db_watcher_stop_timeout",
                timeout_s=_DB_WATCHER_JOIN_TIMEOUT,
            ),
        )
        return
    with _DB_WATCHER_LOCK:
        if _DB_WATCHER_THREAD is thread:
            _DB_WATCHER_THREAD = None


class _SSEStream:
    """The /api/events body: the frame generator plus an idempotent close().

    A generator's ``finally`` runs only if the generator was STARTED, and PEP
    3333 lets a server close the iterable it was handed without ever
    iterating it — a peer that hangs up between the handler returning and the
    first write is exactly that case, and ``gen.close()`` on a not-yet-started
    generator raises GeneratorExit at the definition, skipping the body.  The
    client queue is registered before the stream exists, so unregistering it
    from the generator's ``finally`` alone loses a slot, a file descriptor and
    a handler thread for the process's remaining lifetime, permanently eroding
    the ``_SSE_MAX_CLIENTS`` cap.  Both exit paths go through
    :meth:`_release` instead, and :meth:`close` is safe to call twice.

    ``_release`` also writes the stream's end at DEBUG: the peer is stored
    beside the queue precisely so every later line about this stream can name
    it, and a disconnect was the one movement of the peer that named nothing.

    ``close`` sets ``_stop`` and queues :data:`_SSE_STOP_FRAME`, so a handler
    blocked in ``Queue.get`` returns instead of finishing
    ``_SSE_QUEUE_POLL_SECONDS``.  A client that is still connected keeps
    waiting that same timeout.
    """

    def __init__(self, client_queue: queue.Queue[bytes], peer: str = "unknown") -> None:
        self._queue = client_queue
        self._peer = peer
        self._gen: Generator[bytes] = self._frames()
        # close() (WSGI server thread) and the generator's finally can race
        # when the server tears a stream down from another thread; the lock
        # makes the released check-and-set one step, not a lost update.
        self._release_lock = threading.Lock()
        self._released = False
        self._stop = threading.Event()
        self._opened_at = clock.monotonic()

    def _wake_stopped_get(self) -> None:
        """Unblock ``Queue.get`` after ``_stop`` is set.

        ``Queue.get`` waits on the queue.  ``_stop`` is an event, so the
        sentinel is what makes ``get`` return.  A full queue drops one frame
        to make room for it: the client is already gone.
        """
        for _ in range(_SSE_QUEUE_MAX + 1):
            try:
                self._queue.put_nowait(_SSE_STOP_FRAME)
            except queue.Full:
                try:
                    self._queue.get_nowait()
                except queue.Empty:
                    return
            else:
                return

    def _release(self) -> None:
        with self._release_lock:
            if self._released:
                return
            self._released = True
        self._stop.set()
        self._wake_stopped_get()
        with _SSE_CLIENTS_LOCK:
            removed = _SSE_CLIENTS.pop(self._queue, None)
            if removed is not None and not _SSE_CLIENTS:
                _SSE_WATCHER_WAKE.notify_all()
        # The END of a stream is a lifecycle event, not a bookkeeping step:
        # every other movement of this peer is on the record (the queue-full
        # warning names it, the cap refusal names it, the per-request line
        # counts the request), so a stream that ends wrote nothing at all.
        # That leaves "the client count fell" with no cause on it — a browser
        # tab that navigated away, a reader whose laptop slept and a client
        # whose handler thread died mid-frame all render as the same silent
        # -1 on the `streams.clients` gauge, which is the number an operator
        # reads to decide whether live reload is saturated.
        #
        # DEBUG, not WARNING: a disconnect is the ordinary case and the gauge
        # already accounts for it, so a line above DEBUG per closed tab is the
        # per-request chatter that teaches an operator to skip the stream. It
        # goes on at DEBUG because the length is the part that is not visible
        # elsewhere: a stream that lived 40 minutes and one that lived four
        # seconds look identical in the gauge, and only this names which.
        #
        # close() may run before the generator was ever started (see the
        # class docstring), so an unstarted stream reports a near-zero age
        # rather than no age at all.  A broken clock read (non-finite, or
        # an int past float range) decides nothing: ``%.0f`` of it raised
        # ``OverflowError`` out of ``close()`` — the teardown path the WSGI
        # server calls on disconnect.  The subtraction itself can raise
        # first (``10**400 - 0.0`` converts the float operand), so the
        # whole span is read inside the guard: a refusal names the broken
        # read instead of a measured age.  The release above already ran,
        # so this could not strand the slot; it still must not raise.  The
        # subtraction goes through _clock_span, which guards it at the one
        # place every regen arm shares.
        shown_s = _metrics.finite_elapsed_s(_clock_span(self._opened_at))
        _log.debug(
            "Event stream for %s ended after %s",
            _log_safe(self._peer),
            f"{shown_s:.0f}s"
            if shown_s is not None
            else "an unknown time (the clock could not be read)",
        )

    def __iter__(self) -> Generator[bytes]:
        # One generator for the object's life, created in __init__ (creating
        # a generator runs none of its body), so a second iter()/next() sees
        # the same stream position rather than restarting the stream, and
        # concurrent iter() calls from the handler and teardown threads
        # cannot each create a generator and split the frames between them.
        return self._gen

    def _await_frame(self) -> bytes | None:
        """Block for the next frame, advancing on the clock seam.

        The poll does not wait real seconds when the clock is patched:
        it ends on ``clock.monotonic`` plus the poll interval, so a
        patched clock reaches the heartbeat check without real time
        passing.  A frame or stop still wakes the wait at once.

        A refused clock read (non-finite, non-numeric or past float
        range) decides nothing -- the same refusal ``clock.wait_event``
        collapses to expired: ``remaining`` is NaN or raised, and the
        old loop passed it to ``queue.get(timeout=)``, which refuses
        NaN with ``ValueError`` out of the generator.  Answer ``None``
        (the heartbeat check's own no-frame answer) instead.
        """
        try:
            deadline = float(clock.monotonic()) + _SSE_QUEUE_POLL_SECONDS
        except OverflowError, TypeError, ValueError:
            return None
        while not self._stop.is_set():
            try:
                remaining = deadline - float(clock.monotonic())
            except OverflowError, TypeError, ValueError:
                return None
            if _metrics.finite_duration(remaining) is None or remaining <= 0:
                return None
            # Sliced under a patched clock, like the watcher wait above:
            # ``remaining`` is simulated seconds there, and ``queue.get``
            # would park real seconds for a deadline the simulation may
            # already have passed.  A queued frame still wakes the first
            # slice it lands in.
            park = (
                remaining
                if clock.monotonic is clock._REAL_MONOTONIC
                else _metrics.finite_duration(
                    min(remaining, _SSE_CLOCK_SLICE_SECONDS),
                )
            )
            if park is None:
                return None
            try:
                return self._queue.get(timeout=park)
            except queue.Empty:
                continue
        return None

    def _frames(self) -> Generator[bytes]:
        try:
            yield b": connected\n\n"
            last_heartbeat = clock.monotonic()
            while not self._stop.is_set():
                frame = self._await_frame()
                if frame is _SSE_STOP_FRAME or self._stop.is_set():
                    break
                if frame is not None:
                    yield frame
                now = clock.monotonic()
                if self._stop.is_set():
                    break
                if now - last_heartbeat >= _SSE_HEARTBEAT_SECONDS:
                    yield b": ping\n\n"
                    last_heartbeat = now
        finally:
            self._release()

    def close(self) -> None:
        self._release()


def _events_refusal() -> HTTPResponse | None:
    """Refuse a cross-site browser ``/api/events`` request, or None to admit it.

    A page on another origin can open an EventSource to a loopback
    dashboard with no credential at all -- the token gate is the only one
    ahead of this route and it is unset on a default loopback bind -- and
    hold a stream for as long as the tab lives. 32 such tabs exhaust
    ``_SSE_MAX_CLIENTS`` and the operator's own SPA, the one client the
    budget exists for, is refused 503. The dashboard's own SPA is
    same-origin by construction, and a CORS-allowlisted Origin is the
    operator's own statement that origin may read the dashboard, so both
    pass; a present ``Origin`` naming any other origin, or a definitive
    ``Sec-Fetch-Site: cross-site`` with Origin stripped, is refused
    before a slot is reserved. A non-browser client sends neither header
    and is admitted on the token/Host gates alone, exactly as ``/api/regen``
    admits curl. ASCII trim only, never ``str.strip()`` (see the regen arm).
    """
    if header_present("Origin"):
        origin = _header("Origin", "")
        cors_on, cors_origins, _, _ = _server._security_snapshot()
        normalized = _server.normalize_origin(origin)
        if origin_is_this_dashboard(origin, _header("Host", "")) or (
            cors_on and normalized and normalized in cors_origins
        ):
            return None
        detail = f"origin {origin!r} is not this dashboard"
    else:
        fetch_site = _server.strip_ascii_whitespace(_header("Sec-Fetch-Site", "")).lower()
        if fetch_site != "cross-site":
            return None
        detail = f"Sec-Fetch-Site: {fetch_site} is not a same-origin request"
    _log.warning(
        "Refused /api/events from %s: %s",
        _server.peer_label(),
        _log_safe(detail),
        extra=_server.request_log_fields(403),
    )
    return json_err(403, {"error": "Forbidden: cross-origin", "detail": detail})


@app.get("/api/events")
def handle_api_events() -> Any:
    """SSE stream: emits a db-updated event when the coverage documents change.

    Bottle streams the returned :class:`_SSEStream`.  The watcher thread
    broadcasts to a per-client queue; this route drains it.  Disconnects are
    detected when the stream is closed — the client queue is removed by
    :meth:`_SSEStream.close`, which the server calls on every exit path.
    """
    refusal = _events_refusal()
    if refusal is not None:
        return refusal
    # Cap concurrent SSE clients: each connection pins a server thread for
    # the life of the stream (minutes/hours), and the connection cap admits
    # them, so this is the tighter of the two bounds.  A LAN client (or a
    # cross-origin EventSource from any webpage a victim visits — no-cors,
    # loopback) could otherwise take a slot each until the wider cap bit too.
    # Read the environ before registering, so the peer that goes in the map is
    # the one every later log line about this stream names.
    peer = _server.peer_label()
    client_queue: queue.Queue[bytes] | None
    connected = 0
    with _SSE_CLIENTS_LOCK:
        # The check and the reservation are ONE critical section (the reason
        # this lock exists), so every accepting thread sees the room left by
        # the ones before it and the cap admits exactly _SSE_MAX_CLIENTS.
        # Nothing else runs under it: the refusal below BUILDS A RESPONSE and
        # writes a log line, and `logging` takes its own module-wide lock
        # while every other handler on it takes a package lock (_health, the
        # targets fallback, the reclaim warning).  Logging here inverted that
        # order — _SSE_CLIENTS_LOCK -> logging lock — against those paths'
        # logging lock -> package lock, so a saturated dashboard could wedge
        # every thread in the process behind one full queue.  Same rule
        # _log_health_status and _log_targets_fallback already follow, and for
        # the same reason.  Deciding under the lock and acting outside it
        # keeps the count exact: the answer only needs the count it read.
        if len(_SSE_CLIENTS) >= _SSE_MAX_CLIENTS:
            connected = len(_SSE_CLIENTS)
            client_queue = None
        else:
            client_queue = queue.Queue(maxsize=_SSE_QUEUE_MAX)
            _SSE_CLIENTS[client_queue] = peer
            if len(_SSE_CLIENTS) == 1:
                _SSE_WATCHER_WAKE.notify_all()
    if client_queue is None:
        # Refusals reach /api/health's error count, but a health snapshot
        # says "the cap is full", not "the cap has been full since 10:04
        # and every SPA tab since then is stale".  One line per refusal is
        # bounded by the refusal rate, which is the interesting signal.
        _log.warning(
            "Refusing /api/events: %d/%d streams already connected",
            connected,
            _SSE_MAX_CLIENTS,
            extra=_metrics.log_fields(
                event="sse_stream_refused",
                connected=connected,
                max_clients=_SSE_MAX_CLIENTS,
            ),
        )
        return json_err(
            503,
            {
                "error": "too many event-stream clients",
                # Not the 503 default (`db_unavailable`): the documents are
                # fine, the stream cap is full.  The admission-cap refusal
                # in devserver spells the same condition `rate_limited`
                # on its 503, so a client branching on `code` reads one
                # answer for "try again later" on both caps.
                "code": "rate_limited",
                "detail": f"max {_SSE_MAX_CLIENTS} concurrent /api/events connections",
                # Ceiled (never truncated) via _retry_after_seconds, so a
                # sub-second poll interval (0.01s in tests) cannot send
                # Retry-After: 0 -- "retry now" -- beside a refusal whose
                # whole point is a wait.
                "retry_after": _retry_after_seconds(_SSE_POLL_INTERVAL_SECONDS),
            },
            # One value in both places: a client that reads the header
            # instead of the body (the auth throttle and /api/regen send
            # the same header) must not be told a different wait than one
            # the JSON states.  An int in both, which is the type every
            # 429's `retry_after` now carries too, so one client reads one
            # JSON type out of the key whichever refusal it hit.
            Retry_After=str(_retry_after_seconds(_SSE_POLL_INTERVAL_SECONDS)),
        )
    # Start the poller on the first registered client; ``serve`` already
    # started it at startup, so this is the idempotent call.  A failed start
    # (e.g. RuntimeError under thread exhaustion) must not leave the queue
    # registered: every leaked slot permanently shrinks the _SSE_MAX_CLIENTS
    # cap toward a standing 503 for /api/events.
    try:
        ensure_db_watcher()
    except BaseException:
        with _SSE_CLIENTS_LOCK:
            removed = _SSE_CLIENTS.pop(client_queue, None)
            if removed is not None and not _SSE_CLIENTS:
                _SSE_WATCHER_WAKE.notify_all()
        raise

    response.content_type = "text/event-stream"
    response.set_header("Cache-Control", CACHE_NO_STORE)
    response.set_header("X-Accel-Buffering", "no")
    return _SSEStream(client_queue, peer)


#: Last (status, reason) ``/api/health`` reported, so the probe logs a
#: transition rather than one line per poll.  Without it a monitor pointed at
#: the endpoint (an external health check, a shell while-loop) turned a missing
#: coverage into a WARNING per probe for as long as it stayed missing, which
#: is what teaches an operator to skip the line; the transition is the news,
#: and the recovery line is what closes it.  The snapshot still carries
#: ``status`` on every probe, so dropping the repeats loses nothing an
#: operator reads.
_HEALTH_LOG_LOCK = threading.Lock()
_health_reported: tuple[str, str] | None = None


def _log_health_status(status: str, reason: str) -> None:
    """Log the first probe in a state, the first probe after it, and nothing else.

    A repeat of the current state returns without logging.  A change of reason
    inside one state does too: the status did not move, and the per-check
    detail already says which dependency is unhappy.
    """
    global _health_reported
    with _HEALTH_LOG_LOCK:
        if _health_reported is not None and _health_reported[0] == status:
            return
        previous = _health_reported
        _health_reported = (status, reason)
    if status != "healthy":
        # Any move INTO a fault, including the first probe of the process,
        # where there is no previous state to have recovered from: the same
        # alert either way.  A healthy first probe is not news.
        _log.warning(
            "Dashboard health degraded: %s",
            reason,
            extra=_metrics.log_fields(event="health_status", status=status, reason=reason),
        )
    elif previous is not None:
        _log.info(
            "Dashboard health recovered: was %s (%s)",
            previous[0],
            previous[1],
            extra=_metrics.log_fields(
                event="health_status",
                status=status,
                previous=previous[0],
            ),
        )


@app.get("/api/health")
def handle_api_health() -> bytes:
    """Liveness and environment report: status, version, coverage stat, extras, targets.

    status is "degraded" (not an error) when the coverage directory cannot be
    read; db.path is the basename only, never the absolute path.  db.mtime
    is epoch seconds and db.mtime_utc the same instant as an ISO-8601 instant
    (``+00:00``), both read off one conversion of the newest document's mtime
    (``server.mtime_ns_to_utc``) so they cannot disagree; both are absent when
    no document can be stat'ed.

    Every reason the probe found is named in one log line per transition
    (:func:`_log_health_status`), not one line per probe.
    """
    db = coverage_source()
    db_info: dict[str, Any] = {"path": db.name, "exists": db.is_dir()}
    reasons: list[str] = []
    # Freshness is the newest mtime across the directory's documents: a rebuild
    # rewrites one document per target, so reading any single one would report a
    # target that did not move.  Every other coverage-freshness surface (ETags,
    # memos, the SSE watcher, Potato Mode's footer) folds the same `mtime_ns`
    # values into its own token.
    # ONE scan answers both the stamp and the sizes: the same list
    # `_newest_mtime_ns` folds, so asking for each walked the coverage
    # directory twice per probe, and a rebuild landing between the two walks
    # let the reported stamp and the reported size come from different builds.
    documents = _server._coverage_file_stats()
    mtime_ns = max((mtime for _name, mtime, _size in documents), default=None)
    stamp: datetime | None = None
    _mtime_seconds: float | None = None
    if mtime_ns is not None:
        # Seconds since the epoch (UTC) plus the same instant spelled out with
        # an explicit zone, so a client never has to assume the host's TZ.
        # Both come from ONE conversion: a float second cannot hold the
        # nanosecond mtime, so deriving the two independently let the ISO
        # stamp sit up to half a second off the epoch field beside it.
        stamp = _server.mtime_ns_to_utc(mtime_ns)
        # Epoch seconds from integer parts, not ``stamp.timestamp()``: that
        # float rounds the last microsecond of a second up to the NEXT whole
        # second at the far end of datetime's range (9999-12-31T23:59:59.999999
        # -> 253402300800.0, an instant ``datetime`` cannot represent), so the
        # float field named a second the ISO field beside it did not.  Adding
        # whole seconds and microseconds as ints and dividing only the
        # fraction keeps the float inside the stamp's own second; a float
        # addition that still reaches the next second (only possible where
        # the whole second is not exactly representable beside its fraction)
        # truncates to that whole second instead of crossing it.
        _delta = stamp - _server._EPOCH
        _whole_seconds = _delta.days * 86400 + _delta.seconds
        _mtime_seconds = _whole_seconds + _delta.microseconds / 1_000_000
        if _mtime_seconds >= _whole_seconds + 1:
            _mtime_seconds = float(_whole_seconds)
        db_info["mtime"] = _mtime_seconds
        db_info["mtime_utc"] = stamp.isoformat()
    # Counted from the built ids rather than the target list, so the health
    # number answers "how many targets did the last build write" and stays
    # narrower than the dropdown: `db_target_ids` omits a target the config
    # declares and no build has written, which `/api/targets` still serves.
    # One directory read answers the id count, the unreadable list and the
    # snapshot token below: ``db_target_ids`` (``load_all``) and
    # ``unreadable_documents`` each re-read the same state through
    # ``snapshot_set``, so a polled probe paid two extra walks (in live mode
    # a project load each) for values this one call already holds.
    snapshots, _unreadable_data, _versions = _server.snapshot_set(db)
    target_count = len(snapshots)
    # The documents the reader skipped, by name: a broken document beside
    # readable ones drops its target from every list while every route still
    # answers 200, so without this the probe called that deployment healthy.
    # Every failed live target's row names the project file; the target tells them apart.
    broken = [
        entry["target"] if entry["file"] == _server.CONFIG_NAME else entry["file"]
        for entry in _server.unreadable_rows(_unreadable_data)
    ]
    db_info["unreadable"] = broken
    if documents:
        db_info["size_bytes"] = sum(size for _name, _mtime, size in documents)
        if not target_count:
            # A document present but unreadable is the corrupt-coverage case:
            # the reader skipped it (with a warning of its own) and there is
            # nothing to serve.  Reporting only the missing-directory case
            # would call that deployment healthy.
            reasons.append(f"no readable coverage-*.toml in {db.name}")
        elif broken:
            reasons.append(
                f"{len(broken)} unreadable coverage "
                f"{'document' if len(broken) == 1 else 'documents'}: "
                f"{_log_safe(', '.join(broken))}"
            )
    else:
        reasons.append(f"no coverage-*.toml document in {db.name}")
    if (
        mtime_ns is not None
        and stamp is not None
        and _mtime_seconds is not None
        and _config.snapshot_override() is not None
    ):
        # The one fault every other signal here stays quiet through: the
        # documents parse, every route answers 200, the caches hit and no
        # counter moves, so a regen that stopped running days ago reads
        # exactly like a working one until someone notices the figures are
        # old.  Judged from the newest document's mtime — the same value the
        # stamp above is derived from, so the age reported and the instant
        # reported cannot be two different reads of two different files.
        #
        # Read through the clock seam like every other elapsed-time
        # arithmetic, so a test drives the crossing from a patched clock
        # instead of waiting a day for it, and so a replayed run decides it the
        # same way twice.
        #
        # The threshold is a constant rather than a setting, deliberately: it
        # is a property of what this package IS (a view onto a build's
        # coverage) and not of a deployment, and a knob nobody can turn
        # without editing source is a knob that only ever reads as "set it to
        # something else next release". An operator who needs a different
        # cadence raises it here, where the docstring says what the number
        # means.
        max_age_hours = _config.DEFAULT_MAX_DB_AGE_HOURS
        if max_age_hours > 0:
            # The age is taken from the same integer parts as ``db.mtime``
            # above, not ``stamp.timestamp()``: that float rounds the last
            # microsecond of a second up to the NEXT whole second at the far
            # end of datetime's range (9999-12-31T23:59:59.999999 ->
            # 253402300800.0), so the staleness verdict would be measured from
            # an instant one second past the stamp this same response renders
            # as ``mtime_utc`` — the age reported and the instant reported
            # would be two different reads, the exact disagreement the
            # ``db.mtime`` derivation exists to prevent.
            age_hours = (clock.wall_time() - _mtime_seconds) / 3600.0
            # ``NaN > bound`` is False, so a non-finite read (broken clock)
            # would read as fresh coverage and gate as healthy -- the one
            # verdict this probe exists to avoid. ``inf`` already compares
            # past any finite bound; ``-inf`` is a clock that cannot be
            # trusted either, not evidence of a future-dated document.
            #
            # A future mtime is the same untrusted reading from the other
            # side: clock skew between the build host and the serving host,
            # a restored tree stamped by a clock ahead of this one, or
            # ``touch`` with a future date all make the age negative, and
            # ``0.0 > bound`` is False for every bound, so the probe called
            # such coverage healthy until the clock caught up — an hour
            # ahead stays "fresh" for an hour past however old the data
            # really is, and a day ahead for a day. :mod:`recoverage.backup`'s
            # freshness monitor refuses its archives for exactly this
            # reason; the coverage probe now names the same fault instead
            # of reading it as fresh.
            if math.isfinite(age_hours) and age_hours < 0:
                # ``-age_hours * 10`` overflows to inf past ~1.8e307 h (a
                # wall_time read near the float top against a present-day
                # mtime): ``math.ceil(inf)`` raises OverflowError out of the
                # health endpoint that must answer precisely when the clock
                # cannot be trusted. The unscaled figure already names a
                # lead time no real stamp carries, so it is quoted as-is;
                # the verdict, not the tenth, is the signal at that size.
                _scaled_future = -age_hours * 10
                shown_future = (
                    math.ceil(_scaled_future) / 10 if math.isfinite(_scaled_future) else -age_hours
                )
                reasons.append(
                    f"coverage is stamped {shown_future:.1f}h in the future; "
                    "the serving clock or the newest document cannot be trusted"
                )
            elif not math.isfinite(age_hours) or age_hours > max_age_hours:
                # `.1f` rounds to nearest, so 24.04h renders "24.0h old,
                # past the 24h bound" -- a figure that looks un-stale beside
                # its own verdict.  Ceil the rendered step, so the number
                # never rounds down across the bound it is quoted against.
                # A non-finite age (a broken ``wall_time`` read) is past the
                # bound by any finite measure, and ``math.ceil`` raises on
                # inf/NaN: the health probe is the endpoint that must answer
                # precisely when the clock cannot be trusted, so the quoted
                # figure collapses to the bound itself -- a floor on the
                # truth, not a measurement -- while the verdict still fires.
                # ``age_hours * 10`` overflows to inf past ~1.8e307 h, on
                # the same broken-read class as the future arm above: the
                # bound itself is the floor the non-finite arm quotes.
                shown_age = (
                    math.ceil(age_hours * 10) / 10
                    if math.isfinite(age_hours) and math.isfinite(age_hours * 10)
                    else float(max_age_hours)
                )
                reasons.append(
                    f"coverage is {shown_age:.1f}h old, past the {max_age_hours}h staleness bound"
                )
    streams = _stream_stats()
    if streams["watcher_alive"] is False:
        # A started poller that died means live reload is dead while every
        # page still renders: healthy-looking, silently stale.  No SSE
        # client is needed for the verdict — ``watcher_alive`` is ``False``
        # only when a watcher was started and is no longer alive (``None``
        # before the first client, which is not a started-then-dead poller),
        # so gating on ``clients > 0`` passed a dead poller as healthy for
        # the rest of the process until someone connected.
        if streams["clients"] > 0:
            reasons.append("the DB watcher is not running while event-stream clients are connected")
        else:
            reasons.append("the DB watcher is not running")
    # The dashboard's own page: every other check above is about the
    # coverage documents, so a packaged asset gone missing (a bad deploy
    # that dropped ``app.js``) read healthy while ``/`` served an empty
    # script tag -- a page that renders but cannot function.  The probe
    # is ``ui.shell_asset_status``, registered by the composition root
    # because ``api`` and ``ui`` are sibling route modules.  A probe
    # raising is a degraded shell, never a 500 out of the health probe
    # itself, and an unregistered probe (a mounted ``api`` app that
    # never imported ``webapp``) decides nothing, like the stream
    # watcher above.
    with _SHELL_PROBES_LOCK:
        shell_probes = tuple(_SHELL_PROBES)
    shell_missing: list[str] = []
    for probe in shell_probes:
        try:
            shell_missing.extend(probe())
        except Exception as exc:
            _log.warning(
                "shell asset probe failed (%s: %s); reporting the shell degraded",
                type(exc).__name__,
                _log_safe(str(exc)),
                extra=_metrics.log_fields(
                    event="shell_probe_failed",
                    error=f"{type(exc).__name__}: {exc}",
                ),
            )
            shell_missing.append("shell probe failed")
    if shell_missing:
        reasons.append(
            f"SPA shell degraded: unreadable assets {', '.join(sorted(set(shell_missing)))} "
            "(see shell.assets)"
        )
    # A 5xx storm the RED counters already count: every other check above
    # stays green through one (documents parse, watcher alive, no cap hit),
    # so without this the probe reports healthy beside a failing API.
    # Windowed on the last error, never the lifetime error_rate: a recovered
    # server clears on the next probe past the window instead of degrading
    # until restart over a storm it already stopped having.
    if _metrics.REQUESTS.errors_recently():
        reasons.append("recent request errors (see requests.error_rate)")

    connections = _metrics.CONNECTIONS.snapshot()
    if _metrics.CONNECTIONS.refused_recently():
        # Refusals are the same condition /api/events reports, at the wider
        # cap: every new request is answered 503 while the connections already
        # open keep rendering, so a probe reading only the documents and the
        # streams called that healthy.  Judged over a window, not the lifetime
        # count, for the reason the auth arm below gives.
        reasons.append(
            f"{connections['refused']} connections refused at the "
            f"{connections['max']}-connection cap, the latest within "
            f"{_metrics.REFUSAL_WINDOW_SECONDS:.0f}s"
        )
    # A peer the token gate has locked out is guessing, and it is the only
    # condition below that says the server is under attack rather than
    # saturated: the gate answers 429, so nothing else in this snapshot moves.
    # The counter behind it is a lifetime one and deliberately not a reason
    # (one typo an hour ago would degrade every probe until restart); the
    # gauge is the live reading, and it drops with the window.
    auth = _metrics.AUTH.snapshot()
    auth["locked_peers"] = _server.auth_locked_peers()
    if auth["locked_peers"]:
        reasons.append(f"{auth['locked_peers']} peers locked out of the token gate")
    status = "degraded" if reasons else "healthy"
    _log_health_status(status, "; ".join(reasons) or "ok")
    return _json_ok(
        {
            "status": status,
            "version": __version__,
            "db": db_info,
            "extras": {
                # Whether disassembly actually runs here, not merely whether a
                # capstone distribution is on the path: an extra that imports
                # to a broken 500 is not an extra this process has.
                "capstone": disassembly_available(),
                "pygments": HAS_PYGMENTS,
            },
            "targets_count": target_count,
            "cors": _server.cors_enabled(),
            # The settings THIS process started with, so the answer to "what
            # is it running with" comes from the server rather than from a
            # shell that re-resolves the environment.  None in a process that
            # never ran `serve` (a mounted WSGI app), which is not a value to
            # guess at.
            "config": _active_config(),
            # RED counters for this process: request rate, error rate, and
            # latency extremes, so the operator can tell "one slow request"
            # from "the dashboard got slow" without a metrics backend.
            "requests": _metrics.REQUESTS.snapshot(),
            # Hit/miss for the payload memos and the conditional GET, because
            # a rising mean duration is otherwise the same reading for "the
            # build got slower" and "the cache stopped being consulted".
            "caches": _metrics.CACHES.snapshot(),
            # The regen pipeline runs for minutes, so its outcome and duration
            # need counters of their own; the request snapshot cannot show a
            # run that has not finished.
            "regen": _metrics.REGEN.snapshot(),
            # Live-reload saturation: every connected stream pins a server
            # thread for its whole life, and the cap answers 503 to the next
            # one.  clients vs max is the distance to that refusal.
            "streams": streams,
            # Connection admission saturation: the cap above the streams one,
            # which refuses every new request including a fresh tab.  A server
            # at it keeps serving the connections it already has, so without
            # this block health read "healthy" while refusing every new client.
            "connections": connections,
            # Token-gate attempts: rejected credentials and peers the throttle
            # has stopped reading, with the live lockout gauge.  A brute-force
            # run is invisible in every other block here, because the gate
            # answers 401/429 and neither is a 5xx.
            "auth": auth,
            # The shell assets / itself serves: names only, like the
            # db block's basename rule, so the verdict above can be
            # checked against the files it judged without this block
            # becoming a second absolute path to the assets directory.
            "shell": {"assets": sorted(shell_missing)},
        },
        Cache_Control=CACHE_NO_STORE,
    )


def _active_config() -> dict[str, str] | None:
    """The startup settings of the running process, for ``/api/health``.

    ``recoverage config`` re-resolves the environment of the shell that runs
    it, which under a unit file or a container spec is not the server's
    environment: the same flags, a different answer, and an operator who
    checks the wrong one.  This reads what the process actually resolved.

    This endpoint names the coverage directory by its basename only, and the
    ``db`` block beside it already answers the question the absolute path
    was for: ``source`` is cut to its basename (the ``live project``
    sentinel holds no separator and passes through unchanged), and ``db``,
    the key ``source`` replaced, stays dropped.
    """
    active = _server.ACTIVE_CONFIG
    if active is None:
        return None
    config = {key: value for key, value in active.items() if key != "db"}
    if "source" in config:
        config["source"] = Path(config["source"]).name
    return config


def _stream_stats() -> dict[str, Any]:
    """SSE saturation and poller liveness for /api/health.

    ``watcher_alive`` is None before the watcher thread exists: ``serve``
    starts it at startup, but it can be absent in a process that never
    reached that call, so "not started yet" is not a fault and must not read
    as one.
    """
    with _SSE_CLIENTS_LOCK:
        clients = len(_SSE_CLIENTS)
    watcher = _db_watcher()
    if watcher is None:
        alive: bool | None = None
    else:
        alive = watcher.is_alive()
    return {
        "clients": clients,
        "max_clients": _SSE_MAX_CLIENTS,
        "queue_max": _SSE_QUEUE_MAX,
        "watcher_alive": alive,
    }


#: Last cause the target-list fallback reported, so it logs a transition and
#: not one line per request.  ``/api/targets`` is the request the SPA cannot
#: avoid and the shell preloads, so a broken coverage directory wrote one
#: WARNING per page load for as long as it stayed broken, which is what
#: teaches an operator to skip the line.  The same rule
#: :func:`_log_health_status` follows for the health probe.
_TARGETS_LOG_LOCK = threading.Lock()
_targets_fallback_reported: str | None = None


def _log_targets_fallback(exc: Exception) -> None:
    """Log the target-list fallback on the first failure and on the recovery.

    The cause goes in the line: a missing directory and a malformed document
    both land here, and the operator needs to tell them apart without reading
    the source.  It is escaped because a coverage document's own parse error
    is untrusted text and a line break in it would split the entry.
    """
    global _targets_fallback_reported
    reason = f"{type(exc).__name__}: {_log_safe(str(exc))}"
    with _TARGETS_LOG_LOCK:
        previous = _targets_fallback_reported
        if previous == reason:
            return
        _targets_fallback_reported = reason
    if previous is None:
        _log.warning(
            "Coverage unavailable reading the target list, falling back to the "
            "config-only list: %s",
            reason,
            extra=_metrics.log_fields(event="targets_fallback", status="degraded", reason=reason),
        )
    else:
        _log.info(
            "Target list recovered from the config-only list (was: %s)",
            previous,
            extra=_metrics.log_fields(event="targets_fallback", status="recovered"),
        )


def _clear_targets_fallback() -> None:
    """Note that the coverage documents read, closing an open fallback report.

    Called on the success path of the same handler, so the recovery is logged
    once and the NEXT outage is news again rather than a repeat of a state
    that has already been reported.
    """
    global _targets_fallback_reported
    with _TARGETS_LOG_LOCK:
        previous = _targets_fallback_reported
        if previous is None:
            return
        _targets_fallback_reported = None
    _log.info(
        "Coverage documents read again; target list is no longer config-only",
        extra=_metrics.log_fields(event="targets_fallback", status="recovered"),
    )


@app.get("/api/targets")
def handle_api_targets() -> bytes | HTTPResponse:
    """The target list, and the validator that lets a repeat visit skip it.

    This is the one request the SPA cannot avoid and the one the shell
    preloads (see `assets/index.html`), so it is asked on every page load.  It
    used to be answered ``no-store`` with no ETag, which is the same defect
    the SPA shell had: a reloading reader re-downloaded the whole list every
    time, and ``no-cache`` on the fetch (see ``web/app/api.ts``) had no
    validator to revalidate against.  A 304 is now the answer for a list that
    has not moved.

    The tag names BOTH inputs ``resolve_targets`` merges — the coverage
    snapshot and the project config's stat — because the fallback above reads
    only the config, and a key over the snapshot alone would answer 304 for the
    config-only list after a target was added to ``rebrew-project.toml``.
    ``max-age`` stays at zero for the same reason the shell's does: this list
    changes under a running server, and only revalidation is honest about when.
    """
    # Read once: the fallback arm and the payload's ``portable`` flag both
    # spell this same env-derived value, and resolving it per use re-read
    # ``RECOVERAGE_SNAPSHOTS`` (and re-expanded ``~``) twice on the miss path.
    portable_override = _config.snapshot_override()
    # One token for this request: it keys the ETag below, and forwarding it
    # to resolve_targets (as _target_snapshot does) saves that helper's own
    # versions() walk — a glob plus a stat per document — for the same build.
    # None is the unreadable token, not "unsupplied": resolve_targets still
    # re-derives it on that path, at the cost of one walk on the 503 arm.
    snap = _snapshot_db_mtime()
    # One directory read answers the target list and the unreadable rows.
    # `resolve_targets` merges the snapshots and `unreadable_documents`
    # re-read the same state through `snapshot_set`, so this endpoint —
    # asked on every page load — paid two walks for the one state, the
    # second even on a `resolve_targets` memo hit.  Health already takes
    # this shape for the same reason.  The read goes through
    # `_server._documents_guard` so a hostile document's escaping
    # `ValueError` becomes the same `CoverageTomlError` the merge path
    # raised, and the config-only fallback below still answers a 200 list;
    # on that arm the unreadable rows come from a second guarded read,
    # exactly as `unreadable_documents` answered them before.
    try:
        snapshots, _unreadable_data, _versions = _server._documents_guard(
            lambda: _server.snapshot_set(_server.coverage_source())
        )
        targets_list = _server._merge_targets(snapshots)
    except CoverageTomlError as exc:
        # The cause goes in the line, once per outage rather than once per
        # request: see _log_targets_fallback.
        _log_targets_fallback(exc)
        targets_list = [
            {"id": tid, "name": Path(_target_filename(tid, t_info)).name}
            for tid, t_info in (
                {} if portable_override is not None else _server._get_targets_config()
            ).items()
        ]
        unreadable = _server.unreadable_documents()
    else:
        _clear_targets_fallback()
        unreadable = _server.unreadable_rows(_unreadable_data)
    # Beside the list, never folded into it: a document that does not parse is
    # not a target with no data, and the reader has to be told which file
    # failed and why rather than handed the empty-project state.
    payload = {
        "targets": targets_list,
        "unreadable": unreadable,
        "portable": portable_override is not None,
    }

    _config_fp = config_fingerprint(_project_dir())
    etag = None if _config_fp is None else etag_or_304(snap, "targets", _config_fp)
    if etag is None:
        # An unreadable DB is the case the snapshot cannot fingerprint, so
        # there is nothing to revalidate against and the list stays
        # uncacheable rather than being pinned to a tag that proves nothing.
        return _json_ok(payload, Cache_Control=CACHE_NO_STORE)
    return _json_ok(payload, **_revalidate_headers(etag))


@app.get("/api/targets/<target>/stats")
def handle_api_stats(target: str) -> bytes | HTTPResponse:
    """Per-section coverage stats, derived from one frozen snapshot.

    No query parameters: the payload is a pure function of the coverage
    documents and *target*, so the ``ETag`` covers the snapshot alone and two
    requests carrying the same tag describe the same numbers.  ``summary`` is
    the ``.text`` block, ``sections`` one row per section and
    ``functions_by_status`` the counts behind the list endpoint's ``?status=``
    vocabulary.
    """
    target = path_param(target)
    snap = _snapshot_db_mtime()
    # Same validator contract as /data, /asm and /bytes: the payload is a pure
    # function of the coverage snapshot and the target, so a poll that
    # revalidates gets a 304 instead of re-walking every cell.  "stats" is a
    # part of its own so the tag can never collide with /data's
    # (snap, target, section) over the same directory.
    etag = etag_or_304(snap, target, "stats")
    key = (snap, target)
    stats: dict[str, Any] | None = None
    if snap is not None:
        with _STATS_CACHE_LOCK:
            stats = _STATS_CACHE.get(key)
            if stats is not None:
                _metrics.touch(_STATS_CACHE, key)
    # Counted here, at the one place the memo is read, so the numbers in
    # /api/health's `caches` are the ones this endpoint actually served from.
    if stats is not None:
        _metrics.CACHES.hit(_metrics.STATS_CACHE)
    else:
        _metrics.CACHES.miss(_metrics.STATS_CACHE)
    if stats is None:
        with _target_snapshot(target, snap) as coverage:
            stats = _server.section_stats(coverage, painted=True)
        # Same watermark re-check as _cache_data_insert: a rebuild committed
        # between the snapshot and the aggregation would file pre-rebuild
        # numbers under the post-rebuild fingerprint, and the broadcast's
        # clear has already run by then.
        if snap is not None and _snapshot_db_mtime() == snap:
            with _STATS_CACHE_LOCK:
                _metrics.evict_oldest(_STATS_CACHE, _STATS_CACHE_MAX)
                _STATS_CACHE[key] = stats

    # ONE response shape for memo hits and fresh builds.
    return _json_ok(
        {
            "target": target,
            "summary": stats["summary"],
            "sections": stats["sections"],
            "functions_by_status": stats["by_status"],
        },
        **_revalidate_headers(etag),
    )


def _build_search_index(snap: CoverageSnapshot) -> dict[str, Any]:
    """Memoized per snapshot: every section variant of one build's ``/data``
    carries the identical index, and rebuilding it per variant re-walked every
    function and global row for a result the snapshot already held."""
    return _server._snapshot_index(snap, "search_index", lambda: _build_search_index_uncached(snap))


def _build_search_index_uncached(snap: CoverageSnapshot) -> dict[str, Any]:
    """Lightweight name -> {va, symbol} index for the SPA search box.

    Names are not unique across functions and globals — keep the FIRST
    (functions win over globals) so navigation never silently jumps to a
    colliding global's VA.

    ``symbol`` is OMITTED rather than nulled when it repeats the key, which is
    what rebrew stores for a function whose symbol IS its name and what every
    global carries (``""``).  The SPA labels a result row with the key and only
    draws the symbol beside it when the two differ
    (``SearchResults``), and folds ``key + symbol`` into one haystack
    (``foldedIndex``), so a repeat adds bytes and no substring test can match
    on it: a term naming the symbol already matches the key beside it.  The
    omission is what ``cell_json`` already does for the optional cell keys.
    The index is the one part of ``/data`` that grows with the FUNCTION COUNT
    rather than with the section, and it is served on the first load whether or
    not the reader ever opens the search box: on a 40,000-function target the
    repeated half measured 3.90 MB -> 2.22 MB of raw JSON (332 KB -> 260 KB
    compressed), against 62 KB for the same payload without the index at all.
    """
    index: dict[str, Any] = {}

    def entry(name: str, va: Any, symbol: str) -> dict[str, Any]:
        # An absent key over a repeat: the SPA reads `entry.symbol ?? ""` for
        # the fold and `entry.symbol ?? null` for the row, and both already
        # treat a missing value as absent.
        value: dict[str, Any] = {"va": va}
        if symbol and symbol != name:
            value["symbol"] = symbol
        return value

    # First row per name wins, so the entry is only BUILT for a name the index
    # does not already hold: `setdefault(key, entry(...))` evaluates
    # `entry(...)` on every row and throws the dict away on a repeat, and a
    # firmware document names the same symbol on many rows (a function and the
    # global it touches, a thunk and its parent). The duplicate check is one
    # `in` on a name that is nearly always already present.
    for fn in snap.functions:
        if fn.name not in index:
            index[fn.name] = entry(fn.name, fn.vaStart, fn.symbol)
    for gl in snap.globals:
        if gl.name not in index:
            index[gl.name] = entry(gl.name, _server.hex_addr(gl.va), "")
    return index


def _build_data_raw(
    snap: CoverageSnapshot,
    target: str,
    section_filter: str | None,
    include_search_index: bool = True,
    include_cells: bool = True,
) -> bytes:
    """Serialize the full /data payload (sections + cells + search index).

    Raises the shared JSON 404 for an unknown *section_filter*.  Pure snapshot
    work — caching/compression stays in the endpoint, and the snapshot is
    already the pin `server.read_snapshot` used to take: every field below comes
    from one build.

    *include_search_index* false omits the index (an absent key, the same
    signal `cells` uses), for the section-switch request that only wants one
    more section's cells and already holds the index from the load before it.
    *include_cells* false omits every section's cells the same way, for the
    search-index request that already holds them: the cells are the
    multi-megabyte part of the payload, so re-sending them to fetch the
    index alone cost more than the index itself.
    """
    data: dict[str, Any] = _server.load_metadata(snap)

    # The SPA reads the target-wide figures from /stats, which it fetches
    # alongside /data; serving its own copy of `summary` and `function_stats`
    # here re-sent ~390 B per /data on the synthetic fixture (real targets:
    # per-status counts grow with the function vocabulary) for a reader that
    # never read them. Potato reads `load_metadata` directly and keeps both.
    data.pop("summary", None)
    data.pop("function_stats", None)

    # Always load every section row so the SPA can render tabs from a
    # ?section= payload.  Cells are the multi-MB part: omit siblings when
    # the client asked for one section (null, not []).
    data["sections"] = {
        name: _server.section_wire_row(snap.target, name, sec)
        for name, sec in snap.sections.items()
    }

    # Byte equality missed the NFC/NFD twin (the query in one form, the
    # document in the other), so the join is on section_key on both sides,
    # the same NFC rule coverage_for applies to a target id.
    wanted = _server.section_key(section_filter) if section_filter is not None else None
    # One folded pass over the section names: the filter membership test, the
    # cells loop and the stats comprehension below each called section_key per
    # section, so a cold /data build normalized every name three times.
    keys = {name: _server.section_key(name) for name in data["sections"]}
    if section_filter is not None and wanted not in keys.values():
        # Mirror /asm: an unknown section must 404, not return a silent
        # empty grid (which would also get memoized under that key).
        raise _section_not_found(target, section_filter)

    # Each section's cells are serialized to JSON text once and spliced into
    # the envelope, rather than parsed back into Python: re-encoding them
    # dominated the cold /data build on an 80k-cell target, for identical bytes.
    cells_json: dict[str, str | None] = {}
    library = _server.library_keys(snap)
    for name, sec in snap.sections.items():
        if not include_cells or (section_filter and keys[name] != wanted):
            # Siblings are omitted (absent key), which is the SPA's lazy-load
            # signal, not an empty grid. With no cells at all (`?cells=0`)
            # every row omits them, for a caller that already holds them and
            # came only for the index.
            cells_json[name] = None
        else:
            cells_json[name] = _server.cells_json(sec.cells, library)

    if include_search_index:
        # dict(): the memo publishes a frozen mapping (json.dumps refuses a
        # mappingproxy), and this payload is serialized, not read by key.
        data["search_index"] = dict(_build_search_index(snap))

    # The format version travels with the payload so the client learns it from
    # the server; a second copy hardcoded in app.js would drift as rebrew
    # advances the format. Read off *snap* itself rather than re-loading every
    # document through known_schema_versions(): that helper exists for callers
    # holding no snapshot, and re-reading the whole directory (stat key plus,
    # in live mode, a project load) on every /data build cost more than the
    # one string it returns. Every readable snapshot carries the one version
    # the reader accepts (see known_schema_versions), so this is the same list.
    data["known_schema"] = [str(snap.version)]

    # Per-section cell stats, through the same reader /stats and the Potato map
    # header use: the buckets are derived from the snapshot's cells, so /data
    # and /stats cannot disagree about the same section.
    # ?section= narrows the cells, not the section set, so the unfiltered
    # payload is keyed by every section that has cells to count; the filtered
    # one carries the single section it was asked for.
    data["section_cell_stats"] = {
        name: _server.painted_bucket_row(sec, library)
        for name, sec in snap.sections.items()
        if sec.cells and (not section_filter or keys[name] == wanted)
    }

    return _dumps_with_cells(data, cells_json)


def _dumps_with_cells(data: dict[str, Any], cells_json: dict[str, str | None]) -> bytes:
    """Serialize *data* while splicing pre-encoded ``cells`` JSON arrays.

    ``data["sections"][name]`` is the section row *without* a cells key.
    *cells_json* maps names to ``server.cells_json`` output, or ``None`` to
    omit the key (SPA lazy-load).  Missing names become ``[]``.
    """
    sections = data.pop("sections")
    rest = json.dumps(data, separators=(",", ":"))
    parts: list[str] = ["{"]
    if rest != "{}":
        parts.append(rest[1:-1])
        parts.append(",")
    parts.append('"sections":{')
    for i, (name, sec) in enumerate(sections.items()):
        if i:
            parts.append(",")
        sec_json = json.dumps(sec, separators=(",", ":"))
        cells = cells_json.get(name, "[]")
        # String splice, not a JSON encoder: cells already holds a serialized
        # JSON array, and re-parsing it through Python dominated the cold
        # /data build.  A non-JSON cells encoding would need a real encoder
        # here.  An omitted key (``cells is None``) leaves the section row as
        # it stands, including the empty object that carries nothing else.
        if cells is None:
            spliced = sec_json
        elif sec_json == "{}":
            spliced = '{"cells":' + cells + "}"
        else:
            spliced = sec_json[:-1] + ',"cells":' + cells + "}"
        parts.append(json.dumps(name))
        parts.append(":")
        parts.append(spliced)
    parts.append("}}")
    return "".join(parts).encode("utf-8")


@app.get("/api/targets/<target>/data")
def handle_api_data(target: str) -> bytes | HTTPResponse:
    """The section rows, their cells, and the target-wide search index.

    ``?section=`` narrows the CELLS (every section row is still sent, so the
    tabs render, and the siblings carry no ``cells`` key), ``?index=0``
    omits ``search_index`` for the section-switch request that already holds
    it, and ``?cells=0`` omits every section's cells for the search-index
    request that already holds them.  All three are part of the ``ETag``, so
    a request that would produce a different payload never answers 304 for
    one that did not.
    """
    target = path_param(target)
    # ASCII whitespace only, like every other query value this package reads:
    # a section name comes out of a PE image, so one ending in U+00A0 or
    # U+FEFF is a real value, and str.strip() removed exactly those along
    # with the ASCII runs, leaving a filter that matched no section and a
    # payload with every `cells` key omitted.  `?index=` below is a flag
    # spelling, not a document value, so it keeps the plain strip.
    section_filter = _server.strip_ascii_whitespace(query_param("section")) or None
    # `?index=0` is the section-switch request: it arrives for one more
    # section's cells and already holds the target-wide search index, which is
    # the part of this payload that grows with the function count rather than
    # with the section. Omitted rather than emptied, the same signal `cells`
    # already uses, so one absence convention covers both.
    # Same contract as `?format=` and `?status=`: a value outside the flag's
    # two spellings is a 400, not a silent full payload.  `?index=false` and
    # `?index=no` used to read as "on" and cost the caller the very payload
    # size the flag exists to save, with nothing in the answer to say so.
    # ASCII edges only, like every other query value this handler reads
    # (`section`, `status`, `search`): `str.strip()` also removed Unicode
    # spaces, so `?index=%C2%A01` (NBSP + 1) read as "on" where the same
    # padding on `?status=` was part of the value and answered 400.
    index_flag = _server.strip_ascii_whitespace(query_param("index"))
    # A present-but-blank flag is not the absent default: `?index=` (and
    # `?index=%20`, trimmed to blank) used to read as "include", answering
    # 200 with the full payload beside a `?limit=` blank that is a 400.
    # Present-vs-absent is read apart (`query_param_present`), as on the
    # Origin gate, because query_param folds both to "".
    if index_flag not in ("0", "1") and (index_flag or query_param_present("index")):
        return json_err(
            400,
            {
                "error": "invalid index",
                "detail": f"index {index_flag!r} is not supported; "
                "expected 0 (omit search_index) or 1 (include it, the default)",
            },
        )
    include_search_index = index_flag != "0"
    # `?cells=0` is the search-index request: it arrives after the cells are
    # already on screen and already holds them, so omitting every section's
    # `cells` key (the same absence a sibling section already uses) leaves
    # only the envelope and the index it came for. Without it the idle
    # prefetch re-downloaded the multi-megabyte cells it was merely joining.
    # Same contract as `?index=`: a value outside the flag's two spellings is
    # a 400, not a silent full payload.
    cells_flag = _server.strip_ascii_whitespace(query_param("cells"))
    # Same present-but-blank refusal as `?index=` above.
    if cells_flag not in ("0", "1") and (cells_flag or query_param_present("cells")):
        return json_err(
            400,
            {
                "error": "invalid cells",
                "detail": f"cells {cells_flag!r} is not supported; "
                "expected 0 (omit cells) or 1 (include them, the default)",
            },
        )
    include_cells = cells_flag != "0"

    # ETag caching based on the coverage-document fingerprint + target +
    # section.  The token folds every document's content digest, so two
    # rebuilds within the same second get distinct ETags when they wrote
    # different bytes, a rebuild that rewrote the same bytes keeps the ETag,
    # and a rebuild that changed any other target's document invalidates too.
    # The snapshot is computed once here: it is both the memo key and the
    # ETag input (see etag_or_304).  etag is None only when the DB is unreadable — no ETag
    # is sent, and the queries below answer the standard 503 shortly after.
    snap = _snapshot_db_mtime()
    fingerprint: _DataKey = (
        snap,
        target,
        section_filter,
        include_search_index,
        include_cells,
    )
    etag = etag_or_304(snap, target, section_filter, include_search_index, include_cells)
    headers = _revalidate_headers(etag)

    # Serve a memoized payload for an unchanged DB instead of re-running the
    # full-table queries, re-serialization, and recompression on every
    # cache-missing request.  A cold miss single-flights: concurrent misses
    # (the post-rebuild SSE refetch herd) share one build.
    entry, building = _data_cache_checkout(fingerprint)
    if entry is not None:
        accept_enc = _header("Accept-Encoding", "")
        encoding = _best_encoding(accept_enc)
        # The entry is SHARED state, not this request's: a checkout hands the
        # same dict to more than one thread (a follower the leader answered,
        # and the unclaimed duplicate build the single-flight deliberately
        # allows beside a live leader), and every one of them inserts variants
        # into it under _DATA_CACHE_LOCK.  Reading it outside that lock leaves
        # the answer to whichever interleaving of another thread's writes this
        # one lands between.  One hold covers both keys, and "raw" is
        # guaranteed present under it: _cache_data_insert publishes the entry,
        # "raw" and the variant together inside one acquisition, so no reader
        # can observe it half-built.
        with _DATA_CACHE_LOCK:
            body = entry.get(encoding)
            raw = entry.get("raw")
        if raw is None:
            # The entry was cleared by a concurrent rebuild between checkout
            # and this read; fall through and build fresh rather than serve
            # a half-published payload.
            pass
        elif len(raw) < _server.MIN_COMPRESS_BYTES:
            # `compress_payload` leaves a body this small alone, so naming the
            # negotiated encoding would label plain JSON as compressed.
            return _json_ok_precompressed(raw, "", **headers)
        else:
            if body is None:
                # First request for this encoding: mint the variant from the
                # stored raw JSON (queries + json.dumps already paid for).  The
                # compression stays OUTSIDE the lock: brotli at q5 over a
                # multi-megabyte payload must not hold the lock every other /data
                # request queues on.
                body, _ = compress_payload(raw, accept_enc)
                with _DATA_CACHE_LOCK:
                    # setdefault: a concurrent request may have minted the
                    # same variant while this one compressed; keep the first
                    # and serve the same bytes.
                    body = entry.setdefault(encoding, body)
            return _json_ok_precompressed(body, encoding, **headers)

    try:
        with _target_snapshot(target, snap) as coverage:
            raw_json = _build_data_raw(
                coverage, target, section_filter, include_search_index, include_cells
            )
            accept_enc = _header("Accept-Encoding", "")
            body, encoding = compress_payload(raw_json, accept_enc)
            _cache_data_insert(fingerprint, raw_json, encoding, body)
            return _json_ok_precompressed(body, encoding, **headers)
    finally:
        if building is not None:
            _data_cache_build_done(fingerprint, building)


# How many VAs one batch lookup accepts.  A COUNT OF REQUESTS, bounding a
# request body's list, so it is named for that rather than for the page it is
# not.
_MAX_BATCH_LOOKUP = 500

# The per-page cap the function list clamps ?limit= to.  A COUNT OF ROWS IN A
# RESPONSE, a different quantity from the batch cap above that happens to be
# the same number today; one constant serving both would make a change to
# either silently move the other.
_MAX_PAGE_LIMIT = 500

# Page size the function list serves when ?limit= is absent or unparseable:
# one constant, so the two answers cannot drift apart.
_DEFAULT_PAGE_LIMIT = 50

# Bound on the batch-lookup request body: the payload is fully parsed before
# the _MAX_BATCH_LOOKUP cap applies, so an unbounded read would let one
# request pin memory and CPU.  server.read_request_body refuses an oversized
# body from the declared Content-Length alone, so nothing past the cap is
# ever allocated.
_MAX_BATCH_BODY_BYTES = 64 * 1024

# Pagination offset ceiling: a real target holds orders of magnitude fewer
# functions, so clamping here changes no legitimate page while keeping the
# offset arithmetic far from a value that would overflow the loops that step
# through rows.
_MAX_PAGE_OFFSET = 10_000_000

# Upper bound for a binary-slice request (?size= on /asm and /bytes): both
# endpoints clamp identically so the same query string cannot mean two
# different window sizes.  server.MAX_SLICE_SIZE, the one bound both binary
# surfaces take (potato's panel pane reads it beside this one).
_MAX_SLICE_SIZE = _server.MAX_SLICE_SIZE

#: Section a disassembly request names when it names none.  The default the
#: endpoint serves, beside _MAX_SLICE_SIZE, so both read off the one place.
_DEFAULT_ASM_SECTION = ".text"

#: Bytes a raw-slice request reads when it asks for no size.
_DEFAULT_SLICE_SIZE = 256

# Longest ?search= the list endpoint accepts: server.MAX_SEARCH_CHARS, the one
# cap both search surfaces read, so the term a client can get past on one is
# the term it can get past on the other.
_MAX_SEARCH_CHARS = _server.MAX_SEARCH_CHARS

#: Statuses ``functions.status`` can carry: rebrew's own vocabulary
#: (``rebrew.workspace.status.COVERAGE_DB_STATUSES``, which ``rebrew.coverage.db`` installs as
#: ``FUNCTION_DB_STATUSES``) read from rebrew rather than restated, so a status
#: rebrew adds is filterable the day it lands, and one it withdraws stops being
#: accepted the day it goes.  The same rule ``server.DATA_MARKER_TYPES`` follows
#: for the marker vocabulary.
#: ``tests/test_api.py`` (``TestFunctionStatusVocabulary``) pins the set against
#: rebrew's, so a rebrew change that misses this import fails a test instead of
#: silently 400-ing a status the DB does hold.
_FUNCTION_STATUSES: frozenset[str] = COVERAGE_DB_STATUSES
_FUNCTION_STATUSES_HINT = ", ".join(sorted(_FUNCTION_STATUSES))

# Media types POST /api/targets/<t>/functions accepts for its body.  The
# endpoint has exactly one body format, so a request declaring anything else
# is refused with 415 rather than being read and answered with a parse error
# that reads as "your JSON is broken" when the bytes were fine.
_JSON_MEDIA_TYPE = "application/json"
_JSON_SUFFIX = "+json"

# Representations GET /api/targets/<t>/asm can produce.  Anything else is
# rejected rather than silently answered with the text form.
_ASM_FORMATS = frozenset({"text", "json"})
_ASM_FORMATS_HINT = ", ".join(sorted(_ASM_FORMATS))


def _parse_byte_count(raw: str) -> int:
    """Parse a byte count from the query string: decimal, or 0x-prefixed hex.

    ONE parse for ``?size=`` on /asm and /bytes and ``?offset=`` on /bytes, so
    the three cannot read the same spelling three ways.

    NOT ``int(raw, 0)``.  Base 0 was wrong in both directions: it rejects a
    leading-zero decimal ("064" is a byte count, answered 400), and it accepts
    spellings these endpoints never documented — ``0b1010`` and ``0o17`` both
    parsed, so a client sending a binary count got a slice it never asked for.
    A sign is still honoured, because the callers clamp or reject a negative
    value with their own message.
    """
    sign, text = _config.strip_sign(_config.strip_ascii_whitespace(raw))
    if text[:2].lower() == "0x":
        return sign * _config.parse_ascii_int(text[2:], 16)
    return sign * _config.parse_ascii_int(text, 10)


def _page_int(raw: str) -> int:
    """A decimal pagination parameter, or :class:`ValueError` for anything else.

    ``?limit=`` and ``?offset=`` are the two integers a page is built from, and
    they carry no sign and no prefix: an unpadded run of ASCII digits.  The
    functions-list handler turns the :class:`ValueError` into a 400 naming
    the parameter, so a present-but-unreadable value never silently reads
    as the default page.
    """
    text = _config.strip_ascii_whitespace(raw)
    # A leading '-' is a number out of range, not an unreadable one: the
    # handler clamps it (offset -10 -> 0, limit -5 -> 1) with the used
    # value echoed, exactly as 0 and an over-cap value are clamped. '+'
    # and every other non-digit still refuse.
    negative = text.startswith("-")
    if negative:
        text = text[1:]
    value = _config.parse_ascii_int(text, 10)
    return -value if negative else value


def _slice_size(raw_size: str, parse_error: str) -> tuple[int, HTTPResponse | None]:
    """Clamp a binary-slice ``?size=`` to 1.._MAX_SLICE_SIZE.

    ONE parse for /asm and /bytes, so the same query string cannot mean two
    different windows on the two endpoints: surrounding whitespace is stripped
    here (only /asm used to), the value is a decimal count or a 0x-prefixed hex
    one (see :func:`_parse_byte_count`), and an empty slice is a rejected query
    rather than a valid empty dump.

    *parse_error* is the caller's ``error`` label for an unparseable value
    ("invalid va or size" on /asm, "invalid size" on /bytes); the rejected
    value itself goes in the detail either way.

    Returns ``(size, None)`` on success, ``(0, error_response)`` when the value
    is unparseable, negative or clamps to zero.
    """
    try:
        parsed = _parse_byte_count(raw_size)
    except ValueError:
        return 0, json_err(
            400,
            {
                "error": parse_error,
                "detail": f"size {raw_size!r} is not a byte count "
                f"(decimal, or 0x-prefixed hex; 1..{_MAX_SLICE_SIZE})",
            },
        )
    # The sign is checked before the clamp, as /bytes' ?offset= does it: a
    # negative count clamped to zero answered "requests an empty slice", which
    # describes a value the client never sent.
    if parsed < 0:
        return 0, json_err(
            400,
            {
                "error": "size must be positive",
                "detail": f"size {raw_size!r} is negative; expected 1..{_MAX_SLICE_SIZE}",
            },
        )
    size = min(parsed, _MAX_SLICE_SIZE)
    if size == 0:
        return 0, json_err(
            400,
            {
                "error": "size must be positive",
                "detail": f"size {raw_size!r} requests an empty slice; "
                f"expected 1..{_MAX_SLICE_SIZE}",
            },
        )
    return size, None


def _revalidate_headers(etag: str | None) -> dict[str, str]:
    """Cache headers for a revalidating response that carries a strong ETag.

    The shared helper behind every GET that answers a validator:
    ``/api/targets``, ``/stats``, ``/data``, the function list, the function
    detail route, ``/asm`` and ``/bytes``.  *etag* is ``None`` only where the
    response has no validator to publish yet, and the caller then falls back to
    ``no-store`` rather than serving an unvalidatable body as revalidating.
    """
    headers = {"Cache_Control": CACHE_REVALIDATE}
    if etag is not None:
        headers["ETag"] = etag
    return headers


@app.get("/api/targets/<target>/functions")
def handle_api_functions_list(target: str) -> bytes | HTTPResponse:
    """Paginated function listing with optional filters."""
    target = path_param(target)
    status_filter = _server.strip_ascii_whitespace(query_param("status")) or None
    if status_filter is not None and status_filter not in _FUNCTION_STATUSES:
        # Same contract as /asm's ?format=: an enum the server does not have is
        # a rejected query, not a silent empty page.  Without it a typo
        # (?status=EXACT vs ?status=exact) answers 200 with total 0, which
        # reads as "this target has no EXACT functions" and costs the caller
        # the whole filter to find out otherwise.
        return json_err(
            400,
            {
                "error": "invalid status",
                "detail": f"status {status_filter!r} is not a function status; "
                f"expected one of {_FUNCTION_STATUSES_HINT}",
            },
        )
    search = _server.strip_ascii_whitespace(query_param("search")) or None
    # The bound is in graphemes, not code points: len() counts a base plus its
    # combining marks (or an emoji's ZWJ sequence) as several, which is also
    # what truncate_graphemes, the other surface's cap for the same term, counts.
    # A term of 500 graphemes that is 1000 code points (every base decomposed)
    # is inside the bound on both surfaces; counting code points here refuses
    # what Potato Mode searches, and vice versa.
    if search is not None and _reporting.grapheme_len(search) > _MAX_SEARCH_CHARS:
        return json_err(
            400,
            {
                "error": "search query too long",
                "detail": f"max {_MAX_SEARCH_CHARS} characters",
            },
        )
    # ASCII trim only, like ?status=/?search= above: `?sort=` is an enum the
    # server owns, not a document value, but the plain ``str.strip`` that
    # followed the ASCII one also removed U+00A0/U+FEFF, so a sort spelled
    # around one (`?sort=<NBSP>name`) answered the sorted page the writer
    # meant to ask for -- and a 400 only for the unpadded typo.  One trim,
    # the server's, for every enum this handler reads.
    sort_param = _server.strip_ascii_whitespace(query_param("sort", "va"))  # field:dir
    # ?limit=/ ?offset= are the server's own integers, like ?status=/?sort=
    # below: a value the server cannot read as one is a rejected query
    # (400), not a silent default page. Falling back answered 200 with
    # `limit=50` for `?limit=abc`, so a caller paging on a typo'd value
    # re-read the first page forever believing it had asked for theirs.
    # An ABSENT parameter still reads its default; present-but-unreadable
    # (including non-ASCII digits, which _page_int refuses) refuses.
    # Negative/zero/huge ASCII values keep the clamp below: they are
    # numbers, merely out of range, and the payload echoes the used value.
    raw_limit = request.query.get("limit")
    try:
        limit = min(
            max(_page_int(raw_limit if raw_limit is not None else str(_DEFAULT_PAGE_LIMIT)), 1),
            _MAX_PAGE_LIMIT,
        )
    except ValueError:
        return json_err(
            400,
            {
                "error": "invalid limit",
                "detail": f"limit {raw_limit!r} is not a decimal integer; "
                f"default {_DEFAULT_PAGE_LIMIT}, max {_MAX_PAGE_LIMIT}",
            },
        )
    raw_offset = request.query.get("offset")
    try:
        # Upper bound keeps a giant ?offset= from naming a page the row loop
        # would have to walk to before it discovered there is nothing there.
        offset = min(
            max(_page_int(raw_offset if raw_offset is not None else "0"), 0), _MAX_PAGE_OFFSET
        )
    except ValueError:
        return json_err(
            400,
            {
                "error": "invalid offset",
                "detail": f"offset {raw_offset!r} is not a decimal integer; "
                f"default 0, max {_MAX_PAGE_OFFSET}",
            },
        )

    # Same contract as ?status= above, ?format= on /asm and ?index= on /data:
    # the parameter is an enum the server owns, so a value outside it is a
    # rejected query rather than a silent va-order page.  A typo (?sort=namee,
    # ?sort=name:sideways) answered 200 with a full page in an order the caller
    # never asked for and nothing in the answer to say so, which is the exact
    # answer ?status=?EXACT used to give.  An ABSENT ?sort= and an empty one
    # are still the default: those spell "no preference", not a bad value.
    sort_field = "va"
    sort_dir = "ASC"
    if sort_param:
        # A `field` or `field:direction` spelling; a bare field has no
        # direction, which is the default.
        sf, _, sd = sort_param.partition(":")
        direction = sd.lower()
        if sf not in _ALLOWED_SORT or direction not in _SORT_DIRECTIONS:
            return json_err(
                400,
                {
                    "error": "invalid sort",
                    "detail": f"sort {sort_param!r} is not a column and direction "
                    f"this list orders by; expected {_SORT_SYNTAX_HINT}",
                },
            )
        sort_field = sf
        sort_dir = "DESC" if direction == "desc" else "ASC"

    # The change token the total is memoized on is stat'ed BEFORE the read
    # snapshot is loaded, the same order api.handle_api_stats,
    # api.handle_api_data and potato.render_potato use. Stat'ed after, a
    # rebuild committing between the load and the stat files the PRE-rebuild
    # count under the post-rebuild fingerprint — and the db-updated broadcast
    # has already run its clear by then, so nothing drops that entry until the
    # next rebuild, and every later list request reads a count that describes
    # rows the DB no longer holds.
    snap = _snapshot_db_mtime()
    # The page is a pure function of the snapshot and every query parameter
    # that shaped it, so it revalidates like its sibling DB-derived reads
    # (/stats, /data, /asm, /bytes) instead of answering no-store.  Every input
    # is in the key — the raw spellings for the ones the server reads as typed
    # (?status, ?search, ?sort, including the ones that fall back to a
    # default) and the resolved values for the two that clamp (?limit,
    # ?offset), so two requests that produced the same page share the tag and
    # two that did not cannot.
    etag = etag_or_304(
        snap,
        target,
        "functions",
        status_filter,
        search,
        sort_param,
        limit,
        offset,
    )
    with _target_snapshot(target, snap) as coverage:
        # `total` and the page come from ONE filter pass over one frozen
        # snapshot, so the count and the rows it paginates cannot describe two
        # different builds — the guarantee `read_snapshot` used to buy with a
        # deferred read transaction.  The data-marker drop is the snapshot's
        # own memo (server.function_rows), taken before the search filter, so
        # the pass below is the search alone.
        rows = _filtered_functions(
            _server.function_rows(coverage),
            status_filter,
            search,
            _server.folded_row_columns(coverage, coverage.functions) if search else None,
            coverage,
        )
        total = _function_total(snap, target, status_filter, search, rows)
        # Enumerate exactly the response fields, in order: the SPA reads
        # these keys by name, so the shape is the contract.
        items = [
            {
                "va": fn.va,
                "name": fn.name,
                "vaStart": fn.vaStart,
                "size": fn.size,
                "status": canonical_fn_status(fn),
                "module": fn.module,
                "symbol": fn.symbol,
                "markerType": fn.markerType,
            }
            for fn in _function_page(rows, sort_field, sort_dir, offset, limit)
        ]

        return _json_ok(
            {
                "target": target,
                "total": total,
                "limit": limit,
                "offset": offset,
                "functions": items,
            },
            **_revalidate_headers(etag),
        )


def _body_rejected(status: int, error: str, detail: str) -> HTTPResponse:
    """A refused POST body, answered on a connection that is then closed.

    ``server.read_request_body`` stops reading at its cap, so whatever the
    client sent after that point is still in the socket and a keep-alive
    handler would parse those bytes as the next request.  Every refusal it
    raises therefore answers with ``Connection: close``; one helper owns that
    so no refusal can answer without it.
    """
    return json_err(status, {"error": error, "detail": detail}, Connection="close")


def _batch_request_vas() -> tuple[list[int], HTTPResponse | None]:
    """Read + validate the POST /functions body into deduped VA ints.

    Returns ``(unique_vas, None)`` on success, ``([], error_response)`` when
    the body violates the contract: a body read under
    :func:`recoverage.server.read_request_body`'s cap (with --allow-remote the
    endpoint is reachable off-loopback, and bottle's own body reader drains
    the whole declared body before any endpoint cap can see it), a JSON object
    with a non-empty "vas" array capped at _MAX_BATCH_LOOKUP, and entries
    that are integers or hex strings (base-16 with or without 0x prefix, so
    bare hex like "10001000" is valid here).

    This is the only base-16-only spelling: GET /functions/<va> and /asm run
    rebrew's parse_va_candidates, which reads an all-digit string as decimal
    first, so the same digits name different VAs in the two endpoints.
    """
    # ASCII trim only (`strip_ascii_whitespace`), never ``str.strip()``:
    # an NBSP-padded media type is not the JSON media type, and trimming
    # Unicode spaces would admit a spelling no HTTP peer sends (RFC 9110
    # optional whitespace is SP/HTAB) -- the same rule every query
    # parameter here already takes.
    media_type = _server.strip_ascii_whitespace(
        _header("Content-Type", "").split(";", 1)[0]
    ).lower()
    # A missing Content-Type is not a refusal: non-browser clients and the
    # WSGI test harness may omit it, and the body is still parsed below.  A
    # declared type that is not JSON is a 415 — the bytes were never going to
    # be read as this endpoint's format, and "Body must be a JSON object"
    # would blame the payload for a header the client set wrongly.
    if media_type and media_type != _JSON_MEDIA_TYPE and not media_type.endswith(_JSON_SUFFIX):
        return [], json_err(
            415,
            {
                "error": "Unsupported Media Type",
                "detail": f"Content-Type {media_type!r} is not supported; "
                f"expected {_JSON_MEDIA_TYPE}",
            },
        )
    try:
        raw = _server.read_request_body(_MAX_BATCH_BODY_BYTES)
    except _server.RequestBodyTooLargeError:
        return [], _body_rejected(
            413,
            "Request body too large",
            f"expected a JSON body under {_MAX_BATCH_BODY_BYTES // 1024} KiB",
        )
    except _server.RequestBodyMalformedError:
        return [], _body_rejected(
            400,
            "Malformed request body",
            "the body is framed in a way this endpoint cannot read",
        )
    except (OSError, ValueError) as exc:
        # A read that fails is not an empty body: it is a client that hung up
        # or a stream that broke mid-transfer, and reporting it as "Body must
        # be a JSON object" blames the payload for a transport failure the
        # caller has to be able to see.
        _log.warning(
            "Reading the batch request body failed: %s: %s",
            type(exc).__name__,
            _log_safe(str(exc)),
            extra=_server.request_log_fields(400),
        )
        return [], _body_rejected(
            400,
            "Could not read request body",
            f"the body stream failed before it was received ({type(exc).__name__})",
        )
    try:
        payload = None if _config.json_depth_exceeds(raw) else json.loads(raw.decode("utf-8"))
    except UnicodeDecodeError, json.JSONDecodeError, RecursionError, ValueError:
        # RecursionError is a decode failure like the other two, not a crash:
        # the C scanner nests one frame per bracket, so `{"vas": [[[...` runs
        # out of stack in a body a kilobyte long. The byte cap bounds the body,
        # not the depth inside it. json_depth_exceeds refuses the deep body
        # before the decoder allocates it. A plain ValueError joins them:
        # `json.loads` turns an integer past the interpreter's digit limit
        # (4300 by default) into that rather than a JSONDecodeError, so
        # `{"vas":[999...5000 digits]}` answered 500 for an over-long number
        # instead of the 400 every other unparseable body gets. JSONDecodeError
        # is a ValueError subclass, so this arm covers it too.
        payload = None
    if not isinstance(payload, dict):
        return [], json_err(
            400,
            {
                "error": "Body must be a JSON object",
                "detail": 'expected {"vas": ["0x10001000", ...]}',
            },
        )
    unknown = sorted(set(payload) - {"vas"})
    if unknown:
        return [], json_err(
            400,
            {
                "error": "Body has unknown fields",
                "detail": f"unknown fields: {', '.join(unknown)}; expected only vas",
            },
        )
    if "vas" not in payload:
        return [], json_err(
            400,
            {
                "error": "vas is required",
                "detail": 'expected {"vas": ["0x10001000", ...]}',
            },
        )
    vas = payload["vas"]
    if not isinstance(vas, list):
        return [], json_err(
            400,
            {
                "error": "vas must be an array",
                "detail": 'expected {"vas": ["0x10001000", ...]}',
            },
        )
    if not vas:
        return [], json_err(
            400,
            {
                "error": "vas must not be empty",
                "detail": 'expected at least one VA: {"vas": ["0x10001000", ...]}',
            },
        )
    if len(vas) > _MAX_BATCH_LOOKUP:
        return [], json_err(
            413,
            {
                "error": f"vas list too large (max {_MAX_BATCH_LOOKUP})",
                "detail": f"received {len(vas)} entries",
            },
        )

    def invalid_va(detail: str) -> HTTPResponse:
        # Static headline, like every other `error` label in the envelope
        # (`_target_not_found` and siblings): the rejected value is
        # caller-supplied input and belongs in `detail`, never in `error`,
        # so a client can match one headline per fault class instead of
        # parsing its own input back out of the message.  The unparseable
        # string arm already spells the value in `detail`; the int and
        # non-scalar arms name the constraint there instead.
        return json_err(400, {"error": "invalid VA", "detail": detail})

    va_ints: list[int] = []
    for entry in vas:
        if isinstance(entry, bool):
            return [], invalid_va("VAs must be hex strings or integers")
        if isinstance(entry, int):
            if entry < 0:
                return [], invalid_va("VAs must be non-negative")
            if entry > VA_MAX:
                return [], invalid_va(f"VA out of range (max 0x{VA_MAX:x})")
            va_ints.append(entry)
        elif isinstance(entry, str):
            try:
                s = _config.strip_ascii_whitespace(entry)
                # Strip an optional 0x/0X prefix before the base-16 parse, so
                # "0x1000" and bare "10001000" both land on the same int.
                if s.lower().startswith("0x"):
                    s = s[2:]
                if not s:
                    raise ValueError("empty VA")
                parsed_va = _config.parse_ascii_int(s, 16)
            except ValueError:
                return [], invalid_va(f"unparseable VA {entry!r}; expected hex like 0x10001000")
            # Range-checked outside the parse arm, so a well-formed VA past the
            # address space gets the same "VA out of range" answer the integer
            # arm gives it.  Raising it inside the try answered "unparseable VA
            # '0x1'0000000000000000'; expected hex like 0x10001000" for a string
            # that parsed perfectly, naming the format as the fault.
            if parsed_va > VA_MAX:
                return [], invalid_va(f"VA out of range (max 0x{VA_MAX:x})")
            va_ints.append(parsed_va)
        else:
            return [], invalid_va("VAs must be hex strings or integers")

    # Preserve input order; duplicate VAs collapse to a single result.
    return list(dict.fromkeys(va_ints)), None


@app.post("/api/targets/<target>/functions")
def handle_api_functions_batch(target: str) -> bytes | HTTPResponse:
    """Batch function/global lookup by VA list.

    Body: ``{"vas": ["0x10001000", ...]}`` (hex strings or integers).  Returns
    a JSON array of function/global detail objects in input order — the same
    shape as ``GET /functions/<va>``, including the ``last_verify`` attachment.
    VAs with no match are omitted from the response (not an error).
    """
    target = path_param(target)
    unique_vas, err = _batch_request_vas()
    if err is not None:
        return err

    # One token for the target validation inside _target_snapshot, as every
    # other target-scoped GET takes before its snapshot read — the batch
    # lookup is the SPA's per-selection request and otherwise pays
    # resolve_targets' own versions() walk on top of the read.
    snap = _snapshot_db_mtime()
    with _target_snapshot(target, snap) as coverage:
        # Functions first (parity with GET /functions/<va>), then globals, and
        # every row comes from the same frozen snapshot — the build's function
        # rows and the `last_verify` attached to them cannot describe two builds.
        verify_rows = _server.verify_by_va(coverage)
        global_rows: Mapping[int, Global] | None = None
        # One project directory for the whole batch: `_project_dir()` walks
        # up from the cwd stat-ing each ancestor (rebrew caches the walk, so
        # each call is a handful of stats plus a lock), and nothing in this
        # loop changes the cwd or the project — the value is a per-request
        # invariant repeated per hit.  Hoisted verbatim: every hit reads the
        # same Path the first hit would have read.
        project_dir = _project_dir()
        # Documentation inputs are per-batch invariants, hoisted the way
        # *project_dir* above already was: the resolved source root, the
        # loaded metadata table, and the two store/project resolutions the
        # row join re-derives. Per row they were a `resolve()` walk plus
        # `get_entry`'s store fingerprint (stat + iterdir + digest token)
        # for every hit, ~130 us/row measured on a 5-row store.
        doc_base = _server.contained_source_base(project_dir, coverage.paths, target)
        doc_table = _server._function_metadata_table(project_dir, target)
        doc_resolved_project: Path | None = None
        doc_resolved_store: Path | None = None
        if doc_table is not None and doc_base is not None:
            try:
                doc_resolved_project = project_dir.resolve()
                doc_resolved_store = doc_table[0].resolve()
            except OSError, ValueError:
                doc_resolved_project = doc_resolved_store = None
        results: list[dict[str, Any]] = []
        for wanted in unique_vas:
            fn = coverage.functions_by_va.get(wanted)
            if fn is not None:
                payload = _server.function_json(fn)
                record = verify_rows.get(fn.va)
                if record is not None:
                    payload["last_verify"] = _server.verify_payload(record)
                if doc_base is not None:
                    _server._attach_row_documentation_resolved(
                        payload,
                        target=target,
                        project_dir=project_dir,
                        base=doc_base[1],
                        table=doc_table,
                        resolved_project=doc_resolved_project,
                        resolved_store=doc_resolved_store,
                    )
                results.append(payload)
                continue
            # The globals arm is indexed on its first miss: a batch of function
            # VAs, which is what the SPA sends, never pays for it.
            if global_rows is None:
                global_rows = _server.globals_by_va(coverage)
            found = global_rows.get(wanted)
            if found is not None:
                results.append(_server.global_json(found))

        return _json_ok(_json_bytes(results), Cache_Control=CACHE_NO_STORE)


@app.get("/api/targets/<target>/functions/<va>")
def handle_api_function(target: str, va: str) -> bytes | HTTPResponse:
    """Function or global detail for one *va*, which may be a name instead.

    Answers 404 for a value that resolves to neither. Revalidates on the
    coverage snapshot, the target, the requested spelling and the function
    metadata store's change token.
    """
    target = path_param(target)
    va = path_param(va)
    value = _config.strip_ascii_whitespace(va)
    # Same validator contract as /stats, /data, the function list, /asm and
    # /bytes, with one extra dimension: the row is a pure function of the
    # coverage snapshot, the target, the requested spelling and the function
    # metadata store (the `note`/`blocker` attachment is read from that
    # store, the `last_verify` attachment from the same frozen snapshot), so
    # a client polling a cell revalidates instead of re-downloading — and an
    # edit made through rebrew's metadata API, which moves no coverage
    # document, moves this tag instead of answering 304 on stale text.  It
    # used to be sent `no-store` with no ETag, the one DB-derived GET in the
    # family that could not answer 304.  The raw spelling keys the tag,
    # exactly as /asm's does: a name and a VA that resolve to the same row
    # stay separate revalidation identities, and the value never reaches a
    # header (it is hashed).  The token is read inside the snapshot, beside
    # the attach that reads the same store, so a memo entry and the tag are
    # filed under the token the body was built from.
    snap = _snapshot_db_mtime()
    with _target_snapshot(target, snap) as coverage:
        # One shared resolution order (server.lookup_function): VA candidates
        # first, then the exact name and then the folded one.  Both arms read
        # the stripped spelling, so a URL carrying a padded name resolves the
        # same way the name is spelled in the document.

        # Functions win over globals (parity with the batch endpoint).
        store_token = _server._function_store_token(_project_dir(), target)
        key = (snap, target, value, store_token)
        found_fn = _server.lookup_function(coverage, value)
        if isinstance(found_fn, Function):
            etag = etag_or_304(snap, target, "function", value, store_token)
            headers = _revalidate_headers(etag)
            with _FUNCTION_CACHE_LOCK:
                cached = _FUNCTION_CACHE.get(key)
                if cached is not None:
                    _metrics.touch(_FUNCTION_CACHE, key)
            if cached is not None:
                _metrics.CACHES.hit(_metrics.FUNCTION_CACHE)
            else:
                _metrics.CACHES.miss(_metrics.FUNCTION_CACHE)
            if cached is None:
                fn_json = _server.function_json(found_fn)
                # Attach the last `rebrew verify -o` record for this function.
                record = _server.verify_by_va(coverage).get(found_fn.va)
                if record is not None:
                    fn_json["last_verify"] = _server.verify_payload(record)
                _server._attach_row_documentation(
                    fn_json,
                    target=target,
                    paths=coverage.paths,
                    project_dir=_project_dir(),
                )
                body = _json_bytes(fn_json)
                # A store edit that landed during the build must not be
                # filed under the fresh token: the next reader computes
                # that token and would be handed this pre-edit body.
                if _server._function_store_token(_project_dir(), target) == store_token:
                    cached = _store_function_body(key, body)
                else:
                    cached = body
            return _json_ok(cached, **headers)

        found_gl = _server.lookup_global(coverage, value)
        if found_gl is not None:
            etag = etag_or_304(snap, target, "function", value, store_token)
            headers = _revalidate_headers(etag)
            with _FUNCTION_CACHE_LOCK:
                cached = _FUNCTION_CACHE.get(key)
                if cached is not None:
                    _metrics.touch(_FUNCTION_CACHE, key)
            if cached is not None:
                _metrics.CACHES.hit(_metrics.FUNCTION_CACHE)
            else:
                _metrics.CACHES.miss(_metrics.FUNCTION_CACHE)
            if cached is None:
                cached = _store_function_body(key, _json_bytes(_server.global_json(found_gl)))
            return _json_ok(cached, **headers)

        return json_err(
            404,
            {
                # Capitalized like every other 404's `error` label
                # (_target_not_found, _dll_not_found, _section_not_found and
                # webapp._not_found), so a client that reads the headline sees
                # one spelling of "the row is not there" across the API.
                "error": "Not found",
                "detail": f"no function or global matching {value!r} for target {target!r}",
            },
        )


@app.get("/api/targets/<target>/asm")
def handle_api_asm(target: str) -> bytes | HTTPResponse:
    """Disassemble ``?va=`` for ``?size=`` bytes, capped at what the section holds.

    Requires the ``capstone`` extra and answers 501 without it; an unknown
    ``?format=`` is a 400.
    """
    target = path_param(target)
    reason = capstone_unavailable_reason()
    if reason is not None:
        return json_err(
            501,
            {
                "error": "capstone not available",
                "detail": f"{reason}; disassembly needs the optional extra: "
                "uv sync --extra capstone",
            },
        )

    va_str = query_param("va")
    size_str = query_param("size")
    # ASCII trim only: a section name is a document value, so a Unicode
    # space at its edge is part of the name (see /data's ?section=).
    section = _server.strip_ascii_whitespace(query_param("section", _DEFAULT_ASM_SECTION))
    # Whitespace and case fold before the match, as the accepted list is
    # spelled: "?format= json " is the json representation, not a 400.
    fmt_raw = query_param("format", "text")
    fmt = _server.strip_ascii_whitespace(fmt_raw).lower() or "text"
    # An unrecognised ?format= used to fall through to the text
    # representation silently, so a client's typo (?format=JSOM, ?format=json5)
    # answered 200 with a body shape it cannot parse.  Reject the unknown
    # value and name the accepted ones: the caller asked for a representation
    # the server does not have.
    if fmt not in _ASM_FORMATS:
        return json_err(
            400,
            {
                "error": "invalid format",
                "detail": f"format {query_param('format')!r} is not supported; "
                f"expected one of {_ASM_FORMATS_HINT}",
            },
        )

    if not va_str or not size_str:
        missing = [name for name, value in (("va", va_str), ("size", size_str)) if not value]
        return json_err(
            400,
            {
                "error": "missing va or size",
                "detail": f"required query parameter(s) absent: {', '.join(missing)} "
                "(e.g. ?va=0x10001000&size=64)",
            },
        )

    raw_va = _config.strip_ascii_whitespace(va_str)
    size, size_err = _slice_size(size_str, "invalid va or size")
    if size_err is not None:
        return size_err

    # Parse va into candidate ints via the shared spelling parser (same
    # convention as GET /functions/<va>).  The SPA builds asm URLs by
    # interpolating JS numbers (the INTEGER section VAs it got from /data),
    # which spell decimal — parsing those digits as base-16 read an address
    # orders of magnitude past every section and rejected each
    # undocumented-block disassembly with "beyond section end".
    va_candidates = parse_va_candidates(raw_va)
    if not va_candidates:
        return json_err(
            400,
            {
                "error": "invalid va or size",
                "detail": f"va {raw_va!r} is not a hexadecimal address "
                "(with or without 0x, or a decimal address)",
            },
        )

    # ETag bound to the coverage-document fingerprint + request identity (see
    # etag_or_304): disassembly reflects the binary + section layout, which
    # change when the documents are rebuilt.  Without this, a one-year
    # immutable Cache-Control served stale disassembly to browsers after
    # re-gen / --fix-sizes; a single file's mtime missed a rebuild that
    # rewrote any other target's document.
    # The raw spelling (not the resolved int) keys the ETag: it is hashed, so
    # request data never reaches a header, and each spelling is just its own
    # revalidation identity.
    # One binary stamp for the validator and, below, the disassembly memo
    # key: ``binary_stamp`` resolves the binary path (config stat +
    # ``resolve()``) and stats it, so asking twice per request paid that
    # walk for the same file the second answer already named.
    binary_stamp = _server.binary_stamp(target)
    snap = _snapshot_db_mtime()
    asm_etag = etag_or_304(snap, target, section, raw_va, size, fmt, binary_stamp)

    with _target_snapshot(target, snap) as coverage:
        sec = _file_backed_section(coverage, section)

        # Resolve among the decimal/hex candidate spellings: whichever lands
        # inside the section wins (decimal-first when both fit, matching
        # /functions/<va>).  No in-bounds candidate → 400, driven by the first
        # candidate so "before start" vs "beyond end" stays meaningful.
        sec_va = sec["va"]
        va = next(
            (cand for cand in va_candidates if sec_va <= cand < sec_va + sec["size"]),
            None,
        )
        if va is None:
            # Spelled through hex_addr, not f"{v:x}": a section's va/size are
            # document ints the reader takes as stored, so a negative va (or
            # a zero size, whose last byte is va - 1) formatted the sign
            # inside the field — "0x-1000" — beside the padded hex every
            # other address on the surface carries, and a reader copying it
            # into a debugger resolves nothing. hex_addr masks a negative to
            # its unsigned reading at the default width, the same spelling
            # the /asm instruction addresses beside it use.
            if va_candidates[0] < sec_va:
                return json_err(
                    422,
                    {
                        "error": "va is before section start",
                        "detail": f"section {section!r} starts at va {_server.hex_addr(sec_va)}",
                    },
                )
            return json_err(
                422,
                {
                    "error": "va is beyond section end",
                    "detail": f"section {section!r} spans va {_server.hex_addr(sec_va)}"
                    f"..{_server.hex_addr(sec_va + sec['size'] - 1)}",
                },
            )
        # The section bounds the SLICE, not just the start address: `va` inside
        # the section says nothing about `va + size` being inside it, so a va at
        # the section's tail read the NEXT section's file bytes and
        # disassembled them at this section's VAs — an answer that depended on
        # where .text sat in the file.  Clamped rather than refused, because the
        # SPA asks for a FUNCTION's `vaStart`/`size` and a function whose body
        # runs to the section's last byte would otherwise lose its disassembly
        # entirely; the refusal of the whole request belongs to /bytes, whose
        # caller asked for an exact offset+size range.  The 422 below still
        # answers a section that cannot supply what the request named.
        size = min(size, sec["size"] - (va - sec_va))
        file_offset = sec["fileOffset"] + va - sec_va
        if file_offset < 0:
            # Unreachable for a document rebrew wrote (every fileOffset it
            # emits is the section's own position in the file), and kept
            # because nothing validates the field on read: a hand-edited or
            # foreign document carrying a negative offset would otherwise
            # slice from before the start of the file.
            return json_err(
                422,
                {
                    "error": "va is before section start",
                    "detail": f"section {section!r} maps va {_server.hex_addr(va)} to file offset "
                    f"{file_offset}, before the start of the file",
                },
            )

        # Both response shapes carry the same validator headers; build them once.
        headers_asm = _revalidate_headers(asm_etag)

        # ONE missing-binary verdict for both representations: an absent or
        # unconfigured original binary is the same 404 (/bytes answers the
        # same way), so the format= path must not turn it into a 422 the
        # client reads as "your address is past the end of the section".
        # The stamp above already resolved and statted the binary for the
        # validator; the loader's hit check consumes it instead of paying
        # the same walk again.  A stubbed loader keeps the one-argument
        # form, the same shape the disassembly call below guards.
        target_data = (
            load_dll(target, binary_stamp)
            if getattr(load_dll, "__module__", None) == "recoverage.server"
            else load_dll(target)
        )
        if target_data is None:
            return _dll_not_found(target)
        if not machine_is_decodable(target_data):
            return json_err(
                422,
                {
                    "error": "machine not supported",
                    "detail": "recoverage decodes x86 and x86-64 only.",
                },
            )

        if fmt == "json":
            code_bytes = target_data[file_offset : file_offset + size]
            if len(code_bytes) < size:
                return json_err(
                    422,
                    {
                        "error": "not enough bytes in DLL",
                        "detail": f"requested {size} bytes, {len(code_bytes)} available",
                    },
                )

            md = get_capstone_md(_target_width_bits(target_data))
            instructions: list[dict[str, Any]] = [
                {
                    "addr": _server.hex_addr(insn.address),
                    "mnemonic": insn.mnemonic,
                    "op_str": insn.op_str,
                    "size": insn.size,
                }
                for insn in md.disasm(code_bytes, va)
            ]
            return _json_ok(
                {"instructions": instructions},
                **headers_asm,
            )

        # Reuse the load above (and its stamp, resolved here back to back
        # with it) instead of resolving the binary a second time inside
        # get_disassembly for the same request.  Only the real disassembler
        # takes the pair: a patched ``get_disassembly`` keeps the
        # four-argument form it replaces.
        if getattr(get_disassembly, "__module__", None) == "recoverage.disasm":
            asm_text = get_disassembly(
                va,
                size,
                file_offset,
                target,
                resolved_pair=(binary_stamp, target_data),
            )
        else:
            asm_text = get_disassembly(va, size, file_offset, target)
        if not asm_text:
            return json_err(
                422,
                {
                    "error": "not enough bytes in DLL",
                    "detail": f"requested {size} bytes starting at va {va_str!r}",
                },
            )

        return _json_ok({"asm": asm_text}, **headers_asm)


@app.get("/api/targets/<target>/sections/<section>/bytes")
def handle_api_bytes(target: str, section: str) -> bytes | HTTPResponse:
    """Return raw bytes from the original binary for a given section range."""
    target = path_param(target)
    section = path_param(section)
    # An absent ?offset= is the documented default 0; a blank one (the
    # spelling every other defaulted parameter accepts) is 0 as well.
    raw_offset = query_param("offset", "0") or "0"
    try:
        req_offset = _parse_byte_count(raw_offset)
        if req_offset < 0:
            return json_err(
                400,
                {"error": "invalid offset", "detail": f"offset {raw_offset!r} is negative"},
            )
    except ValueError:
        return json_err(
            400,
            {
                "error": "invalid offset",
                "detail": f"offset {raw_offset!r} is not a byte offset "
                "(decimal, or 0x-prefixed hexadecimal; expected a non-negative offset)",
            },
        )
    # Same blank spelling as ?offset= above: ?size= is equally defaulted
    # (absent reads _DEFAULT_SLICE_SIZE), so a blank one reads that default
    # rather than the 400 a non-blank unparseable value gets.
    raw_size = query_param("size", str(_DEFAULT_SLICE_SIZE)) or str(_DEFAULT_SLICE_SIZE)
    req_size, size_err = _slice_size(raw_size, "invalid size")
    if size_err is not None:
        return size_err

    # ETag bound to the coverage-document fingerprint + request identity so
    # /bytes revalidates after a rebuild instead of serving year-immutable
    # stale bytes (one file's mtime missed a rebuild that rewrote any other
    # target's document).
    # One stamp, taken before the snapshot read like its ``snap`` beside it:
    # ``binary_stamp`` resolves and stats the binary, and the loader below
    # reuses its stamp rather than re-resolving the path a second time.
    binary_stamp = _server.binary_stamp(target)
    snap = _snapshot_db_mtime()
    bytes_etag = etag_or_304(
        snap,
        target,
        section,
        req_offset,
        req_size,
        binary_stamp,
    )

    with _target_snapshot(target, snap) as coverage:
        sec = _file_backed_section(coverage, section)
        if req_offset >= sec["size"]:
            return json_err(
                422,
                {
                    "error": "offset beyond section bounds",
                    "detail": f"offset {req_offset} is past the end of section "
                    f"{section!r} (size {sec['size']})",
                },
            )
        # Overflow guard: req_offset + req_size exceeding section size would
        # slice past the section's file range.
        if req_offset + req_size > sec["size"]:
            return json_err(
                422,
                {
                    "error": "offset+size beyond section bounds",
                    "detail": f"offset {req_offset} + size {req_size} exceeds section "
                    f"{section!r} (size {sec['size']}); largest size here is "
                    f"{sec['size'] - req_offset}",
                },
            )
        target_data = (
            load_dll(target, binary_stamp)
            if getattr(load_dll, "__module__", None) == "recoverage.server"
            else load_dll(target)
        )
        if target_data is None:
            return _dll_not_found(target)

        file_start = sec["fileOffset"] + req_offset
        if file_start < 0:
            # Same guard as /asm: unreachable for a document rebrew wrote, and
            # kept for the same reason — a negative offset would slice from
            # before the file, where Python's negative indexing would silently
            # serve tail-of-binary bytes.  It names the offset the document
            # carries, like the two bounds refusals above: an `error` with an
            # empty `detail` is the one answer in this endpoint a caller cannot
            # act on, and here the actionable part IS the number.
            return json_err(
                422,
                {
                    "error": "offset beyond section bounds",
                    "detail": f"section {section!r} maps offset {req_offset} to "
                    f"file offset {file_start}, before the start of the file",
                },
            )
        chunk = target_data[file_start : file_start + req_size]

        return _json_ok(
            {
                "target": target,
                "section": section,
                "offset": req_offset,
                "size": len(chunk),
                # Shared canonical hex dump (see server._format_hex_dump);
                # the chunk is already clamped, so dump it whole.
                "hex": _format_hex_dump(chunk, base_offset=req_offset, max_bytes=None),
                "raw": list(chunk),
            },
            **_revalidate_headers(bytes_etag),
        )


@app.post("/api/regen")
def handle_regen() -> bytes | HTTPResponse:
    """Refresh the project view without writing source, metadata or snapshots.

    Expensive refreshes are admitted once per process, and the run itself
    takes the same cross-process regen lock as the ``regen`` command
    (``regen.run_regen``), so independent processes serialize on that lock
    rather than interleaving.

    Send an ``Idempotency-Key`` header to make a retry cheap:
    the key is remembered by the pipeline itself, before the success line and
    with nothing that can raise between the two (see ``_do_regen``; the
    retention window is ``_REGEN_KEY_TTL_SECONDS`` and the cap is
    ``_REGEN_LEDGER_MAX_ENTRIES``), so a COMPLETED run is on the record even
    when the connection dies or the process is interrupted on the way back to
    the client.  A later request carrying it is answered from the ledger with
    ``Idempotent-Replay: true`` instead of re-running.  A key whose run is
    still going is answered 202 with ``in_progress``, which is the retry that
    lands before the first answer exists: it is told the operation is under
    way, not that it failed.  A run that failed is not recorded, so retrying
    a failure retries for real.  Without the header, every POST re-runs.
    """
    global _regen_last_attempt

    # `or ""` also folds an explicit None environ value into the rejected-by-
    # default path (same clean 403 as a missing REMOTE_ADDR, no TypeError).
    remote = request.environ.get("REMOTE_ADDR") or ""
    if not _peer_is_loopback(remote):
        return _regen_forbidden(
            "not localhost",
            "Forbidden: localhost only",
            f"request came from remote address {remote!r}",
        )

    origin = _header("Origin", "")
    if not origin and header_present("Origin"):
        # An Origin that arrived and arrived empty is not the absence the arm
        # below is written for. No browser sends one, so it is a value
        # something between the page and here emptied, and folding it into the
        # absent case admits a privileged POST on the strength of the one
        # header that should have named it.
        return _regen_forbidden(
            "empty Origin", "Forbidden: cross-origin", "Origin is present but empty"
        )
    if origin:
        # Same-origin against the request's own Host, not "the origin's
        # hostname is loopback": a page served from any OTHER loopback port is
        # a different origin whose operator this gate is meant to exclude, it
        # passes a hostname check, and a browser cannot read the reply, so the
        # rebuild it starts is invisible to the operator who started it.
        if not origin_is_this_dashboard(origin, _header("Host", "")):
            return _regen_forbidden(
                "cross-origin",
                "Forbidden: cross-origin",
                f"origin {origin!r} is not this dashboard",
            )
    else:
        # Origin is absent on every non-browser client (curl, scripts), so its
        # absence alone must stay allowed — but that also lets a cross-site
        # form POST through whenever a proxy or privacy extension strips
        # Origin.  Browsers attach Sec-Fetch-Site to every request they make,
        # and only they ever send "cross-site": treat that as a definitive
        # cross-origin POST and reject it.
        # ASCII trim only, never ``str.strip()``: ``str.strip()`` also
        # removes U+00A0/U+3000, so an NBSP-padded ``cross-site`` read as
        # the definitive cross-origin answer here while no browser sends
        # that spelling -- the gate would refuse a value its own
        # vocabulary never produced, and admit the same padding on a
        # non-browser client the trim was meant to look through.
        fetch_site = _server.strip_ascii_whitespace(_header("Sec-Fetch-Site", "")).lower()
        if fetch_site == "cross-site":
            return _regen_forbidden(
                "cross-site request",
                "Forbidden: cross-site request",
                f"Sec-Fetch-Site: {fetch_site} is not a same-origin regen",
            )

    # Idempotency-Key: a client that retries a regen whose response it never
    # saw re-sends the same request.  A key that already completed is answered
    # from the ledger here, BEFORE the cooldown below, because the retry lands
    # seconds after the first run — inside the cooldown window, where the
    # throttle would 429 the very request it is meant to dedup.
    # ASCII trim only, never ``str.strip()``: an NBSP-padded key is not
    # the key the blank-padded retry carries, and ``str.strip()`` would
    # trim the padding into a different operation's ledger entry.
    key = _server.strip_ascii_whitespace(_header("Idempotency-Key", ""))
    if key and not _REGEN_KEY_RE.fullmatch(key):
        return json_err(
            400,
            {
                "error": "Bad request: malformed Idempotency-Key",
                "detail": f"expected 1-{_REGEN_KEY_MAX_CHARS} characters of [A-Za-z0-9._:-]",
            },
        )
    if key and _regen_replayed(key):
        return _regen_replay_response(key)
    if key and _regen_in_progress(key):
        # The retry of a run still going, not a second regenerate: answer with
        # the operation's own state.  202 says the request was accepted and the
        # work is not done, which is what a client needs to tell apart from a
        # regeneration that failed and from a 429 that means "somebody else's
        # run" — the latter is the only one that leaves a key free to re-run.
        return _regen_in_progress_response(key)

    # Server-side cooldown + serialization: the cooldown check and the regen
    # run must be atomic — two concurrent POSTs could otherwise both pass the
    # check and repeat expensive analysis in parallel. Non-blocking acquire:
    # a second POST while a refresh
    # runs gets an immediate 429 instead of blocking on the lock for the whole
    # run.
    if not _REGEN_LOCK.acquire(blocking=False):
        # The read above ran without the lock, so a duplicate that arrived in
        # the same instant as the request it retries saw no in-flight key and
        # came here: the run holding _REGEN_LOCK IS the one this key names.
        # Answering 429 to it is what the 202 above exists to prevent, because
        # the SPA reads a 429 as a failed regenerate, mints a NEW key and pays
        # for a second full pipeline.  Re-read under the loss, so a duplicate
        # racing its own predecessor is absorbed rather than refused.
        if key and _regen_in_progress(key):
            return _regen_in_progress_response(key)
        # The predecessor may also have FINISHED between the failed acquire
        # and the re-read above: its run recorded the completed key and
        # released the lock after this request's in-flight read saw nothing,
        # so neither marker named it -- but the completed ledger now does.
        # Answering 429 here ("already running", when nothing runs) sends the
        # SPA to mint a NEW key and pay for a second full pipeline, the exact
        # duplicate the ledger exists to absorb.  Replay the completed run.
        if key and _regen_replayed(key):
            return _regen_replay_response(key)
        _metrics.REGEN.reject()
        return json_err(
            429,
            {
                "error": "Rate limited: regeneration already running",
                "detail": "a coverage regeneration is in progress",
                # An int, the type the cooldown arm below and every other 429
                # in the package send, so a client reads one JSON type out of
                # `retry_after` whichever limit it hit.
                "retry_after": _retry_after_seconds(_REGEN_COOLDOWN_SECONDS),
            },
            Retry_After=str(_retry_after_seconds(_REGEN_COOLDOWN_SECONDS)),
        )
    try:
        # Re-read the ledger UNDER the lock, so claiming a key is atomic with
        # running it.  The checks above ran without it, which leaves one window
        # open: a duplicate whose predecessor was still running saw neither a
        # completed nor an in-flight key and reaches this point after the
        # predecessor released.  The cooldown cannot close it, because it counts
        # from the previous run's START and a regen runs for minutes, so it has
        # long expired by the time that run ends.  Without this read, a retry of
        # a key that already completed starts a second full pipeline.
        if key and _regen_replayed(key):
            return _regen_replay_response(key)
        # Claim the key HERE, before the cooldown segment below, not after
        # it passes.  The gap between this re-read and the old recording
        # point (after the cooldown check and the last-attempt write) was a
        # window where a duplicate of this very run saw no marker, failed
        # the _REGEN_LOCK acquire and re-read the marker still absent, so
        # it was answered 429 -- which the SPA reads as a failed regenerate
        # and answers by minting a NEW key for a second full pipeline,
        # the exact outcome the in-flight marker exists to prevent.  A
        # cooldown refusal still leaves the key free: the finally below
        # clears the marker on every exit, refusal included, so recording
        # before the check cannot strand a key the way recording after a
        # refusal would have.
        if key:
            _record_active_key(key)
        now = clock.monotonic()
        # The cooldown check and the last-attempt stamp are ONE critical
        # section: reading under the lock and stamping after it released let
        # a second POST that acquired _REGEN_LOCK right behind the first read
        # the same stale last attempt, pass the check, and start a second
        # pipeline inside the cooldown window.  Holding _REGEN_LOCK does not
        # close that window on its own — the first run releases it while the
        # second is still between its read and its stamp.
        with _REGEN_LAST_ATTEMPT_LOCK:
            last_attempt = _regen_last_attempt
            since = math.inf if last_attempt is None else now - last_attempt
            remaining = 0.0
            # A non-finite ``since`` admits the run (``nan < cooldown`` and
            # ``inf < cooldown`` are both False) but must not stamp it:
            # stamping a NaN ``now`` filed a last attempt no later real
            # read could age out (``t - nan < cooldown`` is False
            # forever), disabling the cooldown for the rest of the
            # process.  The run proceeds -- a broken clock refuses
            # nothing else on this route -- and the previous finite
            # stamp stands, so the next finite read still measures the
            # cooldown from the last attempt a clock actually named.
            # The refusal arm below keeps its own non-finite guard:
            # ``now`` at ``-inf`` against a finite stamp is a finite
            # ``since`` of ``-inf``, which still refuses here.
            if since < _REGEN_COOLDOWN_SECONDS:
                remaining = _REGEN_COOLDOWN_SECONDS - since
            elif _finite_clock_read(now):
                _regen_last_attempt = now
        if since < _REGEN_COOLDOWN_SECONDS:
            # A broken clock read (``now`` at -inf against a finite last
            # attempt, say) makes *remaining* non-finite, and ``math.ceil``
            # raises on inf/NaN where ``_retry_after_seconds`` already
            # answers the 1s floor: a refusal must stay a 429, never a 500
            # out of the ceil.  Routing the wait through that helper keeps
            # the guarded spelling the one this module promises; the
            # human-precision figure below still ceils its own step, so it
            # is guarded the same way rather than on its own.
            if not math.isfinite(remaining):
                remaining = float(_retry_after_seconds(remaining))
            _metrics.REGEN.reject()
            # The wait ONE number, read in two places.  Every other 429 and the
            # 503 the SSE cap sends put the header's own value in the body
            # (``server._auth_throttle``, ``handle_api_events``), and this arm
            # sent a rounded float beside a ceiled integer: a client that read
            # the body waited 4.2s and was refused again, while one that read
            # the header waited the 5s the header named.  The header is the
            # whole seconds RFC 9110 allows, so the body carries that same
            # value and the human-precision wait stays in ``detail``.
            wait = _retry_after_seconds(remaining)
            # Ceil the human figure to its own step too: rounding to nearest
            # rendered a 0.04s remainder as "retry after 0.0s" beside a
            # `retry_after` of 1, a wait that reads as already over.
            # A finite but huge remainder (a clock read at -1e308 against a
            # finite last attempt) passes the isfinite guard above yet
            # ``remaining * 10`` overflows to inf and ``math.ceil`` raises
            # OverflowError there; the whole-second wait already carries the
            # answer, so the detail figure collapses to it instead of 500ing.
            shown_wait = (
                math.ceil(remaining * 10) / 10 if math.isfinite(remaining * 10) else float(wait)
            )
            return json_err(
                429,
                {
                    "error": "Rate limited: wait before regenerating again",
                    "detail": f"retry after {shown_wait:.1f}s",
                    "retry_after": wait,
                },
                # The auth throttle sends the same header, so a client can read
                # one Retry-After for every 429 the server emits.
                Retry_After=str(wait),
            )
        # The last-attempt stamp was written inside the check's critical
        # section above, so no second POST can slip between the read that
        # admitted this run and the write that records it.
        # The key is handed to _do_regen, which is the only code that can see
        # that the pipeline COMPLETED, and it records it there — before its
        # success log line, inside the same run-to-return stretch that has no
        # failing call.  It was recorded here instead, on the isinstance of the
        # answer, which is one step too late: anything between the writer
        # finishing and this line (the JSON body build, a logging error, a
        # KeyboardInterrupt at the terminal running `serve`, a SystemExit from
        # somewhere inside rebrew) escaped a COMPLETED rebuild with no ledger
        # entry, and the client's re-send — carrying that same key, the one
        # re-send the key exists for — started a second full pipeline over
        # documents the first one had already written.
        return _do_regen(remote, key)
    finally:
        # Both outcomes, and the exceptions: the marker describes a run, and
        # the run is over in every case, so a key left marked in flight would
        # answer every later request with 202 and no pipeline behind it.
        if key:
            with _REGEN_COMPLETED_KEYS_LOCK:
                _REGEN_ACTIVE_KEYS.pop(key, None)
        _REGEN_LOCK.release()


def _do_regen(remote: str, key: str = "") -> bytes | HTTPResponse:
    """Run catalog analysis in-process. Caller holds _REGEN_LOCK.

    *key* is the request's ``Idempotency-Key`` (empty when the client sent
    none).  A run that COMPLETED is recorded under it HERE rather than by the
    caller: this is the one function that knows the pipeline finished, and
    recording it on the way back to the caller put a whole class of late
    failures between the two — the ledger write then happened after the answer
    was built, and a crash, a KeyboardInterrupt or a logging error in that
    stretch left a finished rebuild with no entry, so the client's retry paid
    for a second one.  Every other outcome returns before the write, so a run
    that failed is not recorded and retrying it retries for real, and a
    caller that passes no key (the unit tests that drive this function
    directly) records nothing.
    """
    # Clear derived caches before AND after: the pre-run clears matter while
    # the regen runs; the resolved-target / index caches get repopulated from
    # the OLD db the moment anything queries them, and with no SSE client
    # connected the watcher would never re-invalidate them (curl-only regen ->
    # stale target dropdown).
    _clear_derived_caches_logged("before regen")

    # The counters open before the guard because every arm below closes them,
    # and the BaseException arm reads started_at.  Resolving the project root
    # is inside it: it touches the filesystem (a deleted cwd raises), and an
    # exception escaping there would skip _regen_failed, leave REGEN in flight,
    # and answer an HTML 500 instead of the JSON contract every other outcome
    # uses.
    started_at = clock.monotonic()
    _metrics.REGEN.start()
    try:
        root = _project_dir()
        _log.info("Regen started from %s", remote, extra=_metrics.regen_log_fields("started"))
        run_regen(root)
    except RegenError as e:
        # rebrew's error_exit reported the failure and its status is carried
        # here.  Map it to the JSON 500 contract instead of letting it escape
        # as a traceback.
        if e.precondition:
            elapsed = _clock_span(started_at)
            shown = _metrics.finite_elapsed_s(elapsed)
            _log.warning(
                "Regen refused after %s: %s",
                f"{shown:.1f}s"
                if shown is not None
                else "an unknown time (the clock could not be read)",
                e,
                extra=_metrics.regen_log_fields("rejected", elapsed),
            )
            _metrics.REGEN.finish(None, _metrics.finite_elapsed_ms(elapsed))
            if isinstance(e, RegenBusyError):
                # Another process holds the project's regen lock: the same
                # busy answer the in-process lock gives, with a fixed detail
                # (the exception's message names the project path).
                return json_err(
                    429,
                    {
                        "error": "Rate limited: regeneration already running",
                        "detail": "another recoverage process is regenerating this project",
                        "retry_after": _retry_after_seconds(_REGEN_COOLDOWN_SECONDS),
                    },
                    Retry_After=str(_retry_after_seconds(_REGEN_COOLDOWN_SECONDS)),
                )
            return json_err(
                400,
                {
                    "error": "Regenerate unavailable",
                    "detail": "This dashboard serves read-only portable snapshots.",
                },
            )
        _regen_failed(started_at, "rebrew exited with status %s", e.exit_code)
        return json_err(
            500,
            {
                "error": "Regen failed",
                "detail": f"rebrew exited with status {e.exit_code}",
            },
        )
    except Exception as e:
        # A rebrew exception, an import error, a filesystem error: keep the
        # JSON error contract instead of an HTML 500.  The class name reaches
        # the body and the message does not — a rebrew or OSError message
        # quotes absolute paths from the project tree.
        _regen_failed(started_at, "%s: %s", type(e).__name__, e)
        return json_err(
            500,
            {
                "error": "Regen failed",
                "detail": f"{type(e).__name__}; the server log has the cause",
            },
        )
    except BaseException as e:
        # A BaseException — Ctrl+C at the terminal running `serve`, a
        # SystemExit from somewhere inside rebrew — unwinds past both arms
        # above, and the in_flight gauge is a gauge: nothing ever closes it,
        # so /api/health would answer `regen.in_flight: 1` for the rest of the
        # process and every later reading would be one regen ahead of the
        # truth.  Close the counters with the same elapsed the other arms
        # record, then let the exception through: it is the server's exit, not
        # this handler's to swallow.
        elapsed = _clock_span(started_at)
        _metrics.REGEN.finish(False, _metrics.finite_elapsed_ms(elapsed))
        shown = _metrics.finite_elapsed_s(elapsed)
        _log.error(
            "Regen interrupted after %s: %s",
            f"{shown:.1f}s"
            if shown is not None
            else "an unknown time (the clock could not be read)",
            type(e).__name__,
            extra=_metrics.regen_log_fields("interrupted", elapsed),
        )
        raise
    finally:
        # A FAILED run invalidates too, and that is the case the post-run
        # clear used to miss: the writer replaces the documents before it can fail
        # (a bad row, a full disk, a missing input), so a run that dies leaves
        # the server serving payloads derived from the file it just replaced,
        # and the watcher's mtime poll only clears them on its next tick — up
        # to _SSE_POLL_INTERVAL_SECONDS of a dashboard that reports the old
        # numbers as current.  Both outcomes go through the same tail.
        _clear_derived_caches_logged("after regen")
    elapsed = _clock_span(started_at)
    _metrics.REGEN.finish(True, _metrics.finite_elapsed_ms(elapsed))
    # The ledger write sits between the log line and the answer, and the log
    # line is what an operator reads to find out whether the pipeline finished:
    # a `ok` line with no key behind it is a rebuild whose retry will run
    # again, and a `rejected` one is a refusal.  Nothing here can raise (a
    # pruned dict entry, a bounded eviction, a float stamp), so the key is
    # recorded by every run this one logs as completed.
    if key:
        _record_completed_key(key)
    shown = _metrics.finite_elapsed_s(elapsed)
    _log.info(
        "Regen completed in %s",
        f"{shown:.1f}s" if shown is not None else "an unknown time (the clock could not be read)",
        extra=_metrics.regen_log_fields("ok", elapsed),
    )
    return _json_ok({"ok": True})


def _regen_forbidden(reason: str, error: str, detail: str) -> HTTPResponse:
    """Answer one security refusal of ``POST /api/regen``, loudly and counted.

    A refused regen is the one event on this endpoint an operator has no
    other way to see: the request never enters the pipeline, so no regen
    lifecycle line is written and ``regen.in_flight`` never moved, and the
    per-request line is DEBUG unless the request was slow.  A cross-origin
    POST aimed at the one privileged operation therefore left the log saying
    nothing at all, and the two sibling security refusals in the package (a
    bad ``Host`` header, a bad bearer token) each write a line for exactly
    that reason.

    *error* is the wire message the arm already sent and *reason* the short
    form the log carries; the body a client reads is unchanged.

    The peer is escaped like every other request log argument: it is peer
    input through a proxy, and a control byte in it would forge entries.
    """
    _log.warning(
        "Refused POST /api/regen (%s) from %s: %s",
        reason,
        _server.peer_label(),
        _log_safe(detail),
        extra=_server.request_log_fields(403, target="regen"),
    )
    # Counted as a rejection, not a failure: nothing ran, so a peer probing
    # the privileged endpoint shows up in `/api/health` without the pipeline
    # reporting a breakage that did not happen.
    _metrics.REGEN.reject()
    return json_err(403, {"error": error, "detail": detail})


def _regen_failed(started_at: float, reason: str, *args: object) -> None:
    """Log a failed run with its duration and close out its counters.

    Every failure path runs this, so the elapsed time is read once and lands
    in the same place on each: a rebuild that dies after two seconds and one
    that dies after two hundred are told apart by the line, not by the clock.
    ``exc_info`` is left on so the frames of the exception that brought the
    run down ride along: the JSON body carries the class name only (a rebrew
    or OSError message quotes paths from the project tree), so without them
    the operator has a class name and no way to find the line that raised it.
    """
    elapsed = _clock_span(started_at)
    shown = _metrics.finite_elapsed_s(elapsed)
    _log.error(
        "Regen failed after "
        + (
            f"{shown:.1f}s"
            if shown is not None
            else "an unknown time (the clock could not be read)"
        )
        + ": "
        + reason,
        *args,
        exc_info=True,
        extra=_metrics.regen_log_fields("failed", elapsed),
    )
    _metrics.REGEN.finish(False, _metrics.finite_elapsed_ms(elapsed))


_ensure_db_watcher = ensure_db_watcher
_stop_db_watcher = stop_db_watcher
_snapshot_db_mtime = snapshot_db_mtime
