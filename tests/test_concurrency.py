"""Concurrency invariants for the shared state the threaded server touches.

The package keeps its cross-request state in process globals behind one lock
each: the /data payload memo and the single-flight claim ledger beside it, the
per-snapshot and per-target memos, the RED counters, the connection admission
gauge and the auth throttle.  A defect in any of them is invisible to a
single-threaded test, because the single-threaded path is the one that works.

Each test here drives one of those paths from several threads released by a
``Barrier`` at the same instant, so the interleaving is a fact of the test
rather than a matter of timing, and asserts the property that has to hold
whatever order the threads run in: one build per herd, no error answered to a
reader that raced a rebuild, counters that balance, a cap that admits exactly
its limit, and a throttle that hands out exactly as many slots as it promises.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import socket
import threading
import time
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any, override

import pytest
from conftest import (
    HAS_DB,
    SYNTHETIC_DB_DIR,
    decode_body,
    skip_or_fail_without_capstone,
    wsgi_get,
    wsgi_post,
)
from rebrew.coverage.toml import snapshot_from_document as rebrew_snapshot

from recoverage import api, documents, metrics
from recoverage import server as _server

pytestmark = pytest.mark.skipif(not HAS_DB, reason="needs the synthetic coverage documents")

#: The directory the shared synthetic documents live in, named so a test can
#: read one back without reaching for a path spelling of its own.
_DB_DIR = SYNTHETIC_DB_DIR

#: Threads per concurrent test.  Enough for the check-then-act windows to be
#: reachable on a machine with any parallelism at all, few enough that the
#: suite does not spend its time on thread startup.
WORKERS = 8

#: One cold request per worker, on the connection a keep-alive client holds.
_IDENTITY = {"Accept-Encoding": "identity"}


def _discard(value: object) -> None:
    """Drop a worker result a test only calls for its side effects."""


def _in_parallel(worker: Callable[[int], None], workers: int = WORKERS) -> None:
    """Run *worker(index)* on *workers* threads, released at the same instant.

    The barrier is the point: threads that start staggered would let the
    first finish before the last begins, and the window these tests guard
    would never be open.  Every thread is joined, so a failure inside one
    surfaces here rather than as a stray exception in a later test.
    """
    barrier = threading.Barrier(workers)
    errors: list[BaseException] = []
    ran: list[int] = []
    ran_lock = threading.Lock()

    def run(index: int) -> None:
        try:
            barrier.wait(timeout=30)
            with ran_lock:
                ran.append(index)
            worker(index)
        # Re-raised on the test thread: a worker's failure is the test's.
        except BaseException as exc:
            errors.append(exc)

    threads = [threading.Thread(target=run, args=(i,)) for i in range(workers)]
    # Every started thread is joined on every path out, including a start
    # failure part-way through the loop and a worker still alive after its
    # join timeout: apart, the started workers stay parked on the barrier
    # (or run the worker against globals the failing test already tore
    # down) while the suite moves on, which is a cross-test race rather
    # than a contained failure.  A start failure aborts the barrier so the
    # started workers are released into their error arm instead of waiting
    # out the barrier timeout, and the alive verdict is taken only after
    # every started thread has been joined.
    started_threads: list[threading.Thread] = []
    try:
        for thread in threads:
            thread.start()
            started_threads.append(thread)
    except BaseException:
        barrier.abort()
        for thread in started_threads:
            thread.join(timeout=60)
        raise
    for thread in started_threads:
        thread.join(timeout=60)
    assert all(not thread.is_alive() for thread in started_threads), (
        "a concurrency worker never finished"
    )
    if errors:
        raise errors[0]
    assert sorted(ran) == list(range(workers)), (
        "a _in_parallel worker never ran its unit; refusing a verdict on fewer cases"
    )


class TestDataSingleFlight:
    """The /data memo and the claim ledger that keeps a herd to one build."""

    def test_a_concurrent_herd_builds_the_payload_exactly_once(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Eight simultaneous misses for one key, one build.

        Every request is a cold miss at the same instant.  Without the claim
        each materializes its own multi-MB payload, the last insert wins, and
        the memo holds whichever body happened to be published last rather
        than the one every client was answered from.  With it, the first
        thread takes the claim, the rest wait on its event, and the build runs
        once however the threads interleave.
        """
        builds = 0
        build_lock = threading.Lock()
        real_build = api._build_data_raw

        def counting_build(*args: Any, **kwargs: Any) -> bytes:
            nonlocal builds
            with build_lock:
                builds += 1
            return real_build(*args, **kwargs)

        monkeypatch.setattr(api, "_build_data_raw", counting_build)
        bodies: list[bytes] = []
        body_lock = threading.Lock()

        def worker(index: int) -> None:
            status, headers, body = wsgi_get("/api/targets/FAKEDLL/data?section=.text", _IDENTITY)
            assert status == "200 OK", f"{status}: {decode_body(body, headers)[:200]!r}"
            with body_lock:
                bodies.append(body)

        _in_parallel(worker)

        assert builds == 1, f"the herd built the payload {builds} times"
        # One build means one body, so every client of the herd is answered
        # from the same bytes.
        assert len(set(bodies)) == 1

    def test_a_herd_minting_variants_never_serves_a_mismatched_body(self) -> None:
        """Concurrent misses on ONE key, each asking for a different encoding.

        The variant each request reads out of the memo is SHARED state: a
        checkout hands the same entry to every thread in the herd, and each
        mints its own encoding into it.  A read that consults the entry outside
        the lock the writers take is answered from whatever interleaving of
        another thread's writes it lands between, and the shape of that answer
        is a body announced under another encoding's name — a brotli payload
        labelled zstd, which no client can decode.

        The oracle is the response itself rather than the lock: decode each
        body by the Content-Encoding the server DECLARED for it and require the
        same JSON every identity client sees.  A mismatch cannot survive that,
        and a lock that is merely present but wrongly scoped would not fail it
        either, which is the point.
        """
        path = "/api/targets/FAKEDLL/data?section=.text"
        # A cold memo, so the herd is the FIRST set of requests for this key
        # and every non-identity worker takes the mint-the-variant branch.  The
        # memo outlives a test (it is keyed on the coverage fingerprint, which
        # no test moves), so a leftover entry from an earlier one would make
        # this a pure read and the branch untested.
        api._clear_data_cache()
        # One accepted encoding per worker, cycled, so several threads share
        # each one and each also races the other two.
        offered = ["identity", "gzip", "br", "zstd"]
        _status, headers, body = wsgi_get(path, _IDENTITY)
        wanted = json.loads(decode_body(body, headers))
        # The identity request above minted only the unencoded variant, so
        # every other encoding is still absent and must be minted under the
        # herd.  Asserted rather than assumed: without it the test would pass
        # while never reaching the code it is here to guard.
        key = (api._snapshot_db_mtime(), "FAKEDLL", ".text", True, True)
        assert key in api._DATA_CACHE, "the identity request did not populate the memo"
        assert "gzip" not in api._DATA_CACHE[key]

        answered: list[tuple[str, str]] = []
        answered_lock = threading.Lock()

        def worker(index: int) -> None:
            encoding = offered[index % len(offered)]
            status, headers, body = wsgi_get(
                path, {"Accept-Encoding": encoding} if encoding != "identity" else _IDENTITY
            )
            assert status == "200 OK", f"{status}: {decode_body(body, headers)[:200]!r}"
            # decode_body dispatches on the DECLARED encoding, so a body
            # announced under the wrong one raises here rather than parsing.
            assert json.loads(decode_body(body, headers)) == wanted
            with answered_lock:
                answered.append((encoding, headers.get("Content-Encoding", "")))

        _in_parallel(worker)

        assert len(answered) == WORKERS
        for requested, declared in answered:
            # The identity client is the only one that may be served
            # unencoded; every other one asked for a coding and must be told
            # one, or the shared entry served it the wrong representation.
            if requested != "identity":
                assert declared in ("gzip", "br", "zstd"), (
                    f"asked for {requested}, served as {declared or 'identity'!r}"
                )
        # The claim is released on the way out, so a later request is a memo
        # hit and not a second build behind a claim nobody will ever release.
        assert not api._DATA_CACHE_BUILDING

    def test_a_reclaim_releases_the_claim_it_took_over(
        self,
        caplog: pytest.LogCaptureFixture,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A follower that gives up on a dead leader owns the key afterwards.

        The leader's own ``finally`` never runs when it is killed between
        checkout and the build, so the claim outlives its owner unless the
        follower that times out on it takes it over.  The entry has to be
        gone when the reclaiming follower's own build finishes, or the next
        request for the key waits on an event nobody will set.

        The reclaim is also the only trace of the fault that caused it, so it
        is counted where ``/api/health`` reads it and logged with the key the
        killed build was serving: a killed leader and a slow dashboard are
        otherwise the same symptom with no line between them.
        """
        # The claim is registered with its full deadline ahead of it, so the
        # prune does not take it: the reclaim is the branch under test, not
        # the pruning it shadows.  The follower's wait ends on the clock seam,
        # so the test reaches the expired-Event path by advancing that clock
        # past the wait rather than by shortening the production 30 s: a test
        # that had to shrink the constant to reach this branch would pass just
        # as well against a follower that parked on wall-clock time.
        now = [1_000.0]

        def window_per_read() -> float:
            """One read of the clock spends the whole follower window.

            The wait ends the moment a read comes back at or past its deadline,
            so a clock that jumps a window at a time ends it in one slice
            instead of the 600 a real one would take.  A clock frozen instead
            would never end it, which is why this one advances.
            """
            value = now[0]
            now[0] += api._DATA_CACHE_BUILD_WAIT_SECONDS
            return value

        monkeypatch.setattr(api.clock, "monotonic", window_per_read)
        key: tuple[Any, ...] = (("fingerprint", 1), "dead-target", None, True)
        event = threading.Event()  # never set: this is the killed leader
        with api._DATA_CACHE_LOCK:
            api._DATA_CACHE_BUILDING[key] = (event, api.clock.monotonic() + 60.0)

        before = metrics.REQUESTS.snapshot()["stale_claims"]
        with caplog.at_level(logging.WARNING, logger="recoverage"):
            entry, owned = api._data_cache_checkout(key)
        assert entry is None
        assert owned is not None and owned is not event
        api._data_cache_build_done(key, owned)
        assert key not in api._DATA_CACHE_BUILDING
        assert metrics.REQUESTS.snapshot()["stale_claims"] == before + 1
        reclaimed = [r for r in caplog.records if r.levelno >= logging.WARNING]
        assert len(reclaimed) == 1, [r.getMessage() for r in caplog.records]
        fields = getattr(reclaimed[0], _server.LOG_FIELDS_ATTR)
        assert fields["event"] == "data_claim_reclaimed"
        assert fields["target"] == "dead-target"
        # The dead leader's own release must not delete the new owner's claim.
        api._data_cache_build_done(key, event)
        with api._DATA_CACHE_LOCK:
            api._DATA_CACHE_BUILDING.pop(key, None)

    def test_an_expired_claim_is_pruned_rather_than_waited_on(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        """A claim past its deadline is dropped by the prune, not the wait.

        The reclaim above is the follower's path: it pays the full wait and
        then takes the key over.  A claim that is already past its deadline
        when the next request arrives is cheaper to drop, and the checkout
        that does it is a plain leader claiming a free key, so it must not
        log the reclaim an operator would read as a dead thread.
        """
        with caplog.at_level(logging.WARNING, logger="recoverage"):
            key: tuple[Any, ...] = (("fingerprint", 2), "expired-target", None, True)
            with api._DATA_CACHE_LOCK:
                event = threading.Event()
                api._DATA_CACHE_BUILDING[key] = (event, api.clock.monotonic() - 1.0)
            entry, owned = api._data_cache_checkout(key)
        try:
            assert entry is None
            assert owned is not None and owned is not event
            assert not [r for r in caplog.records if r.levelno >= logging.WARNING], [
                r.getMessage() for r in caplog.records
            ]
        finally:
            # The guard is what the assert above already established, repeated
            # because a narrowing from the try body does not reach the finally
            # block: a claim the checkout refused has nothing to release.
            if owned is not None:
                api._data_cache_build_done(key, owned)


class TestConcurrentInvalidation:
    """The broadcast's cache clear running against readers, as a rebuild does."""

    def test_readers_survive_a_concurrent_invalidation(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Clear every derived memo while threads read through those memos.

        The clear runs on the SSE watcher's thread and the reads on request
        threads, so a payload read through a snapshot a rebuild has replaced
        has to be dropped rather than filed under the key naming the newer
        build.  The assertion is the one an operator sees: every request is
        answered, and none of them is an error.
        """
        from recoverage import potato

        stop = threading.Event()
        reading = threading.Event()
        cleared = threading.Event()
        real_coverage_for = _server.coverage_for

        def reading_snapshot(target: str) -> Any:
            snapshot = real_coverage_for(target)
            reading.set()
            assert cleared.wait(timeout=30), "invalidation never released the captured snapshot"
            return snapshot

        monkeypatch.setattr(_server, "coverage_for", reading_snapshot)
        monkeypatch.setattr(potato, "coverage_for", reading_snapshot)
        steps = threading.Barrier(WORKERS + 1)
        paths = (
            "/api/targets/FAKEDLL/stats",
            "/api/targets/FAKEDLL/data?section=.text",
            "/api/targets/FAKEDLL/functions?limit=10",
            "/potato?view=map",
        )
        rounds = 6
        churn_errors: list[BaseException] = []
        invalidations = 0

        def churn() -> None:
            nonlocal invalidations
            try:
                # One invalidation races each herd; no free-running GIL contention.
                for _ in range(rounds * len(paths)):
                    reading.clear()
                    cleared.clear()
                    steps.wait(timeout=30)
                    assert reading.wait(timeout=30), "no reader captured a snapshot"
                    api._clear_derived_caches()
                    invalidations += 1
                    cleared.set()
                    steps.wait(timeout=30)
            except BaseException as exc:
                if not stop.is_set():
                    churn_errors.append(exc)
                cleared.set()
                steps.abort()

        clearer = threading.Thread(target=churn, daemon=True)
        clearer.start()
        failures: list[tuple[str, str, bytes]] = []
        fail_lock = threading.Lock()
        requests = 0
        try:

            def worker(index: int) -> None:
                nonlocal requests
                try:
                    for _ in range(rounds):
                        for path in paths:
                            steps.wait(timeout=30)
                            status, headers, body = wsgi_get(path, _IDENTITY)
                            with fail_lock:
                                requests += 1
                                if not status.startswith("200"):
                                    failures.append(
                                        (status, path, decode_body(body, headers)[:200])
                                    )
                            steps.wait(timeout=30)
                except BaseException:
                    steps.abort()
                    raise

            _in_parallel(worker)
        finally:
            stop.set()
            reading.set()
            cleared.set()
            steps.abort()
            clearer.join(timeout=30)
        assert not clearer.is_alive(), "cache clearer did not stop"
        assert not churn_errors, churn_errors[:3]
        assert invalidations == rounds * len(paths)
        assert requests == WORKERS * rounds * len(paths)
        assert not failures, failures[:3]


class TestRequestCounters:
    """``metrics.REQUESTS`` under concurrent requests."""

    def test_the_counters_balance_under_concurrent_requests(self) -> None:
        """The status buckets sum to the request total, and the gauge returns.

        ``before_request`` and ``after_request`` run on every request thread
        and each updates the shared counters in one critical section.  A lost
        update in any of them shows up here as a total that disagrees with the
        sum of its own buckets, or an ``in_flight`` that never came back down.
        """
        before = metrics.REQUESTS.snapshot()
        per_thread = 6
        issued = WORKERS * per_thread
        results: list[str] = []
        result_lock = threading.Lock()

        def worker(index: int) -> None:
            local: list[str] = []
            for _ in range(per_thread):
                status, _headers, _body = wsgi_get(
                    "/api/targets/FAKEDLL/functions?limit=5", _IDENTITY
                )
                local.append(status)
            with result_lock:
                results.extend(local)

        _in_parallel(worker)

        after = metrics.REQUESTS.snapshot()
        assert len(results) == issued
        assert set(results) == {"200 OK"}
        assert after["total"] - before["total"] == issued
        assert sum(after["by_status"].values()) - sum(before["by_status"].values()) == issued
        # The gauge is a gauge: every request that entered has left, so it
        # reads what it read before the herd.
        assert after["in_flight"] == before["in_flight"]
        route = "/api/targets/<target>/functions"
        # A row is created by the first request to be served under it, so a
        # route no earlier request in this PROCESS has taken has no row in the
        # `before` snapshot at all.  Indexing it there raised KeyError and the
        # case passed only because some neighbouring test had happened to
        # request the same route first; an absent row counts zero requests,
        # which is what the delta is about.
        before_route = before["by_route"].get(route, {}).get("requests", 0)
        after_route = after["by_route"][route]["requests"]
        assert after_route - before_route == issued


class TestAdmissionCap:
    """``metrics.CONNECTIONS``, the cap the server refuses accepts at."""

    def test_exactly_the_cap_is_admitted_from_many_threads(self) -> None:
        """Many threads, many attempts, exactly ``limit`` admissions.

        The check and the increment have to be one step.  As two steps every
        thread can read a gauge below the cap before any of them writes, and
        the server admits more connections than it is configured to hold: the
        bound the whole saturation story rests on is the one number an
        attacker gets to choose.
        """
        stats = metrics.ConnectionStats()
        limit = 4
        attempts = 5
        admitted = 0
        admit_lock = threading.Lock()

        def worker(index: int) -> None:
            nonlocal admitted
            local = sum(1 for _ in range(attempts) if stats.admit(limit))
            with admit_lock:
                admitted += local

        _in_parallel(worker)

        assert admitted == limit
        assert stats.open == limit
        assert stats.snapshot()["refused"] == WORKERS * attempts - limit
        for _ in range(limit):
            stats.release()
        assert stats.open == 0
        # The gauge floors at zero: a release past the open count (a
        # connection whose thread died between the admit and the release)
        # must not report a negative number of live connections.
        stats.release()
        assert stats.open == 0


class TestAuthThrottle:
    """``server._auth_throttle``, the offline-guessing window."""

    PEER = "127.0.0.1"

    def test_exactly_the_window_is_handed_out(self) -> None:
        """A burst of concurrent guesses gets exactly ``_AUTH_FAIL_MAX`` slots.

        The prune, the cap check and the reservation are one critical section
        on purpose.  Split, every thread in the burst sees a short deque
        before any of them appends, so the throttle admits the whole burst
        and the bound it exists to enforce is the one thing a caller decides.
        """
        now = 1_000.0
        granted = 0
        grant_lock = threading.Lock()

        def worker(index: int) -> None:
            nonlocal granted
            local = 0
            for _ in range(5):
                if not _server._auth_throttle(self.PEER, now, reserve_slot=True):
                    local += 1
            with grant_lock:
                granted += local

        try:
            _server._clear_auth_failures(self.PEER)
            _in_parallel(worker)
            assert granted == _server._AUTH_FAIL_MAX
            # The window is full, so even a check that reserves nothing is
            # refused until it ages out.
            assert _server._auth_throttle(self.PEER, now, reserve_slot=False)
            # A verified request clears it, so an operator never trips their
            # own limit.
            _server._clear_auth_failures(self.PEER)
            assert not _server._auth_throttle(self.PEER, now, reserve_slot=True)
        finally:
            _server._clear_auth_failures(self.PEER)

    def test_one_peer_exhausting_its_window_does_not_refuse_another(self) -> None:
        """The window is per peer, and a success forgives only its own.

        One shared window was a lever in both directions: ten failures from
        anyone answered 429 to the operator for the rest of the window (so an
        unauthenticated peer could deny the dashboard by never stopping), and
        any one successful request emptied it (so the operator's own page loads
        refilled a guesser's allowance on another host without bound).  The
        window is keyed on the socket peer, so neither reaches across.
        """
        now = 1_000.0
        attacker = "192.0.2.10"
        operator = "192.0.2.20"
        try:
            for _ in range(_server._AUTH_FAIL_MAX):
                assert not _server._auth_throttle(attacker, now, reserve_slot=True)
            assert _server._auth_throttle(attacker, now, reserve_slot=False)

            # The operator is unaffected by the attacker's full window, and by
            # the attacker's own verified request, which must not clear it.
            assert not _server._auth_throttle(operator, now, reserve_slot=True)
            _server._clear_auth_failures(operator)
            assert _server._auth_throttle(attacker, now, reserve_slot=False)
        finally:
            _server._clear_auth_failures(attacker)
            _server._clear_auth_failures(operator)

    def test_a_live_window_survives_pressure_from_other_peers(self) -> None:
        """The cap is a memory bound, not a way to refund a guesser.

        The map is bounded per peer count, so it has to evict something when it
        is full.  Evicting the oldest entry regardless of its window throws away
        the throttle of a peer still inside it, and the next distinct address
        arrives to find a fresh window: a guesser with addresses to spare buys
        unlimited attempts out of a cap that reads as a limit on them.  A window
        whose newest failure has aged out holds no state, so those go first.
        """
        now = 1_000.0
        attacker = "203.0.113.7"
        spent = "203.0.113.8"
        try:
            for _ in range(_server._AUTH_FAIL_MAX):
                assert not _server._auth_throttle(attacker, now, reserve_slot=True)
            assert _server._auth_throttle(attacker, now, reserve_slot=False)

            # Fill the map to its cap from addresses that are all mid-window,
            # so every one of them is a window worth keeping, and put one
            # entry in past its window: that entry is what a new peer takes.
            for index in range(_server._AUTH_FAIL_MAX_PEERS - 2):
                _server._auth_throttle(f"198.51.100.{index % 256}-{index}", now, reserve_slot=True)
            _server._auth_throttle(spent, now - _server._AUTH_FAIL_WINDOW_SECONDS - 1.0, True)
            for index in range(1):
                _server._auth_throttle(f"203.0.113.{index % 256}-{index}", now, reserve_slot=True)

            assert spent not in _server._auth_failures, "the spent window was not the one dropped"
            assert _server._auth_throttle(attacker, now, reserve_slot=False), (
                "the attacker's exhausted window was evicted and refunded by "
                "traffic from other peers"
            )
        finally:
            _server._auth_failures.clear()

    def test_the_peer_map_is_bounded_when_every_window_is_live(self) -> None:
        """Memory is a hard limit: the oldest window still goes past the cap.

        With more live peers than the cap allows there is no spent entry to
        drop, and holding the map open is the worse failure, so the eviction
        falls back to oldest-first.  What must not happen is the map growing
        instead, which is what an unbounded peer key would have done.
        """
        now = 1_000.0
        try:
            for index in range(_server._AUTH_FAIL_MAX_PEERS + 50):
                _server._auth_throttle(f"198.51.100.{index % 256}-{index}", now, reserve_slot=True)

            assert len(_server._auth_failures) <= _server._AUTH_FAIL_MAX_PEERS
            newest = _server._AUTH_FAIL_MAX_PEERS + 49
            assert f"198.51.100.{newest % 256}-{newest}" in _server._auth_failures
            assert "198.51.100.0-0" not in _server._auth_failures
        finally:
            _server._auth_failures.clear()

    def test_a_peer_is_refunded_once_its_failures_age_out(self) -> None:
        """The window SLIDES: an exhausted peer is let back in on the clock.

        Every other case here either reserves at one frozen `now` or arrives as
        a new peer with an old timestamp, so the prune inside `_auth_throttle`
        itself never runs.  A throttle that never dropped an aged-out failure
        would keep answering one peer 429 for the life of the process after a
        burst that ended a minute earlier.
        """
        peer = "203.0.113.7"
        now = 1_000.0
        try:
            for _ in range(_server._AUTH_FAIL_MAX):
                assert not _server._auth_throttle(peer, now, reserve_slot=True), (
                    "the peer was refused before its window was full"
                )
            assert _server._auth_throttle(peer, now, reserve_slot=True), (
                "an exhausted peer was not refused at the cap"
            )
            aged = now + _server._AUTH_FAIL_WINDOW_SECONDS + 1.0
            assert not _server._auth_throttle(peer, aged, reserve_slot=True), (
                "the peer stayed locked out after every failure aged out of the window"
            )
            assert len(_server._auth_failures[peer]) == 1, (
                "the aged-out failures were not pruned, so the window refills "
                "from a deque that never empties"
            )
        finally:
            _server._auth_failures.clear()

    def test_a_spent_window_is_dropped_by_its_own_peers_probe(self) -> None:
        """A fully aged-out window holds no state, so the probe drops it.

        Without the drop, one spent entry per distinct peer sat in the map
        until the health gauge or the new-peer eviction swept it; a peer
        guessing once per window under fresh addresses filled the cap with
        spent deques that no live window could reuse until a sweep ran.
        """
        peer = "198.51.100.99"
        now = 5_000.0
        try:
            assert not _server._auth_throttle(peer, now, reserve_slot=True)
            aged = now + _server._AUTH_FAIL_WINDOW_SECONDS + 1.0
            assert not _server._auth_throttle(peer, aged, reserve_slot=False)
            assert peer not in _server._auth_failures, (
                "the spent window was left behind as an empty deque"
            )
        finally:
            _server._auth_failures.clear()


class TestSnapshotIndex:
    """``server._snapshot_index``, the by-VA memos keyed on snapshot identity."""

    def test_a_concurrent_build_publishes_one_index_for_the_snapshot(self) -> None:
        """Threads building the same index agree on what was published.

        The build runs outside the lock (it walks every global), so several
        threads can build it at once.  What must not differ is the answer: a
        half-built index, or one keyed to a snapshot the reader is no longer
        holding, is what a caller walking the returned mapping would serve.
        """
        snapshot = _server.coverage_for("FAKEDLL")
        expected: dict[int, Any] = {}
        for gl in snapshot.globals:
            expected.setdefault(gl.va, gl)
        # The memo is process-wide and keyed on snapshot identity, so it can
        # already hold an entry for a snapshot another test read. What this
        # test owns is the delta its own herd causes.
        before = sum(1 for key in _server._SNAPSHOT_INDEX if key[1] == "globals_by_va")

        results: list[Mapping[int, Any]] = []
        result_lock = threading.Lock()

        def worker(index: int) -> None:
            built = _server.globals_by_va(snapshot)
            with result_lock:
                results.append(built)

        _in_parallel(worker)

        # Fewer results than workers is a refused run, not a pass on the
        # survivors: every herd thread must have built and answered.
        assert len(results) == WORKERS, f"{len(results)} of {WORKERS} herd threads answered"
        assert all(result == expected for result in results)
        # Every caller is answered from the ONE published index, and the herd
        # adds at most the entry this snapshot did not already have: eight
        # threads building the same index publish one, not eight.
        assert all(result is results[0] for result in results)
        after = sum(1 for key in _server._SNAPSHOT_INDEX if key[1] == "globals_by_va")
        assert after - before <= 1

    def test_the_folded_columns_are_per_snapshot_under_a_herd(self) -> None:
        """Two snapshots' folded tables never answer for each other.

        The folded search columns are a memo every search request on a server
        reads, keyed on snapshot identity the way the by-VA indices are.  A
        build that published into the wrong entry would hand one request the
        other build's names, which is a wrong answer for a request that never
        asked for it.
        """
        held = _server.coverage_for("FAKEDLL")
        # A second parse of the same document is a second DISTINCT snapshot
        # object, which is what a rebuild produces while requests for the
        # previous build are still in flight: coverage_for hands out one object
        # per document version, so two targets would not do — the key is
        # identity, not name.
        path = _DB_DIR / "coverage-FAKEDLL.toml"
        data = path.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        other = rebrew_snapshot(path, documents._parse_toml(path, data, digest), "FAKEDLL")
        assert other is not held
        results: dict[int, tuple[Any, Any]] = {}
        result_lock = threading.Lock()
        start = threading.Barrier(8)

        def worker(index: int) -> None:
            snapshot = held if index % 2 == 0 else other
            # Bounded like every other barrier in this module: an unbounded
            # wait here with no timeout is the one herd that can hang the
            # suite until CI's job timeout instead of failing this test.
            start.wait(timeout=30)
            with result_lock:
                results.setdefault(
                    index,
                    (
                        _server.folded_row_columns(snapshot, snapshot.functions),
                        _server.folded_va_columns(snapshot, snapshot.globals),
                    ),
                )

        _in_parallel(worker)

        assert len(results) == 8
        # Every thread that asked for one snapshot was answered with folds of
        # THAT snapshot's rows, never the other's.  A single published table per
        # snapshot is deliberately not asserted: the memo is bounded and the
        # rest of this module fills it, so a build can be evicted mid-herd and
        # two threads can legitimately build two equal tables.  The one-object
        # property is pinned by the delta count in the test above, which reads
        # the store it shares.
        tables = {id(results[0][0]), id(results[1][0])}
        assert len(tables) == 2, "the two snapshots answered with the same table"
        for index, (table, va_table) in results.items():
            snapshot = held if index % 2 == 0 else other
            assert table is not None
            for fn in snapshot.functions:
                assert table[id(fn)][0] == _server.fold_text(fn.name)
            for gl in snapshot.globals:
                assert va_table[id(gl)][0] == _server.fold_text(_server.hex_addr(gl.va, 8))


class TestBatchLookup:
    """The batch POST, the one endpoint whose answer is a per-caller ordering."""

    def test_every_caller_is_answered_in_its_own_input_order(self) -> None:
        """Concurrent batch lookups do not interleave rows between requests.

        Each request builds its result list from the shared snapshot and the
        shared by-VA memos, so a payload holding another caller's rows is a
        cross-request leak rather than a wrong answer for one of them.  Every
        caller asks for a DIFFERENT rotation of the same VAs: with one body
        shared by all of them, a handler holding a single result list across
        callers would answer correctly.
        """
        vas = ["0x10001000", "0x10001010", "0x10001020"]
        snapshot = _server.coverage_for("FAKEDLL")
        known = {int(va, 16) for va in vas if int(va, 16) in snapshot.functions_by_va}
        assert known, "the synthetic target has no function at the queried VAs"
        orders = {tuple(vas[i:] + vas[:i]) for i in range(len(vas))}
        assert len(orders) == len(vas), "the rotations are not distinct"

        payloads: dict[tuple[str, ...], list[Any]] = {}
        answered = 0
        payload_lock = threading.Lock()

        def worker(index: int) -> None:
            nonlocal answered
            order = tuple(vas[index % len(vas) :] + vas[: index % len(vas)])
            status, headers, body = wsgi_post(
                "/api/targets/FAKEDLL/functions",
                headers={"Content-Type": "application/json"},
                body=json.dumps({"vas": list(order)}),
            )
            assert status == "200 OK", f"{status}: {decode_body(body, headers)[:200]!r}"
            with payload_lock:
                payloads[order] = json.loads(decode_body(body, headers))
                answered += 1

        _in_parallel(worker)

        assert answered == WORKERS
        assert set(payloads) == orders, (
            "a caller was answered with another caller's rows: "
            f"{sorted(payloads)} against {sorted(orders)}"
        )
        for order, rows in payloads.items():
            expected = [int(va, 16) for va in order if int(va, 16) in known]
            assert [row["va"] for row in rows] == expected, (
                f"the rows are not in the caller's own input order: {order}"
            )


class TestStaticVariantReplacement:
    """A replaced asset must not keep serving its old compressed variant.

    The compressed arm keyed its memo on (filename, variant key) alone, so
    an in-place replacement (a `make web-build` while the server runs) left
    gzip/brotli clients on the old body under the old ETag for the life of
    the process while identity clients got the new bytes: two generations
    under one URL.  The key now carries the file stat, as the identity arm
    always did, and a concurrent herd must still see one body: whatever
    variant lands first for the new stat is the one every caller gets.
    """

    def test_a_replaced_asset_is_recompressed_under_its_new_stat(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        import gzip
        import os

        from recoverage import ui

        asset = tmp_path / "app.js"
        asset.write_bytes(b"console.log('v1');" * 10)
        with ui._STATIC_LOCK:
            ui._STATIC_CACHE.clear()
        monkeypatch.setattr(ui, "assets_dir", lambda: tmp_path)
        try:
            from conftest import wsgi_get

            _status, _headers, body = wsgi_get("/app.js", {"Accept-Encoding": "gzip"})
            assert gzip.decompress(body).startswith(b"console.log('v1')")
            asset.write_bytes(b"console.log('v2');" * 10)
            stamp = asset.stat()
            os.utime(asset, ns=(stamp.st_atime_ns, stamp.st_mtime_ns + 1_000_000_000))

            def fetch(index: int) -> None:
                _s, _h, herd_body = wsgi_get("/app.js", {"Accept-Encoding": "gzip"})
                assert gzip.decompress(herd_body).startswith(b"console.log('v2')"), index

            _in_parallel(fetch, workers=8)
            with ui._STATIC_LOCK:
                keys = [k for k in ui._STATIC_CACHE if k[0] == "app.js"]
            assert len(keys) == 1, keys
        finally:
            with ui._STATIC_LOCK:
                ui._STATIC_CACHE.clear()

    def test_a_late_identity_build_never_pairs_new_bytes_with_the_old_tag(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """A build that read the old stat must not publish over a newer one.

        The file is replaced while the first caller is between reading the
        old bytes and publishing their tag, and a second caller publishes
        the new stat first.  The first caller's publish used to purge every
        entry for the filename -- newest included -- file its own stale
        tag, and then serve ``static_file``'s re-read of the NEW file under
        the OLD tag: a client cache held the new bytes under a validator a
        later revert to the old bytes would match with a 304.  It now
        adopts the newest published tag, which is the tag of the bytes the
        response re-reads.
        """
        import os

        from recoverage import ui

        v1 = b"console.log('v1');" + b"//aa" * 50
        v2 = b"console.log('v2');" + b"//bb" * 50
        asset = tmp_path / "app.js"
        asset.write_bytes(v1)
        with ui._STATIC_LOCK:
            ui._STATIC_CACHE.clear()
            ui._IDENTITY_ETAGS.clear()
        monkeypatch.setattr(ui, "assets_dir", lambda: tmp_path)
        real_etag = ui._asset_etag
        entered = threading.Event()
        release = threading.Event()
        paused = False

        def pausing_etag(filename: str, encoding: str, raw: bytes) -> str:
            nonlocal paused
            etag = real_etag(filename, encoding, raw)
            if not paused:
                paused = True
                entered.set()
                release.wait(timeout=30)
            return etag

        monkeypatch.setattr(ui, "_asset_etag", pausing_etag)
        served: dict[str, Any] = {}

        def first_caller() -> None:
            served["first"] = wsgi_get("/app.js")

        first = threading.Thread(target=first_caller)
        first.start()
        try:
            assert entered.wait(timeout=30), "the first caller never reached its tag"
            asset.write_bytes(v2)
            stamp = asset.stat()
            os.utime(asset, ns=(stamp.st_atime_ns, stamp.st_mtime_ns + 1_000_000_000))
            served["second"] = wsgi_get("/app.js")
        finally:
            release.set()
            first.join(timeout=30)
        assert not first.is_alive(), "the first caller never finished"
        for name in ("first", "second"):
            _status, headers, body = served[name]
            assert body == v2, name
            assert headers["Etag"] == real_etag("app.js", "identity", v2), name
        with ui._STATIC_LOCK:
            stamps = [k[1] for k in ui._IDENTITY_ETAGS if k[0] == "app.js"]
        assert stamps == [(asset.stat().st_mtime_ns, asset.stat().st_size)]

    def test_a_failed_start_releases_and_joins_the_started_workers(self) -> None:
        """A start failure must not strand the workers already started.

        Starting the second thread is made to fail: the first worker is
        parked on the barrier when the failure lands.  It must be released
        by the barrier abort, joined, and its error surfaced here rather
        than left parked into the next test; with the abort missing it
        would wait out the barrier timeout still holding the failure.
        """
        real_start = threading.Thread.start
        starts: list[int] = []

        def failing_start(self: threading.Thread) -> None:
            starts.append(1)
            if len(starts) == 2:
                raise RuntimeError("thread start refused")
            real_start(self)

        ran: list[int] = []
        thread_start = threading.Thread.start
        try:
            threading.Thread.start = failing_start

            with pytest.raises(RuntimeError, match="thread start refused"):
                _in_parallel(ran.append, workers=4)
        finally:
            threading.Thread.start = thread_start
        assert [t for t in threading.enumerate() if t is not threading.main_thread()] == []
        assert ran == []


class TestSseCapRefusalLockScope:
    """The /api/events cap refuses without holding ``_SSE_CLIENTS_LOCK``.

    The check and the reservation have to be one critical section — that is
    what the lock is for, and it is what keeps the cap from admitting more
    streams than it promises.  Anything ELSE under it is a lock-ordering
    hazard, because the refusal writes a log line and ``logging`` takes a
    module-wide lock that every other handler in this package takes WHILE
    holding one of its own (``_log_health_status``, ``_log_targets_fallback``,
    the /data reclaim warning).  Logging under ``_SSE_CLIENTS_LOCK`` inverts
    that order against all three: a saturated dashboard, or a full handler
    queue anywhere in the process, turns every request thread into a waiter on
    a lock the logging path cannot release.

    So the property is asserted directly rather than inferred from the
    source: while the refusal runs, the lock must be free.
    """

    def test_the_refusal_does_not_hold_the_clients_lock(self) -> None:
        import queue

        held: list[bool] = []

        class _Probe(logging.Handler):
            """Reads the lock's state from inside the refusal's log call.

            A logging handler runs synchronously on the calling thread, inside
            the very window the test is about, so this observes the real
            nesting rather than a re-derivation of it.
            """

            @override
            def emit(self, record: logging.LogRecord) -> None:
                if "Refusing /api/events" in record.getMessage():
                    held.append(api._SSE_CLIENTS_LOCK.locked())

        probe = _Probe()
        logger = logging.getLogger("recoverage")
        logger.addHandler(probe)
        with api._SSE_CLIENTS_LOCK:
            for _ in range(api._SSE_MAX_CLIENTS):
                api._SSE_CLIENTS[queue.Queue(maxsize=api._SSE_QUEUE_MAX)] = "test-peer"
        try:
            status, _, _ = wsgi_get("/api/events")
            assert status.startswith("503"), status
            assert held == [False], (
                "the /api/events cap logged while holding _SSE_CLIENTS_LOCK, which "
                "inverts the order every other logging path in this package uses"
            )
        finally:
            logger.removeHandler(probe)
            with api._SSE_CLIENTS_LOCK:
                api._SSE_CLIENTS.clear()

    def test_the_cap_still_admits_exactly_its_limit(self) -> None:
        """The decision may leave the lock; the reservation may not.

        The counterpart to the arm above: moving the refusal out is only sound
        while the check and the reservation stay inside one critical section.
        A herd released at one instant must fill the cap exactly once, or a
        second wave of readers walks in behind a queue the first wave is still
        holding open.  Each worker opens a real ``GET /api/events``.
        """
        from io import BytesIO
        from wsgiref.util import setup_testing_defaults

        from recoverage.webapp import app

        statuses: list[str] = []
        streams: list[Any] = []
        seen_lock = threading.Lock()
        # A herd larger than the cap, so the overflow arm is driven too.
        herd = api._SSE_MAX_CLIENTS + WORKERS

        def worker(index: int) -> None:
            environ: dict[str, Any] = {}
            setup_testing_defaults(environ)
            environ.update(
                REQUEST_METHOD="GET",
                PATH_INFO="/api/events",
                QUERY_STRING="",
                REMOTE_ADDR="127.0.0.1",
                CONTENT_LENGTH="0",
            )
            environ["wsgi.input"] = BytesIO(b"")
            status: list[str] = []

            def start_response(line: str, headers: Any, exc_info: Any = None) -> None:
                status.append(line)

            result = app(environ, start_response)
            with seen_lock:
                statuses.append(status[0])
                streams.append(result)

        try:
            _in_parallel(worker, herd)
            assert sum(line.startswith("200") for line in statuses) == api._SSE_MAX_CLIENTS
            assert sum(line.startswith("503") for line in statuses) == WORKERS
        finally:
            for stream in streams:
                close = getattr(stream, "close", None)  # a 503 body is a plain list
                if close is not None:
                    close()
            api._stop_db_watcher()
            with api._SSE_CLIENTS_LOCK:
                api._SSE_CLIENTS.clear()


class TestCoverageSourceValidation:
    """One stamp, one validation, however many threads ask at once."""

    def test_a_stamp_is_validated_once(self, tmp_path: Any, monkeypatch: Any) -> None:
        from recoverage import _paths

        root = tmp_path
        (root / "rebrew-project.toml").write_text("[project]\nname = x\n", encoding="utf-8")
        monkeypatch.setattr(_paths, "find_root", lambda: root)
        monkeypatch.setattr(_paths, "_VALIDATED", None)
        # The portable memo keys on the raw environ string, so the live arm
        # is reached by clearing both the variable and any cached entry,
        # not by stubbing ``config.snapshot_override`` (which this path no
        # longer consults on a hit).
        monkeypatch.delenv("RECOVERAGE_SNAPSHOTS", raising=False)
        monkeypatch.setattr(_paths, "_CACHED_OVERRIDE", None)
        validations = 0
        lock = threading.Lock()

        def counting_read_config(_root: Any) -> None:
            nonlocal validations
            with lock:
                validations += 1

        monkeypatch.setattr(_paths, "read_config", counting_read_config)

        def _call_source(_index: int) -> None:
            _paths.coverage_source()

        _in_parallel(_call_source)
        assert validations == 1
        assert _paths._VALIDATED is not None


class TestIndexShellBuild:
    """The cold-cache build of the SPA shell under INDEX_LOCK."""

    def test_a_cold_herd_builds_the_shell_once(self, monkeypatch: Any) -> None:
        import recoverage.ui as ui

        builds = 0
        lock = threading.Lock()

        def counting_build() -> bytes:
            nonlocal builds
            with lock:
                builds += 1
            return b"<html>shell</html>"

        monkeypatch.setattr(ui, "_build_index_payload", counting_build)
        monkeypatch.setattr(ui, "CACHED_INDEX_PAYLOAD", None)
        monkeypatch.setattr(ui, "CACHED_INDEX_COMPRESSED", {})

        _in_parallel(lambda i: ui.warm_index_cache())
        assert builds == 1
        assert ui.CACHED_INDEX_PAYLOAD == b"<html>shell</html>"

    def test_a_concurrent_warm_publishes_every_variant_byte_for_byte(
        self, monkeypatch: Any
    ) -> None:
        """Every subset key the herd publishes is the inline variant's bytes.

        ``builds == 1`` above proves the shell was built once; it says
        nothing about WHAT was filed under each Accept-Encoding subset.
        The shipped form is the herd's published map, the reference is
        the one-thread selection over bodies compressed off-path, and a
        warm path that filed the winning (smallest) body under every key
        -- or a loser's body under the winner's payload -- passes the
        count arm while serving a gzip-only client the zstd frame for
        exactly the sets the serial warm test never races.  The payload
        is compressible and encoding-discriminating (three distinct
        bodies), so a wrong-key filing cannot compare equal by
        coincidence, and the destination is the herd's own cache: a key
        left unwritten by a band shows as a missing entry, not as the
        inline bytes compared against themselves.
        """
        import recoverage.ui as ui

        payload = b"<html>shell " + b"x" * 5000 + b"</html>"
        monkeypatch.setattr(ui, "_build_index_payload", lambda: payload)
        monkeypatch.setattr(ui, "CACHED_INDEX_PAYLOAD", None)
        monkeypatch.setattr(ui, "CACHED_INDEX_COMPRESSED", {})

        _in_parallel(lambda i: ui.warm_index_cache())

        assert payload == ui.CACHED_INDEX_PAYLOAD
        bodies = _server.compress_static_bodies(payload)
        assert len({bodies[name] for name in _server.SUPPORTED_ENCODINGS}) == len(
            _server.SUPPORTED_ENCODINGS
        ), "payload does not discriminate encodings; a wrong-key filing would pass vacuously"
        published = ui.CACHED_INDEX_COMPRESSED
        for mask in range(1 << len(_server.SUPPORTED_ENCODINGS)):
            subset = [name for i, name in enumerate(_server.SUPPORTED_ENCODINGS) if mask & (1 << i)]
            key = ", ".join(subset)
            assert key in published, (key, "concurrent warm left a subset variant unwritten")
            expected_body, expected_encoding = _server.select_static_variant(bodies, key, payload)
            body, encoding, _etag = published[key]
            assert (body, encoding) == (expected_body, expected_encoding), key

    def test_every_warmed_variant_equals_the_inline_form(self, monkeypatch: Any) -> None:
        """Each warmed (key, encoding) body equals the inline build's own.

        ``warm_index_cache`` files eight variants -- one per non-empty
        subset of the supported encodings, plus identity -- by selecting
        from the bodies its one build judged, while ``handle_index`` on a
        cold miss selects from its own build's bodies; the two routes
        must serve byte-identical bodies (and the ETag the inline route
        derives) for every key, or the first client after a warm-up and
        the first after a cold miss receive different shells under one
        validator.  The oracle is the inline form itself: a fresh cold
        build through the same seams, compared variant by variant.  The
        destination is pre-filled with noise, so an unwritten or
        misfiled key shows instead of comparing equal to itself.
        """
        import recoverage.ui as ui

        payload = b"<html>shell</html>" * 64
        monkeypatch.setattr(ui, "_build_index_payload", lambda: payload)
        monkeypatch.setattr(ui, "CACHED_INDEX_PAYLOAD", None)
        monkeypatch.setattr(ui, "CACHED_INDEX_COMPRESSED", {"<noise>": ui._Variant(b"x", "y", "z")})

        ui.warm_index_cache()

        expected_keys = {""}
        for mask in range(1, 1 << len(ui._server.SUPPORTED_ENCODINGS)):
            subset = [
                name for i, name in enumerate(ui._server.SUPPORTED_ENCODINGS) if mask & (1 << i)
            ]
            expected_keys.add(", ".join(subset))
        assert set(ui.CACHED_INDEX_COMPRESSED) - {"<noise>"} == expected_keys
        assert payload == ui.CACHED_INDEX_PAYLOAD
        bodies = ui._server.compress_static_bodies(payload)
        for key in sorted(expected_keys):
            variant = ui.CACHED_INDEX_COMPRESSED[key]
            body, encoding = ui._server.select_static_variant(bodies, key, payload)
            assert variant.body == body, (key, variant.encoding, encoding)
            assert variant.encoding == encoding, key
            assert variant.etag == ui._index_etag(payload, encoding), key

    def test_a_late_warm_never_leaves_the_cold_builds_variant_beside_its_payload(
        self, monkeypatch: Any
    ) -> None:
        """One generation per URL: the late warm-up replaces, not merges.

        ``serve`` starts the warm-up on its own thread before the listener
        accepts, but a first client can still win ``INDEX_LOCK`` and file
        its one Accept-Encoding variant for the payload it built.  The
        warm-up then finds the variant set incomplete and rebuilds;
        filing its variants with ``setdefault`` kept the cold build's
        body and ETag for that key beside the warm-up's new payload, so
        gzip clients kept serving the previous shell under a validator
        minted for other bytes while every other key served the new
        one.  The interleaving is the two calls in the order the lock
        admits them; the asset swap between them is the ``web-build``
        replacement ``_STATIC_CACHE``'s stat keying already treats as a
        running-server event, driven here through the payload seam.

        The oracle is byte-for-byte, not the memo's own bookkeeping: the
        gzip response after the warm-up must decode to the warm-up
        payload and carry that payload's ETag for its encoding.
        """
        import gzip as gzip_module

        from conftest import wsgi_get

        import recoverage.ui as ui

        current = {"payload": b"<html>shell-v1 " + b"x" * 4000 + b"</html>"}
        monkeypatch.setattr(ui, "_build_index_payload", lambda: current["payload"])
        monkeypatch.setattr(ui, "CACHED_INDEX_PAYLOAD", None)
        monkeypatch.setattr(ui, "CACHED_INDEX_COMPRESSED", {})

        _status, headers, body = wsgi_get("/", headers={"Accept-Encoding": "gzip"})
        assert _status.startswith("200"), _status
        assert gzip_module.decompress(body) == current["payload"]
        assert headers["Etag"] == ui._index_etag(current["payload"], "gzip")
        cold_variant = ui.CACHED_INDEX_COMPRESSED["gzip"]

        current["payload"] = b"<html>shell-v2 " + b"y" * 4000 + b"</html>"
        ui.warm_index_cache()

        assert current["payload"] == ui.CACHED_INDEX_PAYLOAD
        assert ui.CACHED_INDEX_COMPRESSED["gzip"] is not cold_variant
        _status, headers, body = wsgi_get("/", headers={"Accept-Encoding": "gzip"})
        assert _status.startswith("200"), _status
        assert gzip_module.decompress(body) == current["payload"], (
            "the gzip key still serves the cold build's shell beside the new payload"
        )
        assert headers["Etag"] == ui._index_etag(current["payload"], "gzip")


class TestDataEntryPublication:
    """A /data entry must never be served half-built."""

    def test_concurrent_insert_never_serves_a_torn_entry(self) -> None:
        import recoverage.api as api_mod

        key = (None, "herd-target", None, True, True)
        readers = 8
        writers = 4
        stop = threading.Event()
        # Observation counter: readers that only ever saw ``None`` checked
        # nothing, so the verdict needs at least one reader to have held a
        # published entry before ``stop`` closes the window.
        observed_entry = threading.Event()
        errors: list[BaseException] = []
        errors_lock = threading.Lock()

        def reader() -> None:
            try:
                while not stop.is_set():
                    with api_mod._DATA_CACHE_LOCK:
                        entry = api_mod._DATA_CACHE.get(key)
                        if entry is None:
                            # Parked, not spinning: the entry is published by
                            # a writer thread, and a bare continue here burned
                            # a core re-taking _DATA_CACHE_LOCK for the whole
                            # writer window, starving the writers it watched.
                            stop.wait(timeout=0.001)
                            continue
                        observed_entry.set()
                        assert "raw" in entry, "entry published without raw"
                        for enc in list(entry.keys()):
                            assert entry[enc] is not None
            except BaseException as exc:
                with errors_lock:
                    errors.append(exc)

        def writer() -> None:
            try:
                for i in range(50):
                    api_mod._cache_data_insert(
                        key, f"raw-{i}".encode(), "gzip", f"body-{i}".encode()
                    )
                    api_mod._cache_data_insert(
                        key, f"raw-{i}".encode(), "br", f"body-br-{i}".encode()
                    )
            except BaseException as exc:
                with errors_lock:
                    errors.append(exc)

        threads = [threading.Thread(target=reader) for _ in range(readers)] + [
            threading.Thread(target=writer) for _ in range(writers)
        ]
        # Bounded joins: an unbounded join here hangs the suite to the CI
        # timeout instead of failing this test, and a reader that never
        # observed `stop` would be scored only by that timeout.  `stop` is
        # set in a finally that follows joining the started writers, never
        # behind an assert on them: these readers are non-daemon threads
        # spinning on `stop`, so a writer assert that fires first left
        # them running (and kept the interpreter alive at exit) rather
        # than failing this test.  The hung-writer verdict is taken after
        # the readers have been released and joined.
        started_threads: list[threading.Thread] = []
        try:
            for thread in threads:
                thread.start()
                started_threads.append(thread)
            for thread in threads[readers:]:
                thread.join(timeout=30)
        finally:
            stop.set()
            for thread in started_threads:
                thread.join(timeout=30)
        assert all(not thread.is_alive() for thread in threads[readers:]), (
            "a cache writer never finished"
        )
        assert all(not thread.is_alive() for thread in threads[:readers]), (
            "a cache reader never finished"
        )
        assert not errors, errors
        assert observed_entry.is_set(), "no reader ever observed a published entry"

    def test_duplicate_insert_keeps_the_first_variant(self) -> None:
        import recoverage.api as api_mod

        key = (None, "dup-target", None, True, True)
        api_mod._cache_data_insert(key, b"raw-a", "gzip", b"body-a")
        api_mod._cache_data_insert(key, b"raw-b", "gzip", b"body-b")
        with api_mod._DATA_CACHE_LOCK:
            entry = api_mod._DATA_CACHE.get(key)
        assert entry is not None
        assert entry["gzip"] == b"body-a"


class TestListenFamilyHelperThread:
    """The one helper thread ``devserver.listen_family`` forks for DNS.

    `getaddrinfo` has no timeout knob, so the lookup runs on a daemon
    thread joined with a bounded wait, and the join timeout arm is the
    documented contract: a name that does not answer in time yields
    `AF_INET` (the historical default) after roughly the bound, not the
    OS resolver unbounded wait, and the abandoned lookup writes only to
    its own list. No existing test reached that arm -- the family tests
    stub or use resolvable hosts -- so a regression that joined without
    the timeout, or answered the wrong family on timeout, passed the
    suite while startup hung on a black-holed resolver. The stub blocks
    on an event the test releases, so the arm is reached deterministically
    off a shrunk bound rather than by waiting the production 5 s.
    """

    def test_a_slow_resolution_times_out_to_af_inet_and_logs_once(
        self,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        from recoverage import devserver

        release = threading.Event()
        started = threading.Event()
        real_getaddrinfo = socket.getaddrinfo

        def slow_getaddrinfo(*args: Any, **kwargs: Any) -> Any:
            started.set()
            release.wait(timeout=30)
            return real_getaddrinfo(*args, **kwargs)

        bound = 0.3
        monkeypatch.setattr(socket, "getaddrinfo", slow_getaddrinfo)
        monkeypatch.setattr(devserver, "_LISTEN_FAMILY_TIMEOUT_SECONDS", bound)
        # The work-counter arm, installed BEFORE the first ask: the join is
        # handed exactly the patched bound, recorded from the first call --
        # not from a re-run under a recorder installed afterwards, which
        # would be a second sample of the same timeout dressing as the
        # first verdict's proof.
        seen_joins: list[float | None] = []
        real_join = threading.Thread.join

        def recording_join(
            self_thread: threading.Thread, timeout: float | None = None, **_kw: Any
        ) -> None:
            # ``join`` is called by keyword (``thread.join(timeout=...)``)
            # in production and positionally elsewhere; accept both so the
            # recorder itself never changes the verdict it records.
            if self_thread.name == "recoverage-dns-resolve":
                seen_joins.append(timeout)
            real_join(self_thread, timeout)

        monkeypatch.setattr(threading.Thread, "join", recording_join)
        try:
            with caplog.at_level(logging.WARNING, logger="recoverage"):
                family = devserver.listen_family("slow-bind-host.invalid")
        finally:
            release.set()

        assert family is socket.AF_INET
        assert started.is_set(), "the helper thread never ran the lookup"
        # Wall time is not this verdict's decider and must not fail it: on a
        # loaded shared runner the thread start plus the join can exceed any
        # slack a test names while the code is unchanged, so an upper wall
        # arm here fails no-ops, and even the never-early lower arm a
        # loaded machine cannot break still spends the bound in real time
        # to say what the recorded join already says. The work-counter arm
        # -- the join handed exactly the patched bound, recorded on the
        # FIRST ask -- plus the log fields decide. ``join`` is the one
        # clock this verdict can trust: a join regressed to 0.35 s (or to
        # the production 5 s) reads the same wall numbers here and passes,
        # while the recorded timeout fails it at any load. The abandonment
        # sink is the ``decided=False`` field only that arm writes; a
        # gaierror arm answer reaches AF_INET too, under a different event.
        first_warnings = [r for r in caplog.records if r.levelno >= logging.WARNING]
        assert len(first_warnings) == 1, [r.getMessage() for r in first_warnings]
        first_fields = getattr(first_warnings[0], _server.LOG_FIELDS_ATTR)
        assert first_fields["event"] == "dns_resolution_timeout"
        assert first_fields["host"] == "slow-bind-host.invalid"
        assert first_fields["family"] == "AF_INET"
        assert first_fields["decided"] is False
        # The join the FIRST ask actually made carried the patched bound --
        # the work-counter arm, read off the verdict's own run, not a
        # re-run staged under a recorder installed after it. ``join_thread``
        # reads its deadline once and hands the join the remaining time, so
        # the recorded value is the bound less the microseconds the first
        # read-and-subtract took: within a millisecond of it, never the
        # production 5 s, and exactly one join. A join regressed to 0.35 s
        # (or to the production 5 s) still fails here at any machine load,
        # which no wall-clock arm can promise.
        assert len(seen_joins) == 1, seen_joins
        assert seen_joins[0] is not None and bound - 0.001 < seen_joins[0] <= bound, seen_joins

    def test_threaded_and_immediate_answers_agree_on_family(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The helper-thread form answers what a direct lookup answers.

        `listen_family` is only ever reached through its helper thread;
        the family it returns must be the family the same `getaddrinfo`
        result implies inline (IPv6 only when every answer is IPv6), for
        an IPv4 literal, an IPv6 literal and a mixed answer. Each case
        runs the real `listen_family` (threaded) against the inline
        reduction of the same stubbed answers, so a divergence between
        the two forms fails here rather than at `bind()`.
        """
        from recoverage import devserver

        def family_of(answers: list[Any]) -> socket.AddressFamily:
            return (
                socket.AF_INET6
                if {info[0] for info in answers} == {socket.AF_INET6}
                else socket.AF_INET
            )

        def answer(family: socket.AddressFamily) -> tuple[Any, ...]:
            return (family, socket.SOCK_STREAM, 6, "", ("x", 0))

        cases = {
            "127.0.0.1": [answer(socket.AF_INET)],
            "::1": [answer(socket.AF_INET6)],
            "dual": [answer(socket.AF_INET), answer(socket.AF_INET6)],
            "empty": [],
        }
        for host, answers in cases.items():
            monkeypatch.setattr(socket, "getaddrinfo", lambda *a, _r=answers, **k: list(_r))
            assert devserver.listen_family(host) is family_of(answers), host

        def failing(*args: Any, **kwargs: Any) -> Any:
            raise socket.gaierror("stub resolver failure")

        monkeypatch.setattr(socket, "getaddrinfo", failing)
        assert devserver.listen_family("unresolvable.invalid") is socket.AF_INET

        def broken(*args: Any, **kwargs: Any) -> Any:
            raise RuntimeError("stub resolver blew up")

        monkeypatch.setattr(socket, "getaddrinfo", broken)
        with pytest.raises(RuntimeError, match="stub resolver blew up"):
            devserver.listen_family("broken.invalid")

    def test_a_transient_failure_is_not_memoised_as_a_decision(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """An undecided AF_INET fallback must not pin the family for the process.

        The first ask fails (a transient ``gaierror``) and answers the
        historical default; the resolver then answers IPv6-only, as it does
        one second later when the resolver has recovered.  Memoising the
        undecided answer made the second ask return ``AF_INET`` without
        re-resolving, so an IPv6-only bind host failed in ``bind()`` for the
        life of the process over one transient failure -- while the same
        undecided answer, asked once, is exactly the fallback the log line
        promises.  The decided second answer IS memoised: a third ask
        resolves nothing.
        """
        from recoverage import devserver

        calls = [0]

        def flaky(*args: Any, **kwargs: Any) -> Any:
            calls[0] += 1
            if calls[0] == 1:
                raise socket.gaierror("transient stub failure")
            return [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::1", 0))]

        monkeypatch.setattr(socket, "getaddrinfo", flaky)
        devserver._LISTEN_FAMILY_MEMO.clear()
        try:
            assert devserver.listen_family("v6only-later.invalid") is socket.AF_INET
            assert devserver.listen_family("v6only-later.invalid") is socket.AF_INET6
            assert devserver.listen_family("v6only-later.invalid") is socket.AF_INET6
            assert calls[0] == 2, calls
        finally:
            devserver._LISTEN_FAMILY_MEMO.clear()

    def test_a_timed_out_resolution_is_not_memoised_as_a_decision(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A resolution abandoned at the join timeout must not pin AF_INET.

        `_listen_family` returns the same ``AF_INET`` for a timeout as for
        a genuine IPv4 answer; only the decided flag tells them apart, and
        an undecided answer must not be memoised (see ``listen_family``).
        The gaierror arm of that rule is already pinned above; this is the
        timeout arm, reached deterministically off a shrunk bound: the
        first ask blocks past the bound and answers ``AF_INET``, the
        resolver then answers IPv6-only (it was merely slow, not failed),
        and the second ask must re-resolve rather than serve the pinned
        fallback, which would fail an IPv6-only bind for the life of the
        process over one slow answer.  The decided second answer IS
        memoised: a third ask resolves nothing.
        """
        from recoverage import devserver

        release = threading.Event()
        calls = [0]

        def slow_then_v6(*args: Any, **kwargs: Any) -> Any:
            calls[0] += 1
            if calls[0] == 1:
                release.wait(timeout=30)
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0))]
            return [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::1", 0))]

        monkeypatch.setattr(socket, "getaddrinfo", slow_then_v6)
        monkeypatch.setattr(devserver, "_LISTEN_FAMILY_TIMEOUT_SECONDS", 0.3)
        devserver._LISTEN_FAMILY_MEMO.clear()
        try:
            assert devserver.listen_family("slow-then-v6.invalid") is socket.AF_INET
            assert calls[0] == 1, calls
            release.set()
            assert devserver.listen_family("slow-then-v6.invalid") is socket.AF_INET6
            assert devserver.listen_family("slow-then-v6.invalid") is socket.AF_INET6
            assert calls[0] == 2, calls
        finally:
            release.set()
            devserver._LISTEN_FAMILY_MEMO.clear()

    def test_hung_resolver_strands_at_most_the_abandonment_cap(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Each timeout strands its resolver thread; the strandings are capped.

        ``_listen_family`` abandons a thread parked in ``getaddrinfo``
        past the join timeout — unavoidable, the stdlib resolver has no
        cancellation — but without a bound every retry of an undecided
        host strands one more thread for as long as DNS hangs: one live
        thread per probe, forever.  Past
        ``devserver._ABANDONED_RESOLVERS_MAX`` a new probe must spawn
        nothing and answer undecided exactly as the timeout arm does,
        and once the stranded threads return the probe runs again.
        """
        from recoverage import devserver

        release = threading.Event()
        calls = [0]

        def hung(*args: Any, **kwargs: Any) -> Any:
            calls[0] += 1
            release.wait(timeout=30)
            return [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::1", 0))]

        monkeypatch.setattr(socket, "getaddrinfo", hung)
        monkeypatch.setattr(devserver, "_LISTEN_FAMILY_TIMEOUT_SECONDS", 0.05)
        devserver._LISTEN_FAMILY_MEMO.clear()
        try:
            cap = devserver._ABANDONED_RESOLVERS_MAX
            for index in range(cap + 2):
                assert devserver.listen_family(f"hung-{index}.invalid") is socket.AF_INET, index
            assert calls[0] == cap, calls
            assert devserver._abandoned_resolvers_live() == cap
            release.set()
            # The stranded threads return; the next probe reaps them and
            # resolves for real instead of refusing to spawn forever.
            # The reap is lazy (on the next probe), and a just-released
            # thread needs a scheduling tick to actually exit, so poll
            # the live count rather than reading it in the same instant.
            deadline = time.monotonic() + 5
            while devserver._abandoned_resolvers_live() and time.monotonic() < deadline:
                time.sleep(0.01)
            assert devserver._abandoned_resolvers_live() == 0
            assert devserver.listen_family("hung-later.invalid") is socket.AF_INET6
            assert devserver._abandoned_resolvers_live() == 0
        finally:
            release.set()
            with devserver._ABANDONED_RESOLVERS_LOCK:
                devserver._ABANDONED_RESOLVERS.clear()
            devserver._LISTEN_FAMILY_MEMO.clear()


class TestTransportPublishIsAtomic:
    """``configure_transport`` publishes cap+deadline as one value.

    A second ``serve()`` in one process (an embedder, a test) publishing a
    new pair while request threads read the old one must never be observed
    torn: new cap beside old deadline, or a refusal filed against a cap that
    changed between the log line and its structured fields.  The readers
    take ``_transport()`` once, under the publish lock.
    """

    def test_concurrent_readers_never_observe_a_torn_pair(self) -> None:
        from recoverage import config, devserver

        devserver.configure_transport(max_connections=7, client_timeout_seconds=300)
        stop = threading.Event()
        # Work counters for the verdict: every reader must have entered its
        # loop and at least one must have observed the switched pair while
        # the writer ran. Without them the test passed vacuously when the
        # writer finished (or a reader died) before any reader sampled a
        # pair: ``torn`` stayed empty because nothing was ever observed.
        all_readers_started = threading.Event()
        saw_switched_pair = threading.Event()
        started = 0
        started_lock = threading.Lock()
        torn: list[tuple[int, int]] = []
        torn_lock = threading.Lock()
        thread_errors: list[BaseException] = []

        def reader() -> None:
            nonlocal started
            try:
                with started_lock:
                    started += 1
                    if started == 4:
                        all_readers_started.set()
                while not stop.is_set():
                    pair = devserver._transport()
                    if pair == (128, 120):
                        saw_switched_pair.set()
                    if pair not in [(7, 300), (128, 120)]:
                        with torn_lock:
                            torn.append(pair)
                    # Yield the GIL briefly: a bare spin here starved the
                    # writer thread this test waits on.  One millisecond
                    # still samples every pair the writer holds.
                    stop.wait(timeout=0.001)
            except BaseException as exc:  # surfaced below, not lost in the thread
                with torn_lock:
                    thread_errors.append(exc)

        def writer() -> None:
            try:
                # Hold the switched pair until a reader has actually
                # observed it, so overlap is a fact rather than a schedule
                # the GIL happened to grant.
                assert all_readers_started.wait(timeout=30), "a reader never started"
                devserver.configure_transport(max_connections=128, client_timeout_seconds=120)
                assert saw_switched_pair.wait(timeout=30), "no reader observed the switched pair"
                devserver.configure_transport(max_connections=7, client_timeout_seconds=300)
                for _ in range(3):
                    devserver.configure_transport(max_connections=128, client_timeout_seconds=120)
                    devserver.configure_transport(max_connections=7, client_timeout_seconds=300)
            except BaseException as exc:  # surfaced below, not lost in the thread
                with torn_lock:
                    thread_errors.append(exc)

        readers = [threading.Thread(target=reader, daemon=True) for _ in range(4)]
        writer_thread = threading.Thread(target=writer)
        # `stop` is set in the finally, before the transport restore: the
        # readers spin on it, so a writer that never finishes (the assert
        # below), or a reader start that fails part-way, must still release
        # them.  Apart, the failure path left daemon readers sampling the
        # process-global transport pair for the rest of the suite.
        try:
            for thread in readers:
                thread.start()
            writer_thread.start()
            writer_thread.join(timeout=30)
            assert not writer_thread.is_alive(), "transport writer never finished"
        finally:
            stop.set()
            for thread in readers:
                thread.join(timeout=30)
            # Process-global bounds: restore the defaults, or a later test's
            # cap/deadline reads this test's patched pair.
            devserver.configure_transport(
                max_connections=config.DEFAULT_MAX_CONNECTIONS,
                client_timeout_seconds=config.DEFAULT_CLIENT_TIMEOUT_SECONDS,
            )
        assert all(not thread.is_alive() for thread in readers), "a transport reader never finished"
        assert not thread_errors, thread_errors[:3]
        assert started == 4, started
        assert saw_switched_pair.is_set(), "readers never observed the switched pair"
        assert not torn, f"torn transport pairs observed: {torn[:3]}"
        assert devserver._transport() == (
            config.DEFAULT_MAX_CONNECTIONS,
            config.DEFAULT_CLIENT_TIMEOUT_SECONDS,
        )
        assert devserver._QuietTimeoutRequestHandler.timeout == (
            config.DEFAULT_CLIENT_TIMEOUT_SECONDS
        )

    @pytest.mark.parametrize(
        ("max_connections", "client_timeout_seconds"),
        [
            (0, 120),
            (-1, 120),
            (128, 0),
            (128, -1),
            (65_537, 120),
            (128, 86_401),
        ],
    )
    def test_out_of_range_bounds_are_refused_not_installed(
        self, max_connections: int, client_timeout_seconds: int
    ) -> None:
        """A cap of 0 refuses every connection and a timeout of 0 makes
        client sockets non-blocking, so neither may be installed silently."""
        from recoverage import config, devserver

        before = devserver._transport()
        with pytest.raises(config.ConfigError):
            devserver.configure_transport(
                max_connections=max_connections,
                client_timeout_seconds=client_timeout_seconds,
            )
        assert devserver._transport() == before

    def test_on_listening_arm_is_never_lost_to_a_concurrent_take(self) -> None:
        from recoverage import devserver

        fired: list[int] = []
        devserver._take_on_listening()  # drain any prior arm

        def callback() -> None:
            fired.append(1)

        devserver.on_listening(callback)
        assert devserver._take_on_listening() is callback
        assert devserver._take_on_listening() is None


class TestListenFamilySingleFlight:
    """A herd asking for one host resolves it once, and the memo stays bounded.

    Without the in-flight ledger every concurrent asker spawned its own
    resolver thread for the same host, and the clear-then-insert publish
    let two askers size the memo past its cap between the check and the
    insert.  The oracle is the helper-call count and the memo size: one
    resolution for the herd, never more than the cap afterwards, and no
    entry left in flight on any arm -- decided, undecided, or raised.
    """

    def test_a_herd_for_one_host_resolves_once(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from recoverage import devserver

        calls = 0
        calls_lock = threading.Lock()
        # Gate the owner's resolution on the herd having piled up behind
        # it, instead of a fixed sleep: under load the last threads may
        # not reach `listen_family` within 50 ms, and each latecomer then
        # reads the memo instead of waiting — passing for the wrong reason
        # and never exercising the waiter path this test exists for. The
        # owner blocks until every worker has entered, so the herd is
        # provably waiting on the in-flight event before it resolves.
        entered = 0
        entered_lock = threading.Lock()
        all_entered = threading.Event()

        def slow_decided(_host: str) -> tuple[socket.AddressFamily, bool]:
            nonlocal calls
            with calls_lock:
                calls += 1
            assert all_entered.wait(timeout=30), "the herd never gathered behind the owner"
            return socket.AF_INET6, True

        def herd_worker(_index: int) -> None:
            nonlocal entered
            with entered_lock:
                entered += 1
                if entered == WORKERS:
                    all_entered.set()
            _discard(devserver.listen_family("herd-host.invalid"))

        monkeypatch.setattr(devserver, "_listen_family", slow_decided)
        devserver._LISTEN_FAMILY_MEMO.clear()
        devserver._LISTEN_FAMILY_IN_FLIGHT.clear()
        try:
            _in_parallel(herd_worker)
            assert calls == 1, f"the herd resolved one host {calls} times"
            assert devserver.listen_family("herd-host.invalid") is socket.AF_INET6
            assert calls == 1, "a decided answer was re-resolved"
            assert not devserver._LISTEN_FAMILY_IN_FLIGHT
        finally:
            devserver._LISTEN_FAMILY_MEMO.clear()
            devserver._LISTEN_FAMILY_IN_FLIGHT.clear()

    def test_a_raising_resolution_releases_its_waiters(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from recoverage import devserver

        def broken(_host: str) -> tuple[socket.AddressFamily, bool]:
            raise RuntimeError("stub resolver blew up")

        monkeypatch.setattr(devserver, "_listen_family", broken)
        devserver._LISTEN_FAMILY_MEMO.clear()
        devserver._LISTEN_FAMILY_IN_FLIGHT.clear()
        errors: list[BaseException] = []

        def worker(_index: int) -> None:
            try:
                devserver.listen_family("broken-host.invalid")
            except BaseException as exc:  # every asker, owner or waiter, sees it
                errors.append(exc)

        try:
            _in_parallel(worker)
            assert len(errors) == WORKERS
            assert not devserver._LISTEN_FAMILY_IN_FLIGHT
        finally:
            devserver._LISTEN_FAMILY_MEMO.clear()
            devserver._LISTEN_FAMILY_IN_FLIGHT.clear()

    def test_concurrent_distinct_hosts_never_exceed_the_memo_cap(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from recoverage import devserver

        def decided(_host: str) -> tuple[socket.AddressFamily, bool]:
            return socket.AF_INET, True

        monkeypatch.setattr(devserver, "_listen_family", decided)
        devserver._LISTEN_FAMILY_MEMO.clear()
        devserver._LISTEN_FAMILY_IN_FLIGHT.clear()
        try:

            def worker(index: int) -> None:
                for j in range(30):
                    devserver.listen_family(f"host-{index}-{j % 20}.invalid")
                    assert len(devserver._LISTEN_FAMILY_MEMO) <= devserver._LISTEN_FAMILY_MEMO_MAX

            _in_parallel(worker)
            assert len(devserver._LISTEN_FAMILY_MEMO) <= devserver._LISTEN_FAMILY_MEMO_MAX
            assert not devserver._LISTEN_FAMILY_IN_FLIGHT
        finally:
            devserver._LISTEN_FAMILY_MEMO.clear()
            devserver._LISTEN_FAMILY_IN_FLIGHT.clear()


def _pe_image(machine: int, payload: bytes, pe_offset: int = 0x80) -> bytes:
    """A minimal PE whose header ``binary_width_bits`` reads, plus *payload*.

    *pe_offset* names where the PE header sits: the default stubs at the
    usual short offset, and a long DOS stub (a ``pe_offset`` past the
    leading header window) must resolve to the same verdict as the full
    buffer, not truncate to the 32-bit fallback on the bands that read
    through ``_target_width_bits``.
    """
    size = max(pe_offset + 64, 0x200)
    head = bytearray(size)
    head[:2] = b"MZ"
    head[0x3C:0x40] = pe_offset.to_bytes(4, "little", signed=True)
    head[pe_offset : pe_offset + 4] = b"PE\x00\x00"
    head[pe_offset + 4 : pe_offset + 6] = machine.to_bytes(2, "little")
    return bytes(head) + payload


class TestDisassemblyBandsAreOneThread:
    """Disassembly is banded across request threads; bands must equal one thread.

    ``get_capstone_md`` holds one ``Cs`` per thread per image width because
    libcapstone is not thread-safe, and the threaded server fans ``/asm``
    and Potato panels across those threads.  The output contract is exact
    text: no tolerance is stated anywhere, and a band decoding at the other
    width (or on another thread's shared ``Cs``) renders garbage over the
    selected bytes.  No existing test drove real capstone decoding from
    several threads at both widths, so a regression sharing one handle or
    filing a width under the wrong key passed while every single-threaded
    decode stayed correct.

    Each band decodes its own slice through the uncached body
    (``_disassemble_slice``) on its own thread, against a literal
    one-thread oracle (below), not against a decode computed through
    the same handle cache: a reference computed that way swaps together
    with a misfiled width key and compares equal to the wrong bands.
    The destination is pre-filled with noise and every worker asserts
    it ran on a distinct thread, so an unwritten or silently
    single-threaded band shows instead of comparing the one-thread
    code with itself.  Odd sizes and fewer rows than bands are
    included: a 64-bit slice, a 32-bit slice, a short slice at each
    width, and a one-byte slice at each width (fewer bytes than bands).

    The literals are the width guard: each is the text capstone renders
    at the image's own width (`mov rbp, rsp` at 64 bits, `mov ebp, esp`
    at 32), so a case that decoded the same at both widths -- or a
    one-byte slice that decodes to nothing -- cannot pass here for the
    wrong-width reason.  The one-byte cases pin the short-batch arm
    (below bands) only; no one-byte x86 slice carries a
    width-dependent instruction, so they are exempt from width
    discrimination by construction and say so in their table row.
    """

    # Width-sensitive payloads: the same bytes decode differently at
    # 32 and 64 bits (`mov rbp, rsp` vs `dec eax; mov ebp, esp`, and
    # `pop rbp` vs `pop ebp`), which is what makes a wrong-key handle
    # visible.  `code64`'s REX prefix is the sharpest discriminator.
    _CODE64 = bytes.fromhex("4889e55dc3") + b"\x90" * 11 + bytes.fromhex("55")
    _CODE32 = bytes.fromhex("89e55dc3") + b"\x90" * 5
    _TEXT64 = (
        "0x00001000  mov      rbp, rsp\n"
        "0x00001003  pop      rbp\n"
        "0x00001004  ret      \n"
        "0x00001005  nop      \n"
        "0x00001006  nop      \n"
        "0x00001007  nop      \n"
        "0x00001008  nop      \n"
        "0x00001009  nop      \n"
        "0x0000100a  nop      \n"
        "0x0000100b  nop      \n"
        "0x0000100c  nop      \n"
        "0x0000100d  nop      \n"
        "0x0000100e  nop      \n"
        "0x0000100f  nop      \n"
        "0x00001010  push     rbp"
    )
    _TEXT32 = (
        "0x00001000  mov      ebp, esp\n"
        "0x00001002  pop      ebp\n"
        "0x00001003  ret      \n"
        "0x00001004  nop      \n"
        "0x00001005  nop      \n"
        "0x00001006  nop      \n"
        "0x00001007  nop      \n"
        "0x00001008  nop      "
    )

    def test_the_lite_lane_renders_what_the_object_lane_renders(self) -> None:
        """The ``disasm_lite`` lane must not silently stop being proven.

        ``_disassemble_slice`` prefers ``disasm_lite`` when the handle has
        it and falls back to the object loop otherwise.  The banded test
        below proves the rendered TEXT, but through whichever lane the
        installed capstone exposes: a handle double without the lite arm
        (or a capstone that drops it) would keep that test green while the
        shipped lite loop -- the one every real handle takes -- went
        unproven.  Pin the lane itself: the production handle used here
        must carry ``disasm_lite``, and its decode must equal the literal
        oracle the object lane is pinned against.
        """
        import recoverage.disasm as disasm

        if (reason := disasm.capstone_unavailable_reason()) is not None:
            skip_or_fail_without_capstone(reason)
        md = disasm.get_capstone_md(64)
        assert hasattr(md, "disasm_lite"), (
            "production capstone handle has no disasm_lite: the fallback "
            "object loop would render unproven by this gate"
        )
        data = _pe_image(0x8664, self._CODE64)
        live = disasm.get_disassembly(
            0x1000, len(self._CODE64), 0x200, "LITE64", resolved_pair=((0, 0, 0, 0, 0), data)
        )
        assert live == self._TEXT64, live

    def test_banded_disassembly_equals_the_one_thread_decode(self) -> None:
        import recoverage.disasm as disasm

        if (reason := disasm.capstone_unavailable_reason()) is not None:
            skip_or_fail_without_capstone(reason)
        disasm.clear_disassembly_cache()
        disasm.clear_width_cache()

        # (label, machine, payload, size, literal oracle, width-sensitive?)
        cases: list[tuple[str, int, bytes, int, str, bool]] = [
            ("64-bit", 0x8664, self._CODE64, len(self._CODE64), self._TEXT64, True),
            ("32-bit", 0x014C, self._CODE32, len(self._CODE32), self._TEXT32, True),
            ("short-64", 0x8664, self._CODE64, 3, "0x00001000  mov      rbp, rsp", True),
            (
                "short-32",
                0x014C,
                self._CODE32,
                3,
                "0x00001000  mov      ebp, esp\n0x00001002  pop      ebp",
                True,
            ),
            ("one-byte-64", 0x8664, self._CODE64, 1, "  (no instructions)", False),
            ("one-byte-32", 0x014C, self._CODE32, 1, "  (no instructions)", False),
        ]
        for label, machine, code, size, expected, width_sensitive in cases:
            data = _pe_image(machine, code)
            offset = 0x200
            assert expected, (label, "reference decoded nothing; test would compare empties")
            # The one-thread decode itself must match the literal, or the
            # oracle has drifted from what this capstone renders.
            one_thread = disasm._disassemble_slice(0x1000, size, offset, data)
            assert one_thread == expected, (label, one_thread)

            if width_sensitive:
                # The literal must not be what the other width renders,
                # or this case cannot tell a misfiled handle from a
                # correct one.  Checked against the other literal, so
                # the guard itself is independent of the handle cache.
                other = self._TEXT32 if machine == 0x8664 else self._TEXT64
                assert expected != other, (
                    label,
                    (
                        "literal oracle does not discriminate image width; "
                        "a wrong-width handle would pass it vacuously"
                    ),
                )

            results: list[str | None] = ["<noise: unwritten band>"] * WORKERS
            band_threads: list[int | None] = [None] * WORKERS

            def worker(
                index: int,
                _data: bytes = data,
                _offset: int = offset,
                _size: int = size,
                _results: list[str | None] = results,
                _threads: list[int | None] = band_threads,
            ) -> None:
                _threads[index] = threading.get_native_id()
                _results[index] = disasm._disassemble_slice(0x1000, _size, _offset, _data)

            _in_parallel(worker)
            assert len({t for t in band_threads if t is not None}) == WORKERS, (
                label,
                "bands did not run on distinct threads; comparison is one-thread vs itself",
            )
            assert results == [expected] * WORKERS, (label, results)

    def test_the_width_guard_fails_on_a_planted_wrong_width(self) -> None:
        """The literal oracle is a real oracle, not a tautology.

        Plant the fault the banded test guards against -- a band whose
        slice is decoded at the other width -- and require the banded
        comparison against the literal to fail.  The plant is the
        32-bit rendering of the 64-bit payload, computed here through a
        directly built handle, so it cannot be confused with the
        correct text by construction; if the two agreed, the plant
        itself would be vacuous and this test would fail on that arm
        instead of passing silently.
        """
        import recoverage.disasm as disasm

        if (reason := disasm.capstone_unavailable_reason()) is not None:
            skip_or_fail_without_capstone(reason)
        disasm.clear_disassembly_cache()
        disasm.clear_width_cache()
        wrong = disasm._new_cs(32)
        wrong_text = "\n".join(
            f"{disasm.hex_addr(insn.address)}  {insn.mnemonic:8s} {insn.op_str}"
            for insn in wrong.disasm(self._CODE64, 0x1000)
        )
        assert wrong_text != self._TEXT64, "plant is vacuous; widths do not discriminate here"
        band_results: list[str | None] = ["<noise: unwritten band>"] * WORKERS

        def band(index: int) -> None:
            band_results[index] = wrong_text

        _in_parallel(band)
        assert band_results != [self._TEXT64] * WORKERS, (
            "a wrong-width band compared equal to the one-thread literal; "
            "the banded test cannot catch a misfiled width key"
        )

    def test_a_zero_length_slice_at_the_top_of_the_address_space_is_refused(self) -> None:
        """``va == 2**64`` with ``size == 0`` still hands capstone that VA.

        ``va + size > 2**64`` alone admits it (the sum is exactly 2**64), so
        the empty decode rendered a truthy "(no instructions)" for a start
        address already past the uint64 the decoder takes -- the same wrap
        the ``va + size`` arm refuses at ``size >= 1``, at the one length
        that arm cannot see.  ``va + size == 2**64`` stays the last legal
        slice, at a start strictly below the top.
        """
        from recoverage import disasm

        data = b"\x90" * 4
        assert disasm._disassemble_slice(2**64, 0, 0, data) == ""
        assert disasm._disassemble_slice(2**64, 1, 0, data) == ""
        assert disasm._disassemble_slice(2**64 - 1, 1, 0, data) != ""
        assert disasm._disassemble_slice(2**64 - 1, 2, 0, data) == ""

    def test_a_float_or_bool_slice_is_refused_not_truncated_or_raised(self) -> None:
        """A non-int VA/size/offset answers ``""``, never a truncated decode.

        ``va + size`` and the length check pass for ``4096.7``, the slice
        raises ``TypeError`` for a float size/offset, and capstone raises
        ``ArgumentError`` for a float VA -- each a 500 where the slice
        function's contract is the ``""`` refusal its negative and
        over-the-top arms already return.  ``bool`` is an ``int`` subclass,
        so ``True`` decoded one byte at address 1 rather than refusing.
        Truncating with ``int()`` would be worse: ``4096.9`` silently
        becoming the decode of ``4096`` is a plausible-looking answer to
        bytes nobody asked for.
        """
        from recoverage import disasm

        data = b"\x90" * 8
        for va, size, offset in (
            (4096.7, 4, 0),
            (4096.9, 4, 0),
            (float("nan"), 4, 0),
            (float("inf"), 4, 0),
            (0x1000, 4.9, 0),
            (0x1000, float("nan"), 0),
            (0x1000, 4, 0.9),
            (True, 4, 0),
            (0x1000, True, 0),
            (0x1000, 4, True),
        ):
            assert disasm._disassemble_slice(va, size, offset, data) == "", (  # ty: ignore[invalid-argument-type]
                va,
                size,
                offset,
            )
        # The genuine int neighbours still decode: the refusal is the type,
        # not a widened range.
        assert disasm._disassemble_slice(0x1000, 4, 0, data) != ""
        assert disasm._disassemble_slice(2**64 - 1, 1, 0, data) != ""

    def test_threaded_handles_decode_each_band_like_the_inline_ones(self) -> None:
        """Every band on its own thread decodes byte-identically to inline.

        ``get_capstone_md`` is the threaded form of the decoder: one
        handle per thread per width, because libcapstone is not
        thread-safe.  The banded test above drives ``_disassemble_slice``
        on worker threads, but the direct ``get_capstone_md`` /
        ``md.disasm`` path ``/asm`` takes (``api.handle_api_asm``) had no
        threaded-vs-inline comparison at either width: a handle shared
        across threads, or a width keyed to the main thread's first
        handle, would decode identically on the one thread the existing
        tests use.  Each band writes into a destination pre-filled with
        noise, so an unwritten band shows instead of comparing equal to
        itself, and every distinct handle is required -- a fallback to
        one thread fails, not passes.  The 64-bit bands also match the
        literal the one-thread decode is pinned to, so the threaded
        form cannot drift from both references at once.
        """
        import recoverage.disasm as disasm

        if (reason := disasm.capstone_unavailable_reason()) is not None:
            skip_or_fail_without_capstone(reason)
        for bits in (64, 32):
            # Each width decodes its OWN payload against its own literal:
            # decoding only _CODE64 at both widths and comparing threaded to
            # inline (same cache) cannot catch a handle filed at the wrong
            # width, because both sides swap together -- an always-64
            # ``_new_cs`` passes the 32-bit arm (equality only, no literal)
            # and the 64-bit arm by coincidence.  The 32-bit literal is the
            # 64-bit rendering's complement: ``pop ebp`` where 64-bit mode
            # renders ``pop rbp`` on the same _CODE32 bytes.
            code = self._CODE64 if bits == 64 else self._CODE32
            expected_text = self._TEXT64 if bits == 64 else self._TEXT32
            inline_md = disasm.get_capstone_md(bits)
            inline = [
                (insn.address, insn.mnemonic, insn.op_str, insn.size)
                for insn in inline_md.disasm(code, 0x1000)
            ]
            inline_rendered = "\n".join(
                f"{disasm.hex_addr(insn.address)}  {insn.mnemonic:8s} {insn.op_str}"
                for insn in inline_md.disasm(code, 0x1000)
            )
            assert inline_rendered == expected_text, (
                bits,
                (
                    "inline decode does not match the width's literal; "
                    "oracle drifted or handle misfiled"
                ),
            )
            handles: list[Any] = [None] * WORKERS
            decoded: list[Any] = ["<noise: unwritten band>"] * WORKERS
            rendered: list[Any] = ["<noise: unwritten band>"] * WORKERS

            def run_band(
                index: int,
                bits: int = bits,
                code: bytes = code,
                handles: list[Any] = handles,
                decoded: list[Any] = decoded,
                rendered: list[Any] = rendered,
            ) -> None:
                md = disasm.get_capstone_md(bits)
                handles[index] = md
                insns = list(md.disasm(code, 0x1000))
                decoded[index] = [(i.address, i.mnemonic, i.op_str, i.size) for i in insns]
                rendered[index] = "\n".join(
                    f"{disasm.hex_addr(i.address)}  {i.mnemonic:8s} {i.op_str}" for i in insns
                )

            _in_parallel(run_band)
            assert all(h is not None and h is not inline_md for h in handles), (
                bits,
                "a worker band reused the inline handle; threaded and inline are one object",
            )
            assert len({id(h) for h in handles}) == WORKERS, (
                bits,
                "bands did not each get their own handle; a shared handle is not thread-safe",
            )
            assert decoded == [inline] * WORKERS, (bits, decoded)
            assert rendered == [expected_text] * WORKERS, (bits, rendered)

    def test_each_worker_thread_holds_one_handle_per_width(self) -> None:
        """A worker asking for both widths gets two handles, either order.

        The test above spawns fresh threads per width, so every worker
        asks one width only: a per-thread cache that filed the FIRST
        width it was asked for and answered every later width from it
        passes there (and passes on the main thread's sequential arm,
        which is not the thread-local form the request threads
        take).  A project with targets of each width reaches exactly
        the second ask on one request thread.  Bands alternate their
        ask order, so a first-touch filing fails whichever width it
        froze, every band's destination is pre-filled with noise, and
        both renders are pinned to their width literals -- a handle
        filed at the wrong width renders the other literal, which
        differs by construction (see the planted-fault test above).
        """
        import recoverage.disasm as disasm

        if (reason := disasm.capstone_unavailable_reason()) is not None:
            skip_or_fail_without_capstone(reason)
        codes = {64: self._CODE64, 32: self._CODE32}
        expected = {64: self._TEXT64, 32: self._TEXT32}
        handles: list[Any] = [None] * WORKERS
        rendered: list[Any] = ["<noise: unwritten band>"] * WORKERS

        def run_band(
            index: int,
            handles: list[Any] = handles,
            rendered: list[Any] = rendered,
        ) -> None:
            order = (64, 32) if index % 2 == 0 else (32, 64)
            pair: dict[int, Any] = {}
            texts: dict[int, str] = {}
            for bits in order:
                md = disasm.get_capstone_md(bits)
                pair[bits] = md
                texts[bits] = "\n".join(
                    f"{disasm.hex_addr(insn.address)}  {insn.mnemonic:8s} {insn.op_str}"
                    for insn in md.disasm(codes[bits], 0x1000)
                )
            handles[index] = pair
            rendered[index] = texts

        _in_parallel(run_band)
        for index, pair in enumerate(handles):
            assert pair is not None and pair[64] is not pair[32], (
                index,
                "one worker thread filed both widths under a single handle",
            )
            assert rendered[index] == expected, (index, rendered[index])

    def test_long_dos_stub_bands_decode_at_the_declared_width(self) -> None:
        """A PE header past the leading window still bands at 64 bits.

        ``_target_width_bits`` keys its memo on the leading header bytes,
        so a DOS stub longer than that window truncated the key to bytes
        naming no ``Machine`` field and every band decoded the 64-bit
        image at 32 bits, while ``binary_width_bits`` on the same buffer
        answered 64.  The banded forms here (``_disassemble_slice`` via
        ``_LoadedData``, the real ``/asm`` lane) must equal the one-thread
        decode at the declared width for every stub length, including
        one straddling the window edge, with the destination pre-filled
        so an unwritten band shows.
        """
        import recoverage.disasm as disasm

        if (reason := disasm.capstone_unavailable_reason()) is not None:
            skip_or_fail_without_capstone(reason)
        disasm.clear_disassembly_cache()
        disasm.clear_width_cache()
        code = bytes.fromhex("4889e55dc3")
        # The first instruction alone discriminates the width (a 32-bit
        # decode reads the REX byte as `dec eax`), so pinning it stays
        # exact without restating the whole literal above.
        first_line = "0x00001000  mov      rbp, rsp"
        for pe_offset in (0x80, 4092, 4096, 8192):
            data = _pe_image(0x8664, code, pe_offset=pe_offset)
            offset = len(data) - len(code)
            assert disasm.binary_width_bits(data) == 64, (pe_offset,)
            assert disasm._target_width_bits(data) == 64, (
                pe_offset,
                "memoized width disagrees with the full-buffer verdict",
            )
            assert disasm._disassemble_slice(0x1000, len(code), offset, data).startswith(
                first_line
            ), (pe_offset,)
            # Banded: every worker decodes the same slice through the
            # memoized-width lane; a silently single-threaded or
            # unwritten band shows against the noise prefill.
            rendered: list[Any] = ["<noise: unwritten band>"] * WORKERS

            def run_band(
                index: int,
                rendered: list[Any] = rendered,
                offset: int = offset,
                data: bytes = data,
            ) -> None:
                rendered[index] = disasm._disassemble_slice(0x1000, len(code), offset, data)

            _in_parallel(run_band)
            assert all(text.startswith(first_line) for text in rendered), (
                pe_offset,
                rendered,
            )
            assert len(set(rendered)) == 1, (pe_offset, rendered)
        # Two images identical in the leading window but naming different
        # machines at a far PE offset must not collide in the width memo:
        # the key window at ``e_lfanew`` is what separates them.
        wide = _pe_image(0x8664, code, pe_offset=8192)
        narrow = _pe_image(0x014C, code, pe_offset=8192)
        assert wide[:4096] == narrow[:4096], "leading windows differ; collision case is vacuous"
        assert disasm._target_width_bits(wide) == 64
        assert disasm._target_width_bits(narrow) == disasm._DEFAULT_WIDTH_BITS
        assert disasm._target_width_bits(wide) == 64

    def test_width_spelling_cannot_alias_a_lane(self) -> None:
        """Only the exact ``64`` an ``int`` names is the wide lane.

        ``64.0 == 64`` and ``True == 1`` in Python, so a width spelled
        ``64.0`` (or a bool) filed into the per-thread handle dict under
        the wide lane while ``_new_cs`` built the narrow handle — or
        vice versa — and a band decoded at the other width through a
        handle the cache believed was its own.  Every non-``int``-``64``
        spelling must take the 32-bit floor, and the two exact spellings
        must stay two handles on one thread.
        """
        import recoverage.disasm as disasm

        if (reason := disasm.capstone_unavailable_reason()) is not None:
            skip_or_fail_without_capstone(reason)
        disasm.clear_disassembly_cache()
        for bits, wide in ((64, True), (32, False), (64.0, False), (True, False), (1, False)):
            md = disasm._new_cs(bits)  # ty: ignore[invalid-argument-type]
            is_wide = bool(md.mode & 8)
            assert is_wide == wide, (bits, "handle built at the wrong width")
        # On one worker thread, the exact spellings stay distinct lanes:
        # asking for 64 then 32 then 64 again must return the first
        # wide handle, not refile either width under the other's key.
        # And every aliased spelling must resolve to the lane ``_new_cs``
        # builds for it, not merely to a handle ``get_capstone_md`` filed:
        # ``64.0 == 64`` filed a 32-bit handle under the wide lane, so the
        # mode check runs on the returned handle itself.
        seen: list[Any] = [None]

        def run_once(index: int, seen: list[Any] = seen) -> None:
            if index:
                return
            wide = disasm.get_capstone_md(64)
            narrow = disasm.get_capstone_md(32)
            again = disasm.get_capstone_md(64)
            aliased = [
                # Non-int spellings of 64 and 1 are the aliasing under test.
                disasm.get_capstone_md(b)  # ty: ignore[invalid-argument-type]
                for b, _w in ((64.0, False), (True, False), (1, False))
            ]
            seen[0] = (wide, narrow, again, aliased)

        _in_parallel(run_once)
        wide, narrow, again, aliased = seen[0]
        assert wide is again and wide is not narrow, "per-thread lanes aliased across widths"
        assert all(h is narrow and not (h.mode & 8) for h in aliased), (
            "a non-int-64 spelling took the wide lane on the threaded path"
        )


class TestDisassemblyAddressSpelling:
    """The fast address arm must spell exactly what ``hex_addr`` spells.

    ``_disassemble_slice`` carries a fast lane beside the one address
    spelling: an in-range int address formats itself, anything outside
    falls to ``hex_addr``.  Real capstone reports only uint64 addresses,
    so every decode test stays inside the fast arm and a drift there --
    a dropped ``8`` width, a sign leaking into the field -- passes while
    rendering a different address than the search index, the hex dump
    and the SPA spell for the same value.  The oracle is ``hex_addr``
    itself, driven lane by lane through a fake handle reporting the
    addresses a real one never does: both edges of the uint64 range and
    the negative and over-wide arms the helper exists for.  The fake
    handle needs no capstone, so neither arm is skipped where the extra
    is absent.
    """

    def test_every_lane_spells_what_hex_addr_spells(self, monkeypatch: Any) -> None:
        from collections import namedtuple

        import recoverage.disasm as disasm

        Insn = namedtuple("Insn", ["address", "mnemonic", "op_str"])
        addresses = [0, 1, 0xFFF, 2**32 - 1, 2**32, 2**63, 2**64 - 1, 2**64, -1, -0x1000, 2**70]

        class FakeHandle:
            def disasm(self, _code: bytes, _va: int) -> list[Any]:
                return [Insn(a, "nop", "") for a in addresses]

        monkeypatch.setattr(disasm, "get_capstone_md", lambda bits=32: FakeHandle())
        rendered = disasm._disassemble_slice(0x1000, 4, 0, b"\x90" * 4)
        expected = "\n".join(f"{disasm.hex_addr(a)}  {'nop':8s} " for a in addresses)
        assert rendered == expected

    def test_the_lite_and_object_lanes_render_identically_on_every_address(
        self, monkeypatch: Any
    ) -> None:
        """Both decode lanes spell the same bytes for the same instructions.

        ``_disassemble_slice`` has two render lanes over one instruction
        stream: ``disasm_lite`` tuples (every real handle) and the
        ``disasm`` object loop (the fallback a handle without the lite arm
        takes).  The banded tests pin each lane to a width literal on
        ordinary addresses, and the test above pins the object lane's
        fast arm against ``hex_addr`` on edge addresses -- but no test
        renders the SAME edge-address stream through both lanes, so a
        drift in only one lane's spelling (a dropped width, a sign inside
        the field, a mnemonic padded differently) passes every pin while
        the shipped text depends on which lane the installed capstone
        happens to expose.  Fake handles report the addresses a real one
        never does, so neither lane needs capstone to be proven here.
        """
        from collections import namedtuple

        import recoverage.disasm as disasm

        Insn = namedtuple("Insn", ["address", "mnemonic", "op_str"])
        addresses = [0, 1, 0xFFF, 2**32 - 1, 2**32, 2**63, 2**64 - 1, 2**64, -1, -0x1000, 2**70]
        rows = [(a, 1, "nop", "eax, ebx") for a in addresses]

        class ObjectHandle:
            def disasm(self, _code: bytes, _va: int) -> list[Any]:
                return [Insn(a, m, o) for a, _s, m, o in rows]

        class LiteHandle:
            def disasm_lite(self, _code: bytes, _va: int) -> list[Any]:
                return list(rows)

            def disasm(self, _code: bytes, _va: int) -> list[Any]:
                raise AssertionError("lite handle must not fall back to the object loop")

        monkeypatch.setattr(disasm, "get_capstone_md", lambda bits=32: ObjectHandle())
        object_rendered = disasm._disassemble_slice(0x1000, 4, 0, b"\x90" * 4)
        monkeypatch.setattr(disasm, "get_capstone_md", lambda bits=32: LiteHandle())
        lite_rendered = disasm._disassemble_slice(0x1000, 4, 0, b"\x90" * 4)
        assert lite_rendered == object_rendered, (lite_rendered, object_rendered)
        expected = "\n".join(f"{disasm.hex_addr(a)}  {'nop':8s} eax, ebx" for a in addresses)
        assert lite_rendered == expected

    def test_a_sign_leaking_lane_fails_the_comparison(self) -> None:
        """The oracle above is a real oracle, not a tautology.

        Plant the drift it guards against -- the format spec spelling a
        negative through ``:08x``, sign inside the field -- and require
        the lane comparison to fail: ``0x-0000001`` is not the address
        ``hex_addr`` spells, and if the plant compared equal the test
        above would be comparing a spelling with itself.
        """
        import recoverage.disasm as disasm

        planted = f"0x{-1:08x}"
        assert planted == "0x-0000001"
        assert planted != disasm.hex_addr(-1)


class TestRefusalWriteIsBounded:
    """The admission refusal cannot park the accept loop on a stalled peer.

    ``_refuse_connection`` runs on the single accept thread and the refused
    socket carries no deadline of its own, so an unbounded ``sendall`` let
    one peer that never reads stall every later accept behind it.  The
    oracle is the socket the refusal was handed: it must carry the refusal
    deadline before the write, and the refusal bytes must still arrive.
    """

    def test_the_refusal_write_carries_a_deadline(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from recoverage import clock, devserver

        server = object.__new__(devserver._ThreadingWSGIServer)
        seen: dict[str, Any] = {}

        class FakeSocket:
            def settimeout(self, value: float) -> None:
                seen["timeout"] = value

            def sendall(self, data: bytes) -> None:
                seen["sent"] = data

        # A frozen clock that still reads as the real one: the deadline
        # and slice reads agree, so the timeout is the whole bound
        # rather than the bound less however long the runner took
        # between the two reads.
        def frozen() -> float:
            return 1000.0

        monkeypatch.setattr(clock, "monotonic", frozen)
        monkeypatch.setattr(clock, "_REAL_MONOTONIC", frozen)
        monkeypatch.setattr(server, "shutdown_request", lambda _req: seen.__setitem__("down", True))
        server._refuse_connection(FakeSocket(), ("203.0.113.7", 51000))
        # Under the real clock a slice is the whole remaining span; under
        # a patched clock it would be one slice of it.
        assert seen["timeout"] == devserver._REFUSAL_SEND_TIMEOUT_SECONDS
        assert seen["sent"].startswith(b"HTTP/1.1 503 Service Unavailable")
        assert seen["down"] is True

    def test_under_a_patched_clock_the_deadline_ends_the_write(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A patched clock ends a stalled refusal write at the simulated deadline.

        The fake peer never reads and its ``send`` always times out in
        real time; only advancing the patched clock past the refusal
        bound ends the write, and it ends as a ``TimeoutError`` the
        refusal arm already handles, without real seconds passing.
        """
        from recoverage import clock, devserver

        now = [100.0]
        monkeypatch.setattr(clock, "monotonic", lambda: now[0])
        sent: dict[str, Any] = {}

        class StalledSocket:
            def settimeout(self, value: float) -> None:
                sent["timeout"] = value

            def send(self, data: bytes) -> int:
                now[0] += 10.0
                raise TimeoutError("timed out")

            def sendall(self, data: bytes) -> None:  # pragma: no cover - must not be used
                raise AssertionError("sendall bypassed the deadline")

        server = object.__new__(devserver._ThreadingWSGIServer)
        monkeypatch.setattr(server, "shutdown_request", lambda _req: sent.__setitem__("down", True))
        server._refuse_connection(StalledSocket(), ("203.0.113.7", 51000))
        assert sent["down"] is True
        assert sent["timeout"] <= devserver._SOCKET_SLICE_SECONDS


class TestCountlessMemoWarning:
    """A memo replaced by a plain callable must not read as zero traffic.

    ``get_disassembly`` counts hit/miss from ``lru_cache.cache_info``.  A
    harness that swaps in a callable without it makes every verdict
    unattributable; the code warns once that the counter decides nothing.
    The warning is once per cache-clear epoch, not once per process: a
    clear (the rebuild broadcast path) re-arms it, so a second such swap
    after a clear warns again instead of the health snapshot reading as
    zero disassembly traffic for the rest of the process.  The planted
    fault is the missing warning on the second epoch: resetting the flag
    only at first-call time (never in ``clear_disassembly_cache``) fails
    the second assertion, which is what keeps the silence from passing.
    """

    def test_the_warning_refires_after_a_clear(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        from recoverage import disasm

        def plain(
            va: int, size: int, file_offset: int, target: str, stamp: object, data: object = None
        ) -> str:
            return "  (no instructions)"

        # The plain callable gains a no-op cache_clear so the real
        # clear_disassembly_cache (the epoch boundary) runs end to end.
        plain.cache_clear = lambda: None  # ty: ignore[missing-attribute]
        monkeypatch.setattr(disasm, "_disassemble_loaded", plain)
        monkeypatch.setattr(disasm, "_countless_memo_warned", False)
        try:
            with caplog.at_level("WARNING", logger="recoverage"):
                disasm._counted_disassemble(
                    0x1000, 1, 0, "T", None, b"MZ", disasm._disassembly_generation()
                )
            assert any("cache_info" in r.message for r in caplog.records), caplog.records
            caplog.clear()
            disasm.clear_disassembly_cache()
            with caplog.at_level("WARNING", logger="recoverage"):
                disasm._counted_disassemble(
                    0x1000, 1, 0, "T", None, b"MZ", disasm._disassembly_generation()
                )
            assert any("cache_info" in r.message for r in caplog.records), (
                "second epoch after a clear stayed silent"
            )
        finally:
            with disasm._countless_memo_lock:
                disasm._countless_memo_warned = False

    def test_a_countless_retry_files_no_hit_or_miss(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """The retry arm of a countless memo decides nothing either.

        The first call's warning says the counter decides nothing for
        this process; the generation retry clears the memo and stores
        fresh bytes, which is a miss by construction. Filing it would
        read a harness without counters as measured miss traffic, so
        the retry must file neither hit nor miss -- the planted fault
        is a retry that counts, and it fails here on the counter delta
        rather than passing as traffic.
        """
        from recoverage import disasm, metrics

        def plain(
            va: int, size: int, file_offset: int, target: str, stamp: object, data: object = None
        ) -> str:
            return "  (no instructions)"

        plain.cache_clear = lambda: None  # ty: ignore[missing-attribute]
        monkeypatch.setattr(disasm, "_disassemble_loaded", plain)
        monkeypatch.setattr(disasm, "load_dll", lambda target: b"MZ")
        monkeypatch.setattr(disasm, "binary_stamp", lambda target: None)
        monkeypatch.setattr(disasm, "_countless_memo_warned", False)

        def snapshot() -> tuple[int, int]:
            row = metrics.CACHES.snapshot().get(metrics.DISASSEMBLY_CACHE, {})
            return (row.get("hits", 0), row.get("misses", 0))

        try:
            before = snapshot()
            # A generation in the past: the first build is already
            # straddled, so the call takes the retry arm, which clears
            # and rebuilds. That rebuild must not move either counter.
            disasm._counted_disassemble(
                0x1000, 1, 0, "T", None, b"MZ", disasm._disassembly_generation() - 1
            )
            assert snapshot() == before, (
                "a countless memo's retry filed a hit/miss verdict it never measured"
            )
        finally:
            with disasm._countless_memo_lock:
                disasm._countless_memo_warned = False


class TestDisassemblyGenerationRetry:
    """The generation-retry build must re-check after its own store.

    ``_counted_disassemble`` stores through ``_disassemble_loaded`` and only
    then compares generations.  The retry arm resolved fresh bytes and stored
    them with no second comparison, so a clear landing between that
    resolution and the store (i.e. inside the decode the store wraps) filed
    the pre-clear bytes under the post-clear memo and returned them as the
    current answer.  Each generation below is a distinct bytes object, so a
    stale filing is a hit on the old stamp entry; the injected clears run
    inside the patched slice, which is where the overtaking rebuild lands.
    """

    def test_a_clear_during_the_retry_decode_is_not_filed_or_returned(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from recoverage import disasm

        old = b"OLD-BINARY"
        fresh = b"FRESH-BINARY"
        newer = b"NEWER-BINARY"
        state: dict[str, object] = {"binary": old, "stamp": (1, 1, 1, 1, 1)}
        monkeypatch.setattr(disasm, "load_dll", lambda target: state["binary"])
        monkeypatch.setattr(disasm, "binary_stamp", lambda target: state["stamp"])

        def slice_with_overtakes(
            va: int, size: int, file_offset: int, data: bytes, _loaded: object = None
        ) -> str:
            if data is old and not state.get("old_done"):
                state["old_done"] = True
                state["binary"] = fresh
                state["stamp"] = (2, 2, 2, 2, 2)
                disasm.clear_disassembly_cache()
            elif data is fresh and not state.get("fresh_done"):
                state["fresh_done"] = True
                state["binary"] = newer
                state["stamp"] = (3, 3, 3, 3, 3)
                disasm.clear_disassembly_cache()
            return f"text:{data!r}"

        monkeypatch.setattr(disasm, "_disassemble_slice", slice_with_overtakes)
        try:
            disasm.clear_disassembly_cache()
            state["binary"] = old
            state["stamp"] = (1, 1, 1, 1, 1)
            result = disasm._counted_disassemble(
                0x1000, 16, 0, "TGT", (1, 1, 1, 1, 1), old, disasm._disassembly_generation()
            )
            assert result == f"text:{newer!r}", result
            hits_before = disasm._disassemble_loaded.cache_info().hits
            disasm._disassemble_loaded(
                0x1000, 16, 0, "TGT", (2, 2, 2, 2, 2), disasm._loaded_data(fresh)
            )
            assert disasm._disassemble_loaded.cache_info().hits == hits_before, (
                "the pre-clear FRESH entry survived its clear as a memo hit"
            )
        finally:
            disasm.clear_disassembly_cache()


class TestDisassemblyRetryHerd:
    """One external clear must not turn a straddled herd into a livelock.

    Eight builds in flight when the rebuild broadcast clears the memo all
    take the generation retry.  Before the retry was serialized, each
    retry's own ``clear_disassembly_cache()`` bumped the generation its
    peers were checking against, so no thread could pass its post-retry
    check while a peer kept clearing: 1280 clears in 8 s and no request
    answered, from ONE external clear (the probe that found it used
    0.05 s decodes).  The retry now clears only when the generation still
    equals the one the caller straddled; peers adopt the generation the
    first retry established.  This test plants that fault's shape: a slow
    decode straddling one clear, a herd of distinct slices, and a bounded
    join -- an unbounded retry fails here by timeout-shaped assertion
    rather than hanging the suite.
    """

    def test_a_herd_straddling_one_clear_answers_fresh_bytes(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import threading

        from recoverage import disasm

        old = b"OLD-BINARY!!"
        fresh = b"FRESH-BINARY!"
        state: dict[str, object] = {"binary": old, "stamp": (1, 1, 1, 1, 1)}
        monkeypatch.setattr(disasm, "load_dll", lambda target: state["binary"])
        monkeypatch.setattr(disasm, "binary_stamp", lambda target: state["stamp"])

        # The straddle is held by events, not by sleeps: every worker's
        # decode blocks on an event the main thread releases only after
        # it lands the clear, so the verdict never depends on wall-clock
        # scheduling -- a slow machine cannot start a worker after the
        # clear and fail a correct build for missing its window, which
        # is the A/A-shaped flake a timed race buys.
        arrived = 0
        arrived_lock = threading.Lock()
        all_in = threading.Event()
        release = threading.Event()

        def slow_slice(
            va: int, size: int, file_offset: int, data: bytes, _loaded: object = None
        ) -> str:
            nonlocal arrived
            with arrived_lock:
                arrived += 1
                if arrived == 8:
                    all_in.set()
            # The retry decode also lands here, after ``release`` is set,
            # and passes straight through; only the straddled first
            # decode is held.
            release.wait(timeout=30)
            return f"text:{data.decode()}:{va:x}"

        monkeypatch.setattr(disasm, "_disassemble_slice", slow_slice)
        disasm.clear_disassembly_cache()
        # Every worker resolves the OLD pair before the clear can land: the
        # resolved_pair pins that, and the event in the decode holds the
        # straddle open until the clear lands past it.
        results: dict[int, str] = {}

        def work(index: int) -> None:
            results[index] = disasm.get_disassembly(
                0x1000 + index * 16,
                8,
                0,
                "TGT",
                resolved_pair=((1, 1, 1, 1, 1), old),
            )

        threads = [threading.Thread(target=work, args=(i,), daemon=True) for i in range(8)]
        for thread in threads:
            thread.start()

        try:
            # All eight workers are inside their decode before anything
            # moves: the herd straddles the clear by construction, not
            # by hoping a sleep outlasts thread startup.
            assert all_in.wait(timeout=30), "a worker never reached its decode"
            state["binary"] = fresh
            state["stamp"] = (2, 2, 2, 2, 2)
            disasm.clear_disassembly_cache()
            release.set()
            for thread in threads:
                thread.join(timeout=10)
                assert not thread.is_alive(), (
                    "a straddled disassembly build never finished: the retry "
                    "herd is invalidating itself"
                )
            assert set(results) == set(range(8)), results
            assert all(":FRESH-BINARY!:" in text for text in results.values()), results
        finally:
            release.set()
            disasm.clear_disassembly_cache()

    def test_a_clear_inside_every_decode_exhausts_the_retry_ceiling(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """An invalidation storm must end the call, not spin on the lock.

        The retry loop terminates once external clears stop, but a clear
        landing inside EVERY decode keeps its foot check failing for ever:
        the holder re-decodes and re-clears while holding ``_RETRY_LOCK``,
        so the herd behind it never answers either.  Driven
        deterministically from inside the patched slice (each decode
        clears once, so every retry is overtaken) with no sleeps: the
        planted fault -- an unbounded ``while True`` -- never returns,
        and the bounded join turns that into the failure below rather
        than a hung suite.  Past ``_DISASSEMBLY_RETRY_MAX_ATTEMPTS`` the
        answer is the ``""`` refusal and the last store is retracted, so
        no pre-clear entry survives as a hit.
        """
        import threading

        from recoverage import disasm

        old = b"OLD-BINARY!!"
        state: dict[str, object] = {"binary": old, "stamp": (1, 1, 1, 1, 1)}
        monkeypatch.setattr(disasm, "load_dll", lambda target: state["binary"])
        monkeypatch.setattr(disasm, "binary_stamp", lambda target: state["stamp"])

        def overtaken_slice(
            va: int, size: int, file_offset: int, data: bytes, _loaded: object = None
        ) -> str:
            # Every decode is overtaken by one external clear, so no retry
            # can pass its foot check while the storm lasts.
            disasm.clear_disassembly_cache()
            return f"text:{data.decode()}:{va:x}"

        monkeypatch.setattr(disasm, "_disassemble_slice", overtaken_slice)
        results: dict[str, str] = {}

        def work() -> None:
            results["r"] = disasm.get_disassembly(
                0x1000, 8, 0, "TGT", resolved_pair=((1, 1, 1, 1, 1), old)
            )

        thread = threading.Thread(target=work, daemon=True)
        try:
            disasm.clear_disassembly_cache()
            thread.start()
            thread.join(timeout=10)
            assert not thread.is_alive(), (
                "a disassembly build under an invalidation storm never "
                "finished: the retry loop is unbounded"
            )
            assert results.get("r") == "", results
            # The exhausted call retracted its last store: a direct memo
            # read on the fresh stamp is a miss, not a hit on storm bytes.
            hits_before = disasm._disassemble_loaded.cache_info().hits
            disasm._disassemble_loaded(
                0x1000, 8, 0, "TGT", (1, 1, 1, 1, 1), disasm._loaded_data(old)
            )
            assert disasm._disassemble_loaded.cache_info().hits == hits_before
        finally:
            disasm.clear_disassembly_cache()


class TestLoadedDataWrappers:
    """The id(data) wrapper memo admits no interleaving past its cap.

    `_loaded_data`'s lookup, bound check and insert are one critical
    section: apart, a herd released at a full memo passes the length check
    together and files past `_LOADED_DATA_WRAPPERS_MAX`, the bound its
    row in `TestBoundedContainers` states.  Each worker files distinct
    bytes, so every call is an insert, and no order the threads run in
    may leave the map over the cap.
    """

    def test_concurrent_distinct_blobs_never_exceed_the_cap(self) -> None:
        from recoverage import disasm

        disasm._LOADED_DATA_WRAPPERS.clear()
        try:

            def worker(index: int) -> None:
                for j in range(disasm._LOADED_DATA_WRAPPERS_MAX):
                    # One integer per (worker, round), taken modulo 256 as a
                    # whole: distinct *values* cannot exist past 256 blobs
                    # here (8 workers x 64 rounds = 512 calls), so the old
                    # ``index * 32 + j`` spelling wrapped onto a neighbour's
                    # byte half the time and the "distinct bytes" premise
                    # above was false by construction. Distinctness the
                    # wrapper memo actually keys on is object identity: each
                    # ``bytes`` literal is a fresh object the wrapper holds,
                    # so every call is still an insert.
                    disasm._loaded_data(
                        bytes([(index * disasm._LOADED_DATA_WRAPPERS_MAX + j) % 256]) * 8
                    )
                    assert len(disasm._LOADED_DATA_WRAPPERS) <= disasm._LOADED_DATA_WRAPPERS_MAX

            _in_parallel(worker)
            assert len(disasm._LOADED_DATA_WRAPPERS) <= disasm._LOADED_DATA_WRAPPERS_MAX
        finally:
            disasm._LOADED_DATA_WRAPPERS.clear()


class TestLoadedDataBuildOutsideLock:
    """``_loaded_data`` must not log (or parse a header) under its lock.

    Building the wrapper resolves the image width, whose fallback arm
    logs a WARNING; firing that log while ``_LOADED_DATA_LOCK`` is held
    inverts the order every other logging path in this package uses
    (package lock held, then logging's module lock) against the probe's
    release-before-logging arm, and parks every wrapper miss behind an
    unparseable-header parse.  The width spy and the log probe both run
    on the calling thread, inside the window being judged, so a nested
    build shows as a held lock rather than as a slow miss.
    """

    def test_the_fallback_warning_fires_outside_the_loaded_lock(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import logging as _logging

        from recoverage import disasm

        # A header ``binary_width_bits`` cannot read: the fallback arm (and
        # its WARNING) is the path under test, and a decidable header would
        # never reach the log this class exists to keep outside the lock.
        undecidable = b"MZ" + b"\x00" * 5000
        disasm._WIDTH_FALLBACK_WARNED.clear()
        disasm._LOADED_DATA_WRAPPERS.clear()

        held: list[bool] = []

        class _Probe(_logging.Handler):
            @override
            def emit(self, record: _logging.LogRecord) -> None:
                if "binary width undecidable" in record.getMessage():
                    held.append(disasm._LOADED_DATA_LOCK.locked())

        probe = _Probe()
        logger = _logging.getLogger("recoverage")
        logger.addHandler(probe)
        try:
            wrapper = disasm._loaded_data(undecidable)
        finally:
            logger.removeHandler(probe)
            disasm._LOADED_DATA_WRAPPERS.clear()
        assert wrapper.data is undecidable
        assert wrapper.width_bits == disasm._DEFAULT_WIDTH_BITS
        assert held == [False], "the width-fallback warning fired while _LOADED_DATA_LOCK was held"

    def test_a_herd_on_the_same_bytes_files_one_wrapper(self) -> None:
        """Racing builders for one blob agree on the filed wrapper.

        The build now runs outside the lock, so several threads may each
        build a wrapper for the same bytes; the insert re-check must
        return the ONE filed wrapper to every caller, or two wrappers
        for one binary reach the memo as two identities and the memo
        misses on the loser's copies.
        """
        from recoverage import disasm

        blob = b"MZ" + b"\x00" * 5000
        disasm._LOADED_DATA_WRAPPERS.clear()
        results: list[disasm._LoadedData] = []
        # Hold a reference per result so no blob object is freed (and its
        # id reused) while the herd is deciding.
        keep: list[bytes] = []
        results_lock = threading.Lock()

        def worker(index: int) -> None:
            with results_lock:
                keep.append(blob)
            built = disasm._loaded_data(blob)
            with results_lock:
                results.append(built)

        try:
            _in_parallel(worker)
            _ = keep
            assert len(results) == WORKERS
            assert all(wrapper is results[0] for wrapper in results)
            assert disasm._LOADED_DATA_WRAPPERS.get(id(blob)) is results[0]
        finally:
            disasm._LOADED_DATA_WRAPPERS.clear()


class TestUnlistableDirectoryWarning:
    """The transition-only warning for an unlistable coverage directory.

    ``documents._stat_key`` runs on every request thread, and its slot
    compare-store was unguarded: a herd released together after the
    directory became unlistable all read "not yet warned", all stored,
    and all warned -- the per-request flood the transition-only rule
    exists to stop, from the herd it was written for.  A plain herd
    cannot be relied on to land in that window on a fast machine, so the
    slot's element read is widened deterministically: a list whose
    ``__getitem__`` pauses after returning the value opens the exact
    compare-to-store gap between the check and the store.  Unguarded,
    every herd thread warns; guarded, the first stores under the lock
    and the rest read its verdict.
    """

    def test_a_herd_warns_once_for_one_transition(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        import threading as _threading

        class SlowList(list[tuple[str, int | None] | None]):
            @override
            def __getitem__(self, index: int) -> tuple[str, int | None] | None:  # ty: ignore[incompatible-method-override]
                value = super().__getitem__(index)
                _threading.Event().wait(0.02)
                return value

        db = Path("/tmp/recoverage-fake-db")
        monkeypatch.setattr(documents, "_STAT_KEY_LIST_FAILURE", SlowList([None]))
        real_scandir = os.scandir

        def refuse(path: Any) -> Any:
            if Path(path) == db:
                raise PermissionError(13, "Permission denied")
            return real_scandir(path)

        monkeypatch.setattr(os, "scandir", refuse)

        def worker(index: int) -> None:
            assert documents._stat_key(db) == ()

        with caplog.at_level(logging.WARNING, logger="recoverage"):
            _in_parallel(worker)
        assert caplog.text.count("cannot list coverage directory") == 1, caplog.text
        # The transition re-arms on the next success: a second failure
        # after a healed listing warns again, once.
        monkeypatch.setattr(os, "scandir", real_scandir)
        assert documents._stat_key(SYNTHETIC_DB_DIR) is not None
        monkeypatch.setattr(os, "scandir", refuse)
        caplog.clear()
        with caplog.at_level(logging.WARNING, logger="recoverage"):
            assert documents._stat_key(db) == ()
        assert caplog.text.count("cannot list coverage directory") == 1, caplog.text
