"""The WSGI serving stack behind ``recoverage serve``.

Bottle hands back a WSGI app; something still has to bind a socket, accept
connections, and speak HTTP on them.  That is a transport concern with its own
rules (one thread per connection, a deadline on every socket operation,
HTTP/1.1 framing), none of which belong to a command-line interface, so they
live here and ``cli.serve`` wires them up.

A leaf: stdlib only, imported by ``cli`` and by nothing else.  ``wsgiref`` is
the reference implementation and ``bottle.ServerAdapter`` is not used, because
the overrides below are on the server and handler classes themselves rather
than on the adapter around them.
"""

from __future__ import annotations

import json
import logging
import os
import socket
import threading
from http.client import HTTPMessage
from socketserver import ThreadingMixIn
from typing import IO, TYPE_CHECKING, Any, cast, override
from wsgiref.simple_server import ServerHandler, WSGIRequestHandler, WSGIServer
lazy import ipaddress
lazy from collections.abc import Callable
lazy from wsgiref.types import InputStream

from recoverage import clock, config, metrics

__all__ = [
    "configure_transport",
    "listen_family",
    "on_listening",
    "resolve_listen_port",
]

if TYPE_CHECKING:
    # _typeshed ships with mypy, not with CPython: the annotations below are
    # strings (from __future__ import annotations) and the casts are string
    # literals, so nothing here is evaluated at runtime.
    from _typeshed.wsgi import InputStream


_log = logging.getLogger("recoverage")

#: Guards the transport bounds below: :func:`configure_transport` replaces
#: the pair while request threads read it, so the publish and every compound
#: read take this lock rather than observing a new cap beside the old deadline
#: (or a health limit naming a cap the accept path is not enforcing).  Readers
#: that need both values take :func:`_transport` once; it reads the module
#: globals under the lock, so a direct assignment to either name (as tests
#: patching one bound do) is still the value a reader observes.
_TRANSPORT_LOCK = threading.Lock()


def _transport() -> tuple[int, int]:
    """The published transport bounds, taken as one value: ``(cap, timeout)``."""
    with _TRANSPORT_LOCK:
        return (_MAX_CONNECTIONS, _CLIENT_SOCKET_TIMEOUT_SECONDS)


#: Upper bound on a single DNS resolution in :func:`listen_family`.  The
#: stdlib resolver has no timeout knob, so the call runs on a daemon thread
#: and is abandoned past this limit: a resolver that hangs (a black-holing
#: DNS server, a dead ``/etc/resolv.conf``) must not hold ``serve`` startup
#: — or a request thread — for the OS resolver's own, unbounded wait.  5s is
#: the sibling probe timeout (``cli._OPEN_PROBE_TIMEOUT_SECONDS``): a name
#: that has not answered by then is not a bind address this process can use.
_LISTEN_FAMILY_TIMEOUT_SECONDS = 5.0

#: Abandoned resolver threads a hung DNS server may strand process-wide.
#: Each timeout leaves one daemon thread parked in ``getaddrinfo`` with
#: no cancellation path (the cancel event is read only before the call),
#: so an unbounded abandonment rate is one live thread per timed-out
#: probe for as long as the resolver hangs — and the memo never decides
#: a timeout, so each retry of an undecided host strands one more.
#: Past this bound a new probe is refused without spawning: it answers
#: undecided exactly as the timeout arm does, which is the honest
#: verdict beside a resolver that already proved it cannot answer.
#: Three matches the wedged-browser cap (``cli._MAX_WEDGED_WORKERS``):
#: enough that one slow name cannot starve a second bind, few enough
#: that a black-holed resolver strands a handful of threads rather
#: than one per startup retry.
_ABANDONED_RESOLVERS_MAX = 3
_ABANDONED_RESOLVERS: set[threading.Thread] = set()
_ABANDONED_RESOLVERS_LOCK = threading.Lock()


def _abandoned_resolvers_live() -> int:
    """Live abandoned resolvers, dropping the ones that finally returned.

    The reap is the release: a stranded thread that completes its
    ``getaddrinfo`` falls out of the set on the next probe, so the bound
    counts only threads still parked, never a lifetime total.
    """
    with _ABANDONED_RESOLVERS_LOCK:
        _ABANDONED_RESOLVERS.difference_update(
            {thread for thread in _ABANDONED_RESOLVERS if not thread.is_alive()}
        )
        return len(_ABANDONED_RESOLVERS)


def _track_abandoned_resolver(thread: threading.Thread) -> bool:
    """Register *thread* as abandoned iff capacity remains; True iff filed.

    Check and insertion are one critical section: two concurrent probes
    that each read "below cap" before either files would strand past
    ``_ABANDONED_RESOLVERS_MAX`` threads, so the cap is enforced here, at
    the only place the set grows, not at the pre-spawn check alone.
    """
    with _ABANDONED_RESOLVERS_LOCK:
        _ABANDONED_RESOLVERS.difference_update(
            {t for t in _ABANDONED_RESOLVERS if not t.is_alive()}
        )
        if len(_ABANDONED_RESOLVERS) >= _ABANDONED_RESOLVERS_MAX:
            return False
        _ABANDONED_RESOLVERS.add(thread)
        return True


#: Concurrent connections the dashboard admits.  Generous next to what a real
#: client needs — a browser tab holds one, a page loading assets and polling
#: holds a handful, and ``api._SSE_MAX_CLIENTS`` streams can be open on top —
#: and low enough that a flood of stalled peers is refused rather than spawning
#: a thread per accept until the process cannot make one.  Refusing is loud (the
#: client gets a 503, the operator gets a log line), which is the point: a
#: server that has stopped accepting should say so rather than look slow.
#:
#: A DEFAULT, not a constant: the admitted count is a thread and a descriptor
#: each, so it is sized by the deployment's memory and traffic rather than by
#: the protocol.  :func:`configure_transport` replaces both of these from
#: ``RECOVERAGE_MAX_CONNECTIONS`` / ``RECOVERAGE_CLIENT_TIMEOUT`` before the
#: listener binds, and :func:`recoverage.config.active_config` reports the
#: values the process runs with.
_MAX_CONNECTIONS = config.DEFAULT_MAX_CONNECTIONS

#: Seconds a refused peer is told to wait, in the ``Retry-After`` header and in
#: the ``retry_after`` field of the body, so the two agree as they do on every
#: other limit refusal in the package (a client reading the documented JSON
#: contract gets the same field whichever limit it hit).
_REFUSAL_RETRY_AFTER_SECONDS = 5

#: The admission-refusal body, built once: it names no count and no peer, so
#: every refusal sends identical bytes.  Built from the same ``json.dumps``
#: the refusal used, so the bytes are unchanged.
_REFUSAL_BODY = json.dumps(
    {
        "error": "too many connections",
        "code": "rate_limited",
        "detail": "the admission cap is full",
        "retry_after": _REFUSAL_RETRY_AFTER_SECONDS,
    }
).encode("utf-8")
#: The whole refusal response, headers and body, ready to ``sendall``: every
#: field is a constant of the refusal, so spelling the response out per
#: refusal rebuilt identical bytes.
_REFUSAL_WIRE: bytes = (
    b"HTTP/1.1 503 Service Unavailable\r\n"
    b"Content-Type: application/json\r\n"
    b"Connection: close\r\n"
    + f"Retry-After: {_REFUSAL_RETRY_AFTER_SECONDS}\r\n".encode("ascii")
    + f"Content-Length: {len(_REFUSAL_BODY)}\r\n\r\n".encode("ascii")
    + _REFUSAL_BODY
)

#: Deadline on the refusal write itself.  The refused socket never reaches
#: a handler, so it carries no per-connection deadline: an unbounded
#: ``sendall`` on the accept thread let one peer that never reads stall
#: every later accept behind it.  The refusal is small and constant, so a
#: reading peer takes it at once; the bound only fires for a peer that is
#: not reading, which has already been refused.
_REFUSAL_SEND_TIMEOUT_SECONDS = 5.0

#: Longest single real-time park a socket slice asks while its deadline is
#: read from the injected clock.  A ``settimeout`` deadline is real time
#: the patched clock cannot shorten or drive, so a replayed run parked on
#: real seconds wherever a peer stalled; a slice re-reads
#: ``clock.monotonic`` between parks, so advancing the patched clock ends
#: the wait at the same simulated instant in every run.
_SOCKET_SLICE_SECONDS = 0.05

#: Largest real park one socket op asks for, and how the unbounded arm
#: parks under a real clock: a day, ``clock``'s own slice, far past every
#: configured deadline (30 s at most) and inside every platform's range.
_MAX_SOCKET_PARK = 86_400.0


def _socket_deadline(span: float) -> float:
    """``clock.monotonic() + span``, collapsed like ``clock``'s bounded waits.

    A non-positive or NaN span is already expired, a non-finite one never
    expires, and a read the patched clock refuses reads expired too, so no
    helper here raises out of a wait whose whole contract is bounding one.
    """
    try:
        value = float(span)
    except OverflowError, TypeError, ValueError, ArithmeticError:
        return float("-inf")
    if not value > 0.0:
        return float("-inf")
    if value in (float("inf"), float("-inf")):
        return float("inf")
    try:
        deadline = float(clock.monotonic()) + value
    except OverflowError, TypeError, ValueError, ArithmeticError:
        return float("-inf")
    if deadline in (float("inf"), float("-inf")) or not deadline > float("-inf"):
        return float("-inf")
    return deadline


def _socket_slice(deadline: float) -> float | None:
    """Real seconds to park for the next slice, or None when the wait is over.

    A real clock advances on its own, so the whole remaining bound parks
    in one op, exactly as a bare ``settimeout`` did; a patched clock
    advances only when the simulation moves it, so each park is at most
    ``_SOCKET_SLICE_SECONDS`` and the next read notices the simulated
    deadline.  Already expired (or unnameable) answers None: the wait is
    over however the peer stands.
    """
    try:
        remaining = deadline - float(clock.monotonic())
    except OverflowError, TypeError, ValueError, ArithmeticError:
        return None
    if not remaining > 0:
        return None
    if clock.monotonic is clock._REAL_MONOTONIC:
        return min(remaining, _MAX_SOCKET_PARK)
    return min(remaining, _SOCKET_SLICE_SECONDS, _MAX_SOCKET_PARK)


class _DeadlineReader:
    """Buffered socket reader whose per-read deadline runs on ``clock``.

    Installed as ``rfile`` only under a patched clock, where a bare
    ``settimeout(span)`` parks a read for real seconds the simulation
    never meant to spend and cannot shorten: the sliced fills below
    re-read ``clock.monotonic`` between parks, so advancing the patched
    clock ends the read at the same simulated instant in every run.
    Under the real clock the handler keeps the stdlib buffered reader
    and its whole-span ``settimeout`` exactly as before.

    The deadline is per operation, as a socket timeout always was: each
    ``read``/``readline`` takes a fresh span (``span``, set by the
    handler beside its ``settimeout`` calls) from its entry reading.
    A slice expiry mid-read raises nothing: the fill loops until data,
    EOF or the deadline, and bytes already buffered are never lost to
    a slice, which a timed-out makefile reader cannot promise.
    """

    def __init__(self, sock: Any, span: float) -> None:
        self._sock = sock
        self._buf = bytearray()
        self._eof = False
        self.span = span

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return False

    def close(self) -> None:
        # The handler's wfile and shutdown own the socket; closing the
        # underlying socket here would close it under the writer.
        pass

    @property
    def closed(self) -> bool:
        return False

    def _fill(self, deadline: float) -> bool:
        """Buffer one recv, or raise TimeoutError past *deadline*.  False at EOF."""
        if self._eof:
            return False
        while True:
            park = _socket_slice(deadline)
            if park is None:
                raise TimeoutError("timed out")
            self._sock.settimeout(park)
            try:
                chunk = self._sock.recv(65536)
            except TimeoutError:
                continue
            if not chunk:
                self._eof = True
                return False
            self._buf += chunk
            return True

    def readline(self, limit: int = -1) -> bytes:
        deadline = _socket_deadline(self.span)
        while True:
            newline = self._buf.find(b"\n")
            if newline >= 0:
                end = newline + 1
                if 0 < limit < end:
                    end = limit
                line = bytes(self._buf[:end])
                del self._buf[:end]
                return line
            if limit > 0 and len(self._buf) >= limit:
                line = bytes(self._buf[:limit])
                del self._buf[:limit]
                return line
            if self._eof:
                line = bytes(self._buf)
                self._buf.clear()
                return line
            self._fill(deadline)

    def read(self, size: int = -1) -> bytes:
        if size == 0:
            return b""
        if size < 0:
            deadline = _socket_deadline(self.span)
            while not self._eof:
                self._fill(deadline)
            out = bytes(self._buf)
            self._buf.clear()
            return out
        deadline = _socket_deadline(self.span)
        while len(self._buf) < size and not self._eof:
            self._fill(deadline)
        out = bytes(self._buf[:size])
        del self._buf[:size]
        return out

    def read1(self, size: int = -1) -> bytes:
        if self._buf:
            take = len(self._buf) if size < 0 else min(size, len(self._buf))
            out = bytes(self._buf[:take])
            del self._buf[:take]
            return out
        if self._eof:
            return b""
        self._fill(_socket_deadline(self.span))
        take = len(self._buf) if size < 0 else min(size, len(self._buf))
        out = bytes(self._buf[:take])
        del self._buf[:take]
        return out

    def readinto(self, buffer: Any) -> int:
        data = self.read(len(buffer))
        buffer[: len(data)] = data
        return len(data)


def _send_all_deadlined(request: Any, data: bytes, span: float) -> None:
    """``sendall`` bounded by *span* on the injected clock, not real time.

    The socket timeout is only the park slice: under a real clock the
    whole remaining bound parks in one ``sendall`` exactly as a bare
    ``settimeout(span); sendall`` did, and under a patched clock each
    park is at most ``_SOCKET_SLICE_SECONDS`` so advancing the clock
    abandons a write to a peer that never reads at the simulated
    deadline.  A socket with no ``send`` (a test fake) takes the bare
    ``sendall`` under the first slice's timeout, and its ``settimeout``
    records that slice, never the caller's span.
    """
    deadline = _socket_deadline(span)
    view = memoryview(data)
    while view:
        park = _socket_slice(deadline)
        if park is None:
            raise TimeoutError("timed out")
        request.settimeout(park)
        send = getattr(request, "send", None)
        if send is None:
            request.sendall(view.tobytes())
            return
        sent = send(view)
        if not isinstance(sent, int) or sent <= 0:
            raise TimeoutError("timed out")
        view = view[sent:]


def configure_transport(*, max_connections: int, client_timeout_seconds: int) -> None:
    """Install the admission cap and the per-connection deadline.

    Called once by ``serve``, with the values it resolved from the
    environment, before the listener binds: the cap is read on every accept and
    the deadline is read on every request, so neither can be a value that was
    validated and then not installed.  The deadline is also pushed onto the
    handler class, because ``http.server`` reads ``timeout`` at instance
    construction and the per-request reset in
    :meth:`_KeepAliveRequestHandler._serve_requests` reads the module global.

    The ranges are re-checked here rather than trusted from the caller: a cap
    of 0 or less makes ``ConnectionStats.admit`` refuse every connection
    (``open >= limit`` holds at ``open == 0``), a timeout of 0 makes every
    client socket non-blocking, and a negative one raises from
    ``settimeout`` mid-request.  ``serve`` resolves both through
    :mod:`recoverage.config`'s readers, which enforce the same ranges; this
    is the boundary an embedder or a second caller reaches directly, so it
    refuses the values that cannot serve over silently accepting them.
    """
    if not 1 <= max_connections <= config.MAX_MAX_CONNECTIONS:
        raise config.ConfigError(
            f"max_connections: {max_connections} is not in the range 1-{config.MAX_MAX_CONNECTIONS}"
        )
    if (
        not config.MIN_CLIENT_TIMEOUT_SECONDS
        <= client_timeout_seconds
        <= config.MAX_CLIENT_TIMEOUT_SECONDS
    ):
        raise config.ConfigError(
            f"client_timeout_seconds: {client_timeout_seconds} is not in the range "
            f"{config.MIN_CLIENT_TIMEOUT_SECONDS}-{config.MAX_CLIENT_TIMEOUT_SECONDS} seconds"
        )
    # One locked publish of the pair: a compound reader (:func:`_transport`,
    # the refusal's cap-plus-log read) takes the lock and so cannot observe a
    # new cap beside the old deadline, nor a health limit naming a cap the
    # accept path is not enforcing.
    global _MAX_CONNECTIONS, _CLIENT_SOCKET_TIMEOUT_SECONDS
    with _TRANSPORT_LOCK:
        _MAX_CONNECTIONS = max_connections
        _CLIENT_SOCKET_TIMEOUT_SECONDS = client_timeout_seconds
        _QuietTimeoutRequestHandler.timeout = client_timeout_seconds
        # So /api/health's `connections.max` names the enforced cap before the
        # first accept rather than reading 0 until one lands.
        metrics.CONNECTIONS.set_limit(max_connections)


#: What the next listener runs once its socket is bound and listening, before
#: the first accept; taken (and cleared) by that listener.  See
#: :func:`on_listening`.
_ON_LISTENING: Callable[[], None] | None = None
#: Guards _ON_LISTENING: the arm (serve thread) and the take-and-clear in
#: ``server_activate`` are a read-modify-write pair, so an arm landing between
#: the take's read and its clear would be discarded without ever firing.
_ON_LISTENING_LOCK = threading.Lock()


def _take_on_listening() -> Callable[[], None] | None:
    """Atomically take (and clear) the armed callback, or None."""
    with _ON_LISTENING_LOCK:
        global _ON_LISTENING
        callback, _ON_LISTENING = _ON_LISTENING, None
        return callback


def on_listening(callback: Callable[[], None] | None) -> None:
    """Run *callback* once the next listener holds its port; None disarms it.

    ``serve`` prints its banner through this, so "Serving coverage dashboard
    at ..." is true when it is printed: a port another process holds fails in
    ``bind()`` first, and the operator reads the failure alone rather than a
    banner announcing a dashboard followed by "Failed to start".
    """
    with _ON_LISTENING_LOCK:
        global _ON_LISTENING
        _ON_LISTENING = callback


#: Decided families by bind host.  ``serve`` asks twice for the one host it
#: binds (the ``--port 0`` probe and the server class), and each uncached ask
#: spawned a helper thread and a ``getaddrinfo``; the bind host is fixed for
#: the process, so the decision is taken once.  A bounded memo, not a dict:
#: the key is an operator-supplied string and nothing may grow without limit.
_LISTEN_FAMILY_MEMO: dict[str, socket.AddressFamily] = {}
_LISTEN_FAMILY_MEMO_MAX = 8
#: Guards _LISTEN_FAMILY_MEMO and the in-flight resolutions beside it:
#: listen_family may be reached from several threads at once (a second
#: serve() in one process, a test herd), and the memo's clear-then-insert
#: is a read-modify-write pair -- without the lock two askers both saw a
#: full memo and sized it past its bound, and a herd for one host each
#: spawned its own resolver thread for the same answer.
_LISTEN_FAMILY_MEMO_LOCK = threading.Lock()
#: Hosts with a resolution in flight: the first asker resolves, later
#: askers for the same host wait on its event and then read the memo
#: (or, for an undecided answer, resolve in their turn).
_LISTEN_FAMILY_IN_FLIGHT: dict[str, threading.Event] = {}


def listen_family(host: str) -> socket.AddressFamily:
    """The decided family for *host*, from the memo when one was taken.

    Only a DECIDED family is memoised: ``_listen_family`` answers ``AF_INET``
    for a resolution that timed out or failed as well as for a name that
    genuinely offers IPv4, and the undecided answer must not read as a
    resolution on the next ask either.  Memoising it pinned a transient
    resolver failure (or one slow answer past ``_LISTEN_FAMILY_TIMEOUT_SECONDS``)
    to the wrong family for the life of the process: an IPv6-only bind host
    that answers one second late then fails in ``bind()`` forever, while a
    second ``listen_family`` call a second later would have decided
    ``AF_INET6``.  An undecided ask is re-resolved next time; a decided one
    is asked once, as the memo exists to ensure.
    """
    while True:
        with _LISTEN_FAMILY_MEMO_LOCK:
            decided = _LISTEN_FAMILY_MEMO.get(host)
            if decided is not None:
                return decided
            event = _LISTEN_FAMILY_IN_FLIGHT.get(host)
            if event is None:
                event = threading.Event()
                _LISTEN_FAMILY_IN_FLIGHT[host] = event
                owner = True
            else:
                owner = False
        if not owner:
            # Bounded by the same 5 s the owner's own resolution is bounded
            # by: an unbounded ``event.wait()`` here parked every follower
            # for the life of the process when the owner thread wedged
            # between registering the in-flight event and setting it (a
            # resolver thread that never returns leaves the owner in
            # ``thread.join`` only for that same 5 s, after which the owner
            # sets the event — but a BaseException path that skipped the
            # set, or a future edit that does, strands followers forever).
            # On expiry this asker re-reads the memo and, finding no
            # decision, becomes the next owner in its turn: the undecided
            # answer is re-resolved, never read as a resolution, exactly as
            # the memo rule below requires.  ``clock.wait_event`` reads the
            # deadline from the one time seam, so a patched clock ends the
            # wait without real seconds passing.
            released = clock.wait_event(event, clock.monotonic() + _LISTEN_FAMILY_TIMEOUT_SECONDS)
            if not released:
                # The owner's wait expired on an Event nobody set: the owner
                # wedged between registering the claim and setting it.
                # Reclaim the registration (`is event` guard, as in
                # ``api._data_cache_checkout``) so the next loop iteration
                # becomes the owner and re-resolves, instead of finding the
                # same dead Event again and parking a second full window on
                # it forever.
                with _LISTEN_FAMILY_MEMO_LOCK:
                    if _LISTEN_FAMILY_IN_FLIGHT.get(host) is event:
                        del _LISTEN_FAMILY_IN_FLIGHT[host]
            continue
        try:
            family, decided_flag = _listen_family(host)
        except BaseException:
            with _LISTEN_FAMILY_MEMO_LOCK:
                if _LISTEN_FAMILY_IN_FLIGHT.get(host) is event:
                    del _LISTEN_FAMILY_IN_FLIGHT[host]
                event.set()
            raise
        # Publish and wake under one lock: a waiter released before the
        # memo held the answer would loop and re-resolve the same host.
        with _LISTEN_FAMILY_MEMO_LOCK:
            if _LISTEN_FAMILY_IN_FLIGHT.get(host) is event:
                del _LISTEN_FAMILY_IN_FLIGHT[host]
            if decided_flag:
                if len(_LISTEN_FAMILY_MEMO) >= _LISTEN_FAMILY_MEMO_MAX:
                    _LISTEN_FAMILY_MEMO.clear()
                _LISTEN_FAMILY_MEMO[host] = family
            event.set()
        return family


def _listen_family(host: str) -> tuple[socket.AddressFamily, bool]:
    """The family for *host*, and whether it was DECIDED.

    The flag is False exactly on the paths that log "deciding nothing, using
    AF_INET anyway" (the timeout and the ``gaierror`` arm): those answers are
    a fallback, not a resolution, and :func:`listen_family` must not memoise
    them (see there).  A literal, and a resolution that returned answers,
    are decided.

    Probed through ``getaddrinfo`` rather than sniffed off the spelling, so a
    hostname that resolves to IPv6 only is covered as well as a literal, and a
    name that offers both keeps ``AF_INET`` (the historical default, and the
    one a dual-stack host's own loopback answer points at).  A name that
    resolves to neither keeps ``AF_INET`` and fails in ``bind()`` with the
    resolver's own error, as it always has.

    ONE definition for the family, because two readers need it and the port
    the banner prints has to come off the socket the listener will hold:
    :func:`resolve_listen_port` below and :func:`_server_class_for`, which
    picks the class carrying it.  A probe that bound AF_INET6 where the
    listener binds AF_INET reserved the port on the wrong interface, so
    ``--port 0`` published a number the server then failed to bind.

    The resolver has no timeout, so the lookup itself is bounded: it runs on
    a daemon thread and is abandoned after
    :data:`_LISTEN_FAMILY_TIMEOUT_SECONDS`.  A name that does not answer by
    then is treated as unresolvable (``AF_INET``, the historical default)
    rather than holding startup for the OS resolver's own wait.
    """
    # A literal needs no resolver and no helper thread: ``ipaddress`` reads
    # the version off the spelling the resolver would only echo back, and
    # ``127.0.0.1`` is the default bind.  Anything it refuses (a hostname, a
    # leading-zero IPv4) takes the probe below unchanged.
    try:
        version = ipaddress.ip_address(host).version
    except ValueError:
        pass
    else:
        return (socket.AF_INET6 if version == 6 else socket.AF_INET), True
    result: list[tuple[socket.AddressFamily, Any, Any, Any, Any]] = []
    errors: list[BaseException] = []

    def _resolve(
        cancel: threading.Event,
        dst: list[tuple[socket.AddressFamily, Any, Any, Any, Any]],
        errs: list[BaseException],
    ) -> None:
        try:
            # A wait in the resolver that needs no further callee is dead,
            # so the abandonment path cancels it: the check lets a stale
            # resolution write only to its own list, which the abandonment
            # read past the join never looks at.
            if cancel.is_set():
                return
            dst.extend(socket.getaddrinfo(host, None, type=socket.SOCK_STREAM))
        except BaseException as exc:  # re-raised on the caller thread
            errs.append(exc)

    # A hung resolver strands one daemon thread per timed-out probe
    # with no way to kill it (see ``_ABANDONED_RESOLVERS_MAX``): past the
    # bound, decide nothing without spawning another.  The in-flight
    # entry stays for the caller that owns it to clear; this arm only
    # refuses the spawn.
    if _abandoned_resolvers_live() >= _ABANDONED_RESOLVERS_MAX:
        _log.error(
            "DNS resolution for bind host %r not attempted: %d resolver threads are "
            "already stranded in a hung lookup; deciding nothing, using AF_INET anyway",
            host,
            _ABANDONED_RESOLVERS_MAX,
            extra=metrics.log_fields(
                event="dns_resolution_abandoned_cap",
                host=host,
                active=_ABANDONED_RESOLVERS_MAX,
                decided=False,
                family="AF_INET",
            ),
        )
        return socket.AF_INET, False
    cancel = threading.Event()
    thread = threading.Thread(
        target=_resolve, args=(cancel, result, errors), daemon=True, name="recoverage-dns-resolve"
    )
    thread.start()
    # On the clock seam: a patched clock ends this join at the simulated
    # bound, where ``join(timeout=)`` alone parked real seconds the replay
    # never intended to spend (see :func:`recoverage.clock.join_thread`).
    clock.join_thread(thread, _LISTEN_FAMILY_TIMEOUT_SECONDS)
    if thread.is_alive():
        cancel.set()
        # Filed only under the cap (one critical section, see
        # `_track_abandoned_resolver`): a concurrent burst that all passed
        # the pre-spawn check cannot strand more than the cap of threads
        # the set tracks. Threads past the cap are still stranded in the
        # resolver — nothing can kill them — but un-tracked, so the set
        # stays bounded and the reap on the next probe still frees room.
        _track_abandoned_resolver(thread)
        _log.error(
            "DNS resolution for bind host %r timed out after %.1fs; deciding nothing, "
            "using AF_INET anyway: an IPv6-only name will fail to bind rather than "
            "answer on the wrong family, and this verdict must not read as a resolution",
            host,
            _LISTEN_FAMILY_TIMEOUT_SECONDS,
            extra=metrics.log_fields(
                event="dns_resolution_timeout",
                host=host,
                timeout_s=_LISTEN_FAMILY_TIMEOUT_SECONDS,
                family="AF_INET",
                decided=False,
            ),
        )
        return socket.AF_INET, False
    if errors:
        exc = errors[0]
        if isinstance(exc, socket.gaierror):
            _log.error(
                "DNS resolution for bind host %r failed (%s: %s); deciding nothing, "
                "using AF_INET anyway: an IPv6-only name will fail to bind rather than "
                "answer on the wrong family, and this verdict must not read as a resolution",
                host,
                type(exc).__name__,
                exc,
                extra=metrics.log_fields(
                    event="dns_resolution_failed",
                    host=host,
                    error=f"{type(exc).__name__}: {exc}",
                    family="AF_INET",
                    decided=False,
                ),
            )
            return socket.AF_INET, False
        raise exc
    families = {info[0] for info in result}
    if families == {socket.AF_INET6}:
        return socket.AF_INET6, True
    return socket.AF_INET, True


def _scoped_bind_address(host: str, port: int) -> tuple[str, int, int, int] | tuple[str, int]:
    """The ``bind()`` address for ``(host, port)`` on this host's socket API.

    A scoped IPv6 literal (``fe80::1%eth0``, the link-local spelling
    ``config.validate_bind`` deliberately accepts) is not a 2-tuple address:
    the kernel needs the zone as the fourth ``sockaddr_in6`` field
    (``scope_id``), and handing ``bind()`` the bare ``(host, port)`` pair
    with the zone still glued to the host answers ``EINVAL`` on Linux --
    the same opaque failure the AF_INET class gave an IPv6 literal before
    :func:`_server_class_for` existed.  A numeric zone (``%1``) passes
    through ``if_nametoindex`` nowhere: it IS the index, and asking the OS
    to resolve it as a name is a guaranteed miss.  A name zone resolves
    through ``if_nametoindex``; a zone neither spelling resolves keeps the
    ``OSError`` from that call, which names the interface the operator
    wrote instead of a bare ``Invalid argument`` on the address they wrote.

    Anything without a zone (every IPv4 host, an unscoped IPv6 literal)
    keeps the plain 2-tuple every other caller already binds.
    """
    if "%" not in host:
        return (host, port)
    bare, _, zone = host.partition("%")
    # ``%25`` is the URL spelling of the zone separator (RFC 6874, the one
    # ``cli.dashboard_url`` writes); a bind spec copied out of a URL carries
    # it, and ``config.validate_bind`` accepts an IPv6 literal either way,
    # so both spellings name the same interface.
    zone = zone.removeprefix("25")
    # ASCII digits only, like config._ASCII_INT: ``str.isdigit`` also
    # accepts non-ASCII digits (U+0661 reads as 1, U+00B2 then raises from
    # ``int``), so a zone spelled that way would silently bind scope 1
    # or crash with ValueError instead of resolving by name.
    if zone.isascii() and zone.isdigit():
        scope_id = int(zone)
    else:
        # Capability probe, not an OS check: ``socket.if_nametoindex``
        # is Unix-only (absent on Windows CPython), where the bare name
        # raised AttributeError out of resolve_listen_port's OSError arm
        # and the listener bind. Windows names its interfaces numerically
        # in practice, so a name zone there is the same refusal a name
        # no resolver knows gives on POSIX: an OSError naming it.
        if_nametoindex = getattr(socket, "if_nametoindex", None)
        if if_nametoindex is None:
            raise OSError(f"no such interface: {zone!r}")
        scope_id = if_nametoindex(zone)
    return (bare, port, 0, scope_id)


def resolve_listen_port(port: int, host: str) -> int:
    """The port to actually bind: *port*, or one the OS picks when it is 0.

    ``--port 0`` is the documented way to say "any free port" (port 0 is the
    floor ``config.MIN_PORT`` sets), but the number the caller asked for is not
    the number that gets bound, and every consumer of the value is printed
    rather than read: the banner, ``/api/health`` and the URL the browser is
    handed.  Resolving it here, once, before the listener binds, is what keeps
    those three from naming port 0, which is not an address anything can
    connect to.  ``recoverage config`` deliberately does not call this: it
    reports the configured value, and the free port ``serve`` binds in its
    place is a different one on every run.

    The socket is bound to *host* on the family :func:`listen_family` names,
    which is the family the listener itself will hold, and closed again, so the
    port comes from the interface the server will use rather than from a second
    guess at it; a host that does not resolve keeps the 0 the OS would have
    given the listener itself, and ``bind()`` fails there with the resolver's
    own error, as it always has.
    """
    if isinstance(port, bool) or not isinstance(port, int):
        raise TypeError(f"port must be an int, not {type(port).__name__}: {port!r}")
    if not config.MIN_PORT <= port <= config.MAX_PORT:
        # ConfigError (a ValueError): the documented floor for a bad port is
        # the config error, so a library caller catching RecoError sees this
        # refusal too, beside the TypeError above for a non-int port.
        raise config.ConfigError(
            f"port {port} is not in the range {config.MIN_PORT}-{config.MAX_PORT}"
        )
    if port != config.MIN_PORT:
        return port
    with socket.socket(listen_family(host)) as probe:
        try:
            probe.bind(_scoped_bind_address(host, config.MIN_PORT))
        except OSError as exc:
            # An address the probe cannot bind (a host that resolves but is not
            # a local interface, a family the OS refuses). The listener will
            # fail on the same address with the same error and a better
            # message; keep the 0 rather than reporting a port from a socket
            # this process could not actually open.  The 0 is a fallback, not
            # a resolution, so say so here -- the way :func:`listen_family`
            # logs its undecided arms -- rather than letting the banner print
            # it as the requested free port with no number behind it.
            _log.error(
                "port probe for host %r failed (%s: %s); deciding nothing, "
                "keeping the requested port 0",
                host,
                type(exc).__name__,
                exc,
                extra=metrics.log_fields(
                    event="port_probe_failed",
                    host=host,
                    error=f"{type(exc).__name__}: {exc}",
                    port=config.MIN_PORT,
                    decided=False,
                ),
            )
            return port
        return int(probe.getsockname()[1])


class _ThreadingWSGIServer(ThreadingMixIn, WSGIServer):
    """Threaded WSGI server for the dashboard.

    wsgiref's stock WSGIServer handles one connection at a time; the SSE
    /api/events stream stays open indefinitely, which would stall every other
    request.  ThreadingMixIn gives each connection its own daemon thread.

    Threads are capped at :data:`_MAX_CONNECTIONS`.  The per-connection
    deadlines below bound how LONG one thread lives, never how MANY there are:
    ThreadingMixIn starts a thread for every accepted connection, and the
    accept loop starts the next one without asking.  So a client that opens
    connections and sends nothing on them pins one thread, one stack and one
    descriptor each for the full :data:`_CLIENT_SOCKET_TIMEOUT_SECONDS`, and can
    do that as many times as it likes.  ``/api/events`` has its own cap
    (``api._SSE_MAX_CLIENTS``) because a stream is the expensive case; this one
    covers every other route the same way, and refusing costs one accept.
    """

    daemon_threads = True

    # wsgiref sets allow_reuse_address = 1, which is SO_REUSEADDR, and that
    # option means opposite things on the two families this dashboard runs on.
    # On POSIX (and BSD) it waives a lingering TIME_WAIT from a previous run, so
    # a restart right after a stop binds immediately.  On Windows SO_REUSEADDR
    # lets a second socket bind an address another socket is already bound to,
    # and traffic is then split between the two by whoever bound last: a second
    # `recoverage serve` on a busy port would come up as if it owned it, and
    # serve's OSError handler ("is another instance already running?") could
    # never fire, because bind() did not fail.  Windows expresses the
    # do-not-hijack rule as SO_EXCLUSIVEADDRUSE, which socketserver does not
    # expose, so the portable spelling of it is to leave the option off there.
    # The cost is one failed bind after a crash in the kernel's hands, which
    # serve already reports with the address in the message.
    allow_reuse_address = os.name != "nt"

    @override
    def server_activate(self) -> None:
        """Listen, then hand the bound port to whoever :func:`on_listening` named."""
        super().server_activate()
        callback = _take_on_listening()
        if callback is not None:
            callback()

    @override
    def process_request(self, request: Any, client_address: Any) -> None:
        """Admit the connection, or answer 503 and close it at the cap.

        Refusing HERE rather than in the handler keeps the bound on the
        resource (the thread and its descriptor) instead of on the request:
        a connection that never gets a thread cannot pin one.

        :meth:`shutdown_request` is what releases the descriptor on this
        branch; the superclass's own ``process_request`` releases it on every
        other one, including the thread's failure paths.
        """
        if not metrics.CONNECTIONS.admit(_transport()[0]):
            self._refuse_connection(request, client_address)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            # Thread creation is the one thing the superclass can fail at, and
            # a slot taken and never handed to a thread is a slot the cap
            # loses for the life of the process — exactly the failure the cap
            # exists for.  The socket goes with it: no thread will ever serve
            # this request.
            metrics.CONNECTIONS.release()
            self.shutdown_request(request)
            raise

    def _refuse_connection(self, request: Any, client_address: Any) -> None:
        """Answer the 503 and close, so the client learns rather than hanging.

        The response is written by hand on the raw socket: there is no WSGI
        request here, so there is no environ and no handler to route a 503
        through, and a silent close would read to the client as a network
        fault rather than as a server that is busy.

        The peer is in the line for the reason
        :meth:`_QuietTimeoutRequestHandler.log_error` gives: nothing downstream
        of the accept runs, so one stalled client holding the cap open and a
        server that is merely busy produce the same count and no way to tell
        them apart.
        """
        # The same `error` / `code` / `detail` trio every `json_err` body
        # carries, plus the `retry_after` the header below already sends: this
        # response is written by hand because no WSGI request exists yet, not
        # because the documented envelope does not apply to it.  The wire
        # bytes are one module constant: a saturated server refuses many
        # peers, and serialising the same envelope per refusal was work the
        # admission path paid exactly when it could least afford it.
        peer = (client_address[0] if client_address else "") or "unknown peer"
        # Bounded so a peer that never reads cannot park the accept loop:
        # this runs on the single accept thread, so one stalled sendall
        # refused every later connection for as long as the peer held its
        # receive buffer shut -- the saturation the cap exists to shed,
        # amplified into a total refusal to accept.  A refused socket has
        # no deadline of its own (it never reached a handler), so the
        # write carries one: past it the peer learns nothing and the loop
        # moves on, which is the right trade for a connection already
        # turned away.  The previous timeout is not restored: the socket
        # is shut down immediately below and serves no request.
        try:
            _send_all_deadlined(request, _REFUSAL_WIRE, _REFUSAL_SEND_TIMEOUT_SECONDS)
        except OSError as exc:
            _log.debug(
                "Refusal 503 to %s could not be sent (%s: %s); the connection "
                "is closed anyway and the peer sees a network fault rather "
                "than the busy verdict",
                peer,
                type(exc).__name__,
                exc,
                extra=metrics.log_fields(
                    event="connection_refusal_send_failed",
                    peer=peer,
                    error=f"{type(exc).__name__}: {exc}",
                ),
            )
        # One snapshot for the line and its fields: reading the cap (and the
        # gauge) twice could file a refusal against a cap that was replaced
        # between the reads, so the operator's log, the structured fields and
        # the admission decision name the same numbers.
        open_connections, max_connections = metrics.CONNECTIONS.open, _transport()[0]
        _log.warning(
            "Refusing a connection from %s: %d/%d already open",
            peer,
            # The same gauge /api/health publishes, so the admission decision
            # and the saturation reading cannot be two numbers that disagree.
            open_connections,
            max_connections,
            extra=metrics.log_fields(
                event="connection_admission_refused",
                peer=peer,
                open_connections=open_connections,
                max_connections=max_connections,
            ),
        )
        self.shutdown_request(request)

    @override
    def process_request_thread(self, request: Any, client_address: Any) -> None:
        """One connection, one thread: the slot is released on every exit.

        The release wraps the whole superclass call, which already runs
        ``shutdown_request`` in its own ``finally``, so the counter and the
        descriptor cannot disagree about which connections are live.
        """
        try:
            super().process_request_thread(request, client_address)
        finally:
            metrics.CONNECTIONS.release()


class _ThreadingWSGIServer6(_ThreadingWSGIServer):
    """The same server on an IPv6 socket.

    ``wsgiref``'s ``WSGIServer`` inherits ``http.server.HTTPServer``'s
    ``AF_INET`` and never changes it, so an IPv6 bind address that
    ``config.validate_bind`` deliberately accepts (``::1``, ``::``) dies in
    ``socket.bind()`` (EAFNOSUPPORT here), and ``cli.serve``'s OSError handler
    then reports "is another instance already running?" for what is an
    address-family mismatch.  On Linux an ``AF_INET6`` socket bound to ``::``
    also accepts IPv4-mapped peers, which is the case
    ``server._peer_is_loopback`` documents.

    That dual-stack acceptance is a host default, not a socket property:
    BSD-derived kernels (macOS, the ``*BSD`` family) default
    ``IPV6_V6ONLY`` ON, so the same ``::`` bind there refuses every IPv4 peer
    -- the dashboard the browser opener points at ``[::1]`` still answers,
    but an IPv4 client or a ``127.0.0.1`` health probe does not, on a bind
    the operator read as "every interface".  Pinning the option OFF where
    the platform exposes it makes the wildcard mean one thing everywhere
    the package claims to run (Linux, macOS, Windows); a platform that
    refuses the option keeps its own default and the bind proceeds, which
    is strictly better than failing to listen at all.
    """

    address_family = socket.AF_INET6

    @override
    def server_bind(self) -> None:
        # A scoped bind (``fe80::1%eth0``) binds through its 4-tuple form:
        # ``socketserver`` stored the operator's ``(host, port)`` pair, and
        # ``bind()`` on that pair answers EINVAL for a link-local address
        # whose zone never reached the kernel (see ``_scoped_bind_address``).
        # Rewriting ``server_address`` here is the one place the zone can be
        # translated, because ``server_bind`` is the last call before
        # ``bind()``.  ``socketserver`` re-reads the address through
        # ``getsockname()`` after, so the published address stays the
        # kernel's own spelling either way.
        host, port = self.server_address[0], self.server_address[1]
        if isinstance(host, str) and "%" in host:
            self.server_address = _scoped_bind_address(host, int(port))  # type: ignore[assignment]
        v6only = getattr(socket, "IPV6_V6ONLY", None)
        if v6only is not None:
            # ``socketserver`` has already set ``SO_REUSEADDR`` and created
            # the socket; ``server_bind`` is where the family option must
            # land, before ``bind()`` -- after it, the kernel has decided.
            # A failure here is not benign: Linux defaults V6ONLY off
            # (dual-stack), so silently continuing binds ``::`` as
            # dual-stack where the operator asked for IPv6-only -- the
            # listener then answers on IPv4 too, unannounced. Name it.
            try:
                self.socket.setsockopt(socket.IPPROTO_IPV6, v6only, 0)
            except OSError as exc:
                _log.warning(
                    "could not set IPV6_V6ONLY=0 on the IPv6 listener (%s: %s); "
                    "the bind proceeds with the kernel default, which may be dual-stack",
                    type(exc).__name__,
                    exc,
                    extra=metrics.log_fields(
                        event="ipv6_v6only_failed",
                        error=f"{type(exc).__name__}: {exc}",
                    ),
                )
        super().server_bind()


def _server_class_for(bind: str) -> type[_ThreadingWSGIServer]:
    """The threaded server class whose address family *bind* needs.

    The answer is :func:`listen_family`, shared with the ``--port 0`` probe
    above: the port the banner publishes has to come off a socket of the family
    the listener will hold, so the two cannot each resolve it.
    """
    if listen_family(bind) is socket.AF_INET6:
        return _ThreadingWSGIServer6
    return _ThreadingWSGIServer


# Hard deadline for every socket operation on a client connection (the request
# read and each response write).  Without it a half-open TCP peer (crashed
# laptop, dropped NAT mapping) or an SSE client that stops reading pins its
# handler thread forever: ThreadingMixIn caps neither threads nor connections,
# so wedged peers silently accumulate until process exit.  With the deadline,
# socket.timeout unwinds the stalled op and the thread exits, releasing the
# connection and (for /api/events) its bounded SSE slot.
#
# It is a per-OPERATION deadline, not a budget for the connection's life, so
# it says nothing about how long a stream may run: an idle /api/events
# response blocks on its event queue, not on the socket, and a deadline well
# under the SSE heartbeat serves it indefinitely.  What the value does decide
# is how slow a client may be before a write is cut mid-body.
#
# Also a DEFAULT rather than a constant: the same dashboard sits behind a
# direct connection on a workstation and behind a slow reverse proxy in a
# container, and the deadline that protects the first wedges the second.
# :func:`configure_transport` installs the resolved value.
_CLIENT_SOCKET_TIMEOUT_SECONDS = config.DEFAULT_CLIENT_TIMEOUT_SECONDS

#: How long an idle keep-alive connection waits for its next request before the
#: handler thread gives up and the socket closes.  The per-connection deadline
#: above covers a request in flight; a browser holding a connection open
#: between loads must not pin a thread for that whole deadline, and
#: ThreadingMixIn starts a thread per connection.  15 s is longer than any
#: real page load's asset burst, so a connection survives a slow load and dies
#: soon after the tab goes quiet.
_KEEPALIVE_IDLE_SECONDS = 15

# Longest request line the server will look at. The read asks for one byte
# more, so a line over the limit arrives whole and is refused rather than
# parsed as a truncated request.
_MAX_REQUEST_LINE = 65536

#: The machine-readable ``code`` of a transport-level refusal, one per status
#: the stdlib parser can answer with.  :meth:`_QuietTimeoutRequestHandler.
#: send_error` writes the documented ``{"error", "code", "detail"}`` envelope
#: ``server.json_err`` returns for every app-level refusal, so a client
#: parsing that contract gets it on a 414/431/411/413/400/501/505 the parser
#: refused before a route existed exactly as on one a handler refused; every
#: code a handler already answers with keeps its spelling in
#: ``server._STATUS_ERROR_CODES`` beside these, so the two maps cannot drift
#: into two vocabularies for one status (``tests/test_lifecycle.py`` and
#: ``tests/test_fuzz.py`` pin the equality).
_TRANSPORT_ERROR_CODES: dict[int, str] = {
    400: "bad_request",
    408: "request_timeout",
    411: "length_required",
    413: "payload_too_large",
    414: "uri_too_long",
    431: "headers_too_large",
    501: "not_implemented",
    505: "http_version_not_supported",
}


def _transport_error_body(code: int, reason: str) -> bytes:
    """The refusal body for *code*, in the app's error envelope, built once per call.

    :meth:`_QuietTimeoutRequestHandler.send_error` shapes it from the
    request the parser refused and *reason* (the parser's own message, or
    the stdlib's default for the status); the keys are the documented trio
    ``server.json_err`` returns and nothing names the peer, the request
    line or the exception, so no transport input reaches the body.  A status
    outside :data:`_TRANSPORT_ERROR_CODES` (a caller passing an odd code)
    answers ``internal``, the same fallback the app envelope uses for a
    status with no named code.
    """
    return json.dumps(
        {
            "error": reason,
            "code": _TRANSPORT_ERROR_CODES.get(code, "internal"),
            "detail": "",
        }
    ).encode("utf-8")


#: Status codes whose response carries no body by definition (RFC 9110 15), so a
#: missing Content-Length on one is correct and the connection stays usable.
#: Strings, because the wire status line is the only place they are read.
_BODYLESS_STATUS_CODES = frozenset(("204", "304"))
# Hoisted beside the bodyless set: membership here allocates nothing per
# request, where a set literal in ``_response_is_framed`` would allocate
# one per header on that per-request arm.
_FRAMING_HEADER_NAMES = frozenset(("Content-Length", "Transfer-Encoding"))
_FRAMING_HEADER_NAMES_LOWER = frozenset(("content-length", "transfer-encoding"))


class _QuietTimeoutRequestHandler(WSGIRequestHandler):
    """wsgiref request handler with the per-connection deadline above.

    Also carries bottle's FixedHandler behavior (peer address without reverse
    DNS; no per-request logging): passing ``handler_class`` to Bottle replaces
    FixedHandler wholesale, so both overrides must be reproduced here.
    ``serve`` always runs with quiet=True.
    """

    timeout = config.DEFAULT_CLIENT_TIMEOUT_SECONDS

    @override
    def address_string(self) -> str:
        return self.client_address[0]

    @override
    def log_request(self, code: int | str = "-", size: int | str = "-") -> None:
        pass

    @override
    def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
        """Answer a transport refusal in the app's JSON error envelope.

        The stdlib default writes an HTML page, which is the one refusal
        shape in the package a client parsing the documented
        ``{"error", "code", "detail"}`` contract (``server.json_err``)
        cannot read: a 414 for an over-long request line, a 431 for
        oversized headers, a 400/501/505 for a line ``parse_request``
        refuses -- every one of them before a route exists, so none of
        them reaches the app's envelope.  This override keeps the status
        line, the ``Connection: close`` and the log line the stdlib
        writes (the operator trace :meth:`log_error` above carries) and
        swaps only the body: :func:`_transport_error_body`, whose
        ``error`` is the caller's *message* or the stdlib's default
        reason for *code*, exactly the string the status line already
        carried.  Nothing else the parser read reaches the wire, so a
        request line a peer crafted cannot reflect itself into the body,
        and the refusal closes the connection as the stdlib's did, since
        the stream past a refused line has no framing left to trust.
        """
        shortmsg = self.responses.get(code, ("???", "???"))[0]
        reason = message if message is not None else shortmsg
        # The reason rides the status line (``send_response`` below writes it
        # verbatim).  The stdlib parser builds it from ``%r`` spellings and
        # digit-checked tokens today, so no CR/LF can reach it -- but that
        # is the stdlib's property, not this one's, and a reason carrying
        # one is a response-splitting forgery against every later line.
        # Strip the line terminators here so the guarantee is local.
        reason = reason.replace("\r", " ").replace("\n", " ")
        self.log_error("code %d, message %s", code, reason)
        body = _transport_error_body(code, reason)
        self.send_response(code, reason)
        self.send_header("Connection", "close")
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    # `format` is the stdlib override contract (http.server's log_error
    # signature names the printf template `format`).
    @override
    def log_error(self, format: str, *args: Any) -> None:
        """Report a request the transport rejected, through the app's logger.

        Every one of these fails BEFORE a Bottle route exists, so nothing
        downstream logs it: an over-long request line (:meth:`_serve_requests`
        answers 414), a malformed one, an unsupported version, headers over the
        limit.  The stdlib default writes them to ``sys.stderr`` in
        ``http.server``'s own format, which carries no level, no timestamp
        format and no request id, so they land beside the app's structured
        lines as unparseable noise that a log filter drops.  A client stuck in
        a rejection loop was therefore invisible in the one place the operator
        reads, while the rejection itself reached the client.

        The peer address is included because these never reach a route: it is
        the only thing that separates one misbehaving client from a scanner.
        ``send_error`` quotes the request line, the method and the version it
        rejected, all of which are attacker-controlled, so a line-breaking
        byte in one of them would forge log entries.  What keeps that out of
        the log is upstream: ``parse_request`` builds those messages with a
        ``%r``, so the attacker bytes are already quoted by the time
        ``send_error`` logs the text with its own ``%s`` (the version number,
        the one unquoted value, is digits by the time it gets there).  This
        module does not escape the text
        itself: ``metrics.log_safe`` is in a leaf this level may import,
        but the peer and reason here are already quoted above, so escaping
        them again would double-escape.  So the guarantee rests on the
        stdlib's formatting, not on this
        code: a caller that passes a raw string as *args* would put unescaped
        request bytes in the log, and a new one has to keep passing the
        request's bytes through a repr.  There is no request id to carry: the
        id is minted in ``before_request``, which a transport rejection never
        reaches.
        """
        # Formatted once: the message and the `reason` field are the same
        # string, and a scanner in a rejection loop pays for it per request.
        reason = format % args
        peer = self.address_string() or "unknown peer"
        _log.warning(
            "Transport rejected a request from %s: %r",
            peer,
            reason,
            extra=metrics.log_fields(
                event="transport_rejected",
                peer=peer,
                reason=reason,
            ),
        )
        # Counted, because this line is the only trace and one rejection reads
        # like a misbehaving client while a scanner produces the same line
        # forever: /api/health is where an operator looks, and a request that
        # never reached before_request is in none of its request counters.
        metrics.REQUESTS.note_transport_rejection()


class _KeepAliveRequestHandler(_QuietTimeoutRequestHandler):
    """Handler that serves every request on a connection, not just the first.

    wsgiref's stock handler is HTTP/1.0 and its ``handle`` reads one request
    line and returns, so the connection closed after every response: loading
    the dashboard opened a fresh TCP connection for the shell, the bundle,
    ``/api/targets`` and the data payload, and paid a handshake for each.  The
    loop below is stock ``BaseHTTPRequestHandler.handle`` behaviour that
    wsgiref narrowed to a single request; restoring it is what makes
    ``protocol_version = "HTTP/1.1"`` mean anything.

    Two framing rules keep HTTP/1.1 honest:

    * A response that names no length and no transfer encoding (the streamed
      ``/api/events``, whose body ends when the stream does) is sent with
      ``Connection: close``.  Under HTTP/1.1 a client would otherwise read
      until the connection dropped, and every response after it on that
      socket would be misframed.
    * A connection left idle between requests falls back to the short idle
      deadline rather than the full per-request one, so an open browser tab
      does not hold a handler thread for two minutes.
    """

    protocol_version = "HTTP/1.1"

    #: ``cli.serve`` always builds the listener through
    #: ``server_class=_server_class_for(bind)``, which returns a subclass of
    #: this one, so the WSGI app is reachable without narrowing.
    server: _ThreadingWSGIServer  # ty: ignore[incompatible-mutable-override]

    @override
    def handle(self) -> None:
        """Serve every request on the connection, then return on the deadline.

        Both exceptions below are the CLOSE PATH, not a fault: the readline
        that times out is an idle keep-alive connection hitting
        :data:`_KEEPALIVE_IDLE_SECONDS`, and the ConnectionError is a peer that
        went away mid-loop.  ``socketserver`` prints a full traceback for
        anything escaping ``handle()``, so an unwrapped timeout buried a
        working dashboard under a dozen lines of noise for every browser tab
        that idled past the deadline.  Nothing is lost by swallowing them: the
        connection is being closed either way, and a real fault in a handler
        arrives through the app, not through the request-line read.

        They are not swallowed SILENTLY, though.  The same read carries a peer
        that opened a connection, sent no request line at all and sat on the
        deadline: an operator holding an admission slot saw ``connections.open``
        climb and never learned why, and nothing in the log, in
        ``requests.transport_rejected`` or anywhere else named it.  So each arm
        writes one DEBUG line naming the peer and which close it was.  DEBUG
        because the ordinary case is an idle browser tab, and a line per tab
        at WARNING is the noise the suppression exists to avoid; a reader
        chasing a connection that never served anything raises the level or
        counts it, and both of those are absent here by design.
        """
        try:
            self._serve_requests()
        except TimeoutError:
            _log.debug("Connection from %s closed on the socket deadline", self._peer())
        except ConnectionError:
            _log.debug("Connection from %s went away mid-request", self._peer())

    def _peer(self) -> str:
        """The peer address, or a stand-in when the handler has none yet.

        ``client_address`` is set by the base class before ``handle`` runs, but
        a handler built by a test (or by anything that reaches ``handle``
        without the socket setup) has none, and a logging line must not be the
        thing that raises.
        """
        client = getattr(self, "client_address", None)
        return str(client[0]) if client else "unknown peer"

    def _serve_requests(self) -> None:
        # The full per-connection deadline, taken once for the connection:
        # ``configure_transport`` publishes it before the listener binds (and
        # tests that patch the bound do so before the server starts), so
        # every request on this connection reads the same value, and the
        # locked pair read below -- ``_transport()`` -- becomes a single
        # read per connection instead of one per request on a keep-alive
        # loop that serves the shell, the bundle and every poll in turn.
        request_timeout = _transport()[1]
        # Under a patched clock the stdlib reader's whole-span settimeout
        # parks for real seconds the simulation cannot shorten, and a
        # slice timeout poisons it permanently; the deadline reader
        # slices instead and keeps its buffered bytes.  Under the real
        # clock both are the stdlib reader, unchanged.
        if clock.monotonic is not clock._REAL_MONOTONIC:
            self.rfile = _DeadlineReader(self.connection, request_timeout)
        self.raw_requestline = self.rfile.readline(_MAX_REQUEST_LINE + 1)
        while self.raw_requestline:
            if len(self.raw_requestline) > _MAX_REQUEST_LINE:
                self.requestline = ""
                self.request_version = ""
                self.command = ""
                self.send_error(414)
                return
            if not self.parse_request():
                return
            # The request is in flight now, so the full per-connection
            # deadline applies to its reads and writes again.
            self.connection.settimeout(request_timeout)
            if isinstance(self.rfile, _DeadlineReader):
                self.rfile.span = request_timeout
            self._run_wsgi()
            if self.close_connection:
                return
            self.connection.settimeout(_KEEPALIVE_IDLE_SECONDS)
            if isinstance(self.rfile, _DeadlineReader):
                self.rfile.span = _KEEPALIVE_IDLE_SECONDS
            self.raw_requestline = self.rfile.readline(_MAX_REQUEST_LINE + 1)

    def _run_wsgi(self) -> None:
        # One scan over every header line, shared by both guards below:
        # ``_run_wsgi`` runs once per request, and two ``get_all`` scans paid
        # the full header walk twice for the two framing headers alone.
        # ``items()`` yields the same (name, value) pairs ``get_all`` reads,
        # in the same order and case; both lists keep that order, and an
        # absent Transfer-Encoding still reads as absent below, as ``get_all``
        # answered None: both guards test truthiness and equality only.
        transfer_encodings: list[str] = []
        content_lengths: list[str] = []
        for name, value in self.headers.items():
            # Exact-spelling fast path: browsers/curl send Title-Case, and
            # ``lower()`` allocates a fresh string per header per request
            # (measured ~12% of this 5-header scan; the allocation, not
            # the compare, is the cost). Any other spelling falls through
            # to the folded compare below, so the answer is unchanged.
            if name == "Transfer-Encoding":
                transfer_encodings.append(value)
            elif name == "Content-Length":
                content_lengths.append(value)
            else:
                lowered = name.lower()
                if lowered == "transfer-encoding":
                    transfer_encodings.append(value)
                elif lowered == "content-length":
                    content_lengths.append(value)
        if not content_lengths:
            content_lengths = ["0"]
        # Routes and early refusals may leave a body unread; never parse it as another request.
        if transfer_encodings or content_lengths != ["0"]:
            self.close_connection = True
        environ = self.get_environ()
        if content_lengths == ["0"] and not transfer_encodings:
            # An unframed HTTP request has no body; socket EOF belongs to the
            # connection and would block a reader waiting for this request.
            environ["CONTENT_LENGTH"] = "0"
        # The two casts are typeshed gaps, not laundered evidence:
        # http.server types ``rfile``/``wfile`` as the raw buffered socket
        # objects, while wsgiref's constructor takes the PEP 3333 InputStream
        # and IO[bytes] protocols.  Both objects satisfy them at runtime
        # (wsgiref's own WSGIRequestHandler.handle passes the same two).
        handler = _KeepAliveServerHandler(
            cast(InputStream, self.rfile),
            cast(IO[bytes], self.wfile),
            self.get_stderr(),
            environ,
            multithread=True,
        )
        handler.request_handler = self  # backpointer for logging
        app = cast(WSGIServer, self.server).get_app()
        if app is None:
            # Not an assert: `python -O` strips those, and the stripped line
            # hands `run` a None application, which fails far from here.
            raise RuntimeError("cli.serve builds the server with the bottle app")
        handler.run(app)


class _KeepAliveServerHandler(ServerHandler):
    """The HTTP/1.1 half of keep-alive: the status line and the framing rule.

    wsgiref writes the preamble itself (``HTTP/`` + :attr:`http_version`), not
    through the request handler, so announcing 1.1 belongs here.

    A response that carries neither Content-Length nor Transfer-Encoding ends
    only when the connection does (RFC 9112 6.3), which under HTTP/1.1 would
    leave the client reading into whatever the next response put on the
    socket.  The streamed ``/api/events`` is that response, and the only body
    the package ever returns without a length header: bottle sets
    Content-Length for every other body it returns, so an unframed response
    gets ``Connection: close``, which is what a client has to do with it
    either way.  The two other answers
    need no close and are not a framing fault at all: a HEAD response carries
    no body for the client to run into, and 204/304 are defined as bodiless
    however the handler rendered them.
    """

    http_version = "1.1"

    # wsgiref assigns the first three in BaseHandler.__init__/start_response
    # and the last one is the backpointer _run_wsgi sets before run(); the
    # stubs describe none of them, so they are declared here.  By send_headers
    # the first three are all set, which is the only point this class reads
    # them at.
    environ: dict[str, Any]
    headers: HTTPMessage
    status: str
    request_handler: WSGIRequestHandler

    @override
    def send_headers(self) -> None:
        if self.request_handler.close_connection or not self._response_is_framed():
            self.request_handler.close_connection = True
            self.headers["Connection"] = "close"
        super().send_headers()

    def _response_is_framed(self) -> bool:
        # One pass over the headers instead of two case-insensitive probes:
        # ``__contains__`` is a ``get`` (a header walk) each, this runs once
        # per request, and ``keys()`` yields the same names the probe
        # matched against, folded here.  The exact Title-Case spelling takes
        # the fast path for the same measured reason ``_run_wsgi`` spells it:
        # ``lower()`` allocates per header where the compare alone is free.
        # ``Headers.__iter__`` is not key iteration (it iterates values by
        # index), so the names come off ``keys()`` despite ``SIM118``.
        for name in self.headers.keys():  # noqa: SIM118  # Headers.__iter__ yields values
            if name in _FRAMING_HEADER_NAMES:
                return True
            if name.lower() in _FRAMING_HEADER_NAMES_LOWER:
                return True
        if self.environ.get("REQUEST_METHOD") == "HEAD":
            return True
        return self.status[:3] in _BODYLESS_STATUS_CODES
