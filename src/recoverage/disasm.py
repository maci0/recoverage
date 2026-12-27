"""Disassembly of a target's original binary, via the optional capstone extra.

One capability, one module: the availability probe, the thread-local
``Cs`` handle, the per-slice memo, and its invalidation hook.  The routes
that render assembly (``api.py``'s ``/asm`` and ``potato.py``'s panel)
import from here, so the optional dependency and its thread-safety
requirement stay out of the shared transport module.
"""

from __future__ import annotations

import functools
import importlib.util
import logging
import threading
from typing import Any, override

from recoverage import metrics
from recoverage.config import RecoError
from recoverage.server import binary_stamp, hex_addr, load_dll

__all__ = [
    "CapstoneUnavailableError",
    "binary_width_bits",
    "capstone_unavailable_reason",
    "clear_disassembly_cache",
    "clear_width_cache",
    "disassembly_available",
    "get_capstone_md",
    "get_disassembly",
    "machine_is_decodable",
]

_log = logging.getLogger("recoverage")

#: Whether a capstone distribution is on the path at all.  NOT the capability
#: verdict: a wheel for the wrong architecture, a half-unpacked install or a
#: missing libcapstone shared object is found here and still fails on import,
#: so the callers gate on :func:`disassembly_available` instead.
_CAPSTONE_INSTALLED = importlib.util.find_spec("capstone") is not None

_CAPSTONE_MD_TLS = threading.local()

#: The x86 instruction width a binary is decoded at, when its container header
#: does not say.  32 is the historical answer this module always used, and it
#: is also what every 32-bit PE declares explicitly, so a header this reader
#: cannot make sense of keeps today's behaviour rather than losing it.
_DEFAULT_WIDTH_BITS = 32

#: The width of a binary whose header names a machine outside the x86 family.
#: No x86 mode decodes it, so the callers answer that there is no disassembly.
_NO_X86_WIDTH = 0

#: Memoized width per container header: one dict lookup on the request path
#: instead of re-reading the header per slice, keyed on the header bytes the
#: width is read out of rather than on the binary's stat.  A stamp and the
#: bytes beside it are resolved by different arms in a different order
#: (``get_disassembly`` stats then loads, ``api`` loads then stats), so a
#: rebuild between the two reads pairs one build's bytes with the other's
#: stamp, and a stamp-keyed memo would file the first build's width under the
#: second build's stamp and decode the new binary at the old architecture.
#: Keying on the bytes makes any such pairing harmless: the entry always
#: describes the header it was computed from.  The bound is on distinct
#: headers, with the oldest entry going first.
_WIDTH_LOCK = threading.Lock()
_WIDTH_MEMO: dict[bytes, int] = {}
_WIDTH_MEMO_MAX = 64

#: How much of the file the container headers live in.  ELF is trivially
#: inside it (the 16-bit ``e_machine`` is at offset 18), PE is not: the DOS
#: header's ``e_lfanew`` is a FILE offset into the DOS stub, and real images
#: put the PE header anywhere past 0x80, so a 64-byte read — the length of the
#: smallest legal DOS header — names no ``Machine`` field and every PE would
#: read as unknown. 4096 is the window Microsoft's own loader tooling reads a
#: PE header out of, it bounds the leading read whatever the binary's size,
#: and the buffer is already in memory, so the cost is one short slice.
#: ``e_lfanew`` itself is then followed to a second, small window at that
#: offset (``_PE_HEADER_WINDOW_BYTES``): truncating the memo key to the
#: leading window alone filed a long DOS stub's 64-bit verdict as the
#: 32-bit fallback, because the truncated bytes named no ``Machine`` field.
_CONTAINER_HEADER_BYTES = 4096
_PE_HEADER_WINDOW_BYTES = 16

#: The container machine fields, read little-endian at these offsets: PE/COFF
#: puts a 16-bit ``Machine`` 4 bytes past its ``PE\0\0`` signature, and ELF puts
#: a 16-bit ``e_machine`` at 0x12 of the file.  Both x86 members are named --
#: AMD64/x86-64 for the wide answer and I386/i386 for a confident 32 -- because
#: the 32-bit x86 family member declares its own width exactly as the 64-bit
#: one does.  Naming only the wide member filed every genuine 32-bit x86 image
#: under the "outside the x86 family" fallback, so the width came back right
#: (the fallback IS 32) but the log and the ``binary_width_fallback`` event
#: claimed undecidable for a header that decided.  Another machine (ARM and
#: the rest) has no decoder here and answers :data:`_NO_X86_WIDTH`; a machine
#: field of 0 names none in both formats, so it reads as undecidable.
_PE_MACHINE_AMD64 = 0x8664
_PE_MACHINE_I386 = 0x014C
_ELF_MACHINE_X86_64 = 62
_ELF_MACHINE_I386 = 3

#: Memoized load verdict + its lock.  The probe imports capstone once per
#: process, so the cost is paid by the first caller (health, /asm, a Potato
#: panel) and every later caller reads the answer.  One tuple behind one
#: name: the ``(_probed, _probe_reason)`` pair was two globals published in
#: two stores, and the lock-free fast path could read ``_probed is True``
#: beside a stale ``_probe_reason`` — a healthy verdict served for a broken
#: install (or the reverse) until the slow path re-read it.
_probe_lock = threading.Lock()
_probe_verdict: tuple[bool, str | None] = (False, None)

#: Headers whose width fell back to the default, already warned about, so the
#: unreadable-header arm logs once per distinct header rather than once per
#: request.  Bounded like the width memo (oldest entry goes first): the
#: key is a header the document supplied, and an unbounded set of them is a
#: process-growth hole.  A fallback that decides silently would let a 64-bit
#: image decoded at 32 bits read as a measured width verdict.
_WIDTH_FALLBACK_WARNED: dict[bytes, None] = {}
_WIDTH_FALLBACK_WARNED_MAX = 64

#: Set once the countless-memo warning has fired; see ``get_disassembly``.
_countless_memo_warned = False

#: Guards the check-then-set in ``get_disassembly`` so concurrent first
#: callers claim the warning once rather than each firing it.
_countless_memo_lock = threading.Lock()


class CapstoneUnavailableError(RecoError, RuntimeError):
    """capstone is on the path but cannot be loaded (broken or partial install).

    Raised by :func:`get_capstone_md` and, by contract, unreachable from a
    route: both gate on :func:`disassembly_available` first, so a broken extra
    answers the documented 501 / omitted panel instead of a 500 traceback.
    """


def _width_key(data: bytes) -> bytes:
    """The header bytes a width verdict is computed from (memo and log key).

    The leading ``_CONTAINER_HEADER_BYTES`` plus, for a PE, the small window
    at ``e_lfanew`` where the ``Machine`` field lives.  Keying on the leading
    window alone made ``_target_width_bits`` truncate a long DOS stub to the
    fallback while ``binary_width_bits`` on the same buffer answered 64:
    one buffer, two widths, the threaded lane (``_LoadedData``) taking the
    wrong one.  Following ``e_lfanew`` here keeps the key exactly the bytes
    the verdict read, for every container, at every stub length.
    """
    header = bytes(data[:_CONTAINER_HEADER_BYTES])
    if len(header) >= 0x40 and header[:2] == b"MZ":
        pe_offset = int.from_bytes(header[0x3C:0x40], "little", signed=True)
        if 0 <= pe_offset < len(data):
            header += bytes(data[pe_offset : pe_offset + _PE_HEADER_WINDOW_BYTES])
    return header


def _width_fallback(data: bytes, reason: str) -> int:
    """The default width, with the fallback arm named once per distinct header.

    A silent counter fallback decides nothing: an unreadable header and a
    genuine 32-bit image both answer the default, and only
    this log line separates "the file declared 32 bits" from "this reader
    could not read the file and guessed".  The key is the header bytes the
    verdict was computed from (the same key the width memo uses), bounded
    like it, so a stream of distinct hostile headers cannot grow the set
    without bound and the log stays one line per header.
    """
    try:
        key = _width_key(data)
    except TypeError:
        key = b""
    with _WIDTH_LOCK:
        if key not in _WIDTH_FALLBACK_WARNED:
            metrics.evict_oldest(_WIDTH_FALLBACK_WARNED, _WIDTH_FALLBACK_WARNED_MAX)
            _WIDTH_FALLBACK_WARNED[key] = None
            warn = True
        else:
            warn = False
    if warn:
        _log.warning(
            "binary width undecidable (%s); decoding at the %d-bit default",
            reason,
            _DEFAULT_WIDTH_BITS,
            extra=metrics.log_fields(event="binary_width_fallback", reason=reason),
        )
    return _DEFAULT_WIDTH_BITS


def binary_width_bits(data: bytes) -> int:
    """The x86 instruction width *data*'s container header declares.

    64 for a 64-bit image, :data:`_DEFAULT_WIDTH_BITS` for a 32-bit one and for
    a header this cannot read: one that is not PE/ELF at all, a truncated one,
    or one that contradicts itself.  0 for a machine outside the x86 family:
    decoded as x86, ARM code reads as plausible instructions that are not in
    the binary, so nothing is decoded for it.

    PE fields are read little-endian; ELF reads ``e_machine`` in the byte
    order its own EI_DATA byte declares.  Nothing depends on the HOST's byte
    order, because offsets and widths are explicit rather than cast from a
    struct.

    The default-width floor is LABELLED, not silent: every fallback arm logs
    once per distinct header (through the fallback helper), so a verdict
    produced at the default width never reads as a width the file declared.
    A reader who sees only the default width cannot tell a genuine 32-bit
    image from an unreadable 64-bit one decoded wrong unless the log names
    the arm that decided.
    """
    if len(data) >= 4 and data[:4] == b"\x7fELF":
        if len(data) < 0x14:
            return _width_fallback(data, "truncated ELF header")
        # EI_DATA (offset 5) is the encoding the header itself declares:
        # 1 = little-endian, 2 = big-endian.  Reading ``e_machine`` always
        # little-endian misread every big-endian ELF (62 read as 0x3e00),
        # reporting a declared 64-bit image as undecidable.
        byteorder = "big" if data[5] == 2 else "little"
        machine = int.from_bytes(data[0x12:0x14], byteorder)
        # EI_CLASS (offset 4) is the file's own word size: 2 is ELF64, 1 is
        # ELF32.  An x86-64 ``e_machine`` in a 32-bit container names no
        # 64-bit image -- the class, not the machine alone, decides the
        # width a decoder must use, so the wide answer requires both.
        if machine == _ELF_MACHINE_X86_64 and data[4] == 2:
            return 64
        if machine == _ELF_MACHINE_X86_64:
            return _width_fallback(data, "ELF64 machine in a 32-bit container")
        if machine == _ELF_MACHINE_I386 and data[4] == 1:
            return _DEFAULT_WIDTH_BITS
        if machine == _ELF_MACHINE_I386:
            return _width_fallback(data, "ELF32 machine in a 64-bit container")
        if machine == 0:
            return _width_fallback(data, "ELF header names no machine")
        return _NO_X86_WIDTH
    if len(data) >= 0x40 and data[:2] == b"MZ":
        # e_lfanew is a signed 32-bit file offset; a header that points outside
        # the bytes we hold names no Machine field, so it reads as unknown.
        pe_offset = int.from_bytes(data[0x3C:0x40], "little", signed=True)
        start = pe_offset + 4  # the PE signature is four bytes before Machine
        if pe_offset < 0 or start + 2 > len(data):
            return _width_fallback(data, "PE header outside the bytes read")
        if data[pe_offset : pe_offset + 4] != b"PE\x00\x00":
            return _width_fallback(data, "PE signature missing at the named offset")
        machine = int.from_bytes(data[start : start + 2], "little")
        if machine == _PE_MACHINE_AMD64:
            return 64
        if machine == _PE_MACHINE_I386:
            return _DEFAULT_WIDTH_BITS
        if machine == 0:
            return _width_fallback(data, "PE header names no machine")
        return _NO_X86_WIDTH
    return _width_fallback(data, "not a PE or ELF container")


def _target_width_bits(data: bytes) -> int:
    """:func:`binary_width_bits` over *data*'s container header, memoized.

    Only the bytes :func:`_width_key` names are read, which covers every
    field in both headers (the leading window, plus the PE header at
    ``e_lfanew``); the memo keys on those bytes (see
    :data:`_WIDTH_MEMO`), so a rebuild carrying a different header misses and
    is decoded at its own width.
    """
    header = _width_key(data)
    with _WIDTH_LOCK:
        cached = _WIDTH_MEMO.get(header)
    if cached is not None:
        return cached
    # The verdict reads the full buffer, not the memo key: the key carries
    # the PE window appended after the leading bytes, where no offset in
    # the buffer names it, so computing from the key would fall back on
    # exactly the long-stub headers the key exists to resolve.
    width = binary_width_bits(data)
    with _WIDTH_LOCK:
        cached = _WIDTH_MEMO.get(header)
        if cached is not None:
            return cached
        metrics.evict_oldest(_WIDTH_MEMO, _WIDTH_MEMO_MAX)
        _WIDTH_MEMO[header] = width
    return width


def machine_is_decodable(data: bytes) -> bool:
    """Whether the container header of *data* leaves x86 or x86-64 possible.

    False only for a header that names another machine; one this module cannot
    read is decoded at the default width.
    """
    return _target_width_bits(data) != _NO_X86_WIDTH


def clear_width_cache() -> None:
    """Forget every memoized width, alongside the disassembly memo."""
    with _WIDTH_LOCK:
        _WIDTH_MEMO.clear()
        _WIDTH_FALLBACK_WARNED.clear()


def _new_cs(bits: int = _DEFAULT_WIDTH_BITS) -> Any:
    """A Capstone handle in the ONE configuration this module asks for.

    Both the probe below and :func:`get_capstone_md` build their ``Cs`` here,
    so the configuration the probe certifies is the one the request path
    runs: they drifted once, and the probe verified a handle with ``detail``
    left at its default while every caller turned it off.

    *bits* is the image width :func:`binary_width_bits` read off the binary.
    Decoding a 64-bit image at 32 bits is not a smaller answer, it is a wrong
    one: a ``REX`` prefix is read as the start of the next instruction, every
    RIP-relative displacement as a ModRM, and the panel renders garbage over
    exactly the bytes the reader selected.  The probe passes the default because
    it certifies that capstone LOADS, and any mode a given handle is built with
    would answer that equally.
    """
    import capstone as _capstone

    # Only the exact ``64`` an ``int`` names is the wide lane: ``True``,
    # ``64.0`` and ``"64"`` all compare oddly against it (``True == 1``,
    # ``64.0 == 64``) and would alias a handle across widths in the
    # per-thread dict beside the mode test.  Anything else is the floor.
    mode = (
        _capstone.CS_MODE_64
        if isinstance(bits, int) and not isinstance(bits, bool) and bits == 64
        else _capstone.CS_MODE_32
    )
    md = _capstone.Cs(_capstone.CS_ARCH_X86, mode)
    md.detail = False
    return md


def capstone_unavailable_reason() -> str | None:
    """Why disassembly is unavailable, or ``None`` when it works.

    ``find_spec`` answers "is there a capstone distribution", not "does it
    load": the import itself and the ``Cs`` constructor raise on a wheel built
    for another architecture, on a missing libcapstone, and on a half-installed
    package, while the spec probe stays quiet.  A caller that trusted it got a
    500 with a traceback where the 501 contract promises an answer, and
    /api/health advertised an extra that could not be used.

    The verdict is computed once and remembered, so a broken install costs one
    failed import per process rather than one per request, and a working one
    costs one import total.
    """
    global _probe_verdict
    if not _CAPSTONE_INSTALLED:
        return "capstone is not installed"
    probed, reason0 = _probe_verdict
    if probed:
        return reason0
    failed: str | None = None
    with _probe_lock:
        probed, _ = _probe_verdict
        if not probed:
            reason: str | None = None
            try:
                _new_cs()
            except Exception as exc:
                # OSError (missing shared object), ImportError (wrong arch),
                # anything the C extension raises at load: the operator needs
                # the class and message, and the request paths answer with
                # this reason rather than a bare "not installed".
                reason = f"{type(exc).__name__}: {exc}"
                failed = reason
            # Publish flag and reason as ONE tuple under one name: a
            # fast-path reader outside the lock reads both fields from a
            # single load, so it can never see probed beside a stale
            # reason.  The warning below fires after the lock is released
            # so it never acquires logging's lock under _probe_lock
            # (the order every logging -> package-lock path inverts).
            _probe_verdict = (True, reason)
        verdict = _probe_verdict[1]
    if failed is not None:
        _log.warning(
            "capstone is installed but unusable: %s",
            failed,
            extra=metrics.log_fields(
                event="disassembly_unavailable",
                reason=failed,
            ),
        )
    return verdict


def disassembly_available() -> bool:
    """Whether this process can actually disassemble (see the probe above)."""
    return capstone_unavailable_reason() is None


def get_capstone_md(bits: int = _DEFAULT_WIDTH_BITS) -> Any:
    """Return a thread-local Capstone disassembler for a *bits*-wide image.

    A single shared ``Cs`` instance is NOT safe to disassemble concurrently
    (libcapstone is not thread-safe) — with the threaded WSGI server, request
    threads were racing on it and producing garbage/crashes.

    Raises :class:`CapstoneUnavailableError` when the probe says the extra is
    unusable, so a caller that skipped the gate names the reason instead of
    dying on the import.

    *bits* selects among the handles this thread holds, one per width, because
    the mode is fixed at construction: a 32-bit and a 64-bit handle are two
    objects, and a project with a target of each width would otherwise decode
    whichever it built first.  Caching by width rather than by target is what
    keeps this bounded at two: the widths are what the binary can be, not what
    a caller asked for.
    """
    handle = getattr(_CAPSTONE_MD_TLS, "handles", None)
    if not handle:
        # An EMPTY cache is the same as no cache: the probe has to run before a
        # handle exists, and a test that empties the cache is asking for the
        # verdict, not for a handle built without one.
        reason = capstone_unavailable_reason()
        if reason is not None:
            raise CapstoneUnavailableError(reason)
        handle = _CAPSTONE_MD_TLS.handles = {}
    # Normalize to the two modes ``_new_cs`` builds, with ``_new_cs``'s own
    # test: only the exact ``64`` an ``int`` names is the wide lane, so
    # ``64.0`` (== 64) takes the 32-bit floor here as it does at construction.
    # ``bits == 64`` alone filed a 32-bit build under the wide lane. Keying
    # on the raw ``bits`` likewise filed a second 32-bit handle under every
    # other spelling (``16``, ``True``) the mode test folds to 32, so the
    # per-thread cache grew past the two handles above it claims.
    width = (
        64
        if isinstance(bits, int) and not isinstance(bits, bool) and bits == 64
        else _DEFAULT_WIDTH_BITS
    )
    md = handle.get(width)
    if md is None:
        md = handle[width] = _new_cs(width)
    return md


#: Bumped by every :func:`clear_disassembly_cache`.  An lru_cache cannot retract
#: an entry that lands after ``cache_clear()``, so a build that read the binary
#: before a rebuild and stores its result after the clear leaves a stale entry
#: nothing will invalidate again.  The counter is that build's check: a build
#: whose generation changed by the time it returns drops what it just stored.
#: Its lock is what makes the bump one step rather than three: the broadcast
#: runs on the SSE watcher thread and the regen invalidation on the request
#: thread, so two invalidations can land at once, and ``g += 1`` alone loses
#: one of them — a build overlapping the lost update compares two generations
#: that differ only because the counter moved at all, which is the whole of
#: what this counter has to say.
_GENERATION_LOCK = threading.Lock()
_DISASSEMBLY_GENERATION = 0

#: Serializes the counted-disassemble retry's clear-and-rebuild (see
#: :func:`_counted_disassemble`): a herd straddling one invalidation all take
#: the retry, and each retry's own clear bumps the generation the others are
#: checking against, so unserialized no thread can pass its post-retry
#: generation check while a peer keeps clearing -- the herd clears forever
#: (0.05 s decodes: 1280 clears in 8 s, no request answered, from ONE
#: external clear).  Holding the lock across clear-resolve-decode-check
#: makes each retry atomic against its peers: a thread finishes its check
#: before the next thread's clear can bump the generation, so the loop
#: terminates within one decode per thread once external clears stop.  The
#: price is a redundant clear (and re-decode) per herd member; correctness
#: -- never serving or filing the pre-clear build -- keeps the clear
#: unconditional, since adopting a peer's generation would hit the entry
#: this thread's own raced decode just stored when the binary is unchanged.
_RETRY_LOCK = threading.Lock()

#: Ceiling on one caller's retry attempts against an invalidation storm.
#: The loop above terminates once external clears stop, but an external
#: clear landing inside EVERY decode (a rebuild broadcast per decode) keeps
#: the foot check failing for ever: the caller spins re-decoding and
#: re-clearing, holding ``_RETRY_LOCK`` on every attempt, so the herd queued
#: behind it never answers either -- 4 threads under a clear every 30 ms
#: with 50 ms decodes stayed alive past 1.2 s with no result (the one-clear
#: herd test stops clearing, so it cannot see this).  Past the ceiling the
#: caller retracts its last store with a final clear and answers ``""`` --
#: the same refusal shape as a binary that does not load -- rather than
#: serving the pre-clear build.  Eight attempts still covers the clears a
#: real rebuild lands during one decode (the generation-retry test needs
#: two); the ceiling is attempts, and raising it only lengthens the wait
#: under a storm, never the answer's correctness.
_DISASSEMBLY_RETRY_MAX_ATTEMPTS = 8


def _disassembly_generation() -> int:
    """The current generation, read under the lock that moves it.

    :func:`get_disassembly` reads this twice per request and compares; both
    reads take the lock, so the pair it compares is two states of the counter
    rather than a half-applied bump.

    The read is a bare load, with no lock taken: a plain ``int`` load/store is
    atomic under the GIL, and what the bump needs is only that two concurrent
    clears cannot lose an update between them, which the lock around the
    increment still buys.  A reader can therefore see the value just before or
    just after a bump, never a half-applied one, and the comparison in
    :func:`get_disassembly` stays a comparison of two states of the counter:
    a read that lands on the older state is the same answer the locked read
    gave before the bump landed, and the one after it is the newer state.
    Dropping the lock from the read removes two lock acquisitions per
    ``/asm`` request from a path whose memo hit otherwise resolves the binary
    and answers without decoding; the counter's own correctness is unchanged
    because every write still takes the lock.
    """
    return _DISASSEMBLY_GENERATION


def get_disassembly(
    va: int,
    size: int,
    file_offset: int,
    target: str,
    *,
    resolved_pair: tuple[tuple[int, int, int, int, int] | None, bytes] | None = None,
) -> str:
    """Disassemble *size* bytes of *target* at *va*, memoized per slice.

    ``""`` is the refusal: the binary does not load, the slice is not in it, or
    its header names a machine outside the x86 family.

    The DLL-load guard deliberately stays OUTSIDE the memo cache: ``load_dll``
    leaves transient OS failures uncached so the next request self-heals, and
    memoizing their "" result here would pin that outage until the next
    rebuild broadcast happened to clear the cache.

    *resolved_pair* is a caller that has just loaded the binary for its own
    check of the same request (the ``/asm`` handler's existence test): pass
    the ``(stamp, bytes)`` it resolved, and this call reuses that one
    resolution instead of paying a second ``load_dll`` (config fingerprint
    stat + path resolve + stat) for the same bytes.  The pair must come from
    one adjacent resolution — stamp and bytes resolved back to back, exactly
    as the internal arm below resolves them — so the stamp still names the
    bytes beside it; a pair assembled across other work (a snapshot load, an
    earlier ETag probe) can straddle a rebuild and file one build's text
    under the other's stamp.
    """
    generation = _disassembly_generation()
    # One resolution per slice: the stamp keys the memo and the bytes passed
    # beside it are the ones that stamp was resolved with.  A transiently
    # missing binary still answers "" uncached (the guard is this load,
    # outside the memo).
    if resolved_pair is not None:
        stamp, data = resolved_pair
    else:
        stamp = binary_stamp(target)
        data = load_dll(target)
    if data is None:
        return ""
    return _counted_disassemble(va, size, file_offset, target, stamp, data, generation)


def _count_memo_call(before: functools._CacheInfo, after: functools._CacheInfo) -> None:
    """Count one memo call's hit or miss, attributed from the counter delta.

    ``hits`` alone cannot decide: another thread's hit landing between the
    before-snapshot and this read makes a miss read as a hit (and
    symmetrically a hit can be claimed by the wrong caller).  This call
    contributes exactly one to hits+misses, so only a total delta of one
    leaves the verdict attributable to it; a larger delta means concurrent
    calls interleaved and the honest verdict is neither.  Attribute by move,
    not by motion: a hit only when hits rose and misses did not, a miss only
    when misses rose and hits did not, and neither when both moved (the
    verdict for this slice is unknowable from process-wide counters, so it
    decides nothing rather than guessing).
    """
    hits_moved = after.hits > before.hits
    misses_moved = after.misses > before.misses
    if (after.hits + after.misses) - (before.hits + before.misses) == 1:
        if hits_moved and not misses_moved:
            metrics.CACHES.hit(metrics.DISASSEMBLY_CACHE)
        elif misses_moved and not hits_moved:
            metrics.CACHES.miss(metrics.DISASSEMBLY_CACHE)


def _counted_disassemble(
    va: int,
    size: int,
    file_offset: int,
    target: str,
    stamp: tuple[int, int, int, int, int] | None,
    data: bytes,
    generation: int,
) -> str:
    """The memo call of :func:`get_disassembly`, with its hit/miss counted.

    Split out so the generation check reads as one block: the counted call,
    then the overtake arm that clears and rebuilds from a fresh resolution
    rather than reusing the raced pair.
    """
    cache_info = getattr(_disassemble_loaded, "cache_info", None)
    before = cache_info() if cache_info is not None else None
    text = _disassemble_loaded(va, size, file_offset, target, stamp, _loaded_data(data))
    # The per-slice memo is a cache like the payload memos, so it is counted
    # beside them: a disassembly panel that stopped hitting rebuilt capstone
    # decodes per slice with no counter to say so.  lru_cache counts a hit
    # only when the key was already present, so the delta is the outcome.
    # The attribute check is a test seam: a harness that replaces the memo
    # with a plain callable has no counts to read, and must not fail for it.
    # It must not stay silent either: with no ``cache_info`` the recorded
    # hit/miss verdict for this slice is absent, so a health snapshot taken
    # under such a harness reads as zero disassembly traffic rather than
    # unmeasured traffic. Say so once, at WARNING.
    global _countless_memo_warned
    warn_countless = False
    if before is None:
        with _countless_memo_lock:
            if not _countless_memo_warned:
                _countless_memo_warned = True
                warn_countless = True
    if warn_countless:
        _log.warning(
            "disassembly memo has no cache_info; this process counts no hits or misses",
            extra=metrics.log_fields(event="disassembly_counter_unavailable"),
        )
    if before is not None and cache_info is not None:
        _count_memo_call(before, cache_info())
    if generation == _disassembly_generation():
        return text
    # A rebuild's invalidation overtook this build: the bytes just memoized
    # came from the binary the clear was meant to drop, and lru_cache has no
    # way to retract them. Clear again and rebuild from the current binary, so
    # the answer served is the one the post-rebuild client expects. Every
    # build in flight at the invalidation takes this path, so the window
    # closes for the whole herd rather than per request.
    #
    # The retry is itself a build that a later invalidation can overtake the
    # same way: it resolves fresh bytes, then stores them, and a clear landing
    # between the two files the pre-clear bytes under the post-clear memo with
    # no further check (the store happens inside ``_disassemble_loaded``, after
    # the resolution). Re-check the generation after the retry store too, and
    # only return the retry once no invalidation overtook it; an overtake
    # clears and rebuilds again. The loop is bounded by rebuilds landing
    # during a decode, so it terminates when the rebuilds stop -- and by
    # ``_DISASSEMBLY_RETRY_MAX_ATTEMPTS`` when they do not (see there): past
    # the ceiling the last store is retracted and ``""`` answers, never the
    # pre-clear text.
    # The whole clear-resolve-decode-check runs under ``_RETRY_LOCK``, so a
    # peer's retry clear cannot land between this thread's clear and its
    # foot check -- that interleaving is the herd livelock above.  An
    # external clear (the rebuild broadcast, which never takes
    # ``_RETRY_LOCK``) can still land mid-decode; the foot check then loops
    # and this thread retries against the new generation.  Lock order is
    # ``_RETRY_LOCK`` before the generation/width/loaded locks the clear
    # and decode take, uniformly, and no other path takes ``_RETRY_LOCK``,
    # so the serialization cannot invert an existing order.
    attempts = 0
    while True:
        attempts += 1
        with _RETRY_LOCK:
            clear_disassembly_cache()
            retry_generation = _disassembly_generation()
            fresh_stamp = binary_stamp(target)
            fresh_data = load_dll(target)
            if fresh_data is None:
                return ""
            # Count the retry's verdict too: ``cache_clear`` above reset the
            # memo counters, so the straddled first call's delta read negative
            # and counted neither hit nor miss, and this rebuild is the decode
            # the caller is actually served. Without a fresh snapshot here that
            # traffic vanished from ``metrics.CACHES`` entirely. A memo with no
            # ``cache_info`` decides nothing here either: the retry clears the
            # memo, so its first store is a miss by construction, and filing
            # that as a measured miss would read a harness without counters
            # as measured traffic -- the same silent pass the first call's
            # arm refuses by warning once.
            retry_before = cache_info() if cache_info is not None else None
            text = _disassemble_loaded(
                va, size, file_offset, target, fresh_stamp, _loaded_data(fresh_data)
            )
            if retry_before is not None and cache_info is not None:
                _count_memo_call(retry_before, cache_info())
            if retry_generation == _disassembly_generation():
                return text
            if attempts >= _DISASSEMBLY_RETRY_MAX_ATTEMPTS:
                # An invalidation landed inside every decode: the store
                # above is pre-clear and must not survive or be served.
                # Retract it and refuse, the shape a missing binary takes,
                # so the storm ends this call instead of spinning on
                # ``_RETRY_LOCK`` ahead of the herd queued behind it.
                clear_disassembly_cache()
                _log.warning(
                    "disassembly retry exhausted after %d attempts under "
                    "repeated invalidation; answering empty for target %s",
                    attempts,
                    target,
                    extra=metrics.log_fields(
                        event="disassembly_retry_exhausted", target=target, attempts=attempts
                    ),
                )
                return ""


def _disassemble_slice(
    va: int,
    size: int,
    file_offset: int,
    target_data: bytes,
    loaded: _LoadedData | None = None,
) -> str:
    """Decode *size* bytes of *target_data* at *va*; the uncached body of the memo.

    Split from :func:`_disassemble_loaded` so the stamp the memo is keyed on
    and the bytes decoded are one read: the cached wrapper passes the bytes
    it loaded beside the stamp it keyed on, and a rebuild racing between the
    two can no longer file new bytes under the old key (or vice versa).
    """
    if (
        type(file_offset) is not int
        or type(size) is not int
        or type(va) is not int
        or file_offset < 0
        or size < 0
        or va < 0
        or va >= 2**64
        or va + size > 2**64
    ):
        # A negative offset or length is a negative-index slice, and a negative
        # index counts back from the END of the buffer: `data[-10:-5]` is five
        # bytes near the tail of the binary, so a hand-edited document carrying
        # a negative `fileOffset` answered with the disassembly of unrelated
        # bytes at the requested VA, in the one shape that passes the length
        # check below. api.py's /asm and /bytes both refuse a negative file
        # offset for this reason; the Potato panel hands this function the
        # document's own value, so the refusal belongs where both paths arrive.
        #
        # A negative VA is the same class of mistake in the ADDRESS rather than
        # in the slice: capstone's `insn.address` is unsigned, so a decode
        # started at -4096 renders every line as `0xfffffffffffff000`, an
        # address the reader never asked for, and the panel shows it beside
        # the byte dump of the very bytes it describes. A VA is a virtual
        # address in the image, so there is no reading of a negative one.
        #
        # The top of the address space is the same trap at the other end:
        # capstone hands the start address to a C `uint64_t`, so a document
        # VA of 2**64 decoded at 0x0 and a slice starting two bytes below
        # that wrapped its second instruction to 0x0 — every rendered line
        # outside the window the caller asked for, in the one shape that
        # passes the length check below. No real image names a VA at or
        # past 2**64 (rebrew's VA_MAX is its ceiling), so the whole slice
        # must fit under it, not merely start under it. The start itself is
        # bounded separately because ``va + size`` alone lets ``va == 2**64``
        # through at ``size == 0``, where capstone still takes that start as
        # a ``uint64_t`` (wrapping it to 0) and the empty decode renders as a
        # truthy "(no instructions)" under an address no image names.
        #
        # ``type(x) is int`` first, for the same reason: a float VA/size/offset
        # is not a slice this decoder can name -- ``va + size`` and the length
        # check pass for 4096.7, the slice itself raises TypeError for a float
        # size, and capstone raises ArgumentError for a float VA, each a 500
        # where this function's contract is the "" refusal -- and ``bool`` is
        # an ``int`` subclass, so ``True`` would otherwise decode one byte at
        # address 1 instead of refusing.  Potato already gates its three
        # document columns with ``type(x) is int``; the API parses ints; a
        # fourth caller reaching here with either spelling gets the refusal
        # rather than a decode of a truncated value (4096.9 must not silently
        # become 4096).
        return ""

    code_bytes = target_data[file_offset : file_offset + size]
    if len(code_bytes) < size:
        return ""

    # *loaded* carries the width read off these very bytes when the wrapper
    # was filed (see :class:`_LoadedData`); a raw-bytes caller (the test
    # seam) resolves it here.  Same value either way: the wrapper's width is
    # that resolution, taken once.
    width = loaded.width_bits if loaded is not None else _target_width_bits(target_data)
    if width == _NO_X86_WIDTH:
        return ""
    md = get_capstone_md(width)
    # One line per instruction, spelled exactly as `hex_addr(address)` spells
    # it: capstone's `address` is an unsigned 64-bit value, and for every such
    # value `f"0x{address:08x}"` is the helper's own fast arm (``address`` is
    # never negative and never wider than the 64-bit mask spaces it), so the
    # bytes are the helper's bytes.  Anything outside that range — a fake
    # handle in a test, a future capstone that reports a wider address —
    # keeps the helper, whose negative and over-wide arms spell what the
    # format spec would not.  The join runs once over the built list, as it
    # did when the lines were a comprehension.
    asm_lines: list[str] = []
    append = asm_lines.append
    # Frame invariant, hoisted verbatim above the per-instruction loop.
    address_limit = 1 << 64
    # ``disasm_lite`` yields (address, size, mnemonic, op_str) tuples straight
    # from the C call, skipping the per-instruction ctypes struct copy the
    # object form pays; a handle without it -- a test fake -- keeps the
    # object loop below.  No figure is recorded: this lane was chosen on
    # structure, not on a benchmark, and a "~2.5x" claim would read as a
    # measured verdict no saved run backs.  Output equality between the two
    # lanes is pinned by the banded-decode tests, not by timing.
    disasm_lite = getattr(md, "disasm_lite", None)
    if disasm_lite is not None:
        for address, _size, mnemonic, op_str in disasm_lite(code_bytes, va):
            spelled = (
                f"0x{address:08x}"
                if type(address) is int and 0 <= address < address_limit
                else hex_addr(address)
            )
            append(f"{spelled}  {mnemonic:8s} {op_str}")
        return "\n".join(asm_lines) if asm_lines else "  (no instructions)"
    for insn in md.disasm(code_bytes, va):
        address = insn.address
        # ``type(address) is int`` guards the fast arm: ``0 <= nan`` is False
        # so a NaN falls to ``hex_addr`` (whose ``:08x`` format raises on a
        # float), ``0 <= inf < limit`` is False likewise, and ``-inf`` takes
        # hex_addr's masking arm into ``&`` and raises TypeError there.
        # Routing the range test through the type keeps every non-int on the
        # helper, whose negative/over-wide int arms spell what the format
        # spec would not; a non-int address still raises there, loudly,
        # rather than rendering a truncated spelling.
        spelled = (
            f"0x{address:08x}"
            if type(address) is int and 0 <= address < address_limit
            else hex_addr(address)
        )
        append(f"{spelled}  {insn.mnemonic:8s} {insn.op_str}")

    return "\n".join(asm_lines) if asm_lines else "  (no instructions)"


#: Memo entries for :func:`_disassemble_loaded`, sized by the memo's own
#: worst-case RETAINED BYTES rather than by a plausible row count: one entry is
#: the rendered text of a ``?size=`` slice, and the SPA asks for a whole cell's
#: worth (app.js sends ``size=cell.size``, up to the endpoint's 4096-byte
#: clamp).  A 4096-byte slice of dense x86 renders to tens of KB of text
#: (~1900 lines), so a 2048-entry memo retains on the order of 100 MB for a cache whose hits
#: are rare — the ETag answers the browser's repeat clicks with a 304 before
#: the memo is consulted, so only non-browser repeats reach it.  128 entries
#: bounds the worst case near 9 MB and still covers a work session that
#: revisits the same slices.
_DISASSEMBLY_MEMO_MAX = 128


class _LoadedData:
    """A loaded binary carried beside the memo key without hashing in it.

    ``lru_cache`` hashes every argument, and hashing a multi-megabyte binary
    on every ``/asm`` call costs more than the decode it memoizes.  The
    wrapper hashes by identity; the bytes ride here
    for the build, keyed by *stamp* in the memo key as before, so a replaced
    binary is still a different key.  Correctness rests on the stamp naming
    the bytes beside it — one resolution in :func:`get_disassembly` — exactly
    as the ``bytes`` argument did.
    """

    __slots__ = ("data", "width_bits")

    def __init__(self, data: bytes) -> None:
        self.data = data
        # The image width read off this binary's container header, resolved
        # once when the wrapper is filed, so the decode below does not slice
        # and probe the width memo (a lock plus a dict lookup over a 64-byte
        # copy) on every slice.  The wrapper is per loaded-binary object and
        # is dropped with the disassembly memo's clear, exactly when a rebuild
        # can change the architecture, so the width it carries cannot outlive
        # the bytes it was read from.
        self.width_bits = _target_width_bits(data)

    @override
    def __hash__(self) -> int:
        return object.__hash__(self)

    @override
    def __eq__(self, other: object) -> bool:
        return self is other


#: Wrappers by ``id(data)``, so repeat calls with the same loaded binary (the
#: object ``load_dll`` caches in ``DLL_DATA``) share one wrapper and hit the
#: memo.  An entry is reused only while it wraps that very object; a rebuilt
#: binary is a new object under a new stamp.  Bounded: a miss on a full map
#: drops it (wrappers are cheap to remake, and the memo keys that named the
#: dropped ones simply miss once).
_LOADED_DATA_WRAPPERS: dict[int, _LoadedData] = {}
_LOADED_DATA_WRAPPERS_MAX = 64
_LOADED_DATA_LOCK = threading.Lock()


def _loaded_data(data: bytes) -> _LoadedData:
    # The hit path reads outside the lock: a dict ``get`` is atomic under the
    # GIL, and the identity re-check on ``wrapper.data is data`` is what makes
    # a stale read harmless -- an entry filed for a dead object under this id
    # fails it and falls through to the locked section, and an entry another
    # thread clears between the ``get`` and the return still wraps this very
    # object, so returning it is the same wrapper the locked path would have
    # filed.  Only the miss path -- the full-map clear, the bound check and
    # the insert -- stay one critical section: apart, two threads racing at
    # the cap both pass the length check and file past it, and one thread's
    # full-map clear can drop another's freshly filed wrapper between its
    # check and its insert.  Every hit the work session makes (each `/asm`
    # request for an already-loaded binary) skips the lock acquisition.
    wrapper = _LOADED_DATA_WRAPPERS.get(id(data))
    if wrapper is not None and wrapper.data is data:
        return wrapper
    with _LOADED_DATA_LOCK:
        wrapper = _LOADED_DATA_WRAPPERS.get(id(data))
        if wrapper is not None and wrapper.data is data:
            return wrapper
        if len(_LOADED_DATA_WRAPPERS) >= _LOADED_DATA_WRAPPERS_MAX:
            _LOADED_DATA_WRAPPERS.clear()
    # Build outside the lock: ``_LoadedData`` resolves the image width,
    # whose fallback arm logs a WARNING, and a log line must never fire
    # while ``_LOADED_DATA_LOCK`` is held -- the probe above releases its
    # lock for the same reason (logging takes a module-wide lock every
    # other path here takes while holding one of its own).  The insert
    # below re-checks under the lock, so a herd racing the same bytes
    # files one wrapper and the losers return the winner's; a wrapper
    # built here is discarded unused in that case, its width resolution
    # already memoized (and its fallback log already deduped) by then.
    built = _LoadedData(data)
    with _LOADED_DATA_LOCK:
        wrapper = _LOADED_DATA_WRAPPERS.get(id(data))
        if wrapper is not None and wrapper.data is data:
            return wrapper
        if len(_LOADED_DATA_WRAPPERS) >= _LOADED_DATA_WRAPPERS_MAX:
            _LOADED_DATA_WRAPPERS.clear()
        _LOADED_DATA_WRAPPERS[id(data)] = built
        return built


@functools.lru_cache(maxsize=_DISASSEMBLY_MEMO_MAX)
def _disassemble_loaded(
    va: int,
    size: int,
    file_offset: int,
    target: str,
    stamp: tuple[int, int, int, int, int] | None,
    target_data: _LoadedData | None = None,
) -> str:
    """Cached disassembly; :func:`get_disassembly` verified the DLL loads.

    *stamp* is :func:`recoverage.server.binary_stamp`, here only to key the memo
    on the binary the slice was read from: a replaced binary is a different key,
    where the target alone would serve the old binary's text.  *target_data*
    carries the bytes that stamp was resolved beside (see
    :func:`_disassemble_slice`), identity-hashed so the key does not re-hash
    the whole binary per call; a caller without them — the generation-retry
    arm — loads here, once.
    """
    if target_data is None:
        loaded = load_dll(target)
        if loaded is None:
            # Raced a rebuild's DLL_DATA.clear() between the two loads, so this
            # slice is unresolvable rather than empty.  The "" lands in the memo
            # behind the broadcast's clear_disassembly_cache(), so it survives
            # until the next rebuild; the client refetches after the db-updated
            # frame.
            return ""
    else:
        loaded = target_data.data
    return _disassemble_slice(va, size, file_offset, loaded, target_data)


def clear_disassembly_cache() -> None:
    """Drop memoized disassembly (called when the original binary changes).

    Bumps :data:`_DISASSEMBLY_GENERATION` first: a build already in flight
    cannot be stopped, so it has to learn that what it is about to store is
    stale (see :func:`get_disassembly`).

    The bump is one critical section and the ``cache_clear`` that follows it is
    not: a build that reads the generation while the memo is still being
    emptied sees the new value, decides an invalidation overtook it, and clears
    again itself, which is the path that closes the window anyway. Holding the
    lock across the lru sweep would only make every other build wait for it.
    """
    global _DISASSEMBLY_GENERATION, _countless_memo_warned
    with _GENERATION_LOCK:
        _DISASSEMBLY_GENERATION += 1
    # A clear ends the epoch a countless fallback could hide behind: the
    # warning is once-per-epoch, not once-per-process, so a harness that
    # swaps in a plain callable after a clear warns again rather than
    # reading as zero traffic forever.  Taking `_countless_memo_lock` here
    # keeps the reset from racing a concurrent first caller.
    with _countless_memo_lock:
        _countless_memo_warned = False
    # The memoized widths with it: a rebuild is exactly when the binary's
    # architecture can have changed, and the width is read off the SAME file
    # the memoized disassembly was decoded from.  The stamp keying them would
    # retire those entries on its own, so this is belt and braces for the
    # entries a rebuild raced past the stat — and it keeps the two memos from
    # outliving the reason they exist independently.
    clear_width_cache()
    _disassemble_loaded.cache_clear()
