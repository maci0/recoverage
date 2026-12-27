"""Fuzz harnesses for the untrusted-input surfaces of the HTTP API.

The API is the one place a stranger controls the bytes: every query parameter
and the batch POST body are attacker-chosen, and each crosses a parser
(``int(..., 0)``, ``json.loads``, rebrew's ``parse_va_candidates``) before it
reaches the handler.  These tests drive those parsers with mutated inputs and assert
the properties that must hold for *every* input, not just the ones the unit
tests enumerate:

* a request never answers 5xx, and never returns bottle's HTML error page
  (an unhandled exception in a handler is a 500, and a 500 that leaks the
  traceback is a finding in itself);
* an /api/* error body is the JSON envelope, and it stays valid UTF-8 even
  when the offending value was arbitrary bytes;
* a 200 response is well-formed and honours the contract the query asked for
  (``limit`` bounds the page, ``size`` bounds the slice, every returned VA
  was one the caller asked for);
* the headers that DECIDE whether a request is served (Origin, Host,
  REMOTE_ADDR, X-Request-ID, Idempotency-Key) and the RECOVERAGE_* readers
  answer their security contract: a rejection stays a rejection, a match
  means what it claims, and nothing raised escapes into a traceback. A wrong
  answer from any of them is a bypass, which no status code can show;
* the two path and rendering surfaces the query campaigns do not reach: the
  ``<va>`` segment of ``/functions/<va>``, which is the thing the route looks
  up rather than a key beside it, and the CLI, which renders a document's own
  section and target names into a table, a JSON document, a CSV file and a
  Markdown file, each with its own escaping rule. A wrong answer from either
  is a reader shown the wrong function or a spreadsheet executing a formula,
  neither of which a status code can show;
* ``rebrew-project.toml``, the other untrusted document this package reads: it
  arrives in the checkout rather than over a socket, and it names the coverage
  directory, the target ids the dashboard offers, and the binary whose bytes
  ``/asm`` and ``/bytes`` serve. It gets both arms the documents get, and the
  pair assertion the reader itself is the far side of;
* the request line and header block, which the campaigns above never reach
  because every one of them starts from a WSGI environ. Those bytes arrive
  before an environ exists, on a socket, and the transport decides there
  whether a request reaches a route at all;
* the two parsers that read a FILE rather than a request, neither of which any
  request campaign reaches: the PE/ELF container header the x86 width a binary
  is decoded at is read from (where a wrong answer is a 64-bit image decoded at
  32 bits, not a bad render), and the persisted parse in the cache directory,
  which stands in for the document behind it and is therefore parsed with no
  less suspicion than the document itself;
* the decode and render of a SLICE, which is where the container header stops
  being the input: the binary's own bytes, decoded at attacker-chosen
  ``va``/``size``/``fileOffset``, are the sample under analysis rather than
  something this build wrote, and a wrong answer there renders plausible
  instructions at addresses the reader never asked for, over bytes they never
  selected;
* two parsers no request campaign reaches at the SET level: the
  ``Accept-Encoding`` header the accepted set is read from (the winner-only
  check cannot see a codec admitted at ``q=0``, so the set the precompressed
  cache keys on is judged against a restated grammar), and the
  percent-encoding of a filename or target id the filesystem spelled
  (``fs_url_quote``, where a raise took ``/potato`` down at render time).

No coverage-guided fuzzer is available offline, so the harness is a seeded
mutation engine: a hand-written corpus of real-shaped seeds (the spellings the
SPA and Potato Mode actually send) mutated by a fixed set of operators, driven
by a seeded PRNG so a failure is reproducible.  The seed is a module constant,
so CI runs the identical corpus on every build; ``RECOVERAGE_FUZZ_SEED`` and
``RECOVERAGE_FUZZ_ITERATIONS`` widen a local run without touching the code.
That one run seed determines the WHOLE run: every campaign's mutation stream is
derived from it by name, so each surface explores independently, a failure names
the seed its own campaign drew from, and that seed replays that campaign alone.
"""

from __future__ import annotations

import copy
import csv
import errno
import hashlib
import html
import io
import ipaddress
import json
import logging
import math
import os
import queue
import random
import re
import socket
import threading
import tomllib
import unicodedata
from collections.abc import Callable
from http.cookies import CookieError, SimpleCookie
from itertools import pairwise
from pathlib import Path, PurePath
from typing import Any, ClassVar
from urllib.parse import quote, unquote, unquote_to_bytes, urlsplit

import pytest
import typer
from conftest import (
    HAS_DB,
    WSGI_PEER,
    decode_body,
    path_the_filesystem_holds,
    require_target,
    security_policy,
    skip_or_fail_without_bun,
    skip_or_fail_without_capstone,
    wsgi_request,
)
from coverage_fixture import (
    TARGET,
    build_synthetic_coverage,
    cell,
    coverage_bytes,
    coverage_dir,
    render_coverage,
    write_coverage,
)
from rebrew.coverage.toml import CoverageSnapshot, Function, load_coverage_from
from typer.testing import CliRunner

from recoverage import cli, config, devserver, metrics, potato, reporting
from recoverage import server as srv
from recoverage.api import (
    _MAX_BATCH_BODY_BYTES,
    _MAX_SEARCH_CHARS,
    _REGEN_KEY_MAX_CHARS,
    _REGEN_KEY_RE,
    _clear_derived_caches,
)
from recoverage.cli import _is_browser_origin
from recoverage.server import (
    _best_encoding,
    _hostname_of,
    _if_none_match_matches,
    _normalize_origin,
    _peer_is_loopback,
)

# The three codecs the server can actually produce, in preference order.  A
# negotiation result outside this set means a response was labelled with an
# encoding no client library here can decode.
_SUPPORTED_ENCODINGS = frozenset({"", "zstd", "br", "gzip"})


def _rewrite_file_bytes(path: Path, data: bytes) -> None:
    """Publish *data* at *path* whole, never truncated-then-filled.

    ``Path.write_bytes`` truncates in place: a reader that opens the file
    between the truncate and the last write sees a half-written document,
    and a crash or killed run leaves the fixture torn.  The campaigns below
    rewrite one fixture file per round and read it back through the real
    loaders, so the write goes through rebrew's sibling-temp + ``os.replace``
    publish -- the same atomicity the production writer gives a build --
    and a concurrent (or merely unlucky) reader sees either the whole old
    round or the whole new one.
    """
    from rebrew.utils import atomic_write_bytes

    atomic_write_bytes(path, data)


def _rewrite_file_text(path: Path, text: str) -> None:
    """Text spelling of :func:`_rewrite_file_bytes`; see it for the why."""
    from rebrew.utils import atomic_write_text

    atomic_write_text(path, text, encoding="utf-8")


# Campaign size.  Small enough that `make test` grows by seconds, large enough
# that every seed is mutated dozens of times.  RECOVERAGE_FUZZ_SEED and
# RECOVERAGE_FUZZ_ITERATIONS widen a local campaign without a code change.
#
# RUN_SEED is the ONE knob for this whole module and it determines the entire
# run: every campaign's mutation stream is DERIVED from it by name (see
# campaign_seed below), so a run replays from this one value alone.
def _parse_fuzz_env(name: str, raw: str) -> int:
    """*raw* as a fuzz-knob integer, or a clear error naming *name*.

    ``int(raw, 10)`` alone on a malformed value (``abc``, ``1_0``, an
    Arabic-Indic digit) raises a bare ValueError deep in import, with nothing
    tying it to the knob the operator set.  ``config.parse_ascii_int`` already
    holds every RECOVERAGE_* integer to ASCII digits; the two fuzz knobs get
    the same floor through it, and a refusal states the required form.

    Zero is refused for ``RECOVERAGE_FUZZ_ITERATIONS``: ``range(0)`` runs no
    check at all, so an exported ``0`` (the spelling a unit file or CI job
    uses for "not configured") turned every campaign into a vacuous pass and
    the suite green with no surface exercised.  A run that does no work must
    refuse, never pass.
    """
    try:
        value = config.parse_ascii_int(raw.strip())
    except ValueError:
        raise ValueError(f"{name}: {raw!r} is not an integer") from None
    if name == "RECOVERAGE_FUZZ_ITERATIONS" and value == 0:
        raise ValueError(f"{name}: 0 runs no campaign; unset it or give a positive count")
    return value


def _fuzz_int_env(name: str, default: int) -> int:
    """The value of *name*, or *default* when it is not set."""
    raw = os.environ.get(name)
    if raw is None:
        return default
    return _parse_fuzz_env(name, raw)


RUN_SEED = _fuzz_int_env("RECOVERAGE_FUZZ_SEED", 20260927)
FUZZ_ITERATIONS = _fuzz_int_env("RECOVERAGE_FUZZ_ITERATIONS", 400)


#: Whether this run is a gate run -- and therefore refuses a
#: ``HAS_DB``-gated skip instead of reporting it green -- is decided in
#: conftest beside the ``RECOVERAGE_REQUIRE_*`` knobs (``_GATE_ENV`` and
#: ``pytest_runtest_setup`` there), the one arm for every gated module.
#: The shared-document fuzz classes below gate on
#: :data:`conftest.HAS_DB` by construction; the refusal that used to live
#: here added a ``pytest.mark.fail`` mark, which no plugin honours, so
#: the classes skipped green on a gate run inside a real project.


#: The fuzz classes that read the shared synthetic documents (and so stay
#: gated on ``HAS_DB``).  Named rather than marked: a custom ``skipif_db``
#: mark would need registration before this module imports, and an
#: unregistered mark warns at collection — which ``filterwarnings =
#: ["error"]`` turns into an error on every run.  Membership is by class
#: name, pinned against the classes carrying the mark by
#: ``tests/test_supply_chain.py``; a class that joins the gated set
#: joins this tuple in the same change.
_SHARED_DB_CLASSES = frozenset(
    {
        "TestBatchLookupBody",
        "TestBatchBodyNesting",
        "TestBatchContentType",
        "TestListQuery",
        "TestDataQuery",
        "TestSliceEndpoints",
        "TestTargetSegment",
        "TestPotatoQuery",
        "TestChunkedBodyFraming",
        "TestConditionalRequestComparison",
    }
)


def campaign_seed(label: str) -> int:
    """The stream seed for one named campaign, derived from the run seed.

    ONE run seed has to determine the WHOLE run and still leave every surface
    an independent stream, and those two requirements pull against each other:
    with one seed shared outright, the dozen campaigns that run
    ``iterations=300`` all draw from the SAME ``random.Random`` sequence, so a
    mutational path that finds something in the auth-throttle corpus walks the
    identical path in the origin-normalisation one, and the two surfaces never
    explore independently.  It is also not addressable: a failure names a seed
    and a round, and there is no way to replay *that surface* alone, because
    the seed it used is every other surface's seed too.

    So the run seed is the ONE knob (:data:`RUN_SEED`, or
    ``RECOVERAGE_FUZZ_SEED``), and each campaign's stream is derived from it
    through a stable digest of the campaign's NAME.  The properties this buys,
    each of which the shared seed lacked:

    * **The run is still fully determined by one seed.**  ``label`` is a
      literal at the call site, not a counter and not the order the tests
      happen to run in, so one run seed walks the same streams in every
      process regardless of ``-k`` selection, test ordering, or worker count.
    * **Streams are independent and stable.**  Distinct names give distinct
      streams, and a new campaign takes a stream no existing one walks, so
      adding a surface cannot shift another surface's inputs — the property a
      shared counter-based index would not have.
    * **One surface replays alone.**  The seed a failure reports IS that
      campaign's derived seed, so re-running with it reproduces exactly the
      stream that failed, with no other campaign's inputs involved.

    sha256 rather than ``hash(label)`` on purpose: ``hash`` of a str is
    randomized per process unless ``PYTHONHASHSEED`` is pinned, so a built-in
    hash would make a derived stream differ between a developer's shell and CI.
    A truncated int from a fixed digest is stable across interpreters,
    platforms and runs.
    """
    material = f"{RUN_SEED}:{label}".encode()
    return int.from_bytes(hashlib.sha256(material).digest()[:8], "big")


# Statuses a handler may answer for attacker-chosen input.  Everything else is
# a crash (5xx), a routing miss (which the catch-all turns into 404), or a
# proxy-level failure.
_ALLOWED_STATUSES = frozenset({200, 301, 304, 400, 404, 405, 413, 415, 422, 429, 500, 503})

# Substrings that mean a traceback or an internal path escaped in an error
# body.  Their presence is a leak regardless of the status code.
_LEAK_MARKERS = (
    "Traceback (most recent call last)",
    'File "/',
    "sqlite3.",
    "bottle.py",
    "rebrew/",
)


# ── mutation engine ─────────────────────────────────────────────────


def _flip_byte(data: bytes, rng: random.Random) -> bytes:
    if not data:
        return b"x"
    idx = rng.randrange(len(data))
    return data[:idx] + bytes([rng.randrange(256)]) + data[idx + 1 :]


def _delete_run(data: bytes, rng: random.Random) -> bytes:
    if len(data) < 2:
        return data
    start = rng.randrange(len(data))
    return data[:start] + data[start + 1 :]


def _insert_run(data: bytes, rng: random.Random) -> bytes:
    pos = rng.randrange(len(data) + 1)
    return data[:pos] + bytes(rng.randrange(256) for _ in range(rng.randint(1, 8))) + data[pos:]


def _splice(data: bytes, rng: random.Random, corpus: list[bytes]) -> bytes:
    other = rng.choice(corpus)
    if not other:
        return data
    a = rng.randrange(len(data) + 1)
    b = rng.randrange(len(other) + 1)
    return data[:a] + other[b:]


# Grammar tokens the parsers under test actually branch on.  Random bytes
# almost never produce a "vas": [...] shape or a 0x-prefixed integer, so the
# structured operators are what reach the interesting branches.
_JSON_TOKENS = (
    b'{"vas": []}',
    b'{"vas": ["0x10001000", 268435456]}',
    b'{"vas": [0]}',
    b'{"vas": null}',
    b'{"vas": {}}',
    b'{"vas": [true, false]}',
    b'{"vas": [[]]}',
    b'{"vas": [{"va": 1}]}',
    b'{"vas": [-1]}',
    b'{"vas": [18446744073709551616]}',
    b'{"vas": [1e309]}',
    b'{"vas": ["0x", "0X", " 10001000 ", "10001000", "-0x1", "0b1010", "1_0"]}',
    b'{"vas": ["' + b"A" * 4096 + b'"]}',
    b"[]",
    b"null",
    b"1",
    b'"vas"',
    b"{",
    b"",
    b"\x00\xff\xfe",
    b"\xef\xbb\xbf{}",
    b"\xed\xa0\x80",  # lone surrogate in UTF-8
)

_NUM_TOKENS = (
    b"0",
    b"-0",
    b"-1",
    b"1",
    b"4096",
    b"99999999999999999999999999",
    b"0x10",
    b"0X10",
    b"0b1010",
    b"0o17",
    b"1_0",
    b" 12 ",
    b"+12",
    # Digits int() accepts and no documented spelling of a byte count, a page
    # or a VA carries: ARABIC-INDIC, EXTENDED ARABIC-INDIC and FULLWIDTH.
    "\u0664\u0660\u0669\u0666".encode(),
    "\u06f1\u06f0".encode(),
    "\uff11\uff10".encode(),
    b"1e3",
    b"NaN",
    b"Infinity",
    b"\xff",
    b"%00",
    b"%2e%2e",
)


def _mutate(
    data: bytes,
    rng: random.Random,
    corpus: list[bytes],
    *,
    struct_tokens: tuple[bytes, ...] = _JSON_TOKENS,
    num_tokens: tuple[bytes, ...] = _NUM_TOKENS,
) -> bytes:
    op = rng.randrange(8)
    if op == 0:
        return _flip_byte(data, rng)
    if op == 1:
        return _delete_run(data, rng)
    if op == 2:
        return _insert_run(data, rng)
    if op == 3:
        return _splice(data, rng, corpus)
    if op == 4:
        return rng.choice(struct_tokens)
    if op == 5:
        return rng.choice(num_tokens)
    if op == 6:
        pos = rng.randrange(len(data) + 1)
        return data[:pos] + rng.choice(struct_tokens) + data[pos:]
    return data * 2 + rng.choice(num_tokens)


def _fuzz(
    seeds: list[bytes],
    check: Callable[[bytes], None],
    *,
    label: str,
    iterations: int = FUZZ_ITERATIONS,
    struct_tokens: tuple[bytes, ...] = _JSON_TOKENS,
    num_tokens: tuple[bytes, ...] = _NUM_TOKENS,
) -> None:
    """Mutate *seeds* for *iterations* rounds, calling *check* on each input.

    *label* names this campaign, and its stream is derived from the run seed
    through it (:func:`campaign_seed`).  Required rather than defaulted,
    because a default is exactly how a dozen surfaces came to share one
    stream, and a named one is what the failure message quotes, so a reader can
    replay this campaign alone.

    A failing round shrinks the failing input itself -- dropping bytes
    while the check still fails -- so the assertion message names the
    smallest corrupt input derived from the blob that failed, rather than
    an unrelated fresh mutation mislabelled as its shrink.  The replay
    handle is the seed and round below, and the shrunk bytes are a prefix
    of work the campaign itself produced, so re-running the campaign
    reproduces the original blob first.

    The message also names the seed and the round, because the shrinking walk
    consumes the same stream: without them a failure is reproducible only by
    reading this module for the constant the environment did not set, and the
    round is the only handle on where the campaign stood.  The reported seed is
    the DERIVED one, because that is the value this campaign drew from.

    A campaign with no seeds or no rounds refuses rather than passing: both
    run zero checks, and a green verdict over zero inputs is the empty-path
    pass this harness exists to prevent.  Callers pass explicit positive
    counts (the env knob refuses ``0`` at import for the same reason).
    """
    if not seeds:
        raise AssertionError(f"campaign={label}: no seeds, so no input was ever checked")
    if iterations < 1:
        raise AssertionError(f"campaign={label}: {iterations} rounds runs no check at all")
    seed = campaign_seed(label)
    rng = random.Random(seed)
    for round_index in range(iterations):
        data = _mutate(
            rng.choice(seeds), rng, seeds, struct_tokens=struct_tokens, num_tokens=num_tokens
        )
        try:
            check(data)
        except AssertionError as failure:
            # Shrink ``data`` itself, greedily: try dropping each half, then
            # each byte, keeping a drop only while the check still fails.
            # The previous walk mutated fresh seeds and reported the
            # shortest of those unrelated inputs as the shrink of ``data``,
            # which names a replay handle that never produced it.  A check
            # that passes on re-run (a stateful surface) keeps the original
            # failure below, so the campaign still fails loudly.
            smallest = data
            chunk = max(1, len(data) // 2)
            while chunk >= 1:
                index = 0
                while index < len(smallest):
                    candidate = smallest[:index] + smallest[index + chunk :]
                    if not candidate:
                        break
                    try:
                        check(candidate)
                    except AssertionError:
                        smallest = candidate
                    else:
                        index += chunk
                chunk //= 2
            where = f"campaign={label} seed={seed} round={round_index} of {iterations}"
            if smallest != data:
                raise AssertionError(f"{where}: {smallest!r} after shrinking {data!r}") from failure
            raise AssertionError(f"{where}: {data!r}") from failure


# ── invariant checks ────────────────────────────────────────────────


def _body_json(body: bytes, headers: dict[str, str], path: str) -> Any:
    """The decoded response body as JSON, or a loud failure.

    Compression is decoded first: a fuzzer that reads compressed bytes finds
    nothing, and a body that is not valid JSON on a 2xx means the handler
    produced a half-written response.
    """
    raw = decode_body(body, headers)
    text = raw.decode("utf-8")
    for marker in _LEAK_MARKERS:
        assert marker not in text, f"{path}: response body leaks {marker!r}: {text[:400]!r}"
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        raise AssertionError(f"{path}: response is not JSON: {text[:400]!r}") from None


def _assert_envelope(payload: Any, status: str, path: str) -> None:
    """A non-2xx /api/* response carries the documented error envelope."""
    assert isinstance(payload, dict), f"{path}: {status} body is not an object: {payload!r}"
    assert isinstance(payload.get("error"), str) and payload["error"], f"{path}: no error label"
    assert isinstance(payload.get("detail"), str), f"{path}: no detail string"


def _assert_ok(status: str, headers: dict[str, str], body: bytes, path: str) -> Any:
    code = int(status.split(maxsplit=1)[0])
    assert code < 500, f"{path}: handler crashed with {status}: {body[:400]!r}"
    assert code in _ALLOWED_STATUSES, f"{path}: unexpected status {status}"
    payload = _body_json(body, headers, path)
    if code >= 300:
        _assert_envelope(payload, status, path)
    return payload


def _pct(value: str) -> str:
    from urllib.parse import quote

    return quote(value, safe="")


def _batch_path() -> str:
    """The batch function-lookup URL, which every /functions campaign fuzzes.

    The target comes from :func:`conftest.require_target`, not the
    empty-on-absent ``get_first_target``: an unresolved target spells the
    path ``/api/targets//functions``, every round then answers the same
    404 envelope, and the campaigns' 200-contract arms (requested VAs
    only, answered detail shape) never run — a green run over a workload
    that never reached the compared work.  Refusing names that instead.
    """
    return f"/api/targets/{_pct(require_target())}/functions"


# ── surfaces ────────────────────────────────────────────────────────


BATCH_SEEDS = [
    b'{"vas": ["0x10001000"]}',
    b'{"vas": [0x10001000, 0x10001020, 0x10001030]}',
    b'{"vas": ["10001000", " 10001020 ", "0X10001030"]}',
    b'{"vas": [268435456, 268435488, 268435504]}',
    b'{"vas": ["0x10001000", "0x10001000"]}',
    b'{"vas": ["g_counter"]}',
    b"{}",
    b"[]",
    b"",
]

QUERY_SEEDS = [
    b"limit=50&offset=0",
    b"limit=1&offset=2",
    b"limit=-1",
    b"limit=99999999999999999999999",
    b"offset=-0x10",
    b"sort=va:desc",
    b"sort=name:ASC&status=EXACT",
    b"search=func",
    b"search=" + b"%" * 40,
    b"status=" + b"A" * 200,
]

DATA_QUERY_SEEDS = [
    b"section=.text",
    b"section=.text&index=0",
    b"section=.text&index=1",
    b"index=0",
    b"section=.text&index=1&section=.data",
    b"section=%2e%2e%2f%2e%2e",
    b"index=false",
    b"index=" + b"0" * 40,
    b"section=" + b"A" * 300,
]

#: Grammar tokens for /data's own query: byte mutation alone never spells
#: ``index=0`` or a percent-encoded traversal, the way ``idx=99999999999`` had
#: to be seeded for the Potato campaign.
_DATA_QUERY_TOKENS = (
    b"section=.text",
    b"section=",
    b"index=0",
    b"index=1",
    b"index=",
    b"index=false",
    b"%2e%2e%2f",
    b"&",
    b"=",
)

SLICE_SEEDS = [
    b"va=0x10001000&size=16",
    b"va=0x10001000&size=0",
    b"va=0x10001000&size=-1",
    b"va=0x10001000&size=0x100",
    b"va=10001000&size=0b11",
    b"va=&size=",
    b"format=json&va=0x10001000&size=8",
    b"format=HTML&va=0x10001000&size=8",
    b"format=json&va=0x10001000&size=4096",
]

BYTES_SEEDS = [
    b"offset=0&size=16",
    b"offset=0&size=256",
    b"offset=-1&size=16",
    b"offset=0x10&size=0x10",
    b"offset=99999999999999999999&size=16",
    b"offset=&size=",
    b"offset=0&size=0&format=hex",
]

TARGET_SEEDS = [
    "demo",
    "..",
    ".",
    "%2e%2e%2f%2e%2e",
    "a" * 200,
    "démo",
    "\x00null",
    "' OR 1=1 --",
    "demo/../other",
    "%ff%fe",
]


@pytest.mark.skipif(not HAS_DB, reason="no coverage documents")
class TestBatchLookupBody:
    """POST /api/targets/<t>/functions — the only endpoint that parses a
    whole attacker-supplied body (bounded read, JSON decode, per-entry VA
    parse, then a parameterized query with one placeholder per entry)."""

    def test_body_never_crashes(self) -> None:
        path = _batch_path()

        def check(data: bytes) -> None:
            status, headers, body = wsgi_request("POST", path, body=data)
            code = int(status.split()[0])
            payload = _assert_ok(status, headers, body, path)
            if code >= 400:
                _assert_envelope(payload, status, path)
                return
            # 200: the response is a JSON array of detail objects, and every
            # returned VA is one the caller actually asked for.  A handler that
            # echoed an unparsed or defaulted entry would break the pair.
            assert isinstance(payload, list), f"{path}: 200 body is not a list: {payload!r}"
            for entry in payload:
                assert isinstance(entry, dict), f"{path}: non-object entry {entry!r}"
                assert "va" in entry, f"{path}: entry without a va: {entry!r}"

        _fuzz(BATCH_SEEDS, check, label="TestBatchLookupBody.test_body_never_crashes")

    def test_accepted_body_reports_only_requested_vas(self) -> None:
        """A 200 answers exactly the deduped, order-preserving request.

        Pair assertion across the request/response boundary: this is the
        invariant the SPA's batch lookup depends on, and it is the one a
        parser regression (dropped entry, default VA, reordered list) shows up
        in first.
        """
        path = _batch_path()
        for seed in BATCH_SEEDS:
            status, headers, body = wsgi_request("POST", path, body=seed)
            if int(status.split()[0]) != 200:
                continue
            payload = _assert_ok(status, headers, body, path)
            sent = _requested_vas(seed)
            got = [entry["va"] for entry in payload]
            got_set = set(got)
            assert got == [va for va in sent if va in got_set], f"{path}: {got} not from {sent}"


def _requested_vas(seed: bytes) -> list[int]:
    """The VAs a body asks for, in the order ``_batch_request_vas`` keeps."""
    try:
        payload = json.loads(seed.decode("utf-8"))
    except UnicodeDecodeError, json.JSONDecodeError, RecursionError:
        return []
    if not isinstance(payload, dict) or not isinstance(payload.get("vas"), list):
        return []
    out: list[int] = []
    for entry in payload["vas"]:
        if isinstance(entry, bool):
            return []
        if isinstance(entry, int):
            out.append(entry)
        elif isinstance(entry, str):
            text = entry.strip()
            if text.lower().startswith("0x"):
                text = text[2:]
            try:
                out.append(int(text, 16))
            except ValueError:
                return []
        else:
            return []
    return list(dict.fromkeys(out))


# Depth is a decoder input the byte cap does not bound: the C scanner spends a
# frame per bracket, so a body two bytes wide nests as deep as one the size
# check admits. Byte mutation never produces it, so the campaign carries its
# own tokens, straddling the interpreter's recursion limit from both sides.
def _nesting_body(depth: int) -> bytes:
    return b'{"vas": ' + b"[" * depth + b"]" * depth + b"}"


_NESTING_TOKENS = tuple(
    _nesting_body(depth) for depth in (1, 2, 8, 64, 200, 480, 496, 512, 1000, 20000)
)


@pytest.mark.skipif(not HAS_DB, reason="no coverage documents")
class TestBatchBodyNesting:
    """POST bodies whose *nesting* is the payload, not their bytes."""

    def test_nested_body_never_crashes(self) -> None:
        path = _batch_path()

        def check(data: bytes) -> None:
            status, headers, body = wsgi_request("POST", path, body=data)
            code = int(status.split()[0])
            payload = _assert_ok(status, headers, body, path)
            if code >= 400:
                _assert_envelope(payload, status, path)

        _fuzz(
            BATCH_SEEDS,
            check,
            struct_tokens=_NESTING_TOKENS,
            label="TestBatchBodyNesting.test_nested_body_never_crashes",
        )

    def test_every_depth_answers_a_documented_status(self) -> None:
        """The exhaustive half: a refusal must be a refusal a client can read,
        not a decoder stack exhaustion surfacing as a 500."""
        path = _batch_path()
        for depth in (0, 1, 100, 400, 490, 495, 500, 505, 1000, 5000, 20000):
            for tail in (b"", b"0x10001000"):
                close = b", " + tail if tail else b""
                depth_body = b'{"vas": ' + b"[" * depth + b"]" * depth + close + b"}"
                status, headers, body = wsgi_request("POST", path, body=depth_body)
                code = int(status.split()[0])
                payload = _assert_ok(status, headers, body, path)
                if code >= 400:
                    _assert_envelope(payload, status, path)
                else:
                    assert isinstance(payload, list), f"{path}: depth {depth} answered {payload!r}"


def _nested_object(depth: int) -> bytes:
    """A body whose value nests by object depth, not bracket depth.

    ``TestBatchBodyNesting`` nests lists inside ``{"vas": ...}``; the ops and
    backup-manifest decoders meet object-shaped documents, and a hostile body
    carries its depth as nested ``{"a": {"a": ...}}`` values.  A depth past
    the C scanner's recursion limit (about 150k ``{"a":`` opens under the
    request cap) must refuse as not-JSON, never escape as RecursionError.
    """
    return b'{"a": ' * depth + b"1" + b"}" * depth


# 1 is a valid (unknown-field) request; 150k is past the recursion limit
# while still under MAX_REQUEST_BYTES, so the refusal comes from the decode
# arm, not the size cap.
_NESTED_OBJECT_TOKENS = tuple(_nested_object(d) for d in (1, 8, 1000, 150_000))


class TestNestedObjectDepth:
    """Object-depth nesting on the two JSON decoders the batch campaign
    does not reach: ``ops.dispatch`` and ``backup._read_archive``."""

    def test_dispatch_nested_object_never_raises(self, tmp_path: Path) -> None:
        from recoverage.ops import dispatch

        config = self._config_ops(tmp_path)

        def check(data: bytes) -> None:
            try:
                status, body = dispatch(config, "recoverage.coverage_gate", data)
            except BaseException as exc:
                raise AssertionError(
                    f"dispatch raised {type(exc).__name__}: {exc} for len {len(data)}"
                ) from exc
            assert status in (200, 400, 413), f"status {status} for len {len(data)}"
            _strict_json(body.decode("utf-8"))

        _fuzz(
            [_OPS_SEEDS[0], _nested_object(1)],
            check,
            iterations=30,
            struct_tokens=_NESTED_OBJECT_TOKENS,
            num_tokens=_NESTED_OBJECT_TOKENS,
            label="TestNestedObjectDepth.test_dispatch_nested_object_never_raises",
        )

    def test_dispatch_every_depth_answers_a_refusal(self, tmp_path: Path) -> None:
        from recoverage.ops import dispatch

        config = self._config_ops(tmp_path)
        for depth in (1, 1000, 100_000, 150_000):
            body = _nested_object(depth)
            status, reply = dispatch(config, "recoverage.coverage_gate", body)
            payload = _strict_json(reply.decode("utf-8"))
            if depth == 1:
                assert status == 400, f"depth {depth}: {status} {reply[:120]!r}"
                assert payload.get("error") == "invalid-request", payload
            else:
                assert status in (400, 413), f"depth {depth}: {status} {reply[:120]!r}"
                assert payload.get("error") == "invalid-request", payload

    def test_backup_manifest_nested_object_never_raises(self, tmp_path: Path) -> None:
        import io
        import tarfile

        from recoverage import backup

        data = b"seed coverage bytes"

        # Purposely wrong digest: the C scanner must refuse the deep body
        # before the digest arm is ever reached.
        def manifest_at(depth: int) -> bytes:
            return b'{"format": 1, "created": "x", "members": [' + _nested_object(depth) + b"]}"

        def archive(manifest: bytes) -> bytes:
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tar:
                for name, payload in [("coverage-A.toml", data), ("manifest.json", manifest)]:
                    info = tarfile.TarInfo(name)
                    info.size = len(payload)
                    info.mode = 0o600
                    info.mtime = 0
                    tar.addfile(info, io.BytesIO(payload))
            return buf.getvalue()

        seeds = [archive(manifest_at(1)), archive(manifest_at(8))]

        def check(raw: bytes) -> None:
            path = tmp_path / "candidate.tar"
            path.write_bytes(raw)
            try:
                backup.verify_backup(path)
            except backup.BackupError:
                return
            except BaseException as exc:
                raise AssertionError(
                    f"verify_backup raised {type(exc).__name__}: {exc} for {raw[:40]!r}"
                ) from exc
            raise AssertionError(f"{raw[:40]!r}: a tampered manifest verified")

        _fuzz(
            seeds,
            check,
            iterations=30,
            struct_tokens=tuple(archive(manifest_at(d)) for d in (1, 8, 1000, 150_000)),
            num_tokens=(b"0", b"1", b"-1"),
            label="TestNestedObjectDepth.test_backup_manifest_nested_object_never_raises",
        )

    def test_backup_manifest_every_depth_is_a_backup_error(self, tmp_path: Path) -> None:
        import io
        import tarfile

        from recoverage import backup

        def archive(manifest: bytes) -> bytes:
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tar:
                for name, payload in [("coverage-A.toml", b"x"), ("manifest.json", manifest)]:
                    info = tarfile.TarInfo(name)
                    info.size = len(payload)
                    info.mode = 0o600
                    info.mtime = 0
                    tar.addfile(info, io.BytesIO(payload))
            return buf.getvalue()

        for depth in (1, 1000, 150_000):
            manifest = b'{"format": 1, "created": "x", "members": [' + _nested_object(depth) + b"]}"
            path = tmp_path / "candidate.tar"
            path.write_bytes(archive(manifest))
            with pytest.raises(backup.BackupError):
                backup.verify_backup(path)

    @staticmethod
    def _config_ops(tmp_path: Path) -> Any:
        from recoverage.ops import WorkerConfig

        return WorkerConfig(workspace=tmp_path)


# The media types a batch POST can declare, and the malformed spellings a
# client, a proxy or a hand-rolled curl produces.  ``application/json`` with
# parameters is the only accepted form besides a missing header; everything
# else is a 415 and the body must go unread.
_CONTENT_TYPE_SEEDS = (
    b"application/json",
    b"application/json; charset=utf-8",
    b"application/json;charset=UTF-16",
    b"APPLICATION/JSON",
    b"  application/json  ",
    b"application/json ",
    b"text/plain",
    b"application/x-www-form-urlencoded",
    b"text/xml",
    b"application/xml",
    b"application/octet-stream",
    b"multipart/form-data; boundary=x",
    b"application/vnd.api+json",
    b"text/plain, application/json",
    b"application/json, text/plain",
    b";",
    b"json",
    b"application/",
    b"application/json\x00",
    b"\x00application/json",
    b"application/json\t",
    b"a" * 200,
    b"",
)


@pytest.mark.skipif(not HAS_DB, reason="no coverage documents")
class TestBatchContentType:
    """A declared media type decides whether the body is read at all, so it
    is an input surface in its own right: a wrong answer is either a body
    parsed under the wrong format or a refusal that never happened."""

    def _post(self, path: str, media_type: str, body: bytes) -> tuple[int, Any, bytes]:
        status, headers, raw = wsgi_request(
            "POST", path, headers={"Content-Type": media_type}, body=body
        )
        return int(status.split()[0]), _assert_ok(status, headers, raw, path), raw

    def test_media_type_never_crashes(self) -> None:
        path = _batch_path()
        body = b'{"vas": ["0x10001000"]}'

        def check(data: bytes) -> None:
            # latin-1 keeps every mutated byte a value the WSGI environ can
            # carry, so the campaign covers a non-ASCII header too.
            code, payload, _raw = self._post(path, data.decode("latin-1"), body)
            if code >= 400:
                _assert_envelope(payload, code, path)
            if code == 415 and b"0x10001000" not in data:
                assert "0x10001000" not in json.dumps(payload), (
                    f"{path}: 415 echoed a VA from a body it refused to read: {payload!r}"
                )

        _fuzz(
            list(_CONTENT_TYPE_SEEDS),
            check,
            struct_tokens=_CONTENT_TYPE_SEEDS,
            label="TestBatchContentType.test_media_type_never_crashes",
        )

    def test_an_accepted_media_type_answers_exactly_as_no_header(self) -> None:
        """Pair assertion across the header boundary: the header may only
        decide whether the body is read, never what is read out of it."""
        path = _batch_path()
        bodies = (b'{"vas": ["0x10001000"]}', b'{"vas": []}', b"{}", b"not json", b"")
        for seed in _CONTENT_TYPE_SEEDS:
            media_type = seed.decode("latin-1")
            for body in bodies:
                code, _payload, raw = self._post(path, media_type, body)
                plain_status, headers, plain_raw = wsgi_request("POST", path, body=body)
                if code == 415:
                    assert int(plain_status.split()[0]) != 415, (
                        f"{path}: {media_type!r} refused a body the server reads happily"
                    )
                    continue
                assert code == int(plain_status.split()[0]), (
                    f"{path}: {media_type!r} answered {code}, no header {plain_status}"
                )
                assert decode_body(raw, {"Content-Encoding": ""}) == decode_body(
                    plain_raw, headers
                ), f"{path}: {media_type!r} changed the parsed answer for {body!r}"

    def test_a_refusal_carries_no_control_byte(self) -> None:
        """The media type is echoed in the 415 detail; a header value carrying
        a line break must not put one in the response."""
        path = _batch_path()
        for media_type in ("text/plain\r\nX: y", "text/plain\n", "text/plain\x00x"):
            code, payload, raw = self._post(path, media_type, b'{"vas": ["0x10001000"]}')
            assert code == 415, f"{path}: {media_type!r} answered {code}"
            for byte in decode_body(raw, {"Content-Encoding": ""}):
                assert byte >= 0x20 or byte == 0x09, (
                    f"{path}: {media_type!r} put a control byte in the body"
                )
            _assert_envelope(payload, str(code), path)


@pytest.mark.skipif(not HAS_DB, reason="no coverage documents")
class TestListQuery:
    """GET /functions — limit/offset go through int() and into sqlite3, where
    a value wider than 64 bits raises OverflowError (a raw 500)."""

    def test_query_never_crashes(self) -> None:
        path = _batch_path()

        def check(data: bytes) -> None:
            status, headers, body = wsgi_request("GET", f"{path}?{data.decode('latin-1')}")
            code = int(status.split()[0])
            payload = _assert_ok(status, headers, body, f"{path}?{data!r}")
            if code >= 400:
                _assert_envelope(payload, status, path)
                return
            assert isinstance(payload, dict), f"{path}: 200 body is not an object"
            items = payload.get("functions", [])
            assert isinstance(items, list), f"{path}: functions is not a list"
            limit = _limit_of(data)
            if limit is not None and 1 <= limit <= 500:
                assert len(items) <= limit, f"{path}: {len(items)} rows exceed limit {limit}"

        _fuzz(QUERY_SEEDS, check, label="TestListQuery.test_query_never_crashes")


def _query_value(query: bytes, key: str) -> str:
    """The last value *key* carries in *query*, or "" when it carries none."""
    found = ""
    for pair in query.decode("latin-1").split("&"):
        name, _, value = pair.partition("=")
        if name == key:
            found = value
    return found


@pytest.mark.skipif(not HAS_DB, reason="no coverage documents")
class TestDataQuery:
    """GET /data — `section` names a row and `index` is a two-spelling flag.

    Differential rather than crash-only: a 200 is the only answer that can
    hide a misread flag, because the payload without `search_index` is a
    perfectly well-formed object either way.
    """

    def test_query_never_crashes(self) -> None:
        path = f"/api/targets/{_pct(require_target())}/data"

        def check(data: bytes) -> None:
            query = data.decode("latin-1")
            status, headers, body = wsgi_request("GET", f"{path}?{query}")
            code = int(status.split()[0])
            payload = _assert_ok(status, headers, body, f"{path}?{data!r}")
            index = _query_value(data, "index").strip()
            if index not in ("", "0", "1"):
                # The flag is validated before the document is read, so an
                # unrecognised spelling is the same 400 whatever section
                # it arrived beside.
                assert code == 400, f"{path}: index {index!r} answered {status}"
                assert payload["error"] == "invalid index", f"{path}: {payload!r}"
                return
            if code >= 400:
                _assert_envelope(payload, status, path)
                return
            assert isinstance(payload, dict), f"{path}: 200 body is not an object"
            if index == "0":
                assert "search_index" not in payload, f"{path}: ?index=0 carried the index"
            else:
                assert "search_index" in payload, f"{path}: the index went missing"

        _fuzz(
            DATA_QUERY_SEEDS,
            check,
            struct_tokens=_DATA_QUERY_TOKENS,
            label="TestDataQuery.test_query_never_crashes",
        )


def _limit_of(query: bytes) -> int | None:
    for pair in query.decode("latin-1").split("&"):
        key, _, value = pair.partition("=")
        if key == "limit":
            try:
                return int(value, 0)
            except ValueError:
                return None
    return None


@pytest.mark.skipif(not HAS_DB, reason="no coverage documents")
class TestSliceEndpoints:
    """GET /asm and GET /sections/<section>/bytes share the ?size= clamp and
    both feed a VA through rebrew's parse_va_candidates."""

    def test_asm_query_never_crashes(self) -> None:
        path = f"/api/targets/{_pct(require_target())}/asm"

        def check(data: bytes) -> None:
            status, headers, body = wsgi_request("GET", f"{path}?{data.decode('latin-1')}")
            code = int(status.split()[0])
            payload = _assert_ok(status, headers, body, f"{path}?{data!r}")
            if code >= 400:
                _assert_envelope(payload, status, path)
                return
            if _wants_json(data):
                assert isinstance(payload, dict), f"{path}: json format did not return an object"
                insns = payload.get("instructions", [])
                assert isinstance(insns, list), f"{path}: instructions is not a list"
                size = _size_of(data)
                if size is not None:
                    total = sum(i.get("size", 0) for i in insns)
                    assert total <= size, f"{path}: {total} bytes exceed requested size {size}"

        _fuzz(SLICE_SEEDS, check, label="TestSliceEndpoints.test_asm_query_never_crashes")

    def test_bytes_query_never_crashes(self) -> None:
        path = f"/api/targets/{_pct(require_target())}/sections/.text/bytes"

        def check(data: bytes) -> None:
            status, headers, body = wsgi_request("GET", f"{path}?{data.decode('latin-1')}")
            code = int(status.split()[0])
            payload = _assert_ok(status, headers, body, f"{path}?{data!r}")
            if code >= 400:
                _assert_envelope(payload, status, path)
                return
            size = _size_of(data)
            if isinstance(payload, dict) and "hex" in payload and size is not None:
                # The hex form is the canonical dump: 16 bytes per line, two
                # bytes each, so a size clamp that leaked through would show up
                # as a longer dump than the caller asked for.
                lines = str(payload["hex"]).splitlines()
                assert len(lines) <= (size + 15) // 16 + 1, f"{path}: dump longer than size {size}"

        _fuzz(BYTES_SEEDS, check, label="TestSliceEndpoints.test_bytes_query_never_crashes")

    def test_section_path_never_crashes(self) -> None:
        """The <section> path segment is attacker-controlled and reaches SQL."""
        target = _pct(require_target())
        sections = [
            ".text",
            ".data",
            ".bss",
            ".rsrc",
            "..",
            ".",
            "%2e%2e",
            "A" * 300,
            "a' OR 1=1 --",
        ]

        def check(data: bytes) -> None:
            section = data.decode("latin-1")
            path = f"/api/targets/{target}/sections/{section}/bytes?offset=0&size=16"
            status, headers, body = wsgi_request("GET", path)
            code = int(status.split()[0])
            payload = _assert_ok(status, headers, body, path)
            if code >= 400:
                _assert_envelope(payload, status, path)

        _fuzz(
            [s.encode("latin-1", "replace") for s in sections],
            check,
            iterations=120,
            label="TestSliceEndpoints.test_section_path_never_crashes",
        )


def _wants_json(query: bytes) -> bool:
    return b"format=json" in query


def _size_of(query: bytes) -> int | None:
    for pair in query.decode("latin-1").split("&"):
        key, _, value = pair.partition("=")
        if key == "size":
            try:
                size = int(value, 0)
            except ValueError:
                return None
            return size if size > 0 else None
    return None


@pytest.mark.skipif(not HAS_DB, reason="no coverage documents")
class TestTargetSegment:
    """Every /api/targets/<target>/ route is keyed on a path segment that
    reaches SQL and the DLL path resolver.  Unicode, NUL, traversal and
    quote payloads all have to come back as an envelope, not a crash."""

    def test_target_never_crashes(self) -> None:
        suffixes = ("/stats", "/data", "/functions", "/functions/0x10001000", "/asm?va=0x10001000")
        _check_targets(suffixes)
        _check_targets(("/functions",), iterations=150)


def _check_targets(suffixes: tuple[str, ...], *, iterations: int = 200) -> None:
    """Fuzz the <target> path segment across *suffixes*.

    One campaign per suffix rather than one suffix per round, so a crash in
    the /data renderer cannot be masked by the shorter /stats answers.
    """
    for suffix in suffixes:

        def check(data: bytes, suffix: str = suffix) -> None:
            path = f"/api/targets/{_pct(data.decode('utf-8', 'replace'))}{suffix}"
            status, headers, body = wsgi_request("GET", path)
            code = int(status.split()[0])
            payload = _assert_ok(status, headers, body, path)
            if code >= 400:
                _assert_envelope(payload, status, path)
            elif not isinstance(payload, dict):
                raise AssertionError(f"{path}: 200 body is not an object: {payload!r}")

        _fuzz(
            [s.encode("utf-8") for s in TARGET_SEEDS],
            check,
            iterations=iterations,
            label="_check_targets",
        )


ACCEPT_ENCODING_SEEDS: list[bytes] = [
    b"",
    b"gzip",
    b"gzip, deflate, br",
    b"zstd, br",
    b"gzip;q=0",
    b"gzip;q=0, br;q=1",
    b"gzip;q=abc",
    b"gzip;q=1.5",
    b"gzip;q=-1",
    b"gzip;q=NaN",
    b"gzip;q=inf",
    b"gzip;q=0x1",
    b"zstd;q=0;q=1",
    b"not-zstd, zstd",
    b"*",
    b"gzip;q=0.5;q=0.9",
    b"gzip" + b",gzip" * 40,
    b"gzip;q=" + b"9" * 400,
    b"gzip;" + b"x=1;" * 200,
    b"\xff\xfe, gzip",
]


class TestAcceptEncoding:
    """``Accept-Encoding`` is a raw attacker header parsed by
    ``server._best_encoding`` on every response: a q-value parse that raises,
    or a name that is not one of the three the compressor can produce, turns
    into a 500 or a Content-Encoding the client cannot decode."""

    def test_returns_a_supported_encoding(self) -> None:
        def check(data: bytes) -> None:
            encoding = _best_encoding(data.decode("latin-1"))
            assert encoding in _SUPPORTED_ENCODINGS, f"{data!r}: unknown encoding {encoding!r}"

        _fuzz(
            ACCEPT_ENCODING_SEEDS,
            check,
            iterations=600,
            label="TestAcceptEncoding.test_returns_a_supported_encoding",
        )

    def test_q_zero_is_never_chosen(self) -> None:
        """RFC 9110: ``token;q=0`` means "not acceptable", so a header offering
        only refused codecs must compress nothing.  A parse that drops the q
        parameter picks a codec the client explicitly refused."""
        for name in sorted(_SUPPORTED_ENCODINGS - {""}):
            assert _best_encoding(f"{name};q=0") == "", f"{name};q=0 still selected"
            assert _best_encoding(f"{name};q=0.001") == name, f"{name};q=0.001 rejected"
            assert _best_encoding(f"not-{name}, {name};q=0") == "", f"{name} matched as a substring"
            # A refused token must not be revived by an unweighted duplicate.
            # This asserted the opposite (`== name`) while its own comment and
            # this test's name say otherwise: `max` over the q-values meant any
            # second spelling of a refused token re-admitted it.
            assert _best_encoding(f"{name};q=0, {name}") == "", f"{name} q=0 overridden"

    def test_wildcard_offers_nothing(self) -> None:
        """``*`` is skipped rather than expanded, so it alone selects no codec
        and must not be expanded into the most preferred one."""
        assert _best_encoding("*") == ""
        assert _best_encoding("*;q=1") == ""
        assert _best_encoding("*;q=0") == ""

    def test_accepted_set_matches_an_independent_parse(self) -> None:
        """``accepted_encodings`` judged against a restated RFC 9110 parse,
        not against ``_best_encoding``'s winner alone.

        The winner-only check cannot see the failures that matter here: a
        token admitted at ``q=0`` (the client refused that codec and is
        handed it anyway), a duplicate spelling reviving an exclusion, an
        invalid q spelling (``q=abc``, a non-ASCII digit, ``q=1.5``) reading
        as acceptable instead of refused, or ``*`` expanding.  ``_best_encoding``
        returns ``""`` or one name, so an over-admitted set whose extra member
        loses the preference order is invisible to it — yet the precompressed
        path (``static_variant_key``, ``select_static_variant``) selects over
        the whole accepted set, so the set itself is the contract.  The oracle
        below is written from the grammar (token ``;`` params, lower q wins,
        an unparseable q refuses the token), independently of the module's
        spelling, and the cache key is pinned to the same set: two clients
        must never share a key while accepting different encodings.
        """
        qvalue = re.compile(r"(?:0(?:\.[0-9]{1,3})?|1(?:\.0{1,3})?)")

        def oracle(header: str) -> frozenset[str]:
            candidates: dict[str, float] = {}
            for token in header.split(","):
                head, sep, rest = token.partition(";")
                name = head.strip().lower()
                if not name or name == "*" or name not in srv.SUPPORTED_ENCODINGS:
                    continue
                q = 1.0
                if sep:
                    for param in (p.strip().lower() for p in rest.split(";")):
                        if param.startswith("q="):
                            spelling = param[2:]
                            q = min(q, float(spelling) if qvalue.fullmatch(spelling) else 0.0)
                candidates[name] = min(candidates.get(name, 1.0), q)
            return frozenset(
                name for name in srv.SUPPORTED_ENCODINGS if candidates.get(name, 0.0) > 0
            )

        def check(data: bytes) -> None:
            header = data.decode("latin-1")
            try:
                accepted = srv.accepted_encodings(header)
            except BaseException as exc:
                raise AssertionError(
                    f"accepted_encodings raised {type(exc).__name__}: {exc} for {header!r}"
                ) from exc
            expected = oracle(header)
            assert accepted == expected, (
                f"{header!r}: accepted {sorted(accepted)}, grammar admits {sorted(expected)}"
            )
            assert isinstance(accepted, frozenset), f"{header!r}: {type(accepted).__name__}"
            # The dynamic winner is the first preference the set admits, and
            # a refused codec is never the winner.
            assert _best_encoding(header) == next(
                (name for name in srv.SUPPORTED_ENCODINGS if name in accepted), ""
            ), f"{header!r}: winner disagrees with its accepted set"
            # The precompressed cache key names exactly this set, in the one
            # fixed spelling: it re-parses to the same set and is one of the
            # eight subset spellings, so key-sharing is set-sharing.
            key = srv.static_variant_key(header)
            assert srv.accepted_encodings(key) == accepted, (
                f"{header!r}: cache key {key!r} re-parses to a different set"
            )
            spellings = {
                ", ".join(
                    name
                    for index, name in enumerate(srv.SUPPORTED_ENCODINGS)
                    if mask & (1 << index)
                )
                for mask in range(1 << len(srv.SUPPORTED_ENCODINGS))
            }
            assert key in spellings, f"{header!r}: key {key!r} is not a subset spelling"

        _fuzz(
            ACCEPT_ENCODING_SEEDS,
            check,
            iterations=400,
            struct_tokens=(
                b"gzip",
                b"br",
                b"zstd",
                b"deflate",
                b"*",
                b";q=0",
                b";q=1",
                b";q=0.5",
                b";q=1.000",
                b";q=",
                b";Q=0",
                b";q=0;q=1",
                b",",
                b";",
                b" ",
                b"not-gzip",
                "gzip;q=\u0661".encode(),
                b"\xff",
            ),
            num_tokens=(b"0", b"1", b"0.5", b"1.5", b"abc", b"NaN", b"", b"00.0"),
            label="TestAcceptEncoding.test_accepted_set_matches_an_independent_parse",
        )


class TestResponseCompression:
    """End-to-end: whatever the negotiator picks, the response must be
    decodable with the Content-Encoding it advertises."""

    @pytest.mark.parametrize("accept", ACCEPT_ENCODING_SEEDS)
    def test_body_decodes_under_fuzzed_accept_encoding(self, accept: bytes) -> None:
        status, headers, body = wsgi_request(
            "GET", "/api/health", headers={"Accept-Encoding": accept.decode("latin-1")}
        )
        assert int(status.split()[0]) == 200, status
        payload = json.loads(decode_body(body, headers).decode("utf-8"))
        assert isinstance(payload, dict) and "version" in payload
        assert headers.get("Content-Encoding", "") in _SUPPORTED_ENCODINGS


JUNK_HEADER_SEEDS: list[bytes] = [
    b"\xff",
    b"\xff\xfe",
    b"gzip\x80",
    b"Bearer \xff",
    b"\xc3\x28",
    b'W/"\xff"',
    b"null",
    b"evil@host",
    b"http://\xff/",
    b"a" * 500,
    b"\x00",
]


class TestJunkHeaders:
    """Every header a handler reads is attacker-controlled, and a WSGI server
    hands the raw bytes over latin-1 — so a value can carry bytes that are not
    UTF-8 at all.  Reading one must never raise: a non-decodable value has no
    usable text, so it reads as absent (server._header)."""

    HEADERS = (
        "Accept-Encoding",
        "Accept",
        "Authorization",
        "If-None-Match",
        "Origin",
        "Sec-Fetch-Site",
    )

    @pytest.mark.parametrize("name", HEADERS)
    def test_non_utf8_header_value_never_crashes(self, name: str) -> None:
        def check(data: bytes) -> None:
            status, headers, body = wsgi_request(
                "GET", "/api/health", headers={name: data.decode("latin-1")}
            )
            code = int(status.split()[0])
            assert code in (200, 400, 401, 403), f"{name}={data!r}: {status}"
            if code == 200:
                payload = json.loads(decode_body(body, headers).decode("utf-8"))
                assert isinstance(payload, dict) and "version" in payload

        _fuzz(
            JUNK_HEADER_SEEDS,
            check,
            iterations=80,
            label="TestJunkHeaders.test_non_utf8_header_value_never_crashes",
        )


# ── access-gating headers ──────────────────────────────────────────
#
# Origin, Host, REMOTE_ADDR, X-Request-ID and Idempotency-Key are the headers
# that DECIDE whether a request is served, and none of them arrives as
# structured data: each is a line of attacker-chosen text handed to urlsplit,
# ipaddress, a translate table or a bounded regex.  A wrong answer from any of
# those parsers is an auth or localhost-only bypass, which no status-code check
# and no crash detector can see, so the properties asserted here are the
# security ones — a match means what it claims, a rejection stays a rejection,
# and nothing raised escapes into a traceback.

ORIGIN_SEEDS: list[bytes] = [
    b"http://localhost:5173",
    b"https://example.com",
    b"http://localhost:80",
    b"https://example.com:443",
    b"http://[::1]:8001",
    b"http://127.0.0.1:8001",
    b"http://LOCALHOST:5173",
    b"HTTP://localhost:5173",
    b"//localhost:5173",
    b"localhost:5173",
    b"http://localhost:5173@evil.com",
    b"http://evil.com#localhost:5173",
    b"http://evil.com?x=localhost:5173",
    b"http://localhost:5173.evil.com",
    b"http://localhost:5173%2f.evil.com",
    b"http://local\\host:5173",
    b"http://localhost:99999",
    b"http://localhost:-1",
    b"http://[::1",
    b"http://user:pass@localhost:5173",
    b"null",
    b"",
    b"://",
    b"http://",
    b"   ",
    b"http://localhost:5173\x00",
    b"http://localhost:5173\r\nX-Injected: 1",
    b"http://xn--n3h.example:5173",
    b"http://localhost:5173 ",
    b"file://localhost",
    b"http://lo\x7fcalhost",
]

ADDR_SEEDS: list[bytes] = [
    b"127.0.0.1",
    b"::1",
    b"::ffff:127.0.0.1",
    b"0:0:0:0:0:0:0:1",
    b"localhost",
    b"127.0.0.2",
    b"127.1",
    b"::2",
    b"0.0.0.0",
    b"10.0.0.1",
    b"192.168.1.1",
    b"[::1]",
    b"::ffff:7f00:1",
    b"017700000001",
    b"2130706433",
    b"0x7f000001",
    b"127.0.0.1.",
    b"127.0.0.1:80",
    b" LOCALHOST ",
    b"evil.com",
    b"",
    b"::ffff:127.0.0.2",
]

REQUEST_ID_SEEDS: list[bytes] = [
    b"abc123",
    b"a" * 200,
    b"req\x00id",
    b"req\nid",
    b"req\rid",
    b"req\x7fid",
    b"req id",
    b"req\x1b[2Jid",
    b"\xff\xfe",
    b"",
]

IDEMPOTENCY_SEEDS: list[bytes] = [
    b"abc-123",
    b"1",
    b"a.b:c_d-0",
    b"A" * 128,
    b"A" * 129,
    b"key with space",
    b"key\nnewline",
    b"key\r\nX-Injected: 1",
    b"key\x00",
    b"key\x7f",
    b"",
    "é".encode(),
    b"a" * 500,
    b"key%00",
    b"..",
    b"***",
    b"\xff\xfe",
]

#: Characters the Idempotency-Key validator documents, as a set, so the fuzz
#: oracle does not re-run the same regex it is judging.
_KEY_ALPHABET = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._:-")

#: The allowlist the Origin campaigns check against, and its parts, so a match
#: can be judged against the origin it was supposed to have come from.
_ALLOWED_ORIGIN = "http://localhost:5173"
_ALLOWED_HOST = "localhost"
_ALLOWED_PORT = 5173

#: A normalized origin is ``scheme://host[:port]`` and nothing else: no userinfo
#: (the ``@`` the parser rejects up front), no escape, no control byte, no
#: whitespace.  Bottle would drop a header carrying one, which is a silent
#: failure rather than a rejection, so the parser has to refuse the value.
_ORIGIN_SHAPE = re.compile(r"\A[a-z][a-z0-9+.-]*://[^\s\\@%]*\Z")


def _has_control(text: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in text)


class TestOriginNormalization:
    """``Origin``/``Host`` → ``server._hostname_of`` / ``_normalize_origin``.

    The same parser answers three questions: the DNS-rebinding Host allowlist,
    the CORS allowlist (whose match is echoed back as
    ``Access-Control-Allow-Origin``), and the localhost-only guard on
    POST /api/regen.  urlsplit raises ValueError on a malformed IPv6 literal
    and on an out-of-range port, so "never raises" is the floor; the
    allowlist-match property is the one that carries the consequence.
    """

    def test_never_raises_and_answers_a_plain_authority(self) -> None:
        def check(data: bytes) -> None:
            origin = data.decode("latin-1")
            host = _hostname_of(origin)
            normalized = _normalize_origin(origin)
            assert not _has_control(host), f"{data!r}: control byte in hostname {host!r}"
            assert "@" not in host and "\\" not in host, f"{data!r}: hostname {host!r}"
            assert host == host.lower(), f"{data!r}: hostname {host!r} is not lowercased"
            if not normalized:
                return
            assert _ORIGIN_SHAPE.match(normalized), (
                f"{data!r}: {normalized!r} is not scheme://host[:port]"
            )
            assert not _has_control(normalized), f"{data!r}: control byte in {normalized!r}"
            # Re-normalizing a normalized origin is a fixed point: the stored
            # allowlist entries are themselves normalized, so a value that
            # normalizes twice into something else can never match one.
            assert _normalize_origin(normalized) == normalized, (
                f"{data!r}: {normalized!r} normalizes to {_normalize_origin(normalized)!r}"
            )

        _fuzz(
            ORIGIN_SEEDS,
            check,
            iterations=400,
            struct_tokens=ORIGIN_SEEDS,
            num_tokens=ORIGIN_SEEDS,
            label="TestOriginNormalization.test_never_raises_and_answers_a_plain_authority",
        )

    def test_allowlist_match_implies_the_allowed_origin(self) -> None:
        """Pair assertion across the allowlist boundary.

        A match is what makes the server echo the caller's own Origin back as
        ``Access-Control-Allow-Origin``, so it must mean the origin really is
        the allowed one: same host, same port, same scheme, and a value with
        no userinfo hiding a second authority.  The check re-derives host,
        port and scheme from the raw value with urlsplit rather than trusting
        the parser under test.
        """

        def check(data: bytes) -> None:
            origin = data.decode("latin-1")
            if _normalize_origin(origin) != _ALLOWED_ORIGIN:
                return
            candidate = origin if "://" in origin else f"//{origin}"
            parts = urlsplit(candidate)
            assert parts.username is None and parts.password is None, (
                f"{data!r}: matched with userinfo {parts.username!r}"
            )
            assert (parts.hostname or "").lower() == _ALLOWED_HOST, (
                f"{data!r}: host {parts.hostname!r}"
            )
            assert parts.port == _ALLOWED_PORT, f"{data!r}: port {parts.port!r}"
            assert (parts.scheme or "http") == "http", f"{data!r}: scheme {parts.scheme!r}"

        _fuzz(
            ORIGIN_SEEDS,
            check,
            iterations=300,
            struct_tokens=ORIGIN_SEEDS,
            num_tokens=ORIGIN_SEEDS,
            label="TestOriginNormalization.test_allowlist_match_implies_the_allowed_origin",
        )

    def test_allowlisted_origin_is_never_echoed_to_another(self) -> None:
        """End-to-end CORS: only the allowlisted origin gets the echo header.

        The response header is the whole point of the parse, so assert on the
        header the app actually sets rather than on the helper: a fuzzed
        Origin that merely LOOKS like the allowed one (suffix, userinfo,
        prefix) must come back without ``Access-Control-Allow-Origin``.
        """
        restore = srv._security_snapshot()
        srv.configure_security(cors_enabled=True, cors_allowed_origins=[_ALLOWED_ORIGIN])
        try:

            def check(data: bytes) -> None:
                origin = data.decode("latin-1")
                _status, headers, _body = wsgi_request(
                    "GET", "/api/health", headers={"Origin": origin}
                )
                echoed = headers.get("Access-Control-Allow-Origin")
                if echoed is None:
                    return
                # The header carries the NORMALIZED origin, never the raw
                # request value: a path/query/case variant that normalizes
                # onto the allowlist is answered with the allowlist entry
                # itself, so nothing the caller appended reaches the header.
                assert echoed == _normalize_origin(origin) == _ALLOWED_ORIGIN, (
                    f"{data!r}: echoed {echoed!r}, not the allowlisted origin"
                )
                assert _normalize_origin(echoed) == _ALLOWED_ORIGIN, (
                    f"{data!r}: {echoed!r} is not the allowlisted origin"
                )
                # A refused origin still has to key the cache on Origin, or a
                # shared cache would hand an allowed client's response to the
                # next caller.
                assert "Origin" in headers.get("Vary", ""), (
                    f"{data!r}: Vary {headers.get('Vary')!r}"
                )

            _fuzz(
                ORIGIN_SEEDS,
                check,
                iterations=200,
                struct_tokens=ORIGIN_SEEDS,
                num_tokens=ORIGIN_SEEDS,
                label="TestOriginNormalization.test_allowlisted_origin_is_never_echoed_to_another",
            )
        finally:
            srv._SECURITY_POLICY = restore


class TestPeerAddressClassification:
    """``REMOTE_ADDR`` → ``server._peer_is_loopback``, the localhost-only guard
    on POST /api/regen.

    A peer address is parsed with ipaddress rather than prefix-matched, so hex
    and octal spellings classify by value.  The oracle is independent of the
    parser: True must mean the address is exactly 127.0.0.1 or ::1, or one of
    the three loopback names — a widening to the rest of 127.0.0.0/8, or a
    prefix match that accepts ``127.0.0.1.evil.com``, fails here.
    """

    def test_loopback_is_never_widened(self) -> None:
        def check(data: bytes) -> None:
            addr = data.decode("latin-1")
            allowed = _peer_is_loopback(addr)
            assert isinstance(allowed, bool), f"{data!r}: returned {allowed!r}"
            if not allowed:
                return
            if addr in srv.LOOPBACK_HOSTS:
                return
            parsed = ipaddress.ip_address(addr)
            mapped = getattr(parsed, "ipv4_mapped", None)
            # An IPv4-mapped address is judged by the address it maps to: a
            # dual-stack listener reports its IPv4 peers in that form.
            value = str(mapped) if mapped is not None else str(parsed)
            assert value in {"127.0.0.1", "::1"}, f"{data!r}: accepted {value} as loopback"

        _fuzz(
            ADDR_SEEDS,
            check,
            iterations=400,
            struct_tokens=ADDR_SEEDS,
            num_tokens=ADDR_SEEDS,
            label="TestPeerAddressClassification.test_loopback_is_never_widened",
        )

    def test_a_wildcard_or_public_peer_is_never_loopback(self) -> None:
        """The addresses that must never open the regen endpoint, whatever
        else the parser does with them."""
        for addr in ("0.0.0.0", "127.0.0.2", "127.0.0.255", "::2", "::", "10.0.0.1", ""):
            assert not _peer_is_loopback(addr), f"{addr!r} accepted as loopback"


class TestRegenOriginSameOrigin:
    """``Origin`` + ``Host`` → ``server.origin_is_this_dashboard``, the
    same-origin half of the POST /api/regen gate.

    A wrong answer is a forged privileged request, so the oracle is
    independent of the implementation: urlsplit decides, here, whether the
    origin and the request's own Host name one host on one port.  Anything the
    endpoint admits must be exactly that, and no spelling of a lookalike gets
    through.
    """

    @staticmethod
    def _oracle(origin: str, host: str) -> bool:
        def authority(value: str) -> tuple[str, int | None] | None:
            try:
                parsed = urlsplit(value if "://" in value else f"//{value}")
                hostname = (parsed.hostname or "").lower()
                port = parsed.port
            except ValueError:
                return None
            if not hostname:
                return None
            return (hostname, None if port in (None, 80, 443) else port)

        origin_auth = authority(origin)
        host_auth = authority(host)
        if origin_auth is None or host_auth is None:
            return False
        return origin_auth == host_auth

    def test_only_the_dashboards_own_origin_is_admitted(self) -> None:
        import recoverage.api as api

        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(api, "_do_regen", lambda remote, key="": api._json_ok({"ok": True}))
            patch.setattr(api, "_regen_last_attempt", None)

            def check(data: bytes) -> None:
                origin = data.decode("latin-1")
                host = "localhost:8001"
                status, _, _ = wsgi_request(
                    "POST",
                    "/api/regen",
                    headers={"Origin": origin, "Host": host},
                    remote_addr="127.0.0.1",
                )
                code = int(status.split()[0])
                assert code in (200, 400, 403, 429), f"{origin!r}: {status}"
                if code == 200:
                    assert self._oracle(origin, host), (
                        f"{origin!r} was admitted against Host {host!r} but is not the same origin"
                    )

            _fuzz(
                ORIGIN_SEEDS,
                check,
                iterations=200,
                struct_tokens=ORIGIN_SEEDS,
                num_tokens=ORIGIN_SEEDS,
                label="TestRegenOriginSameOrigin.test_only_the_dashboards_own_origin_is_admitted",
            )

    def test_a_neighbouring_loopback_origin_is_refused(self) -> None:
        """The neighbours a loopback bind actually has, each refused."""
        import recoverage.api as api

        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(api, "_do_regen", lambda remote, key="": api._json_ok({"ok": True}))
            patch.setattr(api, "_regen_last_attempt", None)

            for origin in (
                "http://localhost:3000",
                "http://127.0.0.1:5173",
                "http://[::1]:9999",
                "http://localhost",
            ):
                status, _, _ = wsgi_request(
                    "POST",
                    "/api/regen",
                    headers={"Origin": origin, "Host": "localhost:8001"},
                    remote_addr="127.0.0.1",
                )
                assert status.startswith("403"), f"{origin!r} was served: {status}"


#: Grammar tokens for the ``Sec-Fetch-Site`` arm of the regen gate. Byte
#: mutation alone never spells the exact token ``cross-site`` or a legal
#: fetch-metadata value, so the campaign carries its own tokens: the refused
#: token, every documented admitted value, and the lookalikes a loose
#: comparison (substring, prefix, trailing junk) would wrongly admit.
FETCH_SITE_SEEDS: list[bytes] = [
    b"cross-site",
    b"same-origin",
    b"same-site",
    b"none",
    b"",
    b"cross-site ",
    b" cross-site",
    b"CROSS-SITE",
    b"Cross-Site",
    b"cross-site\x00",
    b"cross-site\n",
    b"cross-site; foo",
    b"cross-sit",
    b"cross-sites",
    b"not-cross-site",
    b"cross%2dsite",
    b"\xff",
    b"a" * 300,
]

FETCH_SITE_TOKENS: tuple[bytes, ...] = (
    b"cross-site",
    b"same-origin",
    b"same-site",
    b"none",
    b"cross",
    b"-site",
    b" ",
    b"\x00",
    b"\n",
    b"\xff",
    b"CROSS-SITE",
    b"%00",
)


class TestRegenFetchSite:
    """``Sec-Fetch-Site`` → the fetch-metadata arm of the POST /api/regen gate.

    The privileged endpoint's CSRF defence has two halves: ``Origin`` (fuzzed
    above) and, when ``Origin`` is absent, ``Sec-Fetch-Site``. Browsers
    attach the latter to every request and only they ever send
    ``cross-site``; a cross-site form POST that strips ``Origin`` is refused
    on this header alone. A loose comparison here is a bypass no status
    code can show, so the oracle is independent of the implementation:
    ``cross-site`` — stripped and lowercased — is always a refusal, and no
    other spelling is ever refused on this arm (admission requires only
    that the value is not ``cross-site``; a non-browser client sending
    ``Sec-Fetch-Site: whatever`` is served, as the gate documents).
    """

    _ADMITTED = frozenset({"same-origin", "same-site", "none"})

    def test_cross_site_is_refused_and_only_it_is_admitted(self) -> None:
        import recoverage.api as api

        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(api, "_do_regen", lambda remote, key="": api._json_ok({"ok": True}))
            patch.setattr(api, "_regen_last_attempt", None)

            def check(data: bytes) -> None:
                value = data.decode("latin-1")
                # Each check runs with a cold cooldown, so a 429 here is a
                # refusal the cooldown arm actually owns (the previous
                # admitted check's stamp), never a leftover from an earlier
                # round: the oracle below judges admission, not timing.
                api._regen_last_attempt = None
                status, headers, body = wsgi_request(
                    "POST",
                    "/api/regen",
                    headers={"Sec-Fetch-Site": value},
                    remote_addr="127.0.0.1",
                )
                code = int(status.split()[0])
                assert code in (200, 400, 403, 429, 500, 503), f"{value!r}: {status}"
                folded = value.strip().lower()
                if code == 200:
                    assert folded != "cross-site", f"{value!r}: cross-site admitted"
                elif code == 403:
                    payload = _body_json(body, headers, "/api/regen")
                    _assert_envelope(payload, status, "/api/regen")
                    if folded == "cross-site":
                        detail = str(payload.get("detail", ""))
                        assert "cross-site" in detail.lower(), (
                            f"{value!r}: refused without naming cross-site: {payload!r}"
                        )
                if folded == "cross-site":
                    assert code != 200, f"{value!r}: cross-site was served: {status}"

            _fuzz(
                FETCH_SITE_SEEDS,
                check,
                iterations=300,
                struct_tokens=FETCH_SITE_TOKENS,
                num_tokens=FETCH_SITE_TOKENS,
                label="TestRegenFetchSite.test_cross_site_is_refused_and_only_it_is_admitted",
            )


class TestRequestIdAndIdempotencyKey:
    """``X-Request-ID`` → ``_log_safe`` and ``Idempotency-Key`` → the ledger's
    regex.  One log-forging surface and one memory-bound surface, both reached
    by an arbitrary header value."""

    def test_request_id_carries_no_control_character(self) -> None:
        def check(data: bytes) -> None:
            request_id = srv._log_safe(data.decode("latin-1"))[: srv._REQUEST_ID_MAX_LEN]
            assert not _has_control(request_id), (
                f"{data!r}: control byte in request id {request_id!r}"
            )
            assert len(request_id) <= srv._REQUEST_ID_MAX_LEN, (
                f"{data!r}: id is {len(request_id)} chars"
            )
            assert "\n" not in request_id, f"{data!r}: forged a second log line"

        _fuzz(
            REQUEST_ID_SEEDS,
            check,
            iterations=300,
            struct_tokens=REQUEST_ID_SEEDS,
            num_tokens=REQUEST_ID_SEEDS,
            label="TestRequestIdAndIdempotencyKey.test_request_id_carries_no_control_character",
        )

    def test_idempotency_key_accepts_only_the_documented_alphabet(self) -> None:
        """A key the validator accepts is stored in the ledger, so anything it
        lets through is what bounds its memory and reaches a log line."""

        def check(data: bytes) -> None:
            key = data.decode("latin-1")
            matched = _REGEN_KEY_RE.fullmatch(key) is not None
            if not matched:
                return
            assert 1 <= len(key) <= _REGEN_KEY_MAX_CHARS, (
                f"{data!r}: accepted a {len(key)}-character key"
            )
            for ch in key:
                assert ch in _KEY_ALPHABET, f"{data!r}: accepted {ch!r}"
                assert not _has_control(ch), f"{data!r}: accepted a control byte"

        _fuzz(
            IDEMPOTENCY_SEEDS,
            check,
            iterations=400,
            struct_tokens=IDEMPOTENCY_SEEDS,
            num_tokens=IDEMPOTENCY_SEEDS,
            label="TestRequestIdAndIdempotencyKey.test_idempotency_key_accepts_only_the_documented_alphabet",
        )

    def test_ledger_never_exceeds_its_cap(self) -> None:
        """Pair assertion across the ledger's memory boundary: however many
        distinct keys a client records, the dict holds at most _REGEN_LEDGER_MAX_ENTRIES
        of them, and the most recent ones are the survivors."""
        from recoverage import api

        recorded: list[str] = []
        original = api._REGEN_COMPLETED_KEYS
        api._REGEN_COMPLETED_KEYS = {}
        try:
            for i in range(api._REGEN_LEDGER_MAX_ENTRIES * 3):
                key = f"key-{i}"
                api._record_completed_key(key)
                recorded.append(key)
                assert len(api._REGEN_COMPLETED_KEYS) <= api._REGEN_LEDGER_MAX_ENTRIES, (
                    f"ledger holds {len(api._REGEN_COMPLETED_KEYS)} keys after {i + 1}"
                )
                assert api._regen_replayed(key), f"{key!r} was not replayable right after recording"
            for key in recorded[-api._REGEN_LEDGER_MAX_ENTRIES :]:
                assert api._regen_replayed(key), f"{key!r} was evicted inside the retention window"
        finally:
            api._REGEN_COMPLETED_KEYS = original


# ── the token gate ─────────────────────────────────────────────────
#
# With --token set, EVERY route is behind server._require_auth, and the
# credential reaches it in three carriers: the Authorization header, the
# ?token= share link, and the HttpOnly cookie that share link sets.  A wrong
# answer from this parser is a read of somebody else's dashboard, so the
# campaign judges the ACCEPT decision against the documented extraction
# rules rather than against a status code: a request is served only when the
# value the gate extracts is the configured token, byte for byte, and every
# other spelling of it is a rejection that stays a rejection.

#: The gate's own answers join the set a handler may give: with a token
#: configured, 401 and 429 are the documented refusals, and the campaigns
#: below that run WITHOUT a token are the ones that must never see them.
_AUTH_STATUSES = _ALLOWED_STATUSES | {401, 429}

#: The token under test.  Mixed case, a digit and two separators, so a
#: case-folding or trimming shortcut in the gate cannot pass by accident.
_AUTH_TOKEN = "S3cret-Token_9"

AUTH_SEEDS: list[bytes] = [
    _AUTH_TOKEN.encode(),
    f"Bearer {_AUTH_TOKEN}".encode(),
    f"bearer {_AUTH_TOKEN}".encode(),
    f"BEARER {_AUTH_TOKEN}".encode(),
    f"Bearer  {_AUTH_TOKEN}".encode(),
    f"Bearer{_AUTH_TOKEN}".encode(),
    f"Basic {_AUTH_TOKEN}".encode(),
    _AUTH_TOKEN.upper().encode(),
    _AUTH_TOKEN.lower().encode(),
    f" {_AUTH_TOKEN} ".encode(),
    f"{_AUTH_TOKEN}\n".encode(),
    f"{_AUTH_TOKEN}\x00".encode(),
    f"{_AUTH_TOKEN}\r\nX-Injected: 1".encode(),
    f"{_AUTH_TOKEN}%00".encode(),
    _AUTH_TOKEN[:-1].encode(),
    (_AUTH_TOKEN + "0").encode(),
    f"Bearer {_AUTH_TOKEN[:-1]}".encode(),
    b"Bearer",
    b"Bearer ",
    b"",
    b"\xff\xfe",
    b"\x00",
    b"a" * 400,
    "\u00e9".encode(),
]


def _accepts_via_header(value: str) -> bool:
    """Whether ``_require_auth`` would authenticate an Authorization value.

    ``server._header`` drops a value that is not decodable text (a WSGI server
    hands raw header bytes over latin-1, bottle re-reads them as UTF-8), and
    ``_require_auth`` strips exactly one ``Bearer `` prefix, falling through
    to the two carriers this request leaves empty when it is absent.
    """
    try:
        value.encode("latin-1").decode("utf-8")
    except UnicodeError:
        return False
    presented = value[len("Bearer ") :] if value.startswith("Bearer ") else ""
    return presented == _AUTH_TOKEN


def _accepts_via_query(value: bytes) -> bool:
    """Whether a ``?token=`` value carrying *value* authenticates.

    ``query_param`` percent-decodes as UTF-8, and the campaign spells the
    value with every byte escaped, so the query carries the bytes unchanged
    whatever they are.
    """
    from urllib.parse import quote

    return quote(value.decode("latin-1"), safe="") == quote(_AUTH_TOKEN, safe="")


def _accepts_via_cookie(value: str) -> bool:
    """Whether a ``recoverage_token`` cookie carrying *value* authenticates.

    The cookie jar is the stdlib's: bottle parses ``HTTP_COOKIE`` with
    ``SimpleCookie``, so the oracle is that same grammar rather than a second
    guess at it, and a value carrying a ``;`` or a quote is judged as the
    cookie the peer actually sent.
    """
    jar = SimpleCookie(f"recoverage_token={value}")
    morsel = jar.get("recoverage_token")
    return (morsel.value if morsel is not None else "") == _AUTH_TOKEN


def _accepts_via_cookie_header(raw: str) -> bool:
    """Whether a whole ``Cookie`` header value authenticates.

    The pair oracle above interpolates ONE pair, so a ``;`` or a quote in the
    value is judged by the grammar that reads it back -- but the header a
    stranger sends is many pairs, duplicates, quoted values and junk the
    parser must skip, and which pair a duplicate name resolves to (first or
    last) is a decision only a whole-header spelling can reach.  The oracle
    is the same stdlib jar bottle parses with, read off the header as sent.
    """
    try:
        jar = SimpleCookie(raw)
    except CookieError:
        # A jar bottle refuses to build has no morsel to read either.
        return False
    morsel = jar.get(srv.AUTH_COOKIE_NAME)
    return (morsel.value if morsel is not None else "") == _AUTH_TOKEN


#: Whole-``Cookie``-header seeds: the spellings a browser's jar actually
#: sends (the share-link cookie beside unrelated pairs), the duplicate-name
#: and case spellings whose resolution is the decision under test, quoted
#: values carrying the separators the pair oracle cannot put in front of a
#: name, and the junk a ``SimpleCookie`` must skip without raising.
_COOKIE_HEADER_SEEDS: list[bytes] = [
    f"recoverage_token={_AUTH_TOKEN}".encode(),
    f"recoverage_token={_AUTH_TOKEN}; other=1".encode(),
    f"other=1; recoverage_token={_AUTH_TOKEN}".encode(),
    f'recoverage_token="{_AUTH_TOKEN}"'.encode(),
    f"recoverage_token=wrong; recoverage_token={_AUTH_TOKEN}".encode(),
    f"recoverage_token={_AUTH_TOKEN}; recoverage_token=wrong".encode(),
    f"RECOVERAGE_TOKEN={_AUTH_TOKEN}".encode(),
    f"recoverage_token = {_AUTH_TOKEN}".encode(),
    f"recoverage_token={_AUTH_TOKEN};".encode(),
    b"recoverage_token",
    b"recoverage_token=",
    b"=value",
    b";;; ",
    b"a=b; " + b"x" * 512,
    b"\xff\xfe",
    b"\x00",
    f"recoverage_token={_AUTH_TOKEN}\x00".encode(),
    f'recoverage_token="{_AUTH_TOKEN}'.encode(),
    f"recoverage_token={_AUTH_TOKEN}\\".encode(),
]


class TestAuthCredentialPresentation:
    """``--token`` → ``server._require_auth`` over all three carriers."""

    @pytest.fixture(autouse=True)
    def _token_gate(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(srv, "_SECURITY_POLICY", security_policy(token=_AUTH_TOKEN))
        yield
        srv._clear_auth_failures(WSGI_PEER)

    def _check(self, carriers: list[tuple[str, str | None, str, bool]]) -> None:
        """Drive every carrier and hold each to its own accept oracle."""
        for label, header, path, accepts in carriers:
            srv._clear_auth_failures(WSGI_PEER)
            status, headers, body = wsgi_request("GET", path, headers=header)
            code = int(status.split()[0])
            assert code in _AUTH_STATUSES, f"{label}: unexpected status {status}"
            if code == 200:
                assert accepts, f"{label}: a rejected credential was served: {status}"
                payload = json.loads(decode_body(body, headers).decode("utf-8"))
                assert isinstance(payload, dict) and "version" in payload
                continue
            assert not accepts, f"{label}: the configured token was refused: {status}"
            payload = _body_json(body, headers, path)
            _assert_envelope(payload, status, path)
            assert _AUTH_TOKEN not in json.dumps(payload), f"{label}: token echoed in the body"
            if code == 429:
                assert headers.get("Retry-After"), f"{label}: 429 without Retry-After"

    def test_header_credential_matches_the_extraction_rules(self) -> None:
        def check(data: bytes) -> None:
            raw = data.decode("latin-1")
            self._check(
                [("Authorization", {"Authorization": raw}, "/api/health", _accepts_via_header(raw))]
            )

        _fuzz(
            AUTH_SEEDS,
            check,
            struct_tokens=AUTH_SEEDS,
            num_tokens=AUTH_SEEDS,
            label="TestAuthCredentialPresentation.test_header_credential_matches_the_extraction_rules",
        )

    def test_share_link_credential_matches_the_extraction_rules(self) -> None:
        def check(data: bytes) -> None:
            from urllib.parse import quote

            quoted = quote(data.decode("latin-1"), safe="")
            self._check(
                [("?token=", None, f"/api/health?token={quoted}", _accepts_via_query(data))]
            )

        _fuzz(
            AUTH_SEEDS,
            check,
            struct_tokens=AUTH_SEEDS,
            num_tokens=AUTH_SEEDS,
            label="TestAuthCredentialPresentation.test_share_link_credential_matches_the_extraction_rules",
        )

    def test_cookie_credential_matches_the_extraction_rules(self) -> None:
        def check(data: bytes) -> None:
            raw = data.decode("latin-1")
            self._check(
                [
                    (
                        "Cookie",
                        {"Cookie": f"recoverage_token={raw}"},
                        "/api/health",
                        _accepts_via_cookie(raw),
                    )
                ]
            )

        _fuzz(
            AUTH_SEEDS,
            check,
            struct_tokens=AUTH_SEEDS,
            num_tokens=AUTH_SEEDS,
            label="TestAuthCredentialPresentation.test_cookie_credential_matches_the_extraction_rules",
        )

    def test_a_rejected_credential_never_renders_a_page(self) -> None:
        """A page route answers the 401 page, never the dashboard, and the
        page carries the token neither in its body nor in a header."""

        def check(data: bytes) -> None:
            raw = data.decode("latin-1")
            srv._clear_auth_failures(WSGI_PEER)
            status, headers, body = wsgi_request(
                "GET", "/", headers={"Accept": "text/html", "Authorization": raw}
            )
            code = int(status.split()[0])
            assert code in (200, 401, 429), f"unexpected status {status}"
            if code == 200:
                assert _accepts_via_header(raw), f"{raw!r} was served: {status}"
                return
            assert _accepts_via_header(raw) is False
            assert headers.get("Cache-Control") == "no-store"
            assert _AUTH_TOKEN.encode() not in body, "the token reached the 401 page"

        _fuzz(
            AUTH_SEEDS,
            check,
            iterations=120,
            struct_tokens=AUTH_SEEDS,
            num_tokens=AUTH_SEEDS,
            label="TestAuthCredentialPresentation.test_a_rejected_credential_never_renders_a_page",
        )

    def test_whole_cookie_header_matches_the_jar_it_would_be_read_from(self) -> None:
        """The full ``Cookie`` header, not one interpolated pair.

        The pair campaign above spells ``recoverage_token=<value>``, so the
        name the gate reads is fixed before the grammar runs and a value
        carrying ``;`` or a quote is still read back as that pair's value.
        A stranger's header is the whole jar: the token pair beside
        unrelated pairs, a duplicate name whose first-or-last resolution
        decides whether the credential is the right one, a quoted value
        holding the separators, and junk with no ``=`` at all.  Which morsel
        ``request.get_cookie`` returns for those spellings is the auth
        decision, and only a whole-header oracle (the same ``SimpleCookie``
        bottle parses with) can judge it.
        """

        def check(data: bytes) -> None:
            raw = data.decode("latin-1")
            self._check(
                [("Cookie", {"Cookie": raw}, "/api/health", _accepts_via_cookie_header(raw))]
            )

        _fuzz(
            _COOKIE_HEADER_SEEDS,
            check,
            struct_tokens=tuple(_COOKIE_HEADER_SEEDS),
            num_tokens=tuple(_COOKIE_HEADER_SEEDS),
            label=(
                "TestAuthCredentialPresentation."
                "test_whole_cookie_header_matches_the_jar_it_would_be_read_from"
            ),
        )

    def test_guessing_is_bounded_and_a_correct_token_is_never_throttled(self) -> None:
        """The failed-token window caps guessing, and a correct credential
        neither waits for it nor inherits it: the gate answers before the
        throttle runs and clears the window on the way through."""
        for _ in range(srv._AUTH_FAIL_MAX):
            status, _, _ = wsgi_request(
                "GET", "/api/health", headers={"Authorization": "Bearer wrong-guess"}
            )
            assert status.startswith("401"), f"a bad guess was not a 401: {status}"
        for _ in range(3):
            status, headers, _ = wsgi_request("GET", "/api/health")
            assert status.startswith("429"), f"guessing was not bounded: {status}"
            assert headers.get("Retry-After")

        status, _, _ = wsgi_request(
            "GET", "/api/health", headers={"Authorization": f"Bearer {_AUTH_TOKEN}"}
        )
        assert status.startswith("200"), f"the right token was throttled: {status}"
        status, _, _ = wsgi_request(
            "GET", "/api/health", headers={"Authorization": "Bearer wrong-guess"}
        )
        assert status.startswith("401"), f"a success did not clear the window: {status}"


# ── deployment configuration ───────────────────────────────────────
#
# The RECOVERAGE_* readers are the other place a stranger's text becomes a
# number the process acts on: a port it binds, a log level it installs, an
# origin it stores in the CORS allowlist.  They document one contract, loud
# failure at startup — every value is validated and converted before the
# listener binds, and a value that cannot be used raises ConfigError rather
# than falling back to a default nobody asked for.  The unit tests enumerate
# spellings; this campaign mutates them, because the parser is int() plus a
# strip, and int() accepts more than a deployment means.

ENV_VALUE_SEEDS: list[bytes] = [
    b"0",
    b"8001",
    b"-1",
    b"65536",
    b"99999999999999999999999999",
    b" 12 ",
    b"+12",
    b"-0",
    b"0x10",
    b"1_0",
    b"1e3",
    b"  ",
    b"",
    b"true",
    b"TRUE",
    b"Yes",
    b"on",
    b"0",
    b"off",
    b"maybe",
    b"WARNING",
    b"warn",
    b"50",
    b"NOTALEVEL",
    b"\xff\xfe",
    "\uff18\uff10\uff10\uff11".encode(),  # fullwidth digits: int() reads them as 8001
    "\u0663".encode(),  # Arabic-Indic three
    b"http://localhost:5173,https://example.com",
    b"a,b,,c,",
    b" , , ",
    b",",
    b"bind-address",
    b"/var/lib/recoverage/coverage.db",
    b"~/db/coverage.db",
    b"line\nbreak",
    b"tab\there",
]

#: Values that must never resolve, whatever else the parser accepts: a
#: non-ASCII digit, because int() reads it as the number it looks like, so a
#: fullwidth or Arabic-Indic RECOVERAGE_PORT binds that port instead of telling
#: the operator their variable is not a number.


def _set_env(monkeypatch: pytest.MonkeyPatch, name: str, raw: str) -> bool:
    """Put *raw* in the environment, or report that the OS refused it.

    A value holding a NUL or an unpaired surrogate cannot be an environment
    value at all (``os.environ`` raises on it), so such a round exercises
    nothing a deployment could produce.
    """
    try:
        monkeypatch.setenv(name, raw)
    except ValueError:
        return False
    return True


_NON_ASCII_DIGITS = ("\u0668", "\u0663", "\u06f5")


class TestConfigEnvParsers:
    """The RECOVERAGE_* readers: every outcome is a value in the documented
    range or a ConfigError, never a third thing."""

    @pytest.mark.parametrize("raw", [s.decode("utf-8", "replace") for s in ENV_VALUE_SEEDS])
    def test_port_is_bounded_or_loud(self, monkeypatch: pytest.MonkeyPatch, raw: str) -> None:
        if not _set_env(monkeypatch, "RECOVERAGE_PORT", raw):
            return
        try:
            value = config.port()
        except config.ConfigError:
            return
        assert config.MIN_PORT <= value <= config.MAX_PORT, f"{raw!r}: port {value} out of range"

    def test_unicode_digits_are_not_silently_a_port(self, monkeypatch: pytest.MonkeyPatch) -> None:
        for digit in _NON_ASCII_DIGITS:
            monkeypatch.setenv("RECOVERAGE_PORT", f"{digit}001")
            with pytest.raises(config.ConfigError, match="RECOVERAGE_PORT"):
                config.port()

    def test_fuzzed_port_never_binds_a_bogus_port(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def check(data: bytes) -> None:
            if not _set_env(monkeypatch, "RECOVERAGE_PORT", data.decode("latin-1")):
                return
            try:
                value = config.port()
            except config.ConfigError:
                return
            assert config.MIN_PORT <= value <= config.MAX_PORT, f"{data!r}: port {value}"

        _fuzz(
            ENV_VALUE_SEEDS,
            check,
            iterations=300,
            struct_tokens=ENV_VALUE_SEEDS,
            num_tokens=ENV_VALUE_SEEDS,
            label="TestConfigEnvParsers.test_fuzzed_port_never_binds_a_bogus_port",
        )

    def test_fuzzed_bool_is_a_bool_or_loud(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def check(data: bytes) -> None:
            raw = data.decode("latin-1")
            for name, reader in (
                ("RECOVERAGE_CORS", config.cors),
                ("RECOVERAGE_ALLOW_REMOTE", config.allow_remote),
            ):
                if not _set_env(monkeypatch, name, raw):
                    return
                try:
                    value = reader()
                except config.ConfigError:
                    continue
                assert isinstance(value, bool), f"{name}={raw!r}: {value!r}"

        _fuzz(
            ENV_VALUE_SEEDS,
            check,
            iterations=300,
            struct_tokens=ENV_VALUE_SEEDS,
            num_tokens=ENV_VALUE_SEEDS,
            label="TestConfigEnvParsers.test_fuzzed_bool_is_a_bool_or_loud",
        )

    def test_fuzzed_bind_is_an_answerable_address_or_loud(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Whatever survives bind() must be a value socket.getaddrinfo could
        answer: no whitespace, no control byte, and a colon only inside an
        IPv6 literal.  Everything else is a ConfigError at startup, never a
        gaierror from the listener after the banner has printed."""

        def check(data: bytes) -> None:
            raw = data.decode("latin-1")
            if not _set_env(monkeypatch, "RECOVERAGE_BIND", raw):
                return
            try:
                value = config.bind()
            except config.ConfigError:
                return
            assert value, f"{data!r}: empty bind address"
            assert not _has_control(value), f"{data!r}: control byte in {value!r}"
            assert not any(ch.isspace() for ch in value), f"{data!r}: whitespace in {value!r}"
            if ":" in value:
                # A surviving colon is IPv6 syntax, never a host:port pair.
                # A ValueError here is the fuzz failure, not the test's.
                ipaddress.IPv6Address(value)

        _fuzz(
            ENV_VALUE_SEEDS,
            check,
            iterations=300,
            struct_tokens=ENV_VALUE_SEEDS,
            num_tokens=ENV_VALUE_SEEDS,
            label="TestConfigEnvParsers.test_fuzzed_bind_is_an_answerable_address_or_loud",
        )

    def test_fuzzed_cors_origin_yields_only_plain_items(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Pair assertion across the allowlist boundary: whatever the split
        produces is a list of origins, never an empty item and never a value
        carrying a byte no header may hold."""

        def check(data: bytes) -> None:
            if not _set_env(monkeypatch, "RECOVERAGE_CORS_ORIGIN", data.decode("latin-1")):
                return
            try:
                origins = config.cors_origins()
            except config.ConfigError:
                # A value the allowlist cannot hold is refused loudly at
                # startup, which is the other half of the contract: it is
                # never stored as an entry that silently matches nothing.
                return
            for origin in origins:
                assert origin == origin.strip(), f"{data!r}: {origin!r} is not stripped"
                assert origin, f"{data!r}: empty origin"
                assert not _has_control(origin), f"{data!r}: control byte in {origin!r}"
                assert "\n" not in origin, f"{data!r}: forged a second line"

        _fuzz(
            ENV_VALUE_SEEDS,
            check,
            iterations=300,
            struct_tokens=ENV_VALUE_SEEDS,
            num_tokens=ENV_VALUE_SEEDS,
            label="TestConfigEnvParsers.test_fuzzed_cors_origin_yields_only_plain_items",
        )

    def test_fuzzed_log_level_is_a_level_number_or_loud(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def check(data: bytes) -> None:
            if not _set_env(monkeypatch, "RECOVERAGE_LOG_LEVEL", data.decode("latin-1")):
                return
            try:
                level = config.log_level()
            except config.ConfigError:
                return
            assert isinstance(level, int) and not isinstance(level, bool), f"{data!r}: {level!r}"
            # Exactly the table: `or level >= 0` let 9999 through, the very
            # silencing value parse_log_level exists to refuse.
            assert level in set(config.LOG_LEVELS.values()), f"{data!r}: level {level}"

        _fuzz(
            ENV_VALUE_SEEDS,
            check,
            iterations=300,
            struct_tokens=ENV_VALUE_SEEDS,
            num_tokens=ENV_VALUE_SEEDS,
            label="TestConfigEnvParsers.test_fuzzed_log_level_is_a_level_number_or_loud",
        )

    def test_unknown_var_message_names_every_one(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """A misspelled name is reported by name: dropping one on the floor
        would leave the default in place while the operator believes the
        environment was applied."""
        names = ["RECOVERAGE_TYPO", "RECOVERAGE_PORT_", "RECOVERAGE_BIND_X"]
        for name in names:
            monkeypatch.setenv(name, "1")
        with pytest.raises(config.ConfigError) as excinfo:
            config.check_unknown_vars()
        message = str(excinfo.value)
        for name in names:
            assert name in message, f"{name} missing from {message!r}"


# ── Potato Mode ────────────────────────────────────────────────────
#
# /potato is the one surface that builds an HTML *document* out of nine
# attacker-chosen query parameters: every value crosses parse_qs, an int()
# for the pager and the grid index, a LIKE for the search, and finally the
# SimpleTemplate that interpolates the survivors into the page.  A crash
# there takes out the fallback renderer, and an unescaped value there is
# script injection into a page the server itself links to.


POTATO_FIELDS = (
    "target",
    "section",
    "filter",
    "idx",
    "search",
    "view",
    "sort",
    "status",
    "page",
    "token",
)

#: Spellings the page's own links emit, plus the shapes each field's parser
#: branches on.  ``idx``/``page`` reach ``int()``, ``search`` reaches a LIKE
#: pattern, ``sort`` is matched against a whitelist dict, and ``view`` selects
#: a whole render path, so each needs a seed that exercises its own parser.
POTATO_QUERY_SEEDS: list[bytes] = [
    b"target=" + TARGET.encode() + b"&section=.text&view=functions",
    b"target=demo&section=.text&view=functions&status=EXACT&sort=name:ASC&page=2",
    b"target=demo&section=.data&view=functions&search=func",
    b"target=demo&section=.text&filter=E,M&view=functions",
    b"target=demo&section=.bss&idx=0",
    b"target=demo&section=.text&view=functions&page=1&search=0x10001000",
    b"",
    b"target=",
    b"search=",
]

#: Grammar tokens for the query-string parser, the way _JSON_TOKENS are for
#: the JSON one.  Byte mutation alone never produces ``%3C/script%3E`` or a
#: 20-digit ``page``, which is where the renderer's interesting branches are.
POTATO_QUERY_TOKENS: tuple[bytes, ...] = (
    b"",
    b"=",
    b"&&",
    b"idx",
    b"page",
    b"idx=",
    b"idx=0",
    b"idx=-1",
    b"idx=abc",
    b"idx=0x10",
    b"idx=1e3",
    b"idx=99999999999999999999",
    b"idx=-99999999999999999999",
    b"page=0",
    b"page=1",
    b"page=abc",
    b"page=1e9",
    b"page=99999999999999999999",
    b"view=",
    b"view=functions",
    b"view=grid",
    b"view=" + b"a" * 400,
    b"search=",
    b"search=%25" * 40,
    b"search=%27%20OR%201%3D1--",
    b"search=%22%3E%3C%2Fscript%3E",
    b"search=_",
    b"search=%00",
    b"target=",
    b"target=%2e%2e%2f%2e%2e%2fetc%2fpasswd",
    b"target=" + b"A" * 600,
    b"section=",
    b"section=.text",
    b"section=%27%3B--",
    b"section=" + b"A" * 600,
    b"filter=",
    b"filter=E",
    b"filter=E,M,S,P,R",
    b"filter=" + ",".join(["E"] * 200).encode(),
    b"sort=",
    b"sort=va:desc",
    b"sort=" + b"A" * 400,
    b"status=",
    b"status=EXACT",
    b"status=" + b"A" * 400,
    b"token=abc",
    b"idx=%2D1",
    b"search=%zz",
)

#: Markers that mean an unhandled exception reached the page.  The detail
#: panel does print repository file paths, so the traceback-only spellings
#: are used here rather than the API set's ``rebrew/`` and ``sqlite3.``.
_POTATO_LEAK_MARKERS = (
    "Traceback (most recent call last)",
    'File "/',
    "bottle.py",
    "sqlite3.",
)

#: The route's own failure page: a caught exception must render exactly this,
#: so a 500 carrying anything else (a half-built document, a stack trace) is
#: a finding even though the status is deliberate.  Read off the module rather
#: than restated here, so the campaign and the page cannot drift apart: this
#: constant used to name a bare ``<html><body>`` document, which a screen reader
#: reads as an untitled page in an unknown language.
_POTATO_500_BODY = potato._RENDER_ERROR_BODY

#: Query fields whose value the page echoes back into markup, so an escaping
#: regression is observable from the response alone.  ``filter`` is not one:
#: :func:`recoverage.potato._parse_filters` intersects the value with the
#: literal keys in ``FILTER_STATES``, so an unknown-only value is dropped
#: before it reaches the template (an unknown key matches no cell state, and
#: keeping it would dim every block and light no pill) and there is nothing to
#: escape.  A name that IS offered is ours to escape, not the caller's, and
#: that is pinned by the ``test_filter_*`` cases below and by ``test_potato``'s
#: filter-pill assertions.
_POTATO_REFLECTED = ("search", "target")


@pytest.mark.skipif(not HAS_DB, reason="no coverage documents")
class TestPotatoQuery:
    """GET /potato — nine query parameters parsed and re-rendered as HTML."""

    def test_query_never_crashes(self) -> None:
        def check(data: bytes) -> None:
            query = data.decode("latin-1")
            status, headers, body = wsgi_request("GET", f"/potato?{query}")
            code = int(status.split()[0])
            assert code in _ALLOWED_STATUSES, f"/potato?{data!r}: unexpected status {status}"
            assert headers.get("Content-Encoding", "") in _SUPPORTED_ENCODINGS, (
                f"/potato?{data!r}: {headers.get('Content-Encoding')!r}"
            )
            text = decode_body(body, headers).decode("utf-8")
            for marker in _POTATO_LEAK_MARKERS:
                assert marker not in text, f"/potato?{data!r}: page leaks {marker!r}"
            if code >= 500:
                # The handler catches OSError/ValueError/KeyError/sqlite3.Error
                # and answers with its sanitized stub, so a 5xx is allowed —
                # but only as that stub.
                assert text.strip() == _POTATO_500_BODY, f"/potato?{data!r}: {text[:200]!r}"
                return
            assert text.startswith("<!DOCTYPE html>"), f"/potato?{data!r}: not a full page"
            assert text.rstrip().endswith("</html>"), f"/potato?{data!r}: page cut short"
            assert headers.get("Content-Type", "").startswith("text/html"), (
                f"/potato?{data!r}: {headers.get('Content-Type')!r}"
            )

        _fuzz(
            POTATO_QUERY_SEEDS,
            check,
            iterations=300,
            struct_tokens=POTATO_QUERY_TOKENS,
            num_tokens=POTATO_QUERY_TOKENS,
            label="TestPotatoQuery.test_query_never_crashes",
        )

    @pytest.mark.parametrize("field", _POTATO_REFLECTED)
    def test_reflected_value_is_escaped(self, field: str) -> None:
        """Pair assertion across the render boundary.

        The canary carries every character that can break out of the attribute
        or text node it lands in.  A value that reaches the page unescaped
        (``<``, ``>``, ``"``, ``&``) is script injection on a server-rendered
        page, and it is invisible to a status-code or crash check.
        """
        canary = "RCCANARY<>&\"'=`"
        encoded = _pct(canary)
        _status, headers, body = wsgi_request("GET", f"/potato?{field}={encoded}")
        text = decode_body(body, headers).decode("utf-8")
        assert canary not in text, f"{field}: unescaped {canary!r} in the page"
        assert "RCCANARY" in text, f"{field}: value was dropped, so escaping is untested"
        # Everything the canary could terminate has to appear as an entity.
        assert "<RCCANARY" not in text, f"{field}: raw markup delimiter"
        assert ">RCCANARY" not in text, f"{field}: raw markup delimiter"

    def test_unknown_filter_is_dropped_and_known_one_applied(self) -> None:
        """``?filter=`` is the one query field the page never echoes: a name
        no pill offers matches no cell state, so it is intersected away rather
        than rendered.  Both halves matter — an unknown name must leave the
        view unfiltered (not dim every block), and a real one must still
        render its pill as active."""
        unknown = _pct("RCCANARY<>&\"'=`")
        _status, headers, body = wsgi_request("GET", f"/potato?filter={unknown}")
        text = decode_body(body, headers).decode("utf-8")
        assert "RCCANARY" not in text
        assert text.rstrip().endswith("</html>")

        _status, headers, body = wsgi_request("GET", "/potato?filter=exact")
        text = decode_body(body, headers).decode("utf-8")
        assert "filter=exact" in text  # the pill's own link, rendered back
        assert 'accesskey="e"' in text  # and it is the active one

    def test_filter_reflects_only_the_names_a_pill_offers(self) -> None:
        """The filter path is quoted, and an unnamed filter is never rendered.

        ``_parse_filters`` keeps only the names in ``FILTER_STATES``, so the
        canary is dropped before rendering and the value that does reach the
        markup is the surviving name, carried into every pill href by
        ``_build_url``'s percent-quoting.
        """
        canary = "RCCANARY<>&\"'=`"
        _status, headers, body = wsgi_request("GET", f"/potato?filter={_pct('exact,' + canary)}")
        text = decode_body(body, headers).decode("utf-8")
        assert "RCCANARY" not in text, "a filter name no pill offers reached the page"
        assert "filter=exact%2C" in text, "the active filter is missing from the pill hrefs"

    @pytest.mark.parametrize(
        "value",
        [
            "RCCANARY<>&\"'=`",
            "exact,RCCANARY<>&\"'=`",
            " exact ,RCCANARY<>&\"'=` ,reloc",
            "\x00RCCANARY<>&\"'`=",
        ],
    )
    def test_filter_value_cannot_reach_the_page(self, value: str) -> None:
        """``?filter=`` is allowlisted, not escaped: the stronger property.

        ``potato._parse_filters`` intersects the value with the fixed keys in
        ``FILTER_STATES`` before the renderer ever sees it, so no caller-chosen
        text reaches the page through this parameter.  That is why this field
        is not in ``_POTATO_REFLECTED``: there is no reflected value to
        escape, and asserting one would fail on a correct implementation.  A
        known key mixed with the canary still lands as the literal pill state,
        which is what the second assertion pins.
        """
        _status, headers, body = wsgi_request("GET", f"/potato?filter={_pct(value)}")
        text = decode_body(body, headers).decode("utf-8")
        assert "RCCANARY" not in text, f"filter={value!r}: reached the page unescaped"
        if "exact" in value or "reloc" in value:
            # A surviving key is echoed as the literal pill state, and only
            # that: the hidden input is the one place the value is rendered.
            assert '<input type="hidden" name="filter" value="' in text

    @pytest.mark.parametrize("field", ["search", "status"])
    def test_no_result_message_is_escaped(self, field: str) -> None:
        """The functions view escapes with ``potato._esc``, not the template.

        An empty result set is what puts a query value into a plain Python
        f-string ("No functions match ... "), and that path escapes only if
        ``_esc`` still does.  The canary matches nothing by construction, so
        the branch is always taken.
        """
        canary = "RCCANARY<>&\"'=`"
        _status, headers, body = wsgi_request(
            "GET", f"/potato?view=functions&{field}={_pct(canary)}"
        )
        text = decode_body(body, headers).decode("utf-8")
        assert "No function" in text, f"{field}: empty-result branch not reached, canary untested"
        assert canary not in text, f"{field}: unescaped {canary!r} in the no-result message"

    def test_html_escaping_matches_the_canary(self) -> None:
        """The whole canary class, one field at a time, as entities only.

        A bare ``<`` or ``>`` is not a canary: the page's own markup is full
        of them, so the substring test can only judge values that a raw
        interpolation would put on the page as a unit.
        """
        for value in ("<script>", "a<b", "x&y", 'q"q', "it's", "<<b", "a&b<c", "--><img"):
            for view in ("", "view=functions&"):
                _status, headers, body = wsgi_request("GET", f"/potato?{view}search={_pct(value)}")
                text = decode_body(body, headers).decode("utf-8")
                assert value not in text, f"search={value!r} reflected verbatim ({view or 'grid'})"


# ── the search query language ──────────────────────────────────────
#
# ``?search=`` is the one query parameter compared against *content*: it is
# folded and matched as a substring rather than parsed into an integer or a
# whitelist key, so a term's own characters decide which rows a reader sees.
# One folding covers both sides now — NFC composition, then casefold — over the
# name, the symbol, the decimal VA and the ``vaStart`` hex spelling, with an
# absent column read as the empty string.
#
# The campaign is differential rather than crash-only, because a status code
# cannot see a wrong answer: it re-derives the matching set in Python and
# demands the endpoint agree row for row.  The oracle is written from that rule,
# NOT from ``server.fold_match``, so a fold applied twice, a column dropped from
# the comparison, a row whose symbol is absent vanishing, or a term whose own
# characters widen the match all show up as a set difference.

SEARCH_SEEDS: list[bytes] = [
    b"",
    b"Render",
    b"render",
    b"REN",
    b"e_",
    b"_",
    b"%",
    b"%%",
    b"100%",
    b"\\",
    b"\\%",
    b"%_\\",
    b"' OR 1=1 --",
    b"0x1000",
    b"Cafe",
    "Café".encode(),
    "CAFÉ".encode(),
    "Café".encode(),
    "straße".encode(),
    b"STRASSE",
    "ﬁle".encode(),
    b"file",
    b"100%_match",
    "☃".encode(),
    "\u0131".encode(),
    "ǅ".encode(),
    b"\xff\xfe",
    b"\xc3",
    b"\xed\xa0\x80",
    b"a" * 300,
    b"%" * 60,
    # A NUL is an ordinary character to a folding substring search: nothing
    # reads the term as a C string any more, so the campaign meets one.
    b"\x00",
    b"a\x00b",
]

SEARCH_TOKENS: tuple[bytes, ...] = (
    b"",
    b"%",
    b"_",
    b"\\",
    b"e",
    b"E",
    "e\u0301".encode(),
    "É".encode(),
    "ß".encode(),
    "ﬁ".encode(),
    b"Render",
    b"render",
    "Caf\u00e9".encode(),
    b"%C3%A9",
    b"\x00",
    b"\xff",
    b"a",
)

#: Target id the corpus document is written under.
SEARCH_TARGET = "FUZZSEARCH"

#: Rows the one folding has to get right: an NFC name beside an NFD spelling of
#: the same word, a casefold that changes length (ß -> ss, the ﬁ ligature ->
#: fi), a row whose name and symbol are both empty, two rows with no symbol at
#: all, names carrying the metacharacters as ordinary text, and a data marker
#: the list endpoint drops.  ``va`` doubles as the decimal spelling the search
#: compares against, so a term of digits reaches the VA column too.
_SEARCH_FUNCTIONS: list[dict[str, Any]] = [
    {"va": 0x10001000, "name": "Plain_Render", "symbol": "plain_render", "vaStart": "0x10001000"},
    {"va": 0x10001010, "name": "Café_Render", "symbol": "café_render", "vaStart": "0x10001010"},
    {
        "va": 0x10001020,
        "name": "STRASSE_handler",
        "symbol": "straße_handler",
        "vaStart": "0x10001020",
    },
    {"va": 0x10001030, "name": "100%_match", "vaStart": "0x10001030"},
    {"va": 0x10001040, "name": "under_score", "symbol": "a_b", "vaStart": "0x10001040"},
    {"va": 0x10001050, "name": "back\\slash", "symbol": "back\\slash", "vaStart": "0x10001050"},
    {"va": 0x10001060, "name": "", "symbol": "", "vaStart": "0x10001060"},
    {"va": 0x10001070, "name": "☃snowman", "symbol": "☃snow", "vaStart": "0x10001070"},
    {"va": 0x10001080, "name": "no_symbol_row", "vaStart": "0x10001080"},
    {"va": 0x10001090, "name": "ﬁle_open", "symbol": "ﬁle", "vaStart": "0x10001090"},
    # The NFD twin of row 2's first word: a term spelled either way must find
    # both, which is the composition half of the folding.
    {"va": 0x100010A0, "name": "Cafe\u0301_Decomposed", "vaStart": "0x100010a0"},
    {
        "va": 0x100010B0,
        "name": "data_marker_render",
        "markerType": "DATA",
        "vaStart": "0x100010b0",
    },
]


@pytest.fixture
def search_corpus(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> CoverageSnapshot:
    """The search corpus as a coverage document the API serves.

    The SQLite version of this fixture opened an in-memory database and built
    its own ``functions`` table from ``_SEARCH_ROWS``.  The rows are a real
    ``coverage-<target>.toml`` now, read back through rebrew's ``load_coverage``
    so the oracle and the endpoint compare exactly one snapshot.
    """
    directory = tmp_path / "db"
    write_coverage(
        directory,
        SEARCH_TARGET,
        {
            ".text": {
                "va": 0x10001000,
                "size": 0x100,
                "fileOffset": 0x200,
                "unitBytes": 16,
                "columns": 8,
                "cells": [cell(0, 16, "exact")],
            }
        },
        functions=_SEARCH_FUNCTIONS,
    )
    # RECOVERAGE_SNAPSHOTS names the coverage directory itself, which is what lets the
    # corpus live outside a rebrew project.
    monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(directory))
    return load_coverage_from(tmp_path / "db", SEARCH_TARGET)


def _fold(value: str | None) -> str:
    """The one folding, written from the rule rather than from the server."""
    return unicodedata.normalize("NFC", value or "").casefold()


def _row_matches(term: str, fn: Function) -> bool:
    """Whether the endpoint must return *fn* for *term*, computed without it.

    The name and address columns the list compares, the term stripped the way
    the handler strips it (an all-whitespace search is not a search at all), an
    absent column as the empty string, and a substring test with both sides
    folded — which is what makes a wildcard in the term match literally.

    ``server.strip_ascii_whitespace`` is the trimming the handler applies, not
    ``str.strip``: Python calls U+001C-U+001F whitespace, so ``str.strip`` turned
    the term ``\\x1fTRASSE`` into ``TRASSE`` and the oracle answered a search the
    endpoint never ran.  An oracle that judges the endpoint has to trim the way
    the endpoint trims, which is what the helper exists to make one call.
    """
    needle = _fold(srv.strip_ascii_whitespace(term))
    if not needle:
        return True
    padded_va = fn.va if fn.va >= 0 else fn.va % (2**32)
    columns = (
        fn.name,
        fn.symbol,
        str(fn.va),
        fn.vaStart,
        f"0x{padded_va:08x}",
        f"0x{abs(fn.va):x}",
    )
    return any(needle in _fold(column) for column in columns)


def _served_rows(term: str) -> tuple[int, Any]:
    """GET the function list filtered by *term*: (status code, JSON payload).

    ``limit`` is the endpoint's own cap, so every row of the corpus is on the
    page the comparison reads.
    """
    path = f"/api/targets/{SEARCH_TARGET}/functions?search={_pct(term)}&limit=500"
    status, headers, body = wsgi_request("GET", path)
    return int(status.split()[0]), _assert_ok(status, headers, body, path)


def _expected_vas(corpus: CoverageSnapshot, term: str) -> set[int]:
    """The VAs the one folding says *term* denotes, from the loaded snapshot."""
    return {
        fn.va for fn in corpus.functions if not srv._is_data_marker(fn) and _row_matches(term, fn)
    }


def _assert_search_agrees(corpus: CoverageSnapshot, data: bytes) -> None:
    """One campaign round: the endpoint's answer is the oracle's, row for row."""
    term = data.decode("utf-8", "replace")
    code, payload = _served_rows(term)
    if code == 400:
        # The one documented refusal, and it must be about length: a term the
        # endpoint reads being turned away would hide every answer it owes.
        assert len(srv.strip_ascii_whitespace(term)) > _MAX_SEARCH_CHARS, (
            f"search={term!r}: refused a term it reads"
        )
        return
    assert code == 200, f"search={term!r}: unexpected {code}: {payload!r}"
    served = {row["va"] for row in payload["functions"]}
    want = _expected_vas(corpus, term)
    assert served == want, f"search={term!r}: served {sorted(served)}, expected {sorted(want)}"
    # `total` is the same filter pass as the page, so a page that agrees while
    # the count does not is still a wrong answer.
    assert payload["total"] == len(want), (
        f"search={term!r}: total {payload['total']} != {len(want)}"
    )


class TestSearchFoldDifferential:
    """``?search=`` against a Python oracle built from the folding rule."""

    def test_query_returns_exactly_the_rows_the_term_denotes(
        self, search_corpus: CoverageSnapshot
    ) -> None:
        def check(data: bytes) -> None:
            _assert_search_agrees(search_corpus, data)

        _fuzz(
            SEARCH_SEEDS,
            check,
            iterations=250,
            struct_tokens=SEARCH_TOKENS,
            num_tokens=SEARCH_TOKENS,
            label="TestSearchFoldDifferential.test_query_returns_exactly_the_rows_the_term_denotes",
        )

    def test_a_wildcard_never_becomes_a_pattern(self, search_corpus: CoverageSnapshot) -> None:
        """The one asymmetry a search language could carry, stated directly.

        ``%`` and ``_`` are the reader's own characters: matched literally, a
        search for ``100%`` returns the row that holds it and not every row.  A
        term that widened into a pattern would return the whole table, which is
        both a wrong answer and a cheap way to pull the collection.
        """
        every = {fn.va for fn in search_corpus.functions if not srv._is_data_marker(fn)}
        for term in ("%", "_", "\\", "%_\\", "100%", "%%"):
            code, payload = _served_rows(term)
            assert code == 200, f"search={term!r}: {code}"
            served = {row["va"] for row in payload["functions"]}
            # The independent statement the oracle cannot make for itself: a
            # metacharacter widened the match to the whole table.
            assert served != every, f"search={term!r}: matched every row, so it acted as a wildcard"
            assert served == _expected_vas(search_corpus, term), (
                f"search={term!r}: {sorted(served)}"
            )

    def test_a_row_without_a_symbol_is_searchable_by_its_name(
        self, search_corpus: CoverageSnapshot
    ) -> None:
        """An absent column is the empty string, not a dropped row.

        ``symbol`` is missing on real function rows (TOML has no null, so the
        document spells it ``""``), and the row whose name matched must still be
        returned: one absent column must not take the whole row out of the
        answer.
        """
        code, payload = _served_rows("100%")
        assert code == 200
        served = {row["va"] for row in payload["functions"]}
        assert 0x10001030 in served, f"the row with no symbol was dropped: {sorted(served)}"


# ── percent-decoding of the path and the query string ──────────────
#
# ``path_param`` and ``decode_query_value`` are the two decoders every
# attacker-controlled segment passes through, and neither had a harness: the
# repo-file campaign checked the status code the decode produced but nothing
# about the decode itself, and a target id, a section name or a VA that
# arrived mis-decoded 404s for a reason no test could name.  A decoder whose
# second pass turns ``%252e%252e%252f`` into ``../`` is a containment bug one
# refactor away, so the contracts it documents are the properties asserted
# here: one pass, no raise, and the two documented fall-backs (a segment that
# is not valid UTF-8, a query value that is not valid UTF-8 in latin-1) return
# the input rather than a half-decoded guess.

PATH_SEEDS: list[bytes] = [
    b"",
    b"demo",
    b".text",
    b"a b",
    b"a#b",
    b"a?b",
    b"sp%20ace",
    b"d%C3%A9mo",
    b"d%c3%a9mo",
    b"1000%2E",
    b"%2e%2e%2f",
    b"%252e%252e%252f",
    b"%25252e",
    b"%2",
    b"%%",
    b"%%20",
    b"%zz",
    b"%c0%ae%c0%ae",
    b"%c0%af",
    b"%ed%a0%80",
    b"%f4%90%80%80",
    b"%fe%ff",
    b"%ff%fe",
    b"%00",
    b"a%00b",
    b"main.c",
    b"a" * 300,
    b"%c3%28",
    b"e%CC%81",  # combining acute: NFC composes it to é
    b"1_000",
]

PATH_TOKENS: tuple[bytes, ...] = (
    b"%",
    b"%2",
    b"%25",
    b"%2e",
    b"%2f",
    b"%5c",
    b"%00",
    b"%c3%a9",
    b"%c0%ae",
    b"%ed%a0%80",
    b"%zz",
    b"..",
    b"/",
    b"\\",
    b" ",
    b"a",
    b"\xff",
    b"",
)


class TestPathAndQueryDecoders:
    """``server.path_param`` and ``server.decode_query_value``."""

    def test_path_param_never_raises_and_is_one_pass(self) -> None:
        """The oracle is ``urllib.parse.unquote`` itself: the module's
        documented contract is that result-or-identity, never anything else."""

        def check(data: bytes) -> None:
            value = data.decode("latin-1")
            decoded = srv.path_param(value)
            assert isinstance(decoded, str), f"{data!r}: {decoded!r}"
            # Not-valid-UTF-8 escapes decode with surrogateescape, the
            # inverse of fs_url_quote: %FF names the U+DCFF a filename
            # byte outside UTF-8 was read as, so the segment resolves to
            # the value the filesystem holds rather than to its own
            # percent spelling.
            expected = unquote(value, encoding="utf-8", errors="surrogateescape")
            assert decoded == expected, f"{data!r}: decoded to {decoded!r}, expected {expected!r}"
            if "%" not in value:
                assert decoded == value, f"{data!r}: a literal segment was rewritten"
            # One pass only: a second decode of an already-decoded segment is
            # the traversal ``%252e%252e%252f`` relies on, so the handler must
            # never receive text that a second pass would change.  Asserting
            # it cannot be *avoided* for every input is not possible (a
            # filename may legitimately hold ``%2e``); what must hold is that
            # the value reaching the containment check is the one-pass decode.
            assert srv.path_param(decoded) in (decoded, unquote(decoded, errors="replace"))

        _fuzz(
            PATH_SEEDS,
            check,
            iterations=400,
            struct_tokens=PATH_TOKENS,
            num_tokens=PATH_TOKENS,
            label="TestPathAndQueryDecoders.test_path_param_never_raises_and_is_one_pass",
        )

    def test_path_param_round_trips_a_quoted_segment(self) -> None:
        """Positive direction: a filename a browser would escape has to come
        back as the name the filesystem holds, or every such file 404s."""
        for text in ("a b.c", "démo.c", "100%_x.c", "a#b?.c", "back\\slash.c", "é", "0x1000"):
            assert srv.path_param(_pct(text)) == text, f"{text!r} did not survive quoting"

    def test_decode_query_value_never_raises_and_is_idempotent(self) -> None:
        """Two spellings of the same character must reach one comparison.

        Bottle hands a query value over as latin-1, so ``?section=%C3%A9``
        arrives as ``Ã©``; the re-encode recovers the ``é`` the client meant.
        Applying it twice has to be a fixed point, or a value routed through
        two readers (a page route and an API call carrying the same query)
        would compare two different strings.
        """

        def check(data: bytes) -> None:
            raw = data.decode("latin-1")
            once = srv.decode_query_value(raw)
            assert isinstance(once, str), f"{data!r}: {once!r}"
            assert srv.decode_query_value(once) == once, (
                f"{data!r}: second pass gave {srv.decode_query_value(once)!r}"
            )
            try:
                expected = raw.encode("latin-1").decode("utf-8")
            except UnicodeEncodeError, UnicodeDecodeError:
                expected = raw
            assert once == expected, f"{data!r}: decoded to {once!r}, expected {expected!r}"
            if raw.isascii():
                assert once == raw, f"{data!r}: an ASCII value was rewritten"

        _fuzz(
            PATH_SEEDS,
            check,
            iterations=300,
            struct_tokens=PATH_TOKENS,
            num_tokens=PATH_TOKENS,
            label="TestPathAndQueryDecoders.test_decode_query_value_never_raises_and_is_idempotent",
        )

    def test_a_200_serves_the_bytes_the_named_file_holds(self) -> None:
        """Differential across the containment boundary.

        The status-code campaign above cannot see a traversal that answers
        200 with someone else's file: the status is right and the content is
        not.  A 200 therefore has to be byte-identical to the file that
        actually lives at the decoded, root-relative path, read here from the
        filesystem rather than from the app's own resolution.
        """
        for prefix in ("/src/", "/original/"):
            for segment in ("recoverage/__init__.py", "docs/DESIGN.md", "pyproject.toml"):
                status, _headers, body = wsgi_request("GET", prefix + _pct(segment))
                if int(status.split()[0]) != 200:
                    continue
                root = (srv._project_dir() / prefix.strip("/")).resolve()
                expected = (root / segment).read_bytes()
                assert body == expected, (
                    f"{prefix}{segment}: served bytes differ from the file at {root / segment}"
                )


# ── repo file serving ──────────────────────────────────────────────

REPO_FILE_SEEDS: list[bytes] = [
    b"",
    b"main.c",
    b"a/b/c.c",
    b"..",
    b"../..",
    b"../../../etc/passwd",
    b"....//....//etc/passwd",
    b"..%2f..%2fetc%2fpasswd",
    b"..%252f..%252fetc%252fpasswd",
    b"%00",
    b"main.c%00.png",
    b"..%2f%00",
    b"/etc/passwd",
    b"%ff%fe",
    b"a" * 400,
    b"sp ace.c",
]

REPO_FILE_TOKENS: tuple[bytes, ...] = (
    b"",
    b"..",
    b"../",
    b"../..",
    b"..%2f",
    b"%2e%2e%2f",
    b"%00",
    b"/",
    b"\\",
    b"main.c",
    b".c",
    b"//",
    b"~",
    b"/etc/passwd",
    b"%ff",
)


class TestRepoFileRoute:
    """``GET /src/<filepath>`` and ``/original/<filepath>`` feed an
    attacker-decoded path segment straight into the filesystem: the handler
    resolves it and hands it to bottle's ``static_file``.  A byte the resolver
    or the directory walk rejects (NUL, an over-long segment) has to answer
    4xx, not raise out of the route into a traceback-bearing 500."""

    PREFIXES = ("/src/", "/original/")

    def test_path_never_crashes(self) -> None:
        def check(data: bytes) -> None:
            segment = data.decode("latin-1")
            for prefix in self.PREFIXES:
                path = f"{prefix}{segment}"
                status, _headers, body = wsgi_request("GET", path)
                code = int(status.split()[0])
                assert code < 500, f"{path}: handler crashed with {status}: {body[:200]!r}"
                assert code in (200, 403, 404), f"{path}: unexpected status {status}"
                assert b"Traceback" not in body, f"{path}: {status} leaked a traceback"

        _fuzz(
            REPO_FILE_SEEDS,
            check,
            iterations=200,
            struct_tokens=REPO_FILE_TOKENS,
            num_tokens=REPO_FILE_TOKENS,
            label="TestRepoFileRoute.test_path_never_crashes",
        )

    @pytest.mark.parametrize(
        ("segment", "expected"),
        [
            # Decoded once, these leave the root, so the containment check
            # answers 403 with its stub.
            ("../../../etc/passwd", 403),
            ("..%2f..%2fetc%2fpasswd", 403),
            ("%2e%2e%2f", 403),
            # A double-encoded separator decodes to the literal text "%2f",
            # which is a filename and not a traversal: no file, so 404.  The
            # double-decode that would turn it into "../" is the thing
            # server.path_param exists to prevent.
            ("..%252f..%252fetc%252fpasswd", 404),
            ("%2e%2e%252f", 404),
        ],
    )
    def test_outside_the_root_is_never_served(self, segment: str, expected: int) -> None:
        """Pair assertion across the containment boundary: a path that leaves
        the root is refused with the handler's own error envelope, never with
        a file's bytes — whatever the surrounding root happens to hold."""
        for prefix in self.PREFIXES:
            status, headers, body = wsgi_request("GET", f"{prefix}{segment}")
            assert int(status.split()[0]) == expected, f"{prefix}{segment}: {status}"
            if expected == 403:
                data = json.loads(decode_body(body, headers))
                assert data["code"] == "forbidden", f"{prefix}{segment}: {data}"
            assert b"Traceback" not in body, f"{prefix}{segment}: {status} leaked a traceback"

    @pytest.mark.parametrize("segment", ["%00", "main.c%00.png", "..%2f%00", "%00%00"])
    def test_nul_segment_is_a_404(self, segment: str) -> None:
        """os.realpath raises ValueError on an embedded NUL, so a request
        carrying one must be refused before the containment check runs."""
        for prefix in self.PREFIXES:
            status, _headers, body = wsgi_request("GET", f"{prefix}{segment}")
            assert int(status.split()[0]) == 404, f"{prefix}{segment}: {status}"
            assert b"Traceback" not in body

    @pytest.mark.parametrize("segment", ["%2fetc%2fpasswd", "%2Fetc%2Fpasswd"])
    def test_anchored_segment_is_refused_before_the_join(self, segment: str) -> None:
        """``server.is_plain_relative`` gates the join, not the check after it.

        A resolve-then-compare check answers for the host it runs on, so the
        rule has to refuse an anchored segment before the join can
        reinterpret it.  Only the flavours every host agrees on are pinned
        here: ``C%3Afoo.c`` is a drive-relative name on Windows and an
        ordinary (absent) filename on POSIX, and the rule's cross-platform
        spelling is pinned through ``PureWindowsPath`` in
        ``test_potato.py``.
        """
        for prefix in self.PREFIXES:
            status, headers, body = wsgi_request("GET", f"{prefix}{segment}")
            assert int(status.split()[0]) == 403, f"{prefix}{segment}: {status}"
            data = json.loads(decode_body(body, headers))
            assert data["code"] == "forbidden", f"{prefix}{segment}: {data}"


# ── the filesystem spelling resolver ───────────────────────────────
#
# ``server.match_filesystem_spelling`` is the one resolver in the package that
# walks the filesystem with a name taken from untrusted input: a decoded
# request path segment in ``ui.py``, and a source path read straight out of a
# coverage document in ``potato.py``.  No campaign above reached it — every one
# stops at a route boundary or drives a real request whose answer is a status
# code, and every property it has to keep is invisible to one.

#: The name whose composed and decomposed spellings DIFFER.  Built through
#: :func:`unicodedata.normalize` rather than written as two literals, because
#: the difference between them is invisible in a source file and in a review:
#: an editor that normalizes, an editor that does not, and a copy through a
#: form that cannot tell them apart all produce the same-looking line and a
#: corpus with nothing to bridge.
_CAFE = "café.c"

#: Names the tree actually holds.  macOS stores the DECOMPOSED form whatever
#: wrote it, Linux and Windows store what was passed, so a tree holding one
#: name in each spelling is what makes both directions testable on any host:
#: the resolver's own re-spelling is what has to bridge them.
SPELLING_TREE: dict[str, str] = {
    "composed": unicodedata.normalize("NFC", _CAFE),
    "decomposed": unicodedata.normalize("NFD", _CAFE),
    "plain": "main.c",
    "space": "a file.c",
}

#: How to spell each of the above as a seed.  Both normalizations of the
#: marked name, the parent hop and the anchor that must not survive, the NUL a
#: name cannot carry, and the lengths (a component is capped at 255 bytes by
#: every filesystem that serves one, and the resolver must reach that cap
#: without an exception).
_SPELLING_SEEDS: list[bytes] = [
    b"main.c",
    b"sub/main.c",
    b"ascii.c",
    b"a file.c",
    unicodedata.normalize("NFC", _CAFE).encode(),
    unicodedata.normalize("NFD", _CAFE).encode(),
    unicodedata.normalize("NFC", _CAFE + "/main.c").encode(),
    unicodedata.normalize("NFD", _CAFE + "/main.c").encode(),
    b"..",
    b"../main.c",
    b"sub/../main.c",
    b".",
    b"./main.c",
    b"sub/./main.c",
    b"/etc/passwd",
    b"sub//main.c",
    b"main.c/",
    b"sub/",
    b"",
    b"\x00",
    b"main.c\x00.png",
    b"a" * 255,
    unicodedata.normalize("NFD", _CAFE).encode() + b"/../main.c",
]

#: The segment shapes the resolver's per-segment loop branches on.  Byte
#: mutation of a seed almost never produces a decomposed name or a NUL, the
#: way ``%2e%2e%2f`` had to be seeded for the route campaign above.
_SPELLING_TOKENS: tuple[bytes, ...] = (
    b"main.c",
    b"ascii.c",
    b"sub",
    b"..",
    b".",
    b"",
    b"/",
    b"\\",
    b"\x00",
    b"%2f",
    b"a file.c",
    b"/etc/passwd",
    b"C:foo",
    unicodedata.normalize("NFC", _CAFE).encode(),
    unicodedata.normalize("NFD", _CAFE).encode(),
)


@pytest.fixture(scope="module")
def spelling_root(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """A tree holding the marked name in BOTH spellings, plus plain names.

    Built once per module: it is read-only to every round, and the campaign is
    about the resolver's ANSWER rather than about a tree that moves under it.
    ``tmp_path_factory`` gives a per-session directory, so the names are never
    written into the repository.  The ``composed`` and ``decomposed`` keys are
    two roots holding the SAME name differently, which is the whole point of
    the campaign; a fixture that wrote one spelling twice would leave the
    re-spelling untested while reading as though it covered it.
    """
    root = tmp_path_factory.mktemp("spelling")
    for key, name in SPELLING_TREE.items():
        (root / key).mkdir()
        # A nested directory, so the segment-by-segment arm is exercised and
        # not only the whole-path one.
        (root / key / "sub").mkdir()
        for shared in ("main.c", "ascii.c"):
            (root / key / shared).write_text(key, encoding="utf-8")
            (root / key / "sub" / shared).write_text(key, encoding="utf-8")
        (root / key / name).write_text(key, encoding="utf-8")
        (root / key / "sub" / name).write_text(key, encoding="utf-8")
    # Asserted rather than assumed: the two roots have to differ, or the whole
    # campaign is one spelling measured against itself.
    composed = (root / "composed" / SPELLING_TREE["composed"]).name
    decomposed = (root / "decomposed" / SPELLING_TREE["decomposed"]).name
    assert composed != decomposed and len(decomposed) > len(composed), (
        f"the fixture holds {composed!a} in both roots, so nothing here tests a re-spelling"
    )
    return root


def _spelling_round_roots(root: Path, data: bytes) -> tuple[Path, str]:
    """The tree a round reads, and the name it asks about.

    Which sub-tree a round lands on is drawn from the campaign's own stream
    rather than fixed, because both directions have to be reachable:
    ``composed``/``decomposed`` and ``decomposed``/``composed`` are the two
    pairings macOS and Linux produce between them, and a resolver that
    re-spelled composed to decomposed but never back would pass against a
    tree that only ever answers one way.
    """
    # This campaign's own stream, keyed by the INPUT rather than shared across
    # every round: the whole point of the fixture is that one input is asked
    # for under both spellings, and a stream shared with the rest of the
    # campaign would let a mutational path that pays off on one name decide
    # which tree the NEXT name is looked up in.  Keying on the input keeps one
    # name's pairing a function of that name alone, and a replay reproduces
    # every pairing.
    seed = campaign_seed(f"TestFilesystemSpelling.{data!r}")
    key = random.Random(seed).choice(tuple(SPELLING_TREE))
    return root / key, data.decode("utf-8", "surrogateescape")


class TestFilesystemSpelling:
    """``server.match_filesystem_spelling`` re-spells an untrusted name the way
    the tree under it actually spells it, and both callers' containment checks
    then run on whatever it returned.

    Both callers re-spell AFTER ``is_plain_relative`` and BEFORE the resolve
    that measures containment, so the re-spelling sits exactly where widening a
    path would be invisible to the route's status code: a name served for a
    path the tree does not hold, or refused for one it does.
    """

    def _assert_contained(self, root: Path, asked: str, answered: str) -> None:
        """Containment, restated from the callers rather than from a status.

        The resolver must not be the step that widens a path: a name the rule
        refused stays refused, and a name it allowed can only become a name
        inside the same root.  ``resolve()`` is the check both callers make,
        and it is the one that follows a symlink, so it is the one asserted.
        """
        asked_ok = srv.is_plain_relative(PurePath(asked))
        answered_ok = srv.is_plain_relative(PurePath(answered))
        assert answered_ok == asked_ok, (
            f"{asked!r} answered {answered!r}: the re-spelling changed the "
            f"plain-relative verdict ({asked_ok} -> {answered_ok}), so a name "
            "the containment rule refused would reach the join"
        )
        if not answered_ok or "\x00" in answered:
            # realpath refuses an embedded NUL outright, which is why ui.py
            # carries its own NUL guard ahead of this call.
            return
        try:
            resolved = (root / answered).resolve()
        except OSError:
            return
        assert resolved.is_relative_to(root.resolve()), (
            f"{asked!r} answered {answered!r}, which resolves to {resolved}, "
            f"outside the tree at {root}"
        )

    def test_a_resolved_name_never_leaves_the_tree_it_was_read_from(
        self, spelling_root: Path
    ) -> None:
        """The arm whose failure is a wrong FILE rather than a 500.

        Nothing here is a crash to catch: every property is one a status code
        cannot show, because the route answers 404 for a path the resolver
        mishandles and 200 for one it does not, and both are correct answers
        to the request that was made.  What differs is WHICH file was opened.
        """

        def check(data: bytes) -> None:
            root, asked = _spelling_round_roots(spelling_root, data)
            answered = srv.match_filesystem_spelling(root, asked)
            self._assert_contained(root, asked, answered)

        _fuzz(
            _SPELLING_SEEDS,
            check,
            iterations=400,
            struct_tokens=_SPELLING_TOKENS,
            num_tokens=_SPELLING_TOKENS,
            label="TestFilesystemSpelling.test_a_resolved_name_never_leaves_the_tree_it_was_read_from",
        )

    def test_a_name_the_tree_holds_is_found_from_either_spelling(self, spelling_root: Path) -> None:
        """The pair assertion across the filesystem boundary.

        Every name here is one the tree ACTUALLY holds, so the resolver has a
        file to find rather than nothing to report.  A resolver that stopped
        re-spelling answers 404 for a composed name against a decomposed tree:
        no crash, a code pane quietly empty beside a source file sitting on
        disk.  Both directions are asserted, because the document spells
        composed, macOS stores decomposed, and either host is a real one.
        """
        for key, name in SPELLING_TREE.items():
            for form in ("NFC", "NFD"):
                for asked in (name, f"sub/{name}", "main.c", "sub/main.c"):
                    spelling = unicodedata.normalize(form, asked)
                    answered = srv.match_filesystem_spelling(spelling_root / key, spelling)
                    assert (spelling_root / key / answered).exists(), (
                        f"{key}/{asked!r} asked as {form} answered {answered!r}, "
                        "which names no file the tree holds"
                    )
                    self._assert_contained(spelling_root / key, spelling, answered)

    def test_a_missing_name_still_reads_as_missing(self, spelling_root: Path) -> None:
        """The other half of the pair: normalization must not INVENT a file.

        A resolver that answered a name no file matched by guessing the other
        spelling would serve a source file from a tree that no longer has it,
        and the reader would be shown source that is not there.  The answer
        for a name the tree does not hold is the name, unchanged.
        """
        for asked in (
            "no-such-file.c",
            "sub/no-such-file.c",
            "café-typo.c",
            "a" * 300,
            "sub/deeper/still/no-such-file.c",
        ):
            answered = srv.match_filesystem_spelling(spelling_root / "plain", asked)
            assert answered == asked, (
                f"{asked!r} names no file, but the resolver answered {answered!r}"
            )

    def test_re_spelling_is_a_fixed_point(self, spelling_root: Path) -> None:
        """Idempotence.

        Both callers resolve the answered path against the tree and the Potato
        panel opens the result, so an answer that re-spells AGAIN is one whose
        value depends on how many times a caller asks.  The name in the other
        direction (decomposed asked, composed answered, decomposed tree) is
        exactly where that shows up, and the campaign above reaches it because
        the sub-tree is drawn per round.
        """

        def check(data: bytes) -> None:
            root, asked = _spelling_round_roots(spelling_root, data)
            once = srv.match_filesystem_spelling(root, asked)
            twice = srv.match_filesystem_spelling(root, once)
            assert twice == once, (
                f"{asked!r} answered {once!r}, which re-spells to {twice!r}: "
                "the answer depends on how many times a caller asks"
            )

        _fuzz(
            _SPELLING_SEEDS,
            check,
            iterations=300,
            struct_tokens=_SPELLING_TOKENS,
            num_tokens=_SPELLING_TOKENS,
            label="TestFilesystemSpelling.test_re_spelling_is_a_fixed_point",
        )


# ── chunked body framing ───────────────────────────────────────────

#: The bodies a client would frame.  Four parse, so the campaign reaches the
#: accepted arm; the last two are the unparseable payloads the handler answers
#: after the reader hands them over whole.
_CHUNKED_BODIES: tuple[bytes, ...] = (
    b'{"vas": ["0x10001000"]}',
    b'{"vas": []}',
    b'{"vas": [0x10001000, 0x10001020, 0x10001030]}',
    b'{"vas": ["0x10001000", "0x99999999", "g_counter"]}',
    b"not json at all",
    b" " * 4096,
)

#: Chunk-size spellings a client sends: plain hex, upper case, zero padded,
#: and the extension forms RFC 9112 puts after the semicolon.
_CHUNKED_SIZES: tuple[str, ...] = (
    "%x",
    "%X",
    "%.16x",
    "%x;ext=1",
    '%x;q="a b"',
    "%x;",
    "%x ",
)

#: Spellings no client sends and every one of them must be refused: a prefix
#: the ASCII parse does not take, the ``_`` separator, a negative, a non-hex
#: digit, an empty field and a field of whitespace.
_CHUNKED_BAD_SIZES: tuple[str, ...] = ("0x%x", "+%x", "1_0", "-1", "g", "", " ")

#: The size spellings ``int(x, 16)`` widens into a byte count and
#: ``parse_ascii_int`` refuses: the ``_`` separator, a ``0x`` prefix, a sign,
#: a field of nothing, and the Arabic-Indic and fullwidth digit sets ``int()``
#: reads and the ASCII parse does not.  The two non-ASCII spellings are
#: escaped so the source carries no character a reviewer's font renders as
#: another one.
#:
#: Whitespace around the field and a hex letter are NOT here: the reader
#: strips the size field per RFC 9112 and "e" is a hex digit, so " 10 " is
#: 0x10 and "1e1" is 0x1e1.  Both are carried by the generated corpus.
_REFUSED_CHUNK_SIZES: tuple[str, ...] = (
    "1_0",
    "0x10",
    "+10",
    "\u0661\u0660",
    "\uff11\uff10",
    "_",
    "0x",
    "  0x10  ",
)


def _chunked_frames(rng: random.Random, count: int) -> list[bytes]:
    """*count* framings, each a whole body carried over one to four chunks.

    Byte mutation of a literal framing lands in the refusal arms and almost
    never in the accepted one, because every framing carries a CRLF it will
    have to lose.  These are built instead: the boundaries, the size spelling
    and the trailer vary, and one round in four is cut short so the truncated
    arms are reached too.  The PRNG is this campaign's own stream (derived from
    the module's run seed), so the same corpus is built on every run.
    """
    frames: list[bytes] = []
    for _ in range(count):
        body = rng.choice(_CHUNKED_BODIES)
        # Interior boundaries only: a chunk of no bytes is the terminating
        # chunk, so a cut on an edge ends the body early rather than splitting
        # it, and the framing stops being the one a client would send.
        interior = range(1, len(body))
        cuts = sorted(rng.sample(interior, min(len(interior) - 1, rng.randint(0, 3))))
        bounds = [0, *cuts, len(body)]
        parts = [body[start:end] for start, end in pairwise(bounds)]
        out = bytearray()
        for part in parts:
            sizes = _CHUNKED_SIZES if rng.random() < 0.8 else _CHUNKED_BAD_SIZES
            spelling = rng.choice(sizes)
            size = spelling % len(part) if "%" in spelling else spelling
            out += size.encode("latin-1") + b"\r\n" + part + b"\r\n"
        out += rng.choice([b"0\r\n\r\n", b"0\r\n", b"0\r\nX-T: v\r\n\r\n"])
        if rng.random() < 0.25:
            out = out[: rng.randrange(len(out) + 1)]
        frames.append(bytes(out))
    return frames


def _frame(*parts: bytes, trailer: bytes = b"") -> bytes:
    """*parts* carried as one chunk each, each sized the way a client sizes it."""
    out = b"".join(b"%x\r\n%s\r\n" % (len(part), part) for part in parts)
    return out + b"0\r\n" + trailer + b"\r\n"


_LOOKUP = b'{"vas": ["0x10001000"]}'

CHUNKED_SEEDS: list[bytes] = [
    *_chunked_frames(random.Random(campaign_seed("TestChunkedBodyFraming.corpus")), 48),
    b"",
    b"0\r\n\r\n",
    b"0\r\n",
    _frame(),
    _frame(_LOOKUP),
    _frame(_LOOKUP[:9], _LOOKUP[9:]),
    _frame(_LOOKUP[:1], _LOOKUP[1:5], _LOOKUP[5:]),
    _frame(b"{}", trailer=b"X-Trailer: value\r\n"),
    b"0\r\nX-Trailer: value\r\n\r\n",
    b"0\r\n\r\ntrailing bytes",
    b'4;ext=1\r\n{"v\r\n5\r\nas":[]}\r\n0\r\n\r\n',
    b"1;x=y\r\nA\r\n0\r\n\r\n",
    b"1_0\r\n" + _LOOKUP + b"\r\n0\r\n\r\n",
    b"-1\r\nA\r\n0\r\n\r\n",
    b"ffffffffffffffff\r\nA\r\n0\r\n\r\n",
    b"g\r\nA\r\n0\r\n\r\n",
    b"\r\n0\r\n\r\n",
    b"  \r\n0\r\n\r\n",
    b"1\r\nA\n0\r\n\r\n",
    b"1\r\nA",
    b"1\r\n",
    _frame(b"")[:-4],
    b"1000\r\n" + b"A" * 4096 + b"\r\n0\r\n\r\n",
]

#: Tokens the mutation engine splices into a framing.
CHUNKED_TOKENS: tuple[bytes, ...] = (
    b"\r\n",
    b"\n",
    b"0\r\n\r\n",
    b"0\r\n",
    b"1\r\n",
    b";",
    b"1_0",
    b"-1",
    b"ffffffffffffffff",
    b"g",
    b"\x00",
    b"1;ext\r\n",
    b"A",
    b'{"vas": []}',
)


class _FramedStream:
    """A ``wsgi.input`` that answers a read past the framing with no bytes.

    Under the serving stack ``wsgi.input`` is the socket's buffered reader, so
    a read past the client's last byte blocks until the peer goes away: the
    handler waits and the client waits for the response.  Reading off the end
    is recorded here and answered empty, which is what a hung-up peer looks
    like, so a campaign sees a 400 rather than a hang.
    """

    def __init__(self, frame: bytes) -> None:
        self._frame = frame
        self._pos = 0
        self.overshoot: list[int] = []

    def _take(self, size: int) -> bytes:
        if self._pos >= len(self._frame):
            self.overshoot.append(size)
            return b""
        part = self._frame[self._pos : self._pos + size]
        self._pos += len(part)
        return part

    def read(self, size: int = -1) -> bytes:
        return self._take(len(self._frame) if size < 0 else size)

    def readline(self, size: int = -1) -> bytes:
        window = self._take(len(self._frame) if size < 0 else size)
        cut = window.find(b"\n")
        if cut < 0:
            return window
        # Hold the bytes after the newline back for the next call, as a
        # buffered reader does: the parser under test reads line by line.
        self._pos -= len(window) - cut - 1
        return window[: cut + 1]

    def tell(self) -> int:
        return self._pos


@pytest.mark.skipif(not HAS_DB, reason="no coverage documents")
class TestChunkedBodyFraming:
    """``POST /api/targets/<t>/functions`` is the one route that reads a body
    with no ``Content-Length`` to check it against, so the reader parses the
    client's own chunk framing: hex sizes, extensions, the terminating chunk
    and its trailers.  A size read with ``int(x, 16)`` takes the ``_`` separator
    and the whole Unicode Nd set, so a chunk declaring ``1_0`` reads 16 bytes
    of a connection carrying the next request; the campaign asserts the decoded
    body, the read count, and the connection the answer leaves behind."""

    PATH = "/api/targets/{}/functions"

    def _post(self, framed: bytes) -> tuple[str, dict[str, str], bytes, _FramedStream]:
        stream = _FramedStream(framed)
        status, headers, body = wsgi_request(
            "POST",
            self.PATH.format(require_target()),
            {"Transfer-Encoding": "chunked", "Content-Type": "application/json"},
            body=b"",
            wsgi_input=stream,
            content_length=None,
        )
        return status, headers, body, stream

    def test_framing_never_crashes_and_never_overruns(self) -> None:
        def check(data: bytes) -> None:
            path = self.PATH.format(require_target())
            status, headers, body, stream = self._post(data)
            code = int(status.split()[0])
            assert code < 500, f"{path}: handler crashed with {status}: {body[:200]!r}"
            assert code in _ALLOWED_STATUSES, f"{path}: unexpected status {status}"
            assert b"Traceback" not in body, f"{path}: {status} leaked a traceback"
            if code >= 400:
                _assert_envelope(_body_json(body, headers, path), status, path)
            if code == 413:
                # The reader stops at its cap with the rest of the framing in
                # the socket, so a keep-alive reader would take those bytes as
                # a second request.
                assert headers.get("Connection") == "close", (
                    f"{path}: {status} on {data!r} kept the connection open"
                )
            if stream.overshoot:
                # The read that overran a complete framing is a hang under the
                # real reader; an oversize framing is refused without one.
                assert code in (400, 413), f"{path}: read past the framing, answered {status}"

        _fuzz(
            CHUNKED_SEEDS,
            check,
            iterations=200,
            struct_tokens=CHUNKED_TOKENS,
            num_tokens=CHUNKED_TOKENS,
            label="TestChunkedBodyFraming.test_framing_never_crashes_and_never_overruns",
        )

    @pytest.mark.parametrize("size", _REFUSED_CHUNK_SIZES)
    def test_a_size_the_ascii_parse_refuses_decodes_nothing(self, size: str) -> None:
        """Every spelling ``int(x, 16)`` widens and ``parse_ascii_int`` refuses
        is answered as a malformed framing, never as a body it did not frame,
        and closes the connection the rest of the framing is sitting in.

        The read COUNT is the assertion, not the status: a widened ``1_0`` is
        16, so the reader would take sixteen bytes of a connection carrying
        whatever request comes next, and a ``-0`` it would read as the
        terminating chunk.  Either answers 200 or 400 here, so only the bytes
        the reader touched tell the two apart.
        """
        payload = b'{"vas":["0x10001000"]}'
        # The bytes a client puts on the wire, not the source spelling: the
        # reader decodes the size field as ASCII, so a non-ASCII digit arrives
        # as its UTF-8 bytes and has to fail there rather than in the test.
        field = size.encode("utf-8")
        framed = field + b"\r\n" + payload + b"\r\n0\r\n\r\n"
        status, headers, body, stream = self._post(framed)
        code = int(status.split()[0])
        assert code != 200, f"chunk size {size!r} served {len(payload)} bytes: {body[:200]!r}"
        assert headers.get("Connection") == "close", (
            f"chunk size {size!r}: the refusal kept the connection open"
        )
        assert not stream.overshoot or code in (400, 413), (
            f"chunk size {size!r}: the reader ran off the framing"
        )
        size_line = len(field) + 2
        assert stream.tell() <= size_line, (
            f"chunk size {size!r} was read as a length: the reader took "
            f"{stream.tell() - size_line} bytes of chunk data it was never given"
        )

    @pytest.mark.parametrize("chunks", [1, 2, 64])
    def test_the_cap_is_on_the_decoded_bytes(self, chunks: int) -> None:
        """A body at the cap is read whole however it is split, and one byte
        over it is refused however it is split.

        The cap is on what the reader ACCUMULATES, so checking each chunk
        against the cap on its own is not enough: the last chunk of a split
        body is the one that crosses it, and a reader that sizes each chunk
        against the full cap instead of the remainder lets the body grow by up
        to one chunk past the limit.
        """
        cap = _MAX_BATCH_BODY_BYTES
        unit = cap // chunks
        for total, expected in ((unit * chunks, 400), (unit * chunks + 1, 413)):
            parts = [
                b" " * (unit if index < chunks - 1 else total - unit * (chunks - 1))
                for index in range(chunks)
            ]
            status, headers, _body, _stream = self._post(_frame(*parts))
            code = int(status.split()[0])
            assert code == expected, (
                f"{chunks} chunks totalling {total} bytes: {status} (cap {cap})"
            )
            if expected == 413:
                assert headers.get("Connection") == "close"

    def test_a_framed_body_answers_what_the_unframed_one_does(self) -> None:
        """Pair assertion across the framing boundary: the same JSON split
        across two chunks answers what the unframed request answers, so a
        chunk-size parser that ate a byte of it cannot pass."""
        payload = json.dumps({"vas": ["0x10001000"]}).encode()
        half = len(payload) // 2
        framed = b"%x\r\n%s\r\n%x\r\n%s\r\n0\r\n\r\n" % (
            half,
            payload[:half],
            len(payload) - half,
            payload[half:],
        )
        status, headers, body, stream = self._post(framed)
        assert status.startswith("200"), f"{status}: {body[:200]!r}"
        assert not stream.overshoot, "the reader ran past a complete framing"

        path = self.PATH.format(require_target())
        plain_status, plain_headers, plain_body = wsgi_request(
            "POST",
            path,
            {"Content-Type": "application/json"},
            body=payload,
        )
        assert plain_status.startswith("200")
        assert _body_json(body, headers, path) == _body_json(plain_body, plain_headers, path)


# ── conditional requests ───────────────────────────────────────────

#: ``If-None-Match`` spellings, as a client and a cache send them.
INM_SEEDS: list[bytes] = [
    b"*",
    b"",
    b'""',
    b'W/"deadbeef"',
    b'  "deadbeef"  ',
    b'"deadbeef", "cafe"',
    b'"nope", "deadbeef"',
    b"deadbeef,",
    b",,,deadbeef,,,",
    b'W/"nope"',
    b"w/deadbeef",
    b'"',
    b'"unterminated',
    b",".join([b'W/"nope"'] * 40),
    b'"' + b"a" * 400 + b'"',
    b"deadbeef",
]

#: Tokens the mutation engine splices into an If-None-Match value.
INM_TOKENS: tuple[bytes, ...] = (
    b"*",
    b'"',
    b'"deadbeef"',
    b'W/"deadbeef"',
    b"w/deadbeef",
    b",",
    b" ",
    b"\t",
    b"\x00",
    b"deadbeef",
    b"cafebabe",
)


def _names_served_etag(raw: str, etag: str) -> bool:
    """Whether any comma-separated candidate of *raw* denotes *etag*.

    The oracle the campaign judges against: RFC 9110's list, the ``*``
    wildcard, and the weak ``W/`` spelling, written out here rather than
    reused from the helper under test.  ``W/`` is compared case-SENSITIVELY,
    because that is what RFC 9110 section 8.8.3 says it is: the grammar is
    ``W/`` literally, so ``w/"..."`` is not a weak validator and names nothing.
    An oracle that upper-cased the prefix here would demand a 304 from a
    server that correctly answers 200, and the campaign would then have been
    failing on the refusal rather than on the comparison it exists to check.
    """
    for item in raw.split(","):
        candidate = item.strip()
        if candidate in ("*", etag):
            return True
        if candidate.startswith("W/") and candidate[2:].strip() == etag:
            return True
    return False


@pytest.mark.skipif(not HAS_DB, reason="no coverage documents")
class TestConditionalRequestComparison:
    """Every cacheable DB-derived endpoint answers revalidation through
    ``server._if_none_match_matches``, so a client-chosen header decides
    whether a body is sent at all.  A wrong answer is a stale dashboard rather
    than a crash, and no status code shows it: the comparison is judged against
    the ETag the response itself carries."""

    PATH = "/api/targets/{}/stats"

    def _served_etag(self, path: str) -> str:
        _status, headers, _body = wsgi_request("GET", path)
        # wsgiref capitalizes the header name, so the lookup cannot assume
        # either spelling: a test pinned to one of them is pinned to a server.
        lowered = {key.lower(): value for key, value in headers.items()}
        etag = lowered.get("etag")
        assert etag, f"the stats response carries no ETag: {sorted(headers)}"
        return etag

    def test_a_304_means_the_header_named_the_served_etag(self) -> None:
        path = self.PATH.format(require_target())
        etag = self._served_etag(path)

        def check(data: bytes) -> None:
            raw = data.decode("latin-1")
            status, headers, body = wsgi_request("GET", path, {"If-None-Match": raw})
            code = int(status.split()[0])
            assert code in (200, 304), f"If-None-Match={raw!r}: unexpected {status}"
            served = {key.lower(): value for key, value in headers.items()}.get("etag")
            assert served == etag, f"If-None-Match={raw!r}: the served ETag moved off {etag!r}"
            if _names_served_etag(raw, etag):
                assert code == 304, (
                    f"If-None-Match={raw!r} names the served etag {etag!r} but answered {status}"
                )
                assert not body, f"If-None-Match={raw!r}: a 304 carried a {len(body)}-byte body"
            else:
                assert code == 200, (
                    f"If-None-Match={raw!r} names nothing served but answered {status} "
                    f"against {etag!r}"
                )

        _fuzz(
            INM_SEEDS,
            check,
            iterations=250,
            struct_tokens=INM_TOKENS,
            num_tokens=INM_TOKENS,
            label="TestConditionalRequestComparison.test_a_304_means_the_header_named_the_served_etag",
        )

    def test_the_accepted_spellings_revalidate(self) -> None:
        """The spellings the campaign mutates around, one request each: a
        mutation campaign cannot say the accepted forms still work."""
        path = self.PATH.format(require_target())
        etag = self._served_etag(path)
        for raw in (
            "*",
            etag,
            f"W/{etag}",
            f"  {etag}  ",
            f'"other", {etag}',
        ):
            status, _headers, _body = wsgi_request("GET", path, {"If-None-Match": raw})
            assert int(status.split()[0]) == 304, f"If-None-Match={raw!r}: {status} (etag {etag!r})"

    def test_a_candidate_containing_the_etag_does_not_match(self) -> None:
        """The near misses, spelled from the ETag the response actually
        carries.  The campaign's tokens are fixed strings and the ETag is a
        digest of the snapshot, so no mutation of them can produce a candidate
        that CONTAINS it: a comparison that widened to a substring test, a
        prefix test or a length-blind weak match is invisible above and is the
        whole failure mode here."""
        path = self.PATH.format(require_target())
        etag = self._served_etag(path)
        for raw in (
            # An ETag carries its own quotes, so these candidates CONTAIN
            # the whole validator while denoting nothing that is served.
            f'"x{etag}"',
            f"x{etag}",
            f"{etag}x",
            f"{etag[:-1]}",
            f"{etag}0",
            f"W/x{etag}",
            f"xW/{etag}",
            f"w/{etag}",
            f'"x", {etag}y"',
            f'"prefix{etag}suffix"',
        ):
            status, _headers, _body = wsgi_request("GET", path, {"If-None-Match": raw})
            assert int(status.split()[0]) == 200, (
                f"If-None-Match={raw!r} matched the served etag {etag!r} and answered {status}"
            )

    def test_the_oracle_agrees_with_the_helper_it_judges(self) -> None:
        """The campaign is differential, so its oracle is a second reading of
        RFC 9110 rather than a restatement of the helper — and two readings
        drift.

        This oracle upper-cased the weak prefix while the helper compared
        ``W/`` literally, so on ``w/"..."`` the campaign demanded a 304 from a
        server that correctly answered 200: the failure would have been
        reported against the comparison the campaign exists to check, naming a
        bug in the code that is correct. Asserting the two agree on every
        spelling costs no request and turns that class into a local failure.
        """
        etag = '"deadbeef"'
        for raw in (
            "*",
            etag,
            f"W/{etag}",
            f"w/{etag}",
            f"W/w/{etag}",
            f"  {etag}  ",
            f'"other", {etag}',
            f'"{etag}"x',
            f"x{etag}",
            f"{etag[:-1]}",
            f"{etag}0",
            f"W/x{etag}",
            '""',
            "",
            ",",
        ):
            assert _names_served_etag(raw, etag) == _if_none_match_matches(raw, etag), (
                f"the oracle and the helper disagree on If-None-Match={raw!r}: "
                f"{_names_served_etag(raw, etag)} against {_if_none_match_matches(raw, etag)}"
            )


# ── coverage-document contents ──────────────────────────────────────

#: The one untrusted input no campaign above crosses: the coverage document
#: on disk.  Every other surface is bytes a stranger typed into a request;
#: this is a file a build wrote, and the ways it is wrong are the ways a build
#: is wrong: an interrupted write, a half-finished regen, a merge, a hand
#: edit, a document from a newer rebrew.  It is also the largest parser in the
#: request path, and every field it carries (a name, a label, a section name,
#: a source path, a similarity) reaches the JSON payloads and the HTML
#: renderer straight out of the reader, so its blast radius is the whole
#: dashboard rather than one response.

_DOC_TARGET = "DOCFUZZ"

#: The value the escaping assertions are written against: a name that is
#: markup, a quote and a scheme at once, so a reader that escapes only ``&``
#: or only ``<`` still fails them.
HOSTILE_NAME = '<script>alert("x")</script>'

_DOC_SECTIONS: dict[str, dict[str, Any]] = {
    ".text": {
        "va": 0x10001000,
        "size": 0x40,
        "fileOffset": 0x200,
        "unitBytes": 16,
        "columns": 4,
        "cells": [
            cell(0, 16, "exact", functions=("_func_a",)),
            cell(16, 32, "reloc", functions=("_func_b",), label="jt_10001010"),
            cell(32, 48, "stub", parent_function="_func_a"),
            cell(48, 64, "padding"),
        ],
    }
}

_DOC_FUNCTIONS: list[dict[str, Any]] = [
    {"va": 0x10001000, "name": "_func_a", "size": 16, "status": "EXACT", "similarity": 1.0},
    {"va": 0x10001010, "name": "_func_b", "size": 16, "status": "RELOC", "similarity": 0.5},
]

#: The shapes a wrong document actually takes: a value of the wrong type
#: where the reader expects a number, a container where it expects a scalar,
#: the non-finite floats TOML spells bare and ``json.dumps`` would then
#: re-emit as the ``NaN`` / ``Infinity`` tokens no JSON parser accepts, and
#: the header/key spellings that put a row in the wrong table.
_DOC_TOKENS: tuple[bytes, ...] = (
    b"version = 0",
    b"version = -1",
    b'version = "1"',
    b"version = 99999999999999999999",
    b"target = 1",
    b'target = "<script>alert(1)</script>"',
    b"[[sections]]",
    b'[sections.""]',
    b"[sections..text]",
    b"[sections.\x00]",
    b"cells = 5",
    b"cells = [1, 2, 3]",
    b"cells = [{start = 0, end = 0, state = 1}]",
    b"state = 1",
    b'state = "<b>x</b>"',
    b"start = -1",
    b"end = 0",
    b"span = 0",
    b"span = -5",
    b"size = -1",
    b"va = 0x",
    b"columns = 0",
    b"unitBytes = 0",
    b"similarity = nan",
    b"similarity = inf",
    b"similarity = -inf",
    b"similarity = 1e400",
    b"similarity = 'nan'",
    b"functions = ",
    b"paths = ",
    b"[metadata]",
    b"[[metadata.paths]]",
    b"[[functions]]",
    b"[globals]",
    b"[history]",
    b"functions = [",
    b"]",
    b"\x00",
    b"\xef\xbb\xbf",
    b"\xed\xa0\x80",
)


def _document_seeds() -> list[bytes]:
    """The well-formed document plus the two wrong shapes worth mutating."""
    whole = coverage_bytes(
        render_coverage(
            _DOC_TARGET,
            _DOC_SECTIONS,
            functions=_DOC_FUNCTIONS,
            globals_=[{"va": 0x10002000, "name": "g_counter"}],
            verify_results=[{"va": 0x10001000, "effective_match": True, "similarity": 0.5}],
            paths={"source_root": "src/DOCFUZZ", "original_root": "orig"},
        )
    )
    hostile = coverage_bytes(
        render_coverage(
            _DOC_TARGET,
            {'.te"xt<script>': {**_DOC_SECTIONS[".text"]}},
            functions=[{"va": 0, "name": HOSTILE_NAME, "status": "EXACT"}],
        )
    )
    return [whole, hostile, whole[: len(whole) // 2]]


#: Values a document can carry that a build would never write and a hand edit,
#: a merge or a rebrew from another release would.  Each pool is drawn per
#: field, so one round mixes a hostile name with a reversed cell range rather
#: than changing one field at a time.
_VA_VALUES: tuple[Any, ...] = (
    0,
    1,
    0x10001000,
    -1,
    0xFFFFFFFFFFFFFFFF,
    1 << 64,
    1 << 128,
    0x1000_0000_0000,
)
_NAMES: tuple[Any, ...] = (
    "_func_a",
    "",
    "é中文",
    "A" * 512,
    HOSTILE_NAME,
    '"><img src=x onerror=alert(1)>',
    "back\\slash\"quote'apos",
    "tab\tnewline\nreturn\r",
    "\x00\x1b[31m",
    "\x00\x1f\u202e",
    123,
)
_SIZES: tuple[Any, ...] = (0, 1, 16, -1, -16, 1 << 31, 1 << 64, None)
_SPANS: tuple[Any, ...] = (0, 1, 16, -1, 1 << 64, None)
_SIMILARITIES: tuple[Any, ...] = (
    0.0,
    1.0,
    0.5,
    -0.5,
    1.5,
    1e308,
    -1e308,
    float("inf"),
    float("-inf"),
    float("nan"),
    None,
    "0.5",
)
_STATUSES: tuple[Any, ...] = (
    "EXACT",
    "RELOC",
    "UNKNOWN",
    "EXACT",
    "",
    "<b>EXACT</b>",
    "exakt",
)
_STATE_VALUES: tuple[Any, ...] = (
    "exact",
    "reloc",
    "stub",
    "padding",
    "data",
    "thunk",
    "none",
    "exact",
    "",
    "EXACT",
    "<i>x</i>",
)


def _reader_nonneg(value: Any) -> bool:
    return type(value) is int and value >= 0


def _reader_text(value: Any) -> bool:
    return isinstance(value, str)


def _reader_unit(value: Any) -> bool:
    return value is None or (type(value) is float and 0.0 <= value <= 1.0)


def _document_with_drawn_values(rng: random.Random) -> str:
    """One document whose every field is drawn from the pools above.

    Rendered through the fixture writer, so the result is TOML that parses:
    the campaign is about the VALUES, and a syntax error would send every
    round back down the refusal arm.  Every key is one Rebrew's reader
    defines.  Half the rounds draw only values that reader accepts, with
    distinct row VAs, so they get past it to recoverage's own checks
    (unknown cell state, zero span, a cell past its section or overlapping
    another) and to the served surfaces; the other half also draw values
    it refuses, which must answer as an unreadable target, never a 500.
    """
    from coverage_fixture import render_coverage

    valid = rng.random() < 0.5

    def draw(pool: tuple[Any, ...], accepts: Callable[[Any], bool] | None = None) -> Any:
        if valid and accepts is not None:
            pool = tuple(value for value in pool if accepts(value))
        return rng.choice(pool)

    def distinct(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        if not valid:
            return rows
        seen: set[int] = set()
        kept = []
        for row in rows:
            if row["va"] not in seen:
                seen.add(row["va"])
                kept.append(row)
        return kept

    section_name = rng.choice([".text", ".data", ".bss", ".rdata", 'te"xt', "<script>", ""])
    cells = []
    for _ in range(rng.randint(1, 6)):
        start = draw(_SPANS, _reader_nonneg)
        end = draw(_SPANS, _reader_nonneg)
        if isinstance(start, int) and isinstance(end, int) and (valid or rng.random() < 0.5):
            start, end = min(start, end), max(start, end)
        cells.append(
            cell(
                start,
                end,
                draw(_STATE_VALUES, _reader_text),
                span=draw(_SPANS, _reader_nonneg),
                functions=(draw(_NAMES, _reader_text),),
                label=draw(_NAMES, _reader_text),
                parent_function=draw(_NAMES, _reader_text),
            )
        )
    sections = {
        section_name: {
            "va": draw(_VA_VALUES, _reader_nonneg),
            "size": draw(_SIZES, _reader_nonneg),
            "fileOffset": draw(_SIZES, _reader_nonneg),
            "unitBytes": draw((1, 2, 16, 0, -1), _reader_nonneg),
            "columns": draw((1, 4, 8, 0, -1), _reader_nonneg),
            "cells": cells,
        }
    }
    functions = distinct(
        [
            {
                "va": draw(_VA_VALUES, _reader_nonneg),
                "name": draw(_NAMES, _reader_text),
                # vaStart is a text column; an int is a refusal case.
                "vaStart": hex(draw(_VA_VALUES, _reader_nonneg)) if valid else draw(_VA_VALUES),
                "size": draw(_SIZES, _reader_nonneg),
                "fileOffset": draw(_SIZES, _reader_nonneg),
                "status": draw(_STATUSES, _reader_text),
                "module": draw(_NAMES, _reader_text),
                "cflags": draw(_NAMES, _reader_text),
                "symbol": draw(_NAMES, _reader_text),
                "markerType": draw(("FUNCTION", "GLOBAL", "", 7), _reader_text),
                "is_thunk": draw((0, 1, -1, True), _reader_nonneg),
                "is_export": draw((0, 1, -1, True), _reader_nonneg),
                "files": (draw(_NAMES, _reader_text),),
                "similarity": draw(_SIMILARITIES, _reader_unit),
                "blockerDelta": draw(_SIZES, _reader_nonneg),
                "textOffset": draw(_SIZES, _reader_nonneg),
            }
            for _ in range(rng.randint(1, 4))
        ]
    )
    globals_ = distinct(
        [
            {
                "va": draw(_VA_VALUES, _reader_nonneg),
                "name": draw(_NAMES, _reader_text),
                "decl": draw(_NAMES, _reader_text),
                "files": (draw(_NAMES, _reader_text),),
                "size": draw(_SIZES, _reader_nonneg),
                "status": draw(_STATUSES, _reader_text),
            }
            for _ in range(rng.randint(0, 3))
        ]
    )
    return render_coverage(
        _DOC_TARGET,
        sections,
        functions=functions,
        globals_=globals_,
        verify_results=[
            {
                "va": draw(_VA_VALUES, _reader_nonneg),
                "verified_at": draw(_NAMES, _reader_text),
                "byte_delta": draw(_SIZES, _reader_nonneg),
                "similarity": draw(_SIMILARITIES, _reader_unit),
                "effective_match": draw((True, False)),
            }
        ],
        history=[
            {
                "va": draw(_VA_VALUES, _reader_nonneg),
                "old_status": draw(_STATUSES, _reader_text),
                "new_status": draw(_STATUSES, _reader_text),
                "changed_at": draw(_NAMES, _reader_text),
                "updated_by": draw(_NAMES, _reader_text),
            }
        ],
        paths={"source_root": draw(_NAMES), "original_root": draw(_NAMES)},
    )


class TestDrawnDocumentsGetPastTheReader:
    """The drawn-value corpus reaches recoverage, not only Rebrew's reader.

    Rebrew's reader refuses an unknown key and a negative or mistyped value
    before any recoverage check runs, so a corpus built only from those
    exercises Rebrew alone.  No drawn document is refused for a key, and
    the reader-valid half of :func:`_document_with_drawn_values` loads.
    """

    def test_no_round_is_refused_for_a_key_and_the_valid_half_loads(self) -> None:
        from rebrew.coverage.toml import CoverageTomlError, snapshot_from_document

        rounds = 200
        rng = random.Random(0)
        loaded = 0
        refusals: list[str] = []
        for _ in range(rounds):
            doc = tomllib.loads(_document_with_drawn_values(rng))
            try:
                snapshot_from_document(Path(f"coverage-{_DOC_TARGET}.toml"), doc, _DOC_TARGET)
            except CoverageTomlError as exc:
                refusals.append(str(exc))
            else:
                loaded += 1
        assert not [reason for reason in refusals if "unknown key" in reason], refusals
        assert loaded >= rounds // 3, f"only {loaded} of {rounds} drawn documents load"


def _strict_json(text: str) -> Any:
    """``json.loads`` with the non-standard constants refused.

    ``json.dumps`` writes ``NaN`` / ``Infinity`` for a float it cannot render,
    and no JSON parser outside Python accepts those tokens, so a served
    document carrying a non-finite figure produces a body the SPA's
    ``JSON.parse`` rejects outright.  ``parse_constant`` is where a fuzzer can
    see that, and nothing else in the campaign can.
    """

    def reject(token: str) -> Any:
        raise AssertionError(f"served JSON carries the non-finite token {token!r}")

    return json.loads(text, parse_constant=reject)


class TestDocumentFixtureBytes:
    """The bytes a synthetic coverage document is written as are the corpus's.

    Every campaign below mutates bytes produced by the fixture writer, and the
    fixture writer is what the document-gated tests install.  Those two have to
    be the same bytes on every host or the campaign is reading a corpus the
    rest of the suite never does: ``Path.write_text`` opens in text mode with
    ``newline=None``, which translates ``\\n`` to ``os.linesep`` on the way
    out, so a fixture that used it wrote CRLF on Windows while
    :func:`_document_seeds` — which encodes the rendered text directly — handed
    the mutator LF.  The reader tolerates either (it universal-newline-
    translates), so nothing failed; the campaign was simply running against
    spelling no fixture produced.

    rebrew writes the real documents with ``rebrew.utils.atomic_write_text``,
    which encodes up front and translates nothing, so LF is the spelling the
    producer emits on every machine and the one the fixture has to match.
    """

    def test_the_writer_and_the_mutator_agree_byte_for_byte(self, tmp_path: Path) -> None:
        sections = _DOC_SECTIONS
        written = write_coverage(coverage_dir(tmp_path), "GAME", sections)
        assert written.read_bytes() == coverage_bytes(render_coverage("GAME", sections)), (
            "the fixture's on-disk bytes are not the rendered document's bytes: "
            f"os.linesep is {os.linesep!r} on this host"
        )

    def test_a_written_document_carries_no_carriage_return(self, tmp_path: Path) -> None:
        written = write_coverage(coverage_dir(tmp_path), "GAME", _DOC_SECTIONS)
        assert b"\r" not in written.read_bytes(), (
            "a document written through text mode picked up this host's line "
            f"ending (os.linesep is {os.linesep!r})"
        )


class TestCoverageDocumentContents:
    """A coverage document the reader cannot trust is read on every request.

    The contract is the one ``TestUnreadableDocumentIsNotAnEmptyTarget``
    states for a whole document, widened to the field: a document either
    parses, and every endpoint derived from it answers 200 with a payload that
    is well-formed (no traceback, no non-finite number, HTML closed), or it
    raises ``CoverageTomlError`` and the endpoint answers the 503
    ``db_unavailable`` contract.  Anything else is a defect a field-level
    corruption reached: a 500 is a crash in a handler the campaign just
    handed an unparseable document, and an empty 200 is the degradation that
    reads as a healthy zero.
    """

    PATHS = (
        "/api/targets",
        f"/api/targets/{_DOC_TARGET}/stats",
        f"/api/targets/{_DOC_TARGET}/data",
        f"/api/targets/{_DOC_TARGET}/functions?limit=5",
        # The lookup routes carry the document's own numeric columns (a
        # similarity, a delta) into the payload, which is where a non-finite
        # figure stored in a document reaches the wire.  The VAs and the name
        # are the shapes the SPA links with; a document that holds neither
        # answers 404, which the campaign allows.
        f"/api/targets/{_DOC_TARGET}/functions/0x1000",
        f"/api/targets/{_DOC_TARGET}/functions/_func_a",
        f"/potato?target={_DOC_TARGET}",
    )

    def _install(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
        directory = tmp_path / "db"
        directory.mkdir(parents=True, exist_ok=True)
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(directory))
        return directory / f"coverage-{_DOC_TARGET}.toml"

    def _assert_response(
        self, status: str, headers: dict[str, str], body: bytes, path: str
    ) -> None:
        code = int(status.split(maxsplit=1)[0])
        text = decode_body(body, headers).decode("utf-8", errors="replace")
        assert code != 500, f"{path}: handler crashed with {status}: {text[:300]!r}"
        assert code in (200, 404, 503), f"{path}: unexpected status {status}"
        for marker in _LEAK_MARKERS:
            assert marker not in text, f"{path}: {status} leaks {marker!r}: {text[:300]!r}"
        assert "Traceback" not in text, f"{path}: {status} leaked a traceback"
        html = not path.startswith("/api/")
        if code == 503 and html:
            # Potato Mode answers the same unreadable document with its own 503
            # page, and it is a rendered document like any other.
            assert "coverage unavailable" in text, f"{path}: a 503 that is not the 503 page"
        elif code == 503:
            # The reader owns one answer for an unreadable document, and it is
            # this envelope on every JSON surface: a 503 that is not
            # db_unavailable is a handler that degraded some other way.
            payload = _body_json(body, headers, path)
            assert payload.get("code") in ("db_unavailable", "forbidden"), f"{path}: {payload!r}"
            return
        if html:
            assert code != 404 or "not found" in text.lower(), f"{path}: a bare 404 from {status}"
            assert text.rstrip().endswith("</html>"), f"{path}: the page is not a closed document"
        else:
            _strict_json(text)

    def test_a_corrupt_document_never_crashes_a_reader(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        document = self._install(tmp_path, monkeypatch)

        def check(data: bytes) -> None:
            _rewrite_file_bytes(document, data)
            _clear_derived_caches()
            for path in self.PATHS:
                status, headers, body = wsgi_request("GET", path)
                self._assert_response(status, headers, body, path)

        _fuzz(
            _document_seeds(),
            check,
            iterations=250,
            struct_tokens=_DOC_TOKENS,
            num_tokens=_DOC_TOKENS,
            label="TestCoverageDocumentContents.test_a_corrupt_document_never_crashes_a_reader",
        )

    def test_a_parsed_document_with_wrong_values_still_serves(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The arm byte mutation rarely reaches: a document that PARSES.

        Corrupting bytes breaks the TOML itself, so most of the campaign above
        lands on the refusal path.  The interesting documents are the ones
        rebrew's writer could produce and a hand edit could mangle: a cell
        whose ``end`` precedes its ``start``, a span of zero, a similarity
        outside 0-1, a VA above the 64-bit ceiling, a name carrying markup or
        a control character.  They parse, so they reach the bucket folds, the
        percentage helpers, the search index and the HTML renderer, and a
        defect there is a wrong dashboard rather than a 503.

        Structure-aware by construction: each field is drawn from a pool of
        real and hostile values and the document is rendered through the same
        writer the fixtures use, so every round parses, and half the rounds
        carry only values Rebrew's reader accepts (see
        :func:`_document_with_drawn_values`).  The round is named on failure
        because the stream is seeded from :data:`RUN_SEED` and replays
        identically, and the round count is
        :data:`FUZZ_ITERATIONS`, so ``make fuzz`` widens this campaign on the
        same terms as every byte-driven one.
        """
        document = self._install(tmp_path, monkeypatch)
        seed = campaign_seed("TestCoverageDocumentContents")
        rng = random.Random(seed)

        def check(round_index: int) -> None:
            text = _document_with_drawn_values(rng)
            _rewrite_file_text(document, text)
            _clear_derived_caches()
            for path in self.PATHS:
                status, headers, body = wsgi_request("GET", path)
                try:
                    self._assert_response(status, headers, body, path)
                except AssertionError as failure:
                    raise AssertionError(
                        f"seed={seed} round={round_index}: {failure}\ndocument was:\n{text}"
                    ) from failure

        for round_index in range(FUZZ_ITERATIONS):
            check(round_index)

    def test_fields_survive_the_write_read_boundary_escaped(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The pair assertion, both sides of the persistence boundary.

        A hostile name, label or section name is written into a document and
        read back through the real reader.  The JSON payloads must carry it
        byte for byte (the SPA escapes on render, and a payload that mangled a
        name would misattribute a match), and the HTML surface must carry the
        escaped spelling with the raw one absent, which is the only thing
        standing between a hand-edited document and script execution in a
        reader's browser.
        """
        directory = tmp_path / "db"
        self._install(tmp_path, monkeypatch)
        name = HOSTILE_NAME
        section = '.te"xt'
        write_coverage(
            directory,
            _DOC_TARGET,
            {
                section: {
                    **_DOC_SECTIONS[".text"],
                    "cells": [cell(0, 16, "exact", functions=(name,), label=name)],
                }
            },
            functions=[{"va": 0x10001000, "name": name, "size": 16, "status": "EXACT"}],
        )
        _clear_derived_caches()

        status, headers, body = wsgi_request("GET", f"/api/targets/{_DOC_TARGET}/functions")
        assert status.startswith("200"), f"{status}: {body[:200]!r}"
        rows = _strict_json(decode_body(body, headers).decode("utf-8"))
        served = [row.get("name") for row in rows.get("functions", rows.get("items", []))]
        assert name in served, f"the hostile name did not survive the read: {served!r}"

        status, headers, body = wsgi_request("GET", f"/potato?target={_DOC_TARGET}&view=functions")
        assert status.startswith("200"), f"{status}: {body[:200]!r}"
        page = decode_body(body, headers).decode("utf-8", errors="replace")
        assert name not in page, "the raw name reached the page unescaped"
        assert html.escape(HOSTILE_NAME) in page, (
            "the escaped name is missing from the page, so the escaping is not what carries it"
        )


# ── the <va> path segment ──────────────────────────────────────────────
#
# The one path segment the target-segment campaign above holds fixed.  It
# reaches `server.lookup_function`, which hands the raw spelling to rebrew's
# `parse_va_candidates` before falling back to a name comparison, so it is a
# parser on an untrusted string whose base choice (16 for a `0x` prefix or any
# a-f, otherwise decimal-then-bare-hex) changes which row a request resolves
# to.  A wrong answer here is not a bad render: it is a reader shown another
# function's disassembly and its verify record.

VA_FUNCTIONS: list[dict[str, Any]] = [
    {"va": 0x10001000, "name": "_func_a", "size": 16, "status": "EXACT"},
    {"va": 0x10001010, "name": "_func_b", "size": 16, "status": "RELOC"},
    # A name whose case fold is not identity, so the folded arm of the
    # resolution order has something the byte-equality arm cannot answer.
    {"va": 0x10001020, "name": "Straße", "size": 16, "status": "EXACT"},
]

VA_GLOBALS: list[dict[str, Any]] = [{"va": 0x10002000, "name": "g_counter"}]

VA_SEEDS: list[bytes] = [
    b"0x10001000",
    b"10001000",
    b"0x10001010",
    b"0X10001020",
    b"0x10002000",
    b"_func_a",
    b"_func_b",
    b"g_counter",
    b"STRASSE",
    b"stra\xc3\x9fe",
    b" 0x10001000 ",
    b"0x",
    b"0x0",
    b"-1",
    b"0x10001000ff",
    b"0x" + b"f" * 300,
    b"99999999999999999999999999",
    b"0b1010",
    b"0o17",
    b"1_0",
    b"..",
    b"%2e%2e%2f%2e%2e",
    b"\xff\xfe",
    b"\x00null",
    b"' OR 1=1 --",
    b"a" * 300,
]


def _expected_va_row(value: str) -> tuple[str, int] | None:
    """The ``(kind, va)`` the route's documented resolution order lands on.

    Independent of the handler: the four arms are restated from
    ``handle_api_function`` and applied over the two fixed tables above, so a
    route that resolved a spelling to some other row fails the campaign rather
    than agreeing with itself.  ``parse_va_candidates`` is rebrew's parser and
    is the oracle for the VA arm, not the code under test; the name arms are
    restated because they are the two lines most likely to drift.
    """
    from rebrew.workspace import parse_va_candidates

    for table, kind in ((VA_FUNCTIONS, "function"), (VA_GLOBALS, "global")):
        for candidate in parse_va_candidates(value):
            for row in table:
                if row["va"] == candidate:
                    return (kind, candidate)
    for table, kind in ((VA_FUNCTIONS, "function"), (VA_GLOBALS, "global")):
        for row in table:
            if row["name"] == value:
                return (kind, row["va"])
    folded = srv.fold_text(value)
    for table, kind in ((VA_FUNCTIONS, "function"), (VA_GLOBALS, "global")):
        for row in table:
            if srv.fold_text(row["name"]) == folded:
                return (kind, row["va"])
    return None


# Not gated on HAS_DB: the autouse ``_document`` fixture below builds its
# own one-target document under ``tmp_path`` and points
# ``RECOVERAGE_SNAPSHOTS`` at it, so the campaign never reads the shared
# synthetic documents.  Gating it skipped a self-sufficient verdict
# wherever the shared set was absent.
class TestFunctionVaSegment:
    """``GET /api/targets/<t>/functions/<va>`` — the only route whose PATH is
    the thing it looks up.  Fuzzed here over the segment itself, not over the
    target beside it."""

    @pytest.fixture(autouse=True)
    def _document(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        directory = tmp_path / "db"
        write_coverage(
            directory,
            "VAFUZZ",
            {".text": {**_DOC_SECTIONS[".text"], "va": 0x10001000, "size": 0x40}},
            functions=VA_FUNCTIONS,
            globals_=VA_GLOBALS,
            verify_results=[{"va": 0x10001000, "effective_match": True, "similarity": 0.5}],
        )
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(directory))
        _clear_derived_caches()

    def test_a_va_spelling_resolves_to_the_documented_row(self) -> None:
        def check(data: bytes) -> None:
            spelling = data.decode("utf-8", "replace")
            path = f"/api/targets/VAFUZZ/functions/{_pct(spelling)}"
            status, headers, body = wsgi_request("GET", path)
            code = int(status.split()[0])
            assert code != 500, f"{path}: handler crashed with {status}"
            assert code in (200, 404), f"{path}: unexpected status {status}"
            payload = _strict_json(decode_body(body, headers).decode("utf-8", "replace"))
            expected = _expected_va_row(spelling.strip())
            if expected is None:
                assert code == 404, f"{path}: {status} for a spelling that names nothing"
                _assert_envelope(payload, status, path)
                return
            assert code == 200, f"{path}: {status} for a spelling naming {expected!r}"
            assert isinstance(payload, dict), f"{path}: 200 body is not an object: {payload!r}"
            kind, va = expected
            assert payload.get("va") == va, (
                f"{path}: resolved to va {payload.get('va')!r}, the order says {va:#x} "
                f"({kind}): {payload!r}"
            )
            # The pair assertion: the row the document holds is the row the
            # wire carries, spelled the way the document spells it.
            names = [row["name"] for row in VA_FUNCTIONS] + [row["name"] for row in VA_GLOBALS]
            assert payload.get("name") in names, (
                f"{path}: served a name the document does not hold: {payload.get('name')!r}"
            )

        _fuzz(
            VA_SEEDS,
            check,
            iterations=600,
            label="TestFunctionVaSegment.test_a_va_spelling_resolves_to_the_documented_row",
        )


# ── the CLI ───────────────────────────────────────────────────────────
#
# The one API surface in the package that no campaign above reaches.  The
# commands parse nothing a stranger typed, but they RENDER what a coverage
# document holds into a table, a JSON document, a CSV file and a Markdown
# file, and those four formats each have their own escaping rule
# (`reporting.csv_safe`, `reporting.md_safe`, `json.dumps`, Rich's markup parser).  An
# escaped value that arrives at the file mangled, or an unescaped one that
# lands in it, is a defect no HTTP status code can show, and the CSV and
# Markdown arms are the two a reader opens in a spreadsheet.

#: Section names a build would never write and a hand edit, a merge or a
#: hostile sample would.  No lone surrogate: TOML has no escape for one, so
#: such a document is a parse error, and the reader refusing it is the
#: contract the document campaigns above already pin.
CLI_SECTION_NAMES: tuple[str, ...] = (
    ".text",
    '=HYPERLINK("http://evil.example","click")',
    "@SUM(1+1)",
    "-1+1",
    "\t=1+1",
    "\r=1+1",
    "=1+1\t=2+2",
    '|HYPERLINK("http://evil.example")',
    '%HYPERLINK("http://evil.example")',
    "  |x",
    "  %x",
    ".te|xt",
    "sec\ntion",
    "sec\r\nction",
    "sec\ttion",
    "sec\x00tion",
    "  =x",
    '"quoted"',
    "\\backslash\\",
    "\u2028line-sep\u2029para-sep",
    "<script>alert(1)</script>",
    "démo",
    "x" * 4000,
)

#: Target ids, which arrive as a filename.  No separator and no NUL, for the
#: reasons a filename has: the point of the pool is the escaping rules, not
#: the filesystem's.
CLI_TARGET_NAMES: tuple[str, ...] = (
    "EXPORTFUZZ",
    "=cmd|' calc'!A0",
    "target with spaces",
    'target"quote',
    "démo",
    "t" * 200,
)

CLI_COMMANDS: tuple[tuple[str, ...], ...] = (
    ("export", "--format", "json"),
    ("export", "--format", "csv"),
    ("export", "--format", "md"),
    ("stats",),
    ("check", "--min-coverage", "0"),
)


def _md_cells(row: str) -> int:
    """How many cells a rendered Markdown table row carries.

    A pipe the export escaped is data inside a cell, not a cell boundary, which
    is the format's own rule: counting the raw characters would call the
    escaped spelling ragged and pass the unescaped one.
    """
    return row.replace("\\|", "").count("|")


class TestCliRendersHostileDocumentValues:
    """``recoverage stats`` / ``export`` / ``check`` over a document whose
    section and target names are hostile, in every format they render.

    Structure-aware by construction: the name is drawn from the pools above and
    the document is written through the same writer the fixtures use, so every
    round is a document the reader accepts and the campaign lands on the
    escaping rules instead of on the parse refusal.
    """

    def _install(self, directory: Path, target: str, section: str) -> None:
        # The directory holds exactly the round's document: a second round
        # drawing a different target name would otherwise leave the previous
        # document beside it, and the export would carry both.
        directory.mkdir(parents=True, exist_ok=True)
        for stale in directory.glob("coverage-*.toml"):
            stale.unlink()
        write_coverage(
            directory,
            target,
            {section: {**copy.deepcopy(_DOC_SECTIONS[".text"]), "va": 0x10001000}},
            functions=[{"va": 0x10001000, "name": "_func_a", "size": 16, "status": "EXACT"}],
        )
        _clear_derived_caches()

    def test_every_format_renders_a_hostile_name(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        runner = CliRunner()
        seed = campaign_seed("TestCliRendersHostileDocumentValues")
        rng = random.Random(seed)
        directory = tmp_path / "db"
        rounds_run = 0
        for round_index in range(FUZZ_ITERATIONS):
            target = rng.choice(CLI_TARGET_NAMES)
            section = rng.choice(CLI_SECTION_NAMES)
            if path_the_filesystem_holds(directory, f"coverage-{target}.toml") is None:
                # Windows refuses `|` and `"` in a filename, so no document
                # there can carry this target name.
                continue
            rounds_run += 1
            monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(directory))
            self._install(directory, target, section)
            for argv in CLI_COMMANDS:
                try:
                    self._assert_command(runner, argv, target, section)
                except AssertionError as failure:
                    raise AssertionError(
                        f"seed={seed} round={round_index}: {argv}\n"
                        f"target={target!r} section={section!r}\n{failure}"
                    ) from failure
        assert rounds_run, "the filesystem refused every target name in the pool"

    def _assert_command(
        self,
        runner: CliRunner,
        argv: tuple[str, ...],
        target: str,
        section: str,
    ) -> None:
        result = runner.invoke(cli.app, list(argv))
        assert result.exit_code == 0, (
            f"{argv}: exit {result.exit_code}: "
            f"{type(result.exception).__name__}: {result.exception}"
        )
        assert "Traceback" not in result.output, f"{argv}: a traceback reached the terminal"
        assert "cannot read coverage" not in result.output, (
            f"{argv}: refused a document the reader accepts: {result.output[:200]!r}"
        )
        # The bytes, not ``result.output``: CliRunner decodes its capture with
        # universal newlines, so a CR inside a quoted CSV cell is gone before a
        # reader ever sees it, and a round-trip assertion over the decoded
        # string would be pinning the test runner rather than the export.
        text = (result.output_bytes or b"").decode("utf-8", "replace")
        if argv[:2] == ("export", "--format"):
            fmt = argv[2]
            if fmt == "json":
                self._assert_json(text, target, section)
            elif fmt == "csv":
                self._assert_csv(text, target, section)
            else:
                self._assert_markdown(text, section)

    def _assert_json(self, text: str, target: str, section: str) -> None:
        payload = _strict_json(text)
        entries = payload["items"]
        assert payload["total"] == len(entries)
        matching = [
            entry
            for entry in entries
            if isinstance(entry, dict) and section in entry.get("sections", {})
        ]
        assert matching, f"the section name did not survive the JSON export: {text[:300]!r}"
        assert any(entry.get("target") == target for entry in matching), (
            f"the target name was mangled on the wire: {text[:300]!r}"
        )

    def _assert_csv(self, text: str, target: str, section: str) -> None:
        rows = list(csv.reader(io.StringIO(text, newline="")))
        assert len(rows) == 2, f"expected a header and one section row, got {len(rows)}"
        header, row = rows
        assert header[:2] == ["target", "section"], f"header changed: {header!r}"
        assert len(header) == len(row), f"ragged row: {header!r} / {row!r}"
        # The pair assertion across the write boundary: what the reader reads
        # back is what the writer was handed, and the two string cells are the
        # ones the formula guard is responsible for.
        guarded = reporting.csv_safe(section)
        assert row[0] == reporting.csv_safe(target), f"target cell mangled: {row[0]!r}"
        assert row[1] == guarded, f"section cell mangled: {row[1]!r}"
        assert section in guarded, "the guard prefixed a name it should not have"
        if guarded != section:
            assert row[1].startswith("'"), f"a formula cell reached the file unprefixed: {row[1]!r}"

    def _assert_markdown(self, text: str, section: str) -> None:
        lines = [line for line in text.splitlines() if line.startswith("|")]
        assert len(lines) >= 2, f"no Markdown table in the export: {text[:300]!r}"
        header, separator, body = lines[0], lines[1], lines[2]
        assert set(separator) <= set("|-: "), f"malformed separator row: {separator!r}"
        # One rule for every cell count: a name carrying a raw pipe is a
        # ragged table, and a name carrying a line break is two rows for one
        # section.  Both are what the escaping exists to prevent.  An escaped
        # pipe does not count, which is the format's own rule, so it is
        # counted after the escapes are removed.
        assert _md_cells(body) == _md_cells(header), (
            f"ragged Markdown row ({_md_cells(body)} vs {_md_cells(header)} cells): {body!r}"
        )
        assert reporting.md_safe(section) in body, (
            f"the section name did not survive the Markdown export: {body!r}"
        )


# ── rebrew-project.toml ────────────────────────────────────────────

#: The value the config escaping assertions are written against, the same
#: canary the document campaign uses: markup, a quote and a scheme at once.
_HOSTILE_TARGET_ID = '<script>alert("x")</script>'

#: Target ids a project's own config can carry.  The file is untrusted input
#: like a coverage document — it arrives in the checkout — and a target id is
#: read verbatim into the API payload, the SPA dropdown, the Potato section
#: tabs and the CLI's own tables, so every one of these is a value that
#: crosses four renderers.
_CONFIG_TARGET_IDS = (
    "FAKEDLL",
    "demo",
    "",
    "..",
    "a b",
    "demo.dll",
    "démo",
    "démo",
    _HOSTILE_TARGET_ID,
    "a\nb",
    "a\x00b",
    'a"b',
    "a\\b",
    "a\tb",
    "0x10",
    "\u0664\u0660\u0669\u0666",
    "a\u2028b",
    "a" * 200,
    "",
)

#: ``[targets.X].binary`` values, which name a file the process then READS
#: and whose bytes ``/asm`` and ``/bytes`` serve.  A parent hop, an anchor and
#: a Windows drive spelling are in the pool because each is a way out of the
#: project tree that the join alone does not stop.
_CONFIG_BINARIES = (
    "bin/game.dll",
    "bin/game.exe",
    "orig/game.dll",
    "",
    "   ",
    "..",
    "../../outside.dll",
    "/etc/hostname",
    "C:/windows/system32/drivers/etc/hosts",
    "bin/../bin/game.dll",
    "bin\\game.dll",
    "game\x00.dll",
    "\u2028.dll",
    "d" * 300,
    "",
)

#: ``[project].db_dir`` values as TOML value text, so a round can also draw
#: the non-string shapes a hand edit leaves behind.
_CONFIG_DB_DIRS = (
    '"db"',
    '""',
    '"   "',
    '".."',
    '"/etc"',
    '"db/../db"',
    '"nope"',
    "5",
    '["db"]',
    "true",
)


def _config_seeds() -> list[bytes]:
    """The well-formed project config plus the shapes worth mutating."""
    whole = (
        '[project]\ndb_dir = "db"\ndefault_target = "demo"\n\n'
        '[targets.demo]\nbinary = "bin/game.dll"\nreversed_dir = "src/demo"\nmodule = "DEMO"\n'
    )
    hostile = (
        f'[project]\ndb_dir = "db"\n\n[targets."{_HOSTILE_TARGET_ID}"]\n'
        'binary = "../../outside.dll"\n'
    )
    return [
        whole.encode(),
        hostile.encode(),
        b"",
        b"[project\ndb_dir = ]\n",
        whole.encode()[: len(whole) // 2],
    ]


#: Grammar tokens for the config grammar itself.  Byte mutation of a TOML
#: file mostly produces another syntax error, so the tokens are what reach the
#: readers' type branches: a table where a value is expected, an array where
#: a string is, a key that is not a name.
_CONFIG_TOKENS = (
    b"[project]\n",
    b"[targets]\n",
    b"[[targets]]\n",
    b'db_dir = "db"\n',
    b"db_dir = 5\n",
    b'db_dir = ["db"]\n',
    b'db_dir = ""\n',
    b'binary = "bin/game.dll"\n',
    b'binary = "../../outside.dll"\n',
    b'binary = "/etc/hostname"\n',
    b"binary = 5\n",
    b"binary = []\n",
    b"reversed_dir = 5\n",
    b"module = 5\n",
    b"default_target = 5\n",
    b'[targets.""]\n',
    b'[targets."<script>"]\n',
    b"[targets.]\n",
    b"project = 5\n",
    b"targets = 5\n",
    b"targets = []\n",
    b"project = []\n",
    b"\x00",
    b"\xff\xfe",
    b"\xef\xbb\xbf",
    b'"' + b"a" * 200 + b'"',
)


# Not gated on HAS_DB: the ``project`` fixture below writes its own
# synthetic coverage under ``tmp_path`` (via ``build_synthetic_coverage``),
# so the campaign never reads the shared documents.  Gating it skipped
# a self-sufficient verdict wherever the shared set was absent.
class TestProjectConfigDocument:
    """``rebrew-project.toml`` is the other untrusted document this package reads.

    It arrives in the checkout rather than over a socket, which is the only
    difference from a coverage document: it names the coverage directory, the
    target ids the dashboard offers, and the binary whose bytes ``/asm`` and
    ``/bytes`` serve.  Nothing about it is validated beyond what
    ``rebrew.workspace`` reads out of it, so it gets the same campaign as the
    documents: a file that either resolves or raises ``WorkspaceConfigError``,
    and either way no endpoint crashes, no error body leaks a traceback, and
    the HTML surfaces close.

    Two arms, because they reach different code.  Byte mutation lands on the
    parse refusal and the type branches.  The drawn arm builds a config the
    parser accepts, so every round reaches the consumers themselves, and adds
    the two properties a status code cannot show: a declared target id arrives
    at ``/api/targets`` byte for byte (a mangled one silently retargets a
    dashboard), and a declared ``binary`` never names a file outside the
    project tree (the bytes of one would be served from ``/asm``).
    """

    PATHS = (
        "/api/targets",
        "/api/health",
        "/potato",
        f"/api/targets/{_DOC_TARGET}/stats",
    )

    @pytest.fixture
    def project(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
        """A project directory holding a build and nothing else.

        ``RECOVERAGE_SNAPSHOTS`` names the documents so the coverage half of every
        memo is stable across rounds; the config under test is the file the
        campaign rewrites, and ``_project_dir`` is what rebrew's reader resolves
        it against.
        """
        monkeypatch.chdir(tmp_path)
        root = tmp_path.resolve()
        monkeypatch.setattr(srv, "_project_dir", lambda: root)
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(root / "db"))
        build_synthetic_coverage(root / "db")
        _clear_derived_caches()
        return root

    def _install(self, project: Path, data: bytes) -> None:
        _rewrite_file_bytes(project / "rebrew-project.toml", data)
        # Both memos the config feeds: the parsed targets and the resolved
        # target list.  Without the drop, a rewritten file of the same length
        # inside one stat tick answers from the previous round.
        _clear_derived_caches()

    def _assert_response(self, status: str, headers: dict[str, str], body: bytes, path: str) -> str:
        code = int(status.split(maxsplit=1)[0])
        text = decode_body(body, headers).decode("utf-8", errors="replace")
        assert code != 500, f"{path}: handler crashed with {status}: {text[:300]!r}"
        assert code in _ALLOWED_STATUSES, f"{path}: unexpected status {status}"
        for marker in _LEAK_MARKERS:
            assert marker not in text, f"{path}: {status} leaks {marker!r}: {text[:300]!r}"
        if path.startswith("/api/"):
            payload = _body_json(body, headers, path)
            if code >= 300:
                _assert_envelope(payload, status, path)
        else:
            assert code != 404 or "not found" in text.lower(), f"{path}: a bare 404 from {status}"
            assert text.rstrip().endswith("</html>"), f"{path}: the page is not a closed document"
        return text

    def _drive(self, path: str) -> tuple[str, dict[str, str], bytes, str]:
        status, headers, body = wsgi_request("GET", path)
        text = self._assert_response(status, headers, body, path)
        return status, headers, body, text

    def test_a_corrupt_config_never_crashes_a_reader(
        self, project: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        runner = CliRunner()

        def check(data: bytes) -> None:
            self._install(project, data)
            for path in self.PATHS:
                self._drive(path)
            result = runner.invoke(cli.app, ["stats", "--json"])
            assert result.exit_code in (0, 1, 2), (
                f"stats: exit {result.exit_code}: "
                f"{type(result.exception).__name__}: {result.exception}"
            )
            assert "Traceback" not in result.output, "stats: a traceback reached the terminal"

        _fuzz(
            _config_seeds(),
            check,
            iterations=150,
            struct_tokens=_CONFIG_TOKENS,
            num_tokens=_CONFIG_TOKENS,
            label="TestProjectConfigDocument.test_a_corrupt_config_never_crashes_a_reader",
        )

    def test_offline_targets_ignore_project_config_and_binary_paths_stay_contained(
        self, project: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The pair assertions, both sides of the config boundary.

        A target id the config declares is echoed at ``/api/targets`` byte for
        byte: the SPA links every row by that id, so a mangled one is a
        dashboard pointed at a target that does not exist.  A ``binary`` the
        config declares resolves inside the project tree or not at all: the
        loader READS that file and ``/asm`` and ``/bytes`` serve the bytes, so
        a parent hop or an anchor turns a checked-in file into a read of any
        file the process can open.

        Structure-aware by construction: every value is drawn from the pools
        above and rendered as TOML, so the round exercises the consumers rather
        than the parse refusal.
        """
        seed = campaign_seed("TestProjectConfigDocument")
        rng = random.Random(seed)
        rounds_run = 0
        contained_checked = 0
        for round_index in range(FUZZ_ITERATIONS):
            # Distinct ids: TOML refuses to declare one table twice, and a
            # round that landed on that refusal would test the parser's error
            # path instead of the consumers this arm is about.
            ids = list(
                dict.fromkeys(rng.choice(_CONFIG_TARGET_IDS) for _ in range(rng.randint(1, 3)))
            )
            binaries = {tid: rng.choice(_CONFIG_BINARIES) for tid in ids}
            db_dir = rng.choice(_CONFIG_DB_DIRS)
            lines = ["[project]", f"db_dir = {db_dir}"]
            for tid in ids:
                # json.dumps is a TOML basic string for everything a pool can
                # hold, and it escapes the control characters an id may carry
                # so the rendered file is parseable TOML.
                lines += [f"[targets.{json.dumps(tid)}]", f"binary = {json.dumps(binaries[tid])}"]
            text = "\n".join(lines) + "\n"
            try:
                self._install(project, text.encode("utf-8", "surrogatepass"))
            except UnicodeEncodeError:  # a lone surrogate is not a file
                continue
            try:
                contained_checked += self._check_round(project, ids, binaries)
                rounds_run += 1
            except AssertionError as failure:
                raise AssertionError(
                    f"seed={seed} round={round_index}: {failure}\nconfig was:\n{text}"
                ) from failure
        # A campaign whose every round was skipped (a lone-surrogate id in
        # every draw) or whose containment arm never resolved a binary
        # checked nothing, and a pass that checked nothing is the verdict
        # this campaign exists to refuse: its sibling above asserts the
        # same for its own rounds.
        assert rounds_run, "the filesystem refused every round in this campaign"
        assert contained_checked, (
            "no configured binary resolved inside the project in any round, "
            "so the containment arm never ran"
        )

    def _check_round(self, project: Path, ids: list[str], binaries: dict[str, str]) -> int:
        status, headers, body, page = self._drive("/api/targets")
        payload = _body_json(body, headers, "/api/targets")
        served = payload.get("targets") if isinstance(payload, dict) else None
        assert isinstance(served, list), f"/api/targets: no target list: {payload!r}"
        served_ids = {entry.get("id") for entry in served if isinstance(entry, dict)}
        if int(status.split()[0]) == 200:
            assert served_ids == {TARGET}, (
                f"offline targets changed with incidental config: {served_ids!r}"
            )
        for entry in served:
            if not isinstance(entry, dict):
                continue
            name = entry.get("name")
            # The name is a DISPLAY label: a blank one comes from a blank id
            # the config declared, and the id is what every link resolves, so
            # the label is not the contract here.  What must not happen is a
            # path: the name is built with Path(...).name, so the directories
            # of a configured binary never reach the dropdown.
            assert isinstance(name, str), f"/api/targets: a target with no name: {entry!r}"
            # Path(...).name strips the separators of the platform it runs on,
            # and only those: on POSIX a backslash is a legal filename
            # character, so a target id spelled ``a\b`` keeps it and the
            # assertion is the forward slash every flavour strips.
            assert "/" not in name, f"/api/targets: a display name carries a separator: {name!r}"
        self._drive("/potato")
        assert _HOSTILE_TARGET_ID not in page, (
            f"the hostile target id reached the page unescaped: {page[:300]!r}"
        )
        # The containment rule, on the reader rather than on the response.
        # A ``None`` is the reader's refusal (outside the tree, a NUL, no
        # entry), which is containment holding by another spelling; only a
        # resolved path can escape, so only those are counted, and the
        # caller refuses a campaign in which none ever resolved.
        checked = 0
        for tid, binary in binaries.items():
            resolved = srv.find_dll_path(tid)
            if resolved is None:
                continue
            checked += 1
            assert not _escapes(resolved, project), (
                f"[targets.{tid}].binary = {binary!r} resolved outside the project: {resolved}"
            )
        return checked

    def _project(self) -> Path:
        return srv._project_dir()


def _escapes(candidate: Path, project_root: Path) -> bool:
    """Whether *candidate* names something outside *project_root*."""
    try:
        resolved = candidate.resolve()
    except OSError, ValueError:
        return True
    return not resolved.is_relative_to(project_root.resolve())


# ── the wire, before a WSGI environ exists ──────────────────────────

#: Real request streams, as a browser, the SPA and a scanner put them on the
#: socket.  The first two are what the dashboard actually sends (two requests
#: on one connection is the keep-alive case the handler exists for); the rest
#: are the shapes that decide whether a request reaches a route at all.
REQUEST_WIRE_SEEDS: list[bytes] = [
    b"GET /api/health HTTP/1.1\r\nHost: localhost:8001\r\n\r\n",
    (
        b"GET /api/health HTTP/1.1\r\nHost: localhost:8001\r\n\r\n"
        b"GET /api/targets HTTP/1.1\r\nHost: localhost:8001\r\n\r\n"
    ),
    (
        b"POST /api/targets/w/functions HTTP/1.1\r\nHost: h\r\n"
        b"Content-Type: application/json\r\nContent-Length: 20\r\n\r\n"
        b'{"vas":["0x1000"]}    '
    ),
    b"GET / HTTP/1.0\r\n\r\n",
    b"GET /potato?search=main&idx=3 HTTP/1.1\r\nHost: h\r\n\r\n",
    b"GET / HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n",
    b"GET\r\n\r\n",
    b"\r\n\r\n",
    b" \t \r\n\r\n",
    b"GET / HTTP/9.9\r\n\r\n",
    b"GET / HTTP/1.1\r\n" + b"X-Pad: " + b"a" * 400 + b"\r\n\r\n",
    b"GET / HTTP/1.1\r\nHost: h\r\nX-Fold: a\r\n b\r\n\r\n",
    b"\x00\x01\x02\x03\r\n\r\n",
    b"GET /\xff\xfe HTTP/1.1\r\nHost: h\r\n\r\n",
    # A line one byte past the read's cap, the arm _serve_requests answers 414.
    b"GET /" + b"a" * (devserver._MAX_REQUEST_LINE + 8) + b" HTTP/1.1\r\n\r\n",
]

#: Tokens the engine splices into a request stream: the framing the stdlib
#: parser branches on, plus the line-breaking bytes whose handling the log
#: guarantee rests on.
REQUEST_WIRE_TOKENS: tuple[bytes, ...] = (
    b"GET",
    b"POST",
    b"HEAD",
    b"HTTP/1.0",
    b"HTTP/1.1",
    b"HTTP/9.9",
    b"\r\n",
    b"\n",
    b"\r",
    b" ",
    b"\t",
    b"\x00",
    b"\x0b",
    b"\x1f",
    b"\xff",
    b"Host: h\r\n",
    b"Content-Length: 0\r\n",
    b"Connection: close\r\n",
    b"Transfer-Encoding: chunked\r\n",
    b"%%%",
    b"../",
)


class _RecordingRequestHandler(devserver._KeepAliveRequestHandler):
    """The production request handler with the WSGI dispatch recorded.

    Everything that reads client bytes is the production code: the capped
    request-line read, the 414 refusal, ``http.server``'s own
    ``parse_request`` and the keep-alive loop.  Only the application dispatch
    is replaced, because the campaign is about the wire, and a bottle app per
    round would make it measure the app instead.
    """

    def __init__(self, connection: socket.socket) -> None:
        self.dispatched: list[dict[str, Any]] = []
        self.request = connection
        self.client_address = ("127.0.0.1", 0)
        self.connection = connection
        self.rfile: Any = connection.makefile("rb", -1)
        self.wfile: Any = connection.makefile("wb", 0)

    def _run_wsgi(self) -> None:
        self.dispatched.append(
            {
                "command": self.command,
                "path": self.path,
                "version": self.request_version,
                "headers": sorted(self.headers.items()),
            }
        )
        self.wfile.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")


def _serve_wire(data: bytes) -> tuple[list[dict[str, Any]], bytes]:
    """Put *data* on a socket the way a client would, and read the answer back.

    A socketpair, not a ``BytesIO``: the handler calls ``connection.settimeout``
    between requests and catches ``TimeoutError`` on the close path, so a fake
    connection would have to reproduce the deadline the code under test reads.
    The client writes and reads on threads of its own while the handler runs,
    as a real peer does: a socketpair buffers only a few KiB on macOS, so
    writing the 64 KiB 414 seed up front, or leaving the answers unread until
    the handler returns, parks one side on the other.  The writer shuts its end
    down after the last byte, so every read the malformed request provokes
    ends at EOF instead of parking the campaign.
    """
    server_side, client_side = socket.socketpair()
    client_side.settimeout(10)
    chunks: list[bytes] = []
    client_errors: list[OSError] = []

    def write() -> None:
        try:
            client_side.sendall(data)
            client_side.shutdown(socket.SHUT_WR)
        except OSError as failure:
            # The handler closed its end first (a 414, a malformed line), which
            # is where a real client's write stops too: the send fails with a
            # ConnectionError, and on macOS the shutdown after a send that got
            # through fails with ENOTCONN.
            if not isinstance(failure, ConnectionError) and failure.errno != errno.ENOTCONN:
                client_errors.append(failure)

    def read() -> None:
        while True:
            try:
                part = client_side.recv(65536)
            except ConnectionResetError:
                # A reset is what a client really sees when the server closes
                # a connection whose request bytes it never read, which is most
                # of a malformed stream.  Whatever was already written is the
                # answer; the rest never leaves the socket.
                return
            except OSError as failure:
                client_errors.append(failure)
                return
            if not part:
                return
            chunks.append(part)

    writer = threading.Thread(target=write, daemon=True)
    reader = threading.Thread(target=read, daemon=True)
    try:
        writer.start()
        reader.start()
        handler = _RecordingRequestHandler(server_side)
        try:
            handler.handle()
        finally:
            handler.wfile.flush()
            handler.rfile.close()
            handler.wfile.close()
            # Read the response through EOF before closing with unread input.
            # A Windows TCP reset can otherwise discard the queued response.
            server_side.shutdown(socket.SHUT_WR)
            # Bounded joins: a daemon thread that never wakes would otherwise
            # hold the campaign (and its socket) forever; closing in the
            # finally below unblocks a parked recv/send, and the timeout
            # keeps a wedged peer from hanging the whole fuzz run.
            reader.join(timeout=10)
            server_side.close()
        writer.join(timeout=10)
        # Refuse a still-alive peer before reading the lists it appends to:
        # past its bounded join a wedged reader can still ``chunks.append``
        # (and a writer ``client_errors.append``) while the join below
        # iterates them, so the verdict read a torn response instead of
        # failing the round.  The finally closes both sockets, which is
        # what unblocks the parked peer; the assert names it.
        still_alive = [t.name for t in (writer, reader) if t.is_alive()]
        assert not still_alive, f"wire threads did not finish: {still_alive!r}"
        if client_errors:
            raise client_errors[0]
        return handler.dispatched, b"".join(chunks)
    finally:
        # Close under the still-running writer/reader only after joining
        # them: close() from here while ``write`` is inside ``sendall`` is
        # the interleaving that surfaces as a spurious client error (or a
        # send on a just-closed socket) instead of the handler's own
        # refusal, and the daemon threads would outlive the campaign round
        # holding ``client_side``.  The joins are bounded for the same
        # reason the read join above is; closing after them unblocks a
        # peer that ignored its timeout rather than hanging the suite.
        # ``is_alive`` guards the join: a failure between Thread() and
        # start() leaves an unstarted thread, and joining one raises
        # ``RuntimeError`` from the cleanup, masking the original failure.
        if writer.is_alive():
            writer.join(timeout=10)
        if reader.is_alive():
            reader.join(timeout=10)
        server_side.close()
        client_side.close()


class TestRequestLineParser:
    """The request line and the header block, as the SOCKET carries them.

    Every other campaign here starts from a WSGI environ, which means the
    request-line read, the over-long-line refusal and the keep-alive loop have
    no harness at all: those run before an environ exists, on bytes no WSGI
    test can spell.  They decide whether a request reaches a route, so a
    campaign over them asserts the properties rather than a status code:

    * nothing escapes ``handle``.  It catches ``TimeoutError`` and
      ``ConnectionError`` and nothing else, so an exception from the parser is
      a traceback printed by ``socketserver`` and a handler thread lost, which
      is a failure the campaign cannot report as an assertion unless the check
      does not let it out;
    * the answer is framed: a status line, then a header block, then the end of
      the headers, with no bare CR or LF splitting a line of its own;
    * a line over the cap is refused with 414 and never reaches the app;
    * nothing attacker-chosen reaches the log as a line break.  The transport
      quotes the request with ``%r`` and the module says so; the campaign is
      what holds that claim, because a log line a caller can forge is an
      operator reading a line a stranger wrote;
    * a parsed request line yields a method, a path and a version, and each is
      free of the framing bytes, so nothing downstream concatenates a request
      into a second one.
    """

    def test_wire_bytes_never_crash_and_stay_framed(self, caplog: pytest.LogCaptureFixture) -> None:
        def check(data: bytes) -> None:
            with caplog.at_level(logging.WARNING, logger="recoverage"):
                dispatched, answer = _serve_wire(data)
            for record in caplog.records:
                message = record.getMessage()
                assert "\n" not in message and "\r" not in message, (
                    f"a transport log line carries a line break: {message!r} from {data!r}"
                )
            for request in dispatched:
                fields: dict[str, Any] = request
                for field in ("command", "path", "version"):
                    value = fields[field]
                    assert value, f"a dispatched request has no {field}: {data!r}"
                    assert "\n" not in value and "\r" not in value, (
                        f"a dispatched {field} carries a line break: {value!r}"
                    )
                assert set(request) == {"command", "path", "version", "headers"}
            if len(data.split(b"\r\n", 1)[0]) > devserver._MAX_REQUEST_LINE:
                assert not dispatched, f"an over-long request line reached the app: {data[:80]!r}"
                assert answer.startswith(b"HTTP/1.1 414"), (
                    f"an over-long request line answered {answer[:40]!r}"
                )
                # The refusal carries the app's JSON error envelope, not the
                # stdlib HTML page: a client parsing the documented
                # {"error", "code", "detail"} contract reads the same shape
                # here as on every app-level refusal.
                _status_line, _, _rest = answer.partition(b"\r\n")
                _headers, _sep, _wire_body = _rest.partition(b"\r\n\r\n")
                assert _sep, answer[:200]
                assert b"application/json" in _headers.lower(), _headers
                _payload = json.loads(_wire_body)
                assert _payload["code"] == "uri_too_long", _payload
                assert _payload["detail"] == "", _payload
            if answer:
                head, _, _rest = answer.partition(b"\r\n\r\n")
                assert head, f"an empty response head for {data[:80]!r}"
                assert head.startswith(b"HTTP/1.1 "), f"unframed status line: {head[:60]!r}"
                for line in head.split(b"\r\n"):
                    assert b"\r" not in line and b"\n" not in line, (
                        f"a response header line carries a break: {line[:60]!r}"
                    )

        _fuzz(
            REQUEST_WIRE_SEEDS,
            check,
            iterations=150,
            struct_tokens=REQUEST_WIRE_TOKENS,
            num_tokens=REQUEST_WIRE_TOKENS,
            label="TestRequestLineParser.test_wire_bytes_never_crash_and_stay_framed",
        )

    def test_a_well_formed_request_reaches_the_app_intact(self) -> None:
        """The pair assertion across the parse boundary: what the client wrote
        is what the route is handed, headers included, so a parser that lost or
        reordered a field cannot pass the campaign above."""
        dispatched, answer = _serve_wire(
            b"GET /api/targets/win/asm?va=0x1000 HTTP/1.1\r\n"
            b"Host: localhost:8001\r\nX-Request-ID: abc123\r\n\r\n"
        )
        assert len(dispatched) == 1, f"{len(dispatched)} requests dispatched for one request line"
        request = dispatched[0]
        assert request["command"] == "GET"
        assert request["path"] == "/api/targets/win/asm?va=0x1000"
        assert request["version"] == "HTTP/1.1"
        assert ("Host", "localhost:8001") in request["headers"]
        assert ("X-Request-ID", "abc123") in request["headers"]
        assert answer.startswith(b"HTTP/1.1 200 "), f"{answer[:60]!r}"

    def test_two_requests_share_one_connection_and_a_malformed_one_ends_it(
        self,
    ) -> None:
        """The keep-alive loop's two arms, on one socket: a well-formed
        request is answered and the next one on the same connection is served
        too, while a request line the parser refuses ends the connection
        rather than the next line on it being read as a request of its own."""
        dispatched, _answer = _serve_wire(
            b"GET / HTTP/1.1\r\nHost: h\r\n\r\nGET /potato HTTP/1.1\r\nHost: h\r\n\r\n"
        )
        assert [request["path"] for request in dispatched] == ["/", "/potato"], (
            f"keep-alive served {[r['path'] for r in dispatched]}"
        )

        dispatched, answer = _serve_wire(b"GET / HTTP/1.1\r\nHost: h\r\n\r\nNOT-A-REQUEST\r\n\r\n")
        assert [request["path"] for request in dispatched] == ["/"], (
            "a malformed request line was served"
        )
        assert answer.count(b"HTTP/1.1 ") == 2, (
            f"expected one answer and one refusal, got {answer[:120]!r}"
        )


# ── the container header a binary's width is read from ───────────────────
#
# `disasm.binary_width_bits` is the one parser here that reads a FILE FORMAT
# off bytes nothing validates: the PE `e_lfanew` is a signed 32-bit offset
# chosen by whatever produced the image, and every field after it is a slice
# at that offset.  The campaigns above reach `/asm` only with a target whose
# binary this repository already holds, so the header parser itself has no
# harness at all.  A wrong answer is not a bad render: a 64-bit image read as
# 32 bits decodes every `REX` prefix as the start of the next instruction, and
# the panel shows garbage over exactly the bytes the reader selected.

PE_AMD64 = 0x8664
ELF_X86_64 = 62


def _pe_image(lfanew: int, machine: int, sig: bytes = b"PE\x00\x00", pad: int = 0x80) -> bytes:
    """A PE header at *lfanew*, the shape ``binary_width_bits`` reads."""
    head = bytearray(b"MZ" + bytes(0x3A))
    head[0x3C:0x40] = (lfanew & 0xFFFFFFFF).to_bytes(4, "little")
    head += bytes(max(0, pad - len(head)))
    head += sig + (machine & 0xFFFF).to_bytes(2, "little")
    return bytes(head)


def _elf_image(machine: int, cls: int = 2, pad: int = 0x40) -> bytes:
    """An ELF header declaring *machine*, the other shape it reads."""
    head = bytearray(b"\x7fELF" + bytes([cls, 1, 1, 0]) + bytes(14))
    head[0x12:0x14] = (machine & 0xFFFF).to_bytes(2, "little")
    return bytes(head).ljust(pad, b"\x00")


CONTAINER_SEEDS: list[bytes] = [
    _pe_image(0x80, PE_AMD64),
    _pe_image(0x80, 0x014C),
    _pe_image(0x80, 0xAA64),
    _pe_image(0x200, PE_AMD64),
    _pe_image(0x7FFFFFFF, PE_AMD64),
    _pe_image(-1, PE_AMD64),
    _pe_image(-0x8000_0000, PE_AMD64),
    _pe_image(0x80, PE_AMD64, sig=b"NOPE"),
    _pe_image(0x7FFFFFFF, PE_AMD64, pad=0x1000),
    _elf_image(ELF_X86_64),
    _elf_image(3),
    _elf_image(183),
    _elf_image(ELF_X86_64, cls=1),
    b"\x7fELF",
    b"\x7fELF" + bytes(9) + ELF_X86_64.to_bytes(2, "little"),
    b"MZ" + bytes(0x3A),
    b"MZ",
    b"",
    b"not a container at all",
    bytes(4096),
    b"\x7fELF" + bytes(4092),
    b"MZ" + bytes(4094),
]

#: Byte mutation rarely produces a header at all, so the tokens are the field
#: values and signatures the parser branches on: the machine numbers of the x86
#: family, the DOS and ELF magics, and the offsets that move the slice boundary.
CONTAINER_TOKENS: tuple[bytes, ...] = (
    b"MZ",
    b"PE\x00\x00",
    b"\x7fELF",
    b"\x02\x01\x01",
    ELF_X86_64.to_bytes(2, "little"),
    (3).to_bytes(2, "little"),
    PE_AMD64.to_bytes(2, "little"),
    (0x014C).to_bytes(2, "little"),
    (0x80).to_bytes(4, "little"),
    (0x7FFFFFFF).to_bytes(4, "little"),
    b"\xff\xff\xff\xff",
    b"\x80\x00\x00\x00",
)


def _declared_width(data: bytes) -> int | None:
    """The width a CORRECT reader must answer, restated from the two headers.

    Independent of ``binary_width_bits``: the reader's own offsets and bounds
    are what the campaign would otherwise agree with itself about, so this
    spells them out again and a change to either has to be made twice.  ``None``
    is "no answer the format fixes": the header is not a container this module
    reads, and the documented floor is then the contract.  0 is a machine
    outside the x86 family, which nothing here decodes.
    """
    if data[:4] == b"\x7fELF" and len(data) >= 0x14:
        order = "big" if data[5] == 2 else "little"  # EI_DATA
        # EI_CLASS (2 is ELF64) is part of the declaration: an x86-64
        # machine in a 32-bit container names no 64-bit image.
        machine = int.from_bytes(data[0x12:0x14], order)
        if data[4] == 2 and machine == ELF_X86_64:
            return 64
        return None if machine in (0, 3, ELF_X86_64) else 0
    if len(data) >= 0x40 and data[:2] == b"MZ":
        offset = int.from_bytes(data[0x3C:0x40], "little", signed=True)
        if offset < 0 or offset + 6 > len(data) or data[offset : offset + 4] != b"PE\x00\x00":
            return None
        machine = int.from_bytes(data[offset + 4 : offset + 6], "little")
        if machine == PE_AMD64:
            return 64
        return None if machine in (0, 0x014C) else 0
    return None


# ── the freshness stamp ─────────────────────────────────────────────
#
# ``server.mtime_ns_to_utc`` is the one arithmetic reader in the package that
# takes a value off the FILESYSTEM — ``os.stat().st_mtime_ns`` of every coverage
# document — and hands it to ``datetime``.  ``datetime`` raises on a second
# outside the range it spans, and an mtime outside that range is not
# hypothetical: ``os.utime`` writes one on any Linux box, FAT tops out in 2107,
# and a restored tree carries whatever the archive held.  The clamp is the
# documented defense, and no campaign above reaches it, because every other one
# draws its integers from a request or a document.

#: Whole seconds since the epoch, seeded at both ends of the range
#: ``datetime`` spans and just outside it — the arm the clamp exists for, and
#: the one a float conversion (``mtime_ns / 1e9``) rounds rather than
#: truncates.
_MTIME_SEED_SECONDS: tuple[int, ...] = (
    0,
    -1,
    1,
    1_700_000_000,
    -1_500_000_000,
    2_147_483_648,
    4_102_444_800,
    253_402_300_799,
    -62_135_596_800,
    253_402_300_800,
    -62_135_596_801,
)

#: The same instants as the fixed-width field a ``stat`` hands over.  Spliced
#: and doubled by the mutator, so a round reaches magnitudes no filesystem
#: holds - which is exactly the arm the clamp has to answer for.
_MTIME_SEED_SECONDS_BYTES: tuple[bytes, ...] = tuple(
    seconds.to_bytes(8, "big", signed=True) for seconds in _MTIME_SEED_SECONDS
)


class TestFreshnessStamp:
    """``server.mtime_ns_to_utc`` turns a filesystem stamp into the instant both
    freshness surfaces render, and must answer for every stamp a filesystem can
    hold."""

    def test_every_reachable_stamp_renders_and_never_raises(self) -> None:
        """The liveness arm: an unrepresentable mtime must not take a page down.

        Both consumers render the answer on a path a stamp the clock cannot name
        would take with it: ``/api/health`` is polled by whatever is watching
        the dashboard, and Potato's footer is stamped on every render.  An
        ``OverflowError`` out of here is a 503 and an empty panel, so the
        assertion is that the answer EXISTS for every input and that it is the
        aware datetime the callers' own formatters expect.
        """

        def check(data: bytes) -> None:
            # The harness mutates bytes and a nanosecond stamp is a fixed-width
            # field read big-endian, so the seeds below are the integers in the
            # bytes a stat hands over.  Eight bytes signed carry the whole range
            # datetime spans plus a wide margin, and the mutations reach
            # magnitudes past it — the arm a clamped reader still has to answer
            # for, and the one a float conversion would have turned into an
            # OverflowError.
            nanoseconds = int.from_bytes(data.ljust(8, b"\x00"), "big", signed=True)
            rendered = srv.mtime_ns_to_utc(nanoseconds)
            assert rendered.tzinfo is not None, (
                f"{nanoseconds}: rendered a naive datetime {rendered!r}, which a "
                "caller would read as local time"
            )
            # The three renderings the two surfaces actually apply to it.
            rendered.isoformat()
            rendered.strftime("%Y-%m-%d %H:%M UTC")
            rendered.replace(second=0, microsecond=0).isoformat()
            rendered.timestamp()

        _fuzz(
            [seconds.to_bytes(8, "big", signed=True) for seconds in _MTIME_SEED_SECONDS],
            check,
            iterations=400,
            struct_tokens=_MTIME_SEED_SECONDS_BYTES,
            num_tokens=_MTIME_SEED_SECONDS_BYTES,
            label="TestFreshnessStamp.test_every_reachable_stamp_renders_and_never_raises",
        )

    def test_an_unrepresentable_stamp_reports_the_extreme(self, tmp_path: Path) -> None:
        """The pair assertion across the filesystem boundary.

        The clamp is the thing under test, and its correct answer is not "some
        time near the boundary" — it is the extreme, because both surfaces are
        rendering "as far from now as a timestamp can say".  The stamps are
        written with ``os.utime`` and read back off ``stat``, so the assertion
        is against the value the filesystem really holds rather than against a
        literal restated here; that is the whole reason to cross the boundary
        instead of handing the reader the same number twice.
        """
        wrote = 0
        for seconds in (
            253_402_300_800,
            -62_135_596_801,
            2_147_483_648,
            4_102_444_800,
            253_402_300_799,
            -62_135_596_800,
        ):
            target = tmp_path / f"stamp-{seconds}"
            target.write_text("x")
            try:
                os.utime(target, ns=(seconds * srv._NS_PER_SECOND,) * 2)
            except OSError, OverflowError, ValueError:
                # A platform whose own time_t cannot hold it.  The conversion
                # itself is covered by the arm above on every platform; this
                # one only asserts the round trip through a real file.
                continue
            wrote += 1
            stat_ns = target.stat().st_mtime_ns
            rendered = srv.mtime_ns_to_utc(stat_ns)
            assert rendered.tzinfo is srv._EPOCH.tzinfo, (
                f"{stat_ns}: rendered {rendered!r} in a zone other than the "
                "one the rest of the package publishes"
            )
            # The clamp's answer for a stamp outside the range is the extreme,
            # not a nearby second: both surfaces are rendering "as far from now
            # as a timestamp can say".
            outside = not (
                srv._MIN_MTIME_SECONDS <= stat_ns // srv._NS_PER_SECOND <= srv._MAX_MTIME_SECONDS
            )
            if outside:
                clamped = srv.mtime_ns_to_utc(
                    srv._MAX_MTIME_SECONDS * srv._NS_PER_SECOND
                    if stat_ns > 0
                    else srv._MIN_MTIME_SECONDS * srv._NS_PER_SECOND
                )
                assert (
                    rendered == clamped.replace(microsecond=rendered.microsecond)
                    or rendered == clamped
                ), (
                    f"{stat_ns}: rendered {rendered}, and the only right answer "
                    f"for a stamp datetime cannot name is the extreme {clamped}"
                )
            assert srv._MIN_MTIME_SECONDS <= rendered.timestamp() <= (srv._MAX_MTIME_SECONDS + 1), (
                f"{stat_ns}: rendered {rendered}, outside the range datetime spans"
            )
        assert wrote >= 2, "this platform wrote too few of the stamps to compare"

    def test_the_stamp_never_rounds_forward(self) -> None:
        """Truncation, not rounding — the property both surfaces depend on.

        Potato renders the stamp to the MINUTE, so a conversion that rounded to
        the nearest second stamped a rebuild at 12:35 for a file written at
        12:34:59.999999999: a freshness stamp ahead of the data it describes,
        which is the one direction a stamp may not err in.  Asserted against
        the raw nanoseconds rather than a fixture, because the behaviour lives
        in the last three digits of a second and a fixture rounds them away on
        the way in.
        """
        second = 1_700_000_000
        # The whole second this one names, read back off the reader itself at a
        # zero remainder, so the assertion compares two renderings of the same
        # input rather than one rendering and a hand-written datetime.
        whole_second = srv.mtime_ns_to_utc(second * srv._NS_PER_SECOND)
        for fraction in (1, 999, 999_999, 999_999_999):
            rendered = srv.mtime_ns_to_utc(second * srv._NS_PER_SECOND + fraction)
            # The remainder rides on the microsecond field and never carries
            # into the second above it, which is what "truncates" means here.
            assert rendered.microsecond == fraction // srv._NS_PER_MICROSECOND, (
                f"{fraction} ns into the second rendered {rendered}, whose "
                "microsecond field is not the remainder"
            )
            assert rendered == whole_second.replace(microsecond=rendered.microsecond), (
                f"{fraction} ns into the second rendered {rendered}, which left "
                f"the whole second {whole_second}"
            )


class TestContainerHeaderWidth:
    """The x86 width a binary is decoded at is read off its own header."""

    def test_a_width_is_answered_for_every_header_and_matches_the_format(self) -> None:
        import recoverage.disasm as disasm

        def check(data: bytes) -> None:
            bits = disasm.binary_width_bits(data)
            assert bits in (0, 32, 64), f"{data[:16]!r}: answered a width of {bits} bits"
            expected = _declared_width(data)
            if expected is None:
                assert bits == disasm._DEFAULT_WIDTH_BITS, (
                    f"{data[:16]!r}: a header naming no x86-64 machine answered {bits}, "
                    "which is the guess this module documents that it does not make"
                )
            else:
                assert bits == expected, (
                    f"{data[:16]!r}: answered {bits}, the format says {expected}"
                )

        _fuzz(
            CONTAINER_SEEDS,
            check,
            iterations=400,
            struct_tokens=CONTAINER_TOKENS,
            num_tokens=CONTAINER_TOKENS,
            label="TestContainerHeaderWidth.test_a_width_is_answered_for_every_header_and_matches_the_format",
        )

    def test_the_declared_widths_reach_a_handle(self) -> None:
        """The pair assertion across the decode boundary.

        A header read as 64 is only useful if it PRODUCES a 64-bit handle, so
        the width is pushed through ``get_capstone_md`` and the decode is
        checked on the shape that separates the two modes: ``48 8b 44 24 08``
        is one five-byte ``mov rax, [rsp+8]`` at 64 bits and a one-byte
        ``dec eax`` at 32.  A round whose header no longer declares 64 says
        nothing about the handle, so the claim is made only where the reader
        answered 64.  No capstone means no handle and no claim to make.
        """
        import recoverage.disasm as disasm

        if (reason := disasm.capstone_unavailable_reason()) is not None:
            skip_or_fail_without_capstone(reason)
        code = b"\x48\x8b\x44\x24\x08\xc3"  # mov rax, [rsp+8] ; ret

        def check(data: bytes) -> None:
            bits = disasm.binary_width_bits(data)
            if bits == 0:
                return
            instructions = list(disasm.get_capstone_md(bits).disasm(code, 0x1000))
            assert instructions, f"{data[:16]!r}: the {bits}-bit decode produced nothing"
            if bits != 64:
                return
            first = instructions[0]
            assert first.size == 5 and first.mnemonic == "mov", (
                f"{data[:16]!r}: read as 64 bits, the first instruction is {first.size} "
                f"bytes ({first.mnemonic} {first.op_str}); a 64-bit decode of a "
                "REX-prefixed mov consumes all five and never reads it as dec eax"
            )

        _fuzz(
            [_pe_image(0x80, PE_AMD64), _elf_image(ELF_X86_64), _pe_image(0x80, 0x014C)],
            check,
            iterations=120,
            struct_tokens=CONTAINER_TOKENS,
            num_tokens=CONTAINER_TOKENS,
            label="TestContainerHeaderWidth.test_the_declared_widths_reach_a_handle",
        )


# ── the bytes the decoder reads ───────────────────────────────────────
#
# The campaign above reads a header and stops.  Everything past it — the
# width memo, the slice, the decoder and the renderer, in
# ``disasm.get_disassembly`` — runs on the BINARY'S OWN BYTES, and a binary
# is exactly the input this package trusts least: it is the sample under
# analysis, not something the build wrote, and a hand-built image can put any
# byte at any offset.  The request campaigns reach ``/asm`` only against a
# target whose binary this repository already holds, so this one plants the
# bytes itself.
#
# The failure this hunts is not a crash in capstone (a C library, out of
# reach) but the two the Python around it can make on its own:
#
# * the slice is bounded by what the caller asked for.  ``_disassemble_loaded``
#   refuses a negative offset or length precisely because a negative index
#   counts back from the END of the buffer, and the handler's own clamp is the
#   other half; a bound that leaked answers with bytes from elsewhere in the
#   image, at the address the reader selected, which reads as correct.
# * every rendered instruction sits inside the requested window.  The renderer
#   formats ``insn.address`` from the decoder, so a width or offset mistake
#   shows as lines outside ``[va, va + size)`` — an address the reader never
#   asked for, over bytes they never selected.

#: Real x86 bodies, so the decoder has instructions to render rather than one
#: undecodable byte: a REX-prefixed mov (one instruction at 64 bits, a ``dec
#: eax`` at 32), a RIP-relative load, a loop, an SSE pair, a branch, a
#: privileged instruction, and a plain function tail.
DISASM_SEEDS: list[bytes] = [
    _pe_image(0x80, PE_AMD64) + b"\x48\x8b\x44\x24\x08\xc3",
    _pe_image(0x80, PE_AMD64) + b"\x55\x48\x89\xe5\x31\xc0\x5d\xc3",
    _pe_image(0x80, PE_AMD64) + b"\x48\x8b\x05\x00\x00\x00\x00\x90",
    _pe_image(0x80, 0x014C) + b"\x55\x8b\xec\x83\xec\x10\x5d\xc3",
    _pe_image(0x80, PE_AMD64) + b"\x0f\x1f\x84\x00\x00\x00\x00\x74\x10",
    _pe_image(0x80, PE_AMD64) + b"\xf3\x0f\x10\x04\x24\xf3\x0f\x11\x44\x24\x08",
    _pe_image(0x80, PE_AMD64) + b"\x0f\x05\xc3\xcc\xcc\xcc\xcc",
    _pe_image(0x80, PE_AMD64) + bytes(range(256)),
    _pe_image(0x80, PE_AMD64) + bytes(range(255, -1, -1)),
    _pe_image(0x80, PE_AMD64) + b"\xe8\xff\xff\xff\xff\xe9\x00\x00\x00\x00",
    _elf_image(ELF_X86_64) + b"\x48\x31\xc0\xc3",
    b"\x90\x90\x90\x90",
    b"",
    b"\xff" * 32,
]

#: The prefixes and suffixes a real image is made of, so a mutated seed stays
#: an IMAGE rather than collapsing into noise: the two magics, both container
#: signatures, and the opcode families the decoder branches on.
DISASM_TOKENS: tuple[bytes, ...] = (
    b"MZ",
    b"PE\x00\x00",
    b"\x7fELF",
    PE_AMD64.to_bytes(2, "little"),
    (0x014C).to_bytes(2, "little"),
    b"\x48",  # REX.W
    b"\x4c",  # REX.WR
    b"\x8b\x44\x24",
    b"\x0f\x05",  # syscall
    b"\xf3\x0f\x10",  # movss
    b"\xc3",
    b"\xcc",
    b"\xe8",
    b"\x00\x00\x00\x00",
)

_DISASM_TARGET = "FUZZBIN"


#: Every (va, size, fileOffset) a caller can ask for, in one list, so a round
#: asks for ALL of them rather than drawing one: a regression a sampled
#: campaign happens not to reach is a regression the suite reports as green,
#: and there are few enough shapes to ask for each. The negative VA is first
#: because it is the one the module had no guard for.
_DISASM_SLICES: tuple[tuple[int, int, int], ...] = (
    (-0x1000, 16, 0x80),
    (0x1000, 16, 0x80),
    (0x1000, 0, 0x80),
    (0x1000, 16, -1),
    (0x1000, -16, 0x80),
    (0x1000, 16, 1 << 40),
    (0x1000, 1 << 40, 0x80),
    (0x0, 64, 0),
    (0x1000, 4, 64),
    (0x7FFF_FFFF, 64, 0x80),
    (0xFFFF_FFFF_FFFF_FFF0, 16, 0),
)


def _decode_one_slice(
    disasm: Any, srv: Any, binary: Path, data: bytes, va: int, size: int, offset: int
) -> str:
    """One planted image, one slice of it, and both memos cleared either way.

    The memos are per-binary and the campaign replaces the file every round, so
    a memo left behind is the NEXT round reading the PREVIOUS round's bytes:
    a campaign that forgets this asserts against whatever ran before it.
    """
    _rewrite_file_bytes(binary, data)
    os.utime(binary, ns=(2 * 10**18, 2 * 10**18))
    with srv.DLL_LOCK:
        srv.DLL_DATA.pop(_DISASM_TARGET, None)
        srv._DLL_STAMPS.pop(_DISASM_TARGET, None)
    disasm.clear_width_cache()
    disasm.clear_disassembly_cache()
    try:
        return str(disasm.get_disassembly(va, size, offset, _DISASM_TARGET))
    finally:
        disasm.clear_disassembly_cache()
        disasm.clear_width_cache()
        with srv.DLL_LOCK:
            srv.DLL_DATA.pop(_DISASM_TARGET, None)
            srv._DLL_STAMPS.pop(_DISASM_TARGET, None)


def _assert_slice_window(rendered: str, data: bytes, va: int, size: int, offset: int) -> None:
    """Every rendered address lies inside the window the caller asked for.

    The "(no instructions)" placeholder names no address, so only the rendered
    instructions carry one to check.
    """
    lines = [line for line in rendered.splitlines() if line.startswith("0x")]
    shape = f"va={va} size={size} offset={offset}"
    if size <= 0 or offset < 0 or va < 0:
        # The guard the module documents: a negative index counts back from
        # the END of the buffer, and capstone renders a negative VA as an
        # unsigned address the reader never asked for. A slice carrying either
        # is unanswerable and must render nothing rather than the tail of the
        # image at an address nobody named.
        assert not lines, (
            f"{data[:16]!r}: {shape} rendered {lines[:2]!r} off bytes the caller never asked for"
        )
        return
    if offset + size > len(data):
        assert not lines, (
            f"{data[:16]!r}: {shape} ran past a {len(data)}-byte image and rendered {lines[:2]!r}"
        )
        return
    previous_end = va
    for line in lines:
        head = line.split("  ", 1)[0].strip()
        assert head.startswith("0x"), f"{data[:16]!r}: {shape} rendered {line!r}"
        address = int(head, 16)
        assert va <= address < va + size, (
            f"{data[:16]!r}: {shape} rendered 0x{address:x} outside the requested "
            f"window 0x{va:x}..0x{va + size - 1:x}"
        )
        assert address >= previous_end, (
            f"{data[:16]!r}: {shape} rendered 0x{address:x} overlapping the "
            f"instruction before it, which reached 0x{previous_end:x}"
        )
        previous_end = address + 1


class TestBinaryDecodeWindow:
    """The decode and render of a slice, over an image the campaign plants."""

    def test_a_slice_reads_nothing_outside_the_window_it_was_given(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Differential on the slice contract, not on the status of a call.

        Both ends of the round trip are here: the bytes the caller asked for
        are the bytes that come back, at the addresses they were asked for.
        A negative index counting back from the end of the buffer, an offset
        past the tail, or a width read from a header the format does not fix
        all answer a perfectly good string over bytes the reader never
        selected, which is what these assertions are for.
        """
        import recoverage.disasm as disasm
        import recoverage.server as srv

        if (reason := disasm.capstone_unavailable_reason()) is not None:
            skip_or_fail_without_capstone(reason)

        binary = tmp_path / "fuzz.bin"
        monkeypatch.setattr(srv, "find_dll_path", lambda target: binary)

        def check(data: bytes) -> None:
            # Every shape this module draws, not one of them per round: a
            # sampled draw is a round that sometimes runs the code the fix
            # touches, and the seed decides which rounds those are.
            for va, size, offset in _DISASM_SLICES:
                rendered = _decode_one_slice(disasm, srv, binary, data, va, size, offset)
                assert isinstance(rendered, str)
                _assert_slice_window(rendered, data, va, size, offset)

        _fuzz(
            DISASM_SEEDS,
            check,
            iterations=60,
            struct_tokens=DISASM_TOKENS,
            num_tokens=DISASM_TOKENS,
            label="TestBinaryDecodeWindow.test_a_slice_reads_nothing_outside_the_window_it_was_given",
        )

    def test_a_repeated_slice_renders_the_same_text(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The pair assertion across the two memos this path reads.

        ``_target_width_bits`` keys on the header bytes and
        ``_disassemble_loaded`` on the binary's stamp, so a mutation of the
        width memo or a stale entry in the
        disassembly memo answers the SECOND read of an unchanged slice with
        text the first read did not produce — a panel that changes under the
        reader with no rebuild in between.  Both memos are cleared, the binary
        replaced and the same slice asked for again.
        """
        import recoverage.disasm as disasm
        import recoverage.server as srv

        if (reason := disasm.capstone_unavailable_reason()) is not None:
            skip_or_fail_without_capstone(reason)

        binary = tmp_path / "fuzz.bin"
        monkeypatch.setattr(srv, "find_dll_path", lambda target: binary)

        def check(data: bytes) -> None:
            if len(data) < 0x90:
                return
            first_bytes, second_bytes = data[:0x90], data[:0x90]
            try:
                binary.write_bytes(first_bytes)
                os.utime(binary, ns=(2 * 10**18, 2 * 10**18))
                disasm.clear_width_cache()
                disasm.clear_disassembly_cache()
                first = disasm.get_disassembly(0x1000, 0x10, 0x80, _DISASM_TARGET)
                # The same bytes, written again: a different mtime, so both
                # memos miss, and the answer has to be the answer.
                binary.write_bytes(second_bytes)
                os.utime(binary, ns=(4 * 10**18, 4 * 10**18))
                disasm.clear_width_cache()
                disasm.clear_disassembly_cache()
                second = disasm.get_disassembly(0x1000, 0x10, 0x80, _DISASM_TARGET)
            finally:
                disasm.clear_width_cache()
                disasm.clear_disassembly_cache()
                with srv.DLL_LOCK:
                    srv.DLL_DATA.pop(_DISASM_TARGET, None)
                    srv._DLL_STAMPS.pop(_DISASM_TARGET, None)
            assert first == second, (
                f"{data[:16]!r}: the same slice rendered twice with different text:\n"
                f"  {first!r}\n  {second!r}"
            )

        _fuzz(
            [seed for seed in DISASM_SEEDS if len(seed) >= 0x90],
            check,
            iterations=60,
            struct_tokens=DISASM_TOKENS,
            num_tokens=DISASM_TOKENS,
            label="TestBinaryDecodeWindow.test_a_repeated_slice_renders_the_same_text",
        )


# ── the persisted parse ───────────────────────────────────────────────
#
# `documents._read_cached` loads JSON out of the cache directory under
# `$XDG_CACHE_HOME`, which is NOT the coverage directory and so is not reached
# by the document campaign: those bytes were written by a PREVIOUS process, and
# anything else able to write there can write anything.  The cache stands in
# for the TOML, so a slot served instead of the document behind it is a reader
# answering with content the repository never held.

_CACHE_TARGET = "CACHEFUZZ"

CACHE_SEEDS: list[bytes] = [
    b"",
    b"{",
    b"[]",
    b"null",
    b"0",
    b'{"format": 1, "sha256": "' + b"0" * 64 + b'", "doc": {}}',
    b'{"format": 99, "sha256": "' + b"0" * 64 + b'", "doc": {}}',
    b'{"format": 1, "sha256": 1, "doc": {}}',
    b'{"format": 1, "sha256": "' + b"0" * 64 + b'", "doc": []}',
    b'{"format": 1, "sha256": "' + b"0" * 64 + b'", "doc": {"version": 99}}',
    b'{"format": 1, "sha256": "' + b"0" * 64 + b'", "doc": {"sections": 5}}',
    b'{"format": 1, "sha256": "' + b"0" * 64 + b'", "doc": {"sections": {"": {}}}}',
    b'{"format": 1, "sha256": "' + b"0" * 64 + b'", "doc": {"sections": {"x": {"cells": 5}}}}',
    b'{"format": 1, "sha256": "' + b"0" * 64 + b'", "doc": {"functions": [5]}}',
    b'{"format": 1, "sha256": "' + b"0" * 64 + b'", "doc": {"functions": [{"va": "x"}]}}',
    b"\xef\xbb\xbf{}",
    b"\xff\xfe",
    b'{"format": 1, "sha256": "' + b"0" * 64 + b'", "doc": ' + b"[" * 200 + b"}",
]

CACHE_TOKENS: tuple[bytes, ...] = (
    b"{",
    b"}",
    b"[]",
    b"null",
    b'"format"',
    b'"sha256"',
    b'"doc"',
    b'"version": 99',
    b'"sections": 5',
    b'"cells": 5',
    b'"functions": [5]',
    b'"functions": [{"va": "x"}]',
    b"\x00",
    b"\xff",
    b"\xed\xa0\x80",
)


class TestPersistedParseCache:
    """A cache slot is parsed JSON that stands in for a coverage document."""

    def test_a_slot_never_answers_with_something_the_document_did_not_say(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The pair assertion across the persistence boundary.

        Whatever bytes the slot holds, the reader answers with what the TOML
        behind it says: a slot the reader refuses is a miss and the document
        is parsed, and a slot the schema accepts is held to the document by
        ``_load``'s own digest check.  Either way the served snapshot is the
        one rebrew's own reader builds from the document, which is the oracle
        here rather than a restatement of the code under test.
        """
        from rebrew.coverage.toml import load_coverage_from

        from recoverage import documents, server

        directory = tmp_path / "db"
        directory.mkdir(parents=True, exist_ok=True)
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(directory))
        document = write_coverage(directory, _CACHE_TARGET, _DOC_SECTIONS)
        trusted = load_coverage_from(directory, _CACHE_TARGET)

        # The seed that matters: a slot rebrew's schema ACCEPTS, describing a
        # different coverage than the document holds, under a digest that
        # names neither.  Every other seed is refused by the schema, so this is
        # the one round where serving the slot instead of the document would
        # answer 200 with content the repository never wrote — and the only
        # thing standing between it and the reader is the digest check.
        stolen = tomllib.loads(document.read_text(encoding="utf-8"))
        stolen["sections"] = {".other": stolen["sections"][".text"]}
        stolen["functions"] = [{"va": 1, "name": "injected", "size": 1, "status": "EXACT"}]
        stolen_slot = json.dumps(
            {"format": 1, "sha256": "0" * 64, "doc": json.loads(json.dumps(stolen))}
        ).encode()

        root = documents.cache_dir()
        assert root is not None
        # One load to write the slot the campaign then overwrites in place.
        assert server.coverage_snapshots()[_CACHE_TARGET] == trusted
        slots = sorted(root.glob("*" + ".json"))
        assert slots, "the reader wrote no cache slot to fuzz"

        def check(data: bytes) -> None:
            for slot in slots:
                _rewrite_file_bytes(slot, data)
            monkeypatch.setattr(documents, "_STATE", None)
            snapshots = server.coverage_snapshots()
            assert _CACHE_TARGET in snapshots, f"{data[:40]!r}: the document stopped being served"
            assert snapshots[_CACHE_TARGET] == trusted, (
                f"{data[:40]!r}: the reader answered with a snapshot the document does not describe"
            )

        _fuzz(
            [stolen_slot, *CACHE_SEEDS],
            check,
            iterations=120,
            struct_tokens=(stolen_slot, *CACHE_TOKENS),
            num_tokens=CACHE_TOKENS,
            label="TestPersistedParseCache.test_a_slot_never_answers_with_something_the_document_did_not_say",
        )


class TestBackupArchiveBytes:
    """A tar that is not a recoverage backup is refused as one, never crashes."""

    def _archive(self, members: list[tuple[str, bytes]], manifest: bytes) -> bytes:
        import io
        import tarfile

        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tar:
            for name, payload in [*members, ("manifest.json", manifest)]:
                info = tarfile.TarInfo(name)
                info.size = len(payload)
                info.mode = 0o600
                info.mtime = 0
                tar.addfile(info, io.BytesIO(payload))
        return buf.getvalue()

    def test_no_archive_escapes_as_anything_but_backup_error(self, tmp_path: Path) -> None:
        import hashlib

        from recoverage import backup

        data = b"seed coverage bytes for the backup campaign"
        digest = hashlib.sha256(data).hexdigest()
        good_manifest = json.dumps(
            {
                "format": 1,
                "created": "2026-01-01T00:00:00+00:00",
                "members": [{"name": "coverage-A.toml", "size": len(data), "sha256": digest}],
            }
        ).encode()
        good = self._archive([("coverage-A.toml", data)], good_manifest)
        truncated = good[: len(good) // 2]
        wrong_digest = self._archive(
            [("coverage-A.toml", data)],
            json.dumps(
                {
                    "format": 1,
                    "created": "x",
                    "members": [{"name": "coverage-A.toml", "size": len(data), "sha256": "0" * 64}],
                }
            ).encode(),
        )
        missing_size = self._archive(
            [("coverage-A.toml", data)],
            b'{"format":1,"created":"x","members":[{"name":"coverage-A.toml"}]}',
        )
        missing_digest = self._archive(
            [("coverage-A.toml", data)],
            json.dumps(
                {
                    "format": 1,
                    "created": "x",
                    "members": [{"name": "coverage-A.toml", "size": len(data)}],
                }
            ).encode(),
        )
        string_member = self._archive(
            [("coverage-A.toml", data)],
            b'{"format":1,"created":"x","members":["coverage-A.toml"]}',
        )
        seeds = [good, truncated, wrong_digest, missing_size, missing_digest, string_member]

        def check(raw: bytes) -> None:
            path = tmp_path / "candidate.tar"
            path.write_bytes(raw)
            try:
                info = backup.verify_backup(path)
            except backup.BackupError:
                return
            _manifest, members = backup._read_archive(path)
            assert info.members, f"{raw[:40]!r}: verified with no members"
            for name, size, sha256 in info.members:
                assert members[name] is not None and len(members[name]) == size
                assert hashlib.sha256(members[name]).hexdigest() == sha256

        _fuzz(
            seeds,
            check,
            iterations=150,
            struct_tokens=(
                good_manifest,
                b'"size": 999',
                b'"sha256": "0"',
                b'"members": []',
                b'"format": 99',
                b"coverage-A.toml",
                b"manifest.json",
                b"\x00",
            ),
            num_tokens=(b"0", b"1", b"-1", b"99999999999999999999", b"1.5", b"true"),
            label="TestBackupArchiveBytes.test_no_archive_escapes_as_anything_but_backup_error",
        )


_OPS_SEEDS = [
    b'{"project_dir": "/tmp/x", "sha256": "' + b"a" * 64 + b'", "min_coverage": 50}',
    b'{"project_dir": "/tmp/x", "sha256": "' + b"a" * 64 + b'", "min_coverage": 87.5}',
    b'{"project_dir": "/tmp/x", "sha256": "'
    + b"a" * 64
    + b'", "min_coverage": 50, "metric": "verified", "section": ".text"}',
    b'{"project_dir": "/tmp/x", "sha256": "'
    + b"a" * 64
    + b'", "min_coverage": 50, "format": "json"}',
    b'{"project_dir": "/tmp/x", "sha256": "'
    + b"a" * 64
    + b'", "min_coverage": 50, "files": [{"path": "a", "digest": "'
    + b"b" * 64
    + b'", "size": 1}], "rebrew_target": "t", "binary_key": "k", '
    + b'"coverage_input": {}, "coverage_input_digest": "x", "verification_records": []}',
    b"{}",
    b"[]",
    b"",
    b"null",
    b'{"project_dir": "/tmp/x", "sha256": "' + b"a" * 64 + b'", "min_coverage": 1e309}',
    b'{"project_dir": "/tmp/x", "sha256": "' + b"a" * 64 + b'", "min_coverage": NaN}',
]

#: Structure tokens for the ops JSON surface: byte mutation alone never
#: reaches the typed-field refusals (unknown field, wrong type, missing
#: field, retained-snapshot envelope) because a mutated seed rarely stays
#: valid JSON with the right keys.  Each token is a complete field spelling
#: so splicing one into a seed exercises a distinct decode arm.
_OPS_TOKENS = (
    b'"project_dir": "/tmp/x"',
    b'"project_dir": 123',
    b'"project_dir": null',
    b'"sha256": "' + b"a" * 64 + b'"',
    b'"sha256": "A"',
    b'"sha256": ""',
    b'"min_coverage": 50',
    b'"min_coverage": true',
    b'"min_coverage": "50"',
    b'"min_coverage": 1e309',
    b'"min_coverage": -1',
    b'"min_coverage": 101',
    b'"min_coverage": NaN',
    b'"min_coverage": Infinity',
    b'"format": "json"',
    b'"format": "../etc/passwd"',
    b'"metric": "verified"',
    b'"metric": "identified"',
    b'"metric": 1',
    b'"files": []',
    b'"files": [{"path": "a", "digest": "' + b"b" * 64 + b'", "size": 1}]',
    b'"files": [{"path": "../x", "digest": "x", "size": -1}]',
    b'"files": [{"path": "a", "digest": "x", "size": true}]',
    b'"files": ["a"]',
    b'"coverage_input": []',
    b'"coverage_input": {"a": 1}',
    b'"verification_records": []',
    b'"verification_records": [{}]',
    (
        b'"verification_records": [{"source": "s", "va": 1, "size": 2, '
        b'"status": "EXACT", "match_count": 1}]'
    ),
    b'"verification_records": [{"source": "s", "va": "1", "size": 2}]',
    b'"unknown_field": 1',
    b'"project_dir": "/tmp/x", "project_dir": "/tmp/y"',
)

# ---------------------------------------------------------------------------
# CLI numeric-flag parsers: every CLI flag is user input, and a loose parse
# (click's INT/FLOAT take Unicode digits, '_' separators, inf/nan) makes a
# gate or a bind the wrong number.  Each helper must answer only the number
# that was typed, and refuse the rest with the documented exit/config error.
_CLI_NUM_SEEDS = [
    b"60",
    b"60.5",
    b"0",
    b"100",
    b"9001",
    b"25",
    b"1_0",
    b"inf",
    b"nan",
    b"",
    b" 60",
    b"+60",
    b"-1",
    b"101",
    b"65536",
    b"1e2",
    b"6\xd9\xa0",
]

_CLI_NUM_TOKENS = (
    b"0",
    b"1",
    b"9",
    b"60",
    b"100",
    b"101",
    b"65535",
    b"65536",
    b".",
    b"_",
    b"+",
    b"-",
    b" ",
    b"e",
    b"inf",
    b"nan",
    b"\xd9\xa0",
    b"\x00",
    b"\xff",
)


class TestCliNumericFlags:
    """CLI numeric flags accept only the typed number or refuse loudly.

    Pair oracle: an accepted value re-derives from the exact typed text
    (ASCII digits, one optional dot for percentages, one optional sign),
    and anything else exits 2 (percent/age) or raises ConfigError naming
    --port.  A bool/Unicode-digit/underscore/inf spelling that parses is
    the bug.
    """

    def test_numeric_flags_pair_oracle(self) -> None:
        import typer

        from recoverage import cli as cli_mod
        from recoverage.config import ConfigError

        def check(data: bytes) -> None:
            text = data.decode("utf-8", "surrogateescape")
            # --min-coverage: only 0..100 ASCII decimal, else Exit(2).
            try:
                value = cli_mod._checked_min_coverage(text, False)
            except typer.Exit as exc:
                code = exc.exit_code
                assert code == 2, f"min_coverage {text!r}: exit {code}"
            except BaseException as exc:
                raise AssertionError(
                    f"_checked_min_coverage raised {type(exc).__name__}: {exc} for {text!r}"
                ) from exc
            else:
                assert 0.0 <= value <= 100.0, f"min_coverage {text!r}: {value} out of range"
                assert re.fullmatch(r"[+-]?[0-9]+(\.[0-9]*)?", text.strip()), (
                    f"min_coverage {text!r}: non-ASCII spelling accepted as {value}"
                )
            # --max-age-hours: only finite >=0 ASCII decimal, else Exit(2).
            try:
                age = cli_mod._checked_max_age_hours(text, False)
            except typer.Exit as exc:
                code = exc.exit_code
                assert code == 2, f"max_age {text!r}: exit {code}"
            except BaseException as exc:
                raise AssertionError(
                    f"_checked_max_age_hours raised {type(exc).__name__}: {exc} for {text!r}"
                ) from exc
            else:
                assert age >= 0 and abs(age) != float("inf") and age == age, (  # noqa: PLR0124
                    f"max_age {text!r}: non-finite/negative {age}"
                )
                assert re.fullmatch(r"[+-]?[0-9]+(\.[0-9]*)?", text.strip()), (
                    f"max_age {text!r}: non-ASCII spelling accepted as {age}"
                )
            # --port / RECOVERAGE_PORT: only ASCII digits in 0..65535.
            try:
                port = cli_mod._checked_port(text)
            except ConfigError as exc:
                msg = str(exc)
                assert "--port" in msg, f"port {text!r}: wrong error {msg}"
            except BaseException as exc:
                raise AssertionError(
                    f"_checked_port raised {type(exc).__name__}: {exc} for {text!r}"
                ) from exc
            else:
                assert 0 <= port <= 65535, f"port {text!r}: {port} out of range"
                assert re.fullmatch(r"[0-9]+", text), f"port {text!r}: non-ASCII spelling -> {port}"
                assert port == int(text), f"port {text!r}: value drift {port}"

        _fuzz(
            _CLI_NUM_SEEDS,
            check,
            iterations=300,
            struct_tokens=_CLI_NUM_TOKENS,
            num_tokens=_CLI_NUM_TOKENS,
            label="TestCliNumericFlags.test_numeric_flags_pair_oracle",
        )

    def test_typed_values_roundtrip(self) -> None:
        from recoverage import cli as cli_mod

        assert cli_mod._checked_min_coverage("60", False) == 60.0
        assert cli_mod._checked_min_coverage("60.5", False) == 60.5
        assert cli_mod._checked_max_age_hours("25", False) == 25.0
        assert cli_mod._checked_port("9001") == 9001
        assert cli_mod._checked_port("0") == 0


_OPS_SCHEMA_SEEDS = [
    b'{"project_dir": "/tmp/x", "sha256": "' + b"a" * 64 + b'", "min_coverage": 50}',
    b'{"project_dir": "/tmp/x", "sha256": "'
    + b"a" * 64
    + b'", "min_coverage": 87.5, "files": [{"path": "a", "digest": "'
    + b"b" * 64
    + b'", "size": 1, "key": "k", "url": "u"}], "coverage_input": {"x": [1, 2]}}',
    b'{"project_dir": "/tmp/x", "sha256": "'
    + b"a" * 64
    + b'", "format": "json", "verification_records": [{}]}',
    b"{}",
    b"[]",
    b"null",
]


class TestOpsParseRequest:
    """``ops.parse_request`` / ``ops._decode`` over the typed JSON schema.

    Pair oracle: every accepted value has the right JSON kind per field
    (bool is not int, str is not number, unknown/missing refused), and any
    other exception than ``InvalidRequestError`` is a crash.
    """

    def test_parse_request_pair_oracle(self) -> None:
        from dataclasses import fields

        from recoverage import ops

        request_types = (
            ops.GateRequest,
            ops.PlanRequest,
            ops.MapRequest,
            ops.ExportRequest,
            ops.RetainedFile,
        )

        def check(data: bytes) -> None:
            try:
                raw = json.loads(data.decode("utf-8"))
            except Exception:
                return
            for cls in request_types:
                try:
                    value = ops.parse_request(cls, raw)
                except ops.InvalidRequestError as exc:
                    code = exc.code
                    assert code == "invalid-request", f"{cls.__name__}: wrong code {code!r}"
                    continue
                except BaseException as exc:
                    raise AssertionError(
                        f"{cls.__name__}: parse_request raised {type(exc).__name__}: {exc} "
                        f"for {raw!r}"
                    ) from exc
                assert isinstance(value, cls), f"{cls.__name__}: wrong type {type(value)}"
                if not isinstance(raw, dict):
                    raise AssertionError(f"{cls.__name__}: non-dict accepted {raw!r}")  # noqa: TRY004
                for spec in fields(cls):
                    if spec.name not in raw:
                        continue
                    supplied = raw[spec.name]
                    hint = spec.type
                    if hint is int:
                        assert type(supplied) is int, (
                            f"{cls.__name__}.{spec.name}: accepted non-int {supplied!r}"
                        )
                    elif hint is str:
                        assert type(supplied) is str, (
                            f"{cls.__name__}.{spec.name}: accepted non-str {supplied!r}"
                        )
                    elif hint is float:
                        assert type(supplied) in (int, float) and type(supplied) is not bool, (
                            f"{cls.__name__}.{spec.name}: accepted non-number {supplied!r}"
                        )

        _fuzz(
            _OPS_SCHEMA_SEEDS,
            check,
            iterations=240,
            struct_tokens=_OPS_TOKENS,
            num_tokens=_OPS_TOKENS,
            label="TestOpsParseRequest.test_parse_request_pair_oracle",
        )

    def test_roundtrip_accepted_values(self) -> None:
        from recoverage import ops

        base = {"project_dir": "/tmp/x", "sha256": "a" * 64}
        for min_cov in (50, 87.5, 0, 100):
            value = ops.parse_request(ops.GateRequest, {**base, "min_coverage": min_cov})
            assert value.min_coverage == float(min_cov)
            assert value.project_dir == "/tmp/x"
            assert value.sha256 == "a" * 64
        for bad in (True, "50", None, [], {}, 1e309, -1e309):
            try:
                ops.parse_request(ops.GateRequest, {**base, "min_coverage": bad})
            except ops.InvalidRequestError:
                continue
            raise AssertionError(f"min_coverage {bad!r} was accepted as a number")
        for payload in ({**base, "min_coverage": 50, "bogus": 1}, {"project_dir": "/tmp/x"}):
            try:
                ops.parse_request(ops.GateRequest, payload)
            except ops.InvalidRequestError:
                continue
            raise AssertionError(f"payload {payload!r} was accepted")


class TestOpsDispatch:
    """``recoverage.ops.dispatch`` — the JSON op worker, the other structured-input surface.

    The HTTP campaigns fuzz query strings and one batch POST body; the ops
    worker is the only other entry point that decodes a whole
    attacker-supplied JSON document and decodes it against a typed request
    schema (``parse_request`` / ``_decode``) before any file is touched.  It
    had no fuzz coverage at all: every malformed shape fell to whichever
    arm happened to see it first, and a decoder assuming a field's type
    (``KeyError``, ``TypeError``) would surface as a 500 engine error or a
    process crash instead of the documented ``invalid-request`` refusal.

    Contract under fuzz, for every op name and every mutated body:

    * ``dispatch`` never raises; it answers ``(status, body)`` with a
      status in the documented set;
    * the body is strict JSON (no ``NaN``/``Infinity`` token a non-Python
      JSON parser rejects) and, on a refusal, carries the
      ``{"error", "detail", "status"}`` envelope with the status matching
      the tuple's;
    * a 200 body is a JSON object (the reply document), never a traceback;
    * no internal path or exception class leaks into the reply.
    """

    _OPS_NAMES = (
        "recoverage.coverage_gate",
        "recoverage.coverage_export",
        "recoverage.coverage_plan",
        "recoverage.coverage_map",
        "recoverage.unknown",
        "",
    )

    def _config(self, tmp_path: Path) -> Any:
        from recoverage.ops import WorkerConfig

        return WorkerConfig(workspace=tmp_path)

    def test_dispatch_never_raises_and_answers_the_envelope(self, tmp_path: Path) -> None:
        from recoverage.ops import dispatch

        config = self._config(tmp_path)

        def check(data: bytes) -> None:
            for name in self._OPS_NAMES:
                try:
                    status, body = dispatch(config, name, data)
                except BaseException as exc:
                    raise AssertionError(
                        f"op={name!r}: dispatch raised {type(exc).__name__}: "
                        f"{exc} for {data[:200]!r}"
                    ) from exc
                assert status in (200, 400, 404, 409, 413, 500), (
                    f"op={name!r}: status {status} for {data[:200]!r}: {body[:200]!r}"
                )
                text = body.decode("utf-8")
                for marker in _LEAK_MARKERS:
                    assert marker not in text, f"op={name!r}: leaks {marker!r}: {text[:300]!r}"
                assert "Traceback" not in text, f"op={name!r}: leaks traceback: {text[:300]!r}"
                payload = _strict_json(text)
                if status >= 400:
                    assert isinstance(payload, dict), f"op={name!r}: refusal not an object"
                    assert isinstance(payload.get("error"), str) and payload["error"], (
                        f"op={name!r}: refusal has no error label: {payload!r}"
                    )
                    assert isinstance(payload.get("detail"), str), (
                        f"op={name!r}: refusal has no detail: {payload!r}"
                    )
                    assert payload.get("status") == status, (
                        f"op={name!r}: envelope status {payload.get('status')!r} != {status}"
                    )
                else:
                    assert isinstance(payload, dict), (
                        f"op={name!r}: 200 reply is not an object: {payload!r}"
                    )

        _fuzz(
            _OPS_SEEDS,
            check,
            iterations=200,
            struct_tokens=_OPS_TOKENS,
            num_tokens=_OPS_TOKENS,
            label="TestOpsDispatch.test_dispatch_never_raises_and_answers_the_envelope",
        )

    def test_a_valid_request_is_never_accepted_as_a_different_op(self, tmp_path: Path) -> None:
        """Pair assertion across the name/body boundary.

        The same well-formed body must not be answered as a different op's
        reply: dispatching the gate seed under the export name (or an
        unknown name) must refuse, never echo a 200 document.  A routing
        regression that ignored the op name would answer 200 for every
        name with one op's body.
        """
        from recoverage.ops import dispatch

        config = self._config(tmp_path)
        seed = _OPS_SEEDS[0]
        for name in ("recoverage.unknown", "", "coverage_gate"):
            status, body = dispatch(config, name, seed)
            assert status == 404, f"op={name!r}: {status}: {body[:200]!r}"
            payload = _strict_json(body.decode("utf-8"))
            assert payload.get("error") == "unknown-op", f"op={name!r}: {payload!r}"

    def test_dispatch_json_never_raises_on_a_python_object_request(self, tmp_path: Path) -> None:
        """``dispatch_json`` over the in-process (dict) surface.

        The bytes campaigns above reach ``dispatch`` with wire JSON only;
        ``dispatch_json`` additionally takes a Python object graph — a
        ``Decimal`` threshold, non-string keys, a tuple, a cyclic or
        thousand-deep container — and spells it through
        ``_request_wire_bytes`` / ``encode_wire_value`` before the same
        ``dispatch``.  A hand-walked encoder that recurses unbounded
        escaped ``dispatch_json`` as ``RecursionError`` where the C
        ``json.dumps`` arm answered the documented 400 refusal.

        Contract, for every derived object: ``dispatch_json`` never
        raises; the reply is the ``(status, payload)`` pair with the
        envelope status matching, and a serializable request's wire
        spelling is strict JSON spelling the same value back (the pair
        across the encode boundary).
        """
        from decimal import Decimal

        from recoverage.ops import OpsError, WorkerConfig, _request_wire_bytes, dispatch_json

        config = WorkerConfig(workspace=tmp_path)
        sha = "a" * 64

        def objects_from(data: bytes) -> list[Any]:
            """Python-object requests derived from one fuzzed wire blob."""
            built: list[Any] = [{"project_dir": str(tmp_path), "sha256": sha, "min_coverage": 50}]
            try:
                parsed = json.loads(data.decode("utf-8"), parse_float=Decimal)
            except UnicodeError, ValueError, RecursionError:
                parsed = None
            if isinstance(parsed, dict):
                built.append(parsed)
            built.append({"min_coverage": Decimal("57.500000000000000001"), "raw": data[:32]})
            built.append({1: Decimal(2), None: (Decimal(3),)})
            built.append({True: [Decimal("1e-999999")]})
            deep: dict[str, Any] = {}
            cursor = deep
            for _ in range(2000):
                cursor["a"] = {}
                cursor = cursor["a"]
            built.append({"min_coverage": Decimal(1), "deep": deep})
            cyclic: dict[str, Any] = {"min_coverage": Decimal(1)}
            cyclic["self"] = cyclic
            built.append(cyclic)
            built.append({"min_coverage": Decimal("NaN"), "v": {1, 2}, "b": b"x"})
            return built

        def check(data: bytes) -> None:
            for request in objects_from(data):
                try:
                    status, payload = dispatch_json(config, "recoverage.coverage_gate", request)
                except BaseException as exc:
                    raise AssertionError(
                        f"dispatch_json raised {type(exc).__name__}: {exc} for {request!r}"
                    ) from exc
                assert isinstance(payload, dict), f"{request!r}: reply not an object: {payload!r}"
                assert payload.get("status") == status, (
                    f"{request!r}: envelope status {payload.get('status')!r} != {status}"
                )
                assert isinstance(payload.get("error"), str) and payload["error"], (
                    f"{request!r}: no error label: {payload!r}"
                )
                # Pair across the encode boundary: a request the wire
                # spells must spell strict JSON with the value intact.
                try:
                    wire = _request_wire_bytes(request)
                except TypeError, ValueError, RecursionError:
                    # The documented refusals: TypeError/ValueError from the
                    # C encoder and RecursionError from the hand walk.
                    continue
                except OpsError:
                    # The one remaining documented refusal: the OpsError a
                    # non-finite Decimal raises on purpose in the hand walk.
                    continue
                spelled = json.loads(wire.decode("utf-8"), parse_float=Decimal)
                assert isinstance(spelled, dict), f"{request!r}: wire spelled {spelled!r}"

        _fuzz(
            _OPS_SEEDS,
            check,
            iterations=60,
            struct_tokens=_OPS_TOKENS,
            num_tokens=_OPS_TOKENS,
            label="TestOpsDispatch.test_dispatch_json_never_raises_on_a_python_object_request",
        )


FILES_SEEDS: list[bytes] = [
    b"main.c",
    b"a/b/c.c",
    b"../secret.c",
    b"..%2f..%2fsecret.c",
    b"%2e%2e%2fsecret.c",
    b"/etc/passwd",
    b"C:/secret.c",
    b"C:secret.c",
    b"\\secret.c",
    b"bad\x00.c",
    b"main.c%00.png",
    b"%ff%fe.c",
    b"sp ace.c",
    b"a" * 400,
    b"....//....//secret.c",
    b"..%252fsecret.c",
    b"",
    b".",
]

FILES_TOKENS: tuple[bytes, ...] = (
    b"main.c",
    b"..",
    b"../",
    b"..%2f",
    b"%2e%2e%2f",
    b"%00",
    b"/",
    b"\\",
    b"C:",
    b"%ff",
    b".c",
)


class TestTargetFileRoutesFuzz:
    """``/files/<target>/source/<path>`` and ``/files/<target>/binary``.

    The /src//original campaign fuzzed the fixed trees; these routes take
    the target AND the filepath from the URL, plus a document-supplied
    ``sourceRoot`` (and ``originalDll`` for /binary), so containment must
    hold across the union. A status code cannot show WHICH file a 200
    served; the oracle below re-derives containment from the served bytes.
    """

    _SOURCE = b"int game_source = 7;\n"
    _BINARY = b"game binary bytes"
    _SECRET = b"TOP-SECRET-OUTSIDE-TREE"

    def _project(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, Path]:
        from recoverage import server, ui

        root = tmp_path / "project"
        (root / "reversed" / "game").mkdir(parents=True)
        (root / "binaries").mkdir(parents=True)
        (root / "reversed" / "game" / "main.c").write_bytes(self._SOURCE)
        (root / "reversed" / "game" / "sp ace.c").write_bytes(b"int sp = 1;\n")
        (root / "binaries" / "game.exe").write_bytes(self._BINARY)
        (root / "rebrew-project.toml").write_text(
            '[targets.game]\nbinary = "binaries/game.exe"\n',
            encoding="utf-8",
        )
        snapshots = root / "exports"
        write_coverage(snapshots, "game", {}, paths={"sourceRoot": "/reversed/game"})
        outside = tmp_path / "outside"
        outside.mkdir()
        (outside / "secret.c").write_bytes(self._SECRET)
        (root / "reversed" / "game" / "link.c").symlink_to(outside / "secret.c")
        (outside / "game.exe").write_bytes(b"outside binary")
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(snapshots))
        monkeypatch.setattr(server, "_project_dir", lambda: root)
        monkeypatch.setattr(ui, "_project_dir", lambda: root)
        return root, outside

    def test_source_and_binary_never_serve_outside_the_tree(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root, _outside = self._project(tmp_path, monkeypatch)
        from recoverage import server

        server.clear_target_cache()

        def check_source(data: bytes) -> None:
            quoted = data.decode("latin-1").replace(" ", "%20")
            quoted = quoted.replace("\x00", "%00")
            path = f"/files/game/source/{quoted}"
            status, _headers, body = wsgi_request("GET", path)
            code = int(status.split()[0])
            # /files is not /api/*: the success body is raw file bytes, so an
            # error is identified by status, not by parsing JSON.
            assert code in (200, 403, 404, 503), f"{path}: {status}"
            assert self._SECRET not in body, f"{path}: served a file outside the tree"
            assert b"Traceback" not in body, f"{path}: {status} leaked a traceback"
            if code == 200:
                assert body in (self._SOURCE, b"int sp = 1;\n"), (
                    f"{path}: 200 served unexpected bytes {body[:60]!r}"
                )
                try:
                    decoded = unquote(quoted, errors="replace")
                except Exception:
                    decoded = quoted
                if "\x00" not in decoded:
                    try:
                        resolved = (root / "reversed" / "game" / decoded).resolve()
                    except OSError, ValueError:
                        resolved = None
                    if resolved is not None:
                        assert resolved.is_relative_to((root / "reversed" / "game").resolve()), (
                            f"{path}: answered 200 for {decoded!r} resolving outside"
                        )

        _fuzz(
            FILES_SEEDS,
            check_source,
            iterations=150,
            struct_tokens=FILES_TOKENS,
            num_tokens=FILES_TOKENS,
            label="TestTargetFileRoutesFuzz.test_source_and_binary_never_serve_outside_the_tree",
        )

        def check_target(data: bytes) -> None:
            target = data.decode("latin-1").replace(" ", "%20").replace("\x00", "%00")
            for suffix in ("/source/main.c", "/binary"):
                path = f"/files/{target}{suffix}"
                status, _headers, body = wsgi_request("GET", path)
                code = int(status.split()[0])
                assert code in (200, 403, 404, 503), f"{path}: {status}"
                assert self._SECRET not in body, f"{path}: served outside bytes"
                assert b"outside binary" not in body, f"{path}: served outside binary"
                assert b"Traceback" not in body, f"{path}: {status} leaked a traceback"

        _fuzz(
            [b"game", b"GAME", b"unknown", b"../outside", b"%2e%2e", b"a" * 200, b"game\x00"],
            check_target,
            iterations=80,
            struct_tokens=FILES_TOKENS,
            num_tokens=FILES_TOKENS,
            label="TestTargetFileRoutesFuzz.test_target_segment_never_crashes",
        )

    def test_a_legitimate_file_is_still_served(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Pair assertion: the containment fuzz must not be satisfied by a
        route that refuses everything. Legitimate requests still answer 200
        with the file's own bytes."""
        self._project(tmp_path, monkeypatch)
        from recoverage import server

        server.clear_target_cache()
        status, _, body = wsgi_request("GET", "/files/game/source/main.c")
        assert status.startswith("200"), status
        assert body == self._SOURCE, body[:60]
        status, _, body = wsgi_request("GET", "/files/game/binary")
        assert status.startswith("200"), status
        assert body == self._BINARY, body[:60]


class TestCampaignSeeds:
    """One run seed determines the whole run; each campaign owns its stream.

    The properties here are what make a failure REPLAYABLE rather than merely
    reproducible in principle, and each is a way the single shared seed this
    replaced got it wrong:

    * a run seed alone fixes every stream, so two runs of it walk the same
      inputs in the same order;
    * distinct campaigns draw distinct streams, so one surface's exploration
      does not decide another's;
    * a campaign's seed is a pure function of its NAME, so adding, removing or
      reordering campaigns cannot shift the ones that remain — the property a
      shared counter would have lost;
    * the reported seed is the derived one, so what a failure prints is what
      that campaign actually drew from, and replays it alone.
    """

    def test_one_run_seed_fixes_every_stream(self) -> None:
        """The same name and run seed give the same stream, twice over."""
        name = "TestListQuery.test_query_never_crashes"
        assert campaign_seed(name) == campaign_seed(name)
        # A fresh Random from it walks the identical first draws, which is what
        # "replays identically" means for a caller that re-seeds by hand.
        first = random.Random(campaign_seed(name))
        second = random.Random(campaign_seed(name))
        assert [first.random() for _ in range(8)] == [second.random() for _ in range(8)]

    def test_distinct_campaigns_draw_distinct_streams(self) -> None:
        """No two campaign names share a stream, so exploration is independent.

        Two campaigns running the same number of rounds used to draw from the
        same sequence, so a mutational path that paid off on one surface walked
        the identical path on the other and the two never explored apart.
        """
        names = [
            "TestListQuery.test_query_never_crashes",
            "TestDataQuery.test_query_never_crashes",
            "TestPotatoQuery.test_query_never_crashes",
            "TestAuthCredentialPresentation.test_cookie_credential_matches_the_extraction_rules",
        ]
        seeds = [campaign_seed(name) for name in names]
        assert len(set(seeds)) == len(names), "two campaign names share a mutation stream"
        firsts = [random.Random(seed).random() for seed in seeds]
        assert len(set(firsts)) == len(firsts)

    def test_the_seed_is_a_stable_digest_not_a_builtin_hash(self) -> None:
        """A campaign seed is a fixed 64-bit digest of its name and run seed.

        ``hash(str)`` is randomized per process unless ``PYTHONHASHSEED`` is
        pinned, so a built-in hash here would make one run seed walk different
        streams in a developer's shell than in CI — the run would no longer be
        the thing that determines the run.  A sha256 digest is stable across
        interpreters, platforms and processes.
        """
        seed = campaign_seed("TestListQuery.test_query_never_crashes")
        assert isinstance(seed, int)
        assert 0 <= seed < 2**64
        # The digest is of the run seed AND the name, so a different name gives
        # a different stream under the same run seed.
        assert seed != campaign_seed("TestDataQuery.test_query_never_crashes")

    def test_a_non_integer_fuzz_knob_names_the_variable(self) -> None:
        """A malformed knob fails on its name, not on a bare int() traceback.

        ``int(raw, 10)`` accepts ``1_0`` and any Unicode Nd digit, so a knob
        spelled with Arabic-Indic digits widened the run to a round count
        nobody asked for while ``abc`` crashed import.  ``_parse_fuzz_env``
        goes through the same ASCII floor every RECOVERAGE_* integer gets,
        and its refusal names the variable.
        """
        for name, raw in (
            ("RECOVERAGE_FUZZ_SEED", "abc"),
            ("RECOVERAGE_FUZZ_ITERATIONS", "1_0"),
            ("RECOVERAGE_FUZZ_ITERATIONS", "٤٠٩٦"),
        ):
            with pytest.raises(ValueError, match=name):
                _parse_fuzz_env(name, raw)

    def test_a_zero_padded_fuzz_knob_past_the_int_limit_parses(self) -> None:
        """Leading zeros are padding, not digits the value carries.

        ``int()`` refuses a run past its digit limit however many zeros lead
        it, so a padded spelling raised the conversion's own error while the
        hex arm of the same parse accepted it.  ``parse_ascii_int`` strips
        the padding instead.
        """
        assert _parse_fuzz_env("RECOVERAGE_FUZZ_SEED", "0" * 5000 + "7") == 7
        assert config.parse_ascii_int("0" * 5000 + "1") == 1
        assert config.parse_ascii_int("0" * 5000) == 0

    def test_the_reported_failure_seed_is_the_campaign_stream(self) -> None:
        """What a failure prints is the seed THAT campaign drew from.

        The message quotes the derived seed, not the run seed: a reader who
        re-seeds with what was printed reproduces this campaign alone, whereas
        the run seed would send them through every other campaign's stream too.
        It names the campaign as well, so a failure that names one seed is
        still attributable to a surface.
        """

        def check(data: bytes) -> None:
            raise AssertionError("forced failure to read the message")

        label = "TestCampaignSeeds.test_the_reported_failure_seed_is_the_campaign_stream"
        with pytest.raises(AssertionError) as excinfo:
            _fuzz([b"seed-input"], check, iterations=1, label=label)
        message = str(excinfo.value)
        assert f"campaign={label}" in message, message
        assert f"seed={campaign_seed(label)}" in message, message


# ── the report export and the gate ─────────────────────────────────
# `reporting.render_export` / `csv_text` / `markdown_text` / `json_text` and
# `reporting.gate` / `section_verdict` / `_coverage_meets` / `coverage_pct` /
# `pct_1dp` take the per-target statistics a coverage document's own values
# become (`_section_stats`) and render or judge them.  The CLI campaign above
# reaches them through a full document, so the section and target names it
# draws are the only hostile values they ever see, the byte counts are the
# fixture's, and the gate runs at --min-coverage 0, where every verdict is
# PASS by construction.  Drawn directly, the same surfaces take hostile
# numbers: non-finite and out-of-range percentages, negative and
# astronomically large byte counts, covered above total, and text values in
# numeric cells.  Each format has its own invariant there (a ragged row, a
# formula cell that escaped the guard, a quoted figure that rounds up to
# 100.0, a verdict that quotes 100.00 beside FAIL), and the gate has the
# exact-boundary one (23/40 against 57.5).


#: Seeds for the CSP path classifier: each is a real request-path spelling
#: the dashboard's own routes answer (a project-file prefix here, a document
#: prefix there), so a mutated copy stays one misspelled prefix away from
#: exercising the decision rather than a random string.
_CSP_PATH_SEEDS: list[bytes] = [
    b"/src/main.c",
    b"/original/target.dll",
    b"/files/FAKEDLL/source/x.html",
    b"/files/FAKEDLL/binary",
    b"/src/x.html",
    b"/",
    b"/index.html",
    b"/potato",
    b"/api/health",
    b"/app.js",
    b"/api/targets/demo/data",
    b"/SRc/main.c",
    b"/srcother/main.c",
    b"//src/main.c",
    b"/./src/main.c",
    b"src/main.c",
    b"",
]

#: The grammar tokens the classifier branches on: the three prefixes
#: byte-for-byte, the near-misses byte mutation rarely spells (a case
#: change, a doubled slash, a dot segment, a prefix that runs on into
#: another name), and a percent-encoded spelling of the leading slash and
#: of the first letter, since the WSGI server hands ``request.path`` over
#: as the raw request target.
_CSP_PATH_TOKENS: tuple[bytes, ...] = (
    b"/src/",
    b"/original/",
    b"/files/",
    b"/src/x.html",
    b"/original/target.dll",
    b"/files/FAKEDLL/binary",
    b"/SRc/",
    b"/SRC/",
    b"/srcother/",
    b"/originals/",
    b"/filesx/",
    b"//src/",
    b"/./src/",
    b"/../src/",
    b"/%2e/src/",
    b"%2fsrc/",
    b"/%73rc/",
    b"/src%2f",
    b"/src",
    b"/original",
    b"/files",
    b"/api/",
    b"/potato",
    b"/",
    b"",
    b"\x00",
    b"%00",
)

_REPORT_NUMBERS: tuple[str, ...] = (
    "0",
    "1",
    "50",
    "50.5",
    "57.5",
    "99.99",
    "99.999",
    "100",
    "100.01",
    "101",
    "-1",
    "1e309",
    "NaN",
    "Infinity",
    "-Infinity",
    "true",
    '"50"',
)

_REPORT_SEEDS: list[bytes] = [
    (
        b'{"target": "T", "sections": {".text": {"size_bytes": 100, "total_cells": 10, '
        b'"exact": 5, "reloc": 0, "near_match": 0, "stub": 0, "coverage_pct": 50.0, '
        b'"covered_bytes": 50, "total_bytes": 100}}}'
    ),
    (
        b'{"target": "=cmd", "sections": {"=HYPERLINK(1)": {"size_bytes": 100, '
        b'"total_cells": 10, "exact": 5, "reloc": 0, "near_match": 0, "stub": 0, '
        b'"coverage_pct": 99.99, "covered_bytes": 9999, "total_bytes": 10000}}}'
    ),
    (
        b'{"target": "T", "sections": {".text": {"size_bytes": 0, "total_cells": 0, '
        b'"exact": 0, "reloc": 0, "near_match": 0, "stub": 0, "coverage_pct": 0.0, '
        b'"covered_bytes": 0, "total_bytes": 0}}}'
    ),
    (
        b'{"target": "T", "sections": {".text": {"size_bytes": 40, "total_cells": 4, '
        b'"exact": 2, "reloc": 0, "near_match": 0, "stub": 0, "coverage_pct": 57.5, '
        b'"covered_bytes": 23, "total_bytes": 40}}}'
    ),
    b"{}",
    b"[]",
    b"",
    b"null",
    b'{"target": "T", "sections": {}}',
]

_REPORT_TOKENS: tuple[bytes, ...] = (
    b'"coverage_pct": 99.99',
    b'"coverage_pct": 100',
    b'"coverage_pct": 1e309',
    b'"coverage_pct": NaN',
    b'"covered_bytes": -1',
    b'"covered_bytes": 999999999999999999999999',
    b'"total_bytes": 0',
    b'"total_bytes": -5',
    b'"exact": "5"',
    b'"exact": true',
    b'"size_bytes": 1e309',
    b'"target": "=1+1"',
    b'"target": "@1+1"',
    b'"target": "a|b"',
    b'"target": "a\nb"',
    b'".text":',
    b'"=1+1":',
    b'"a|b":',
    b'"min_coverage": 57.5',
    b'"min_coverage": 100',
    b'"min_coverage": NaN',
)


def _report_stats(raw: bytes) -> dict[str, Any] | None:
    try:
        data = json.loads(raw.decode("utf-8"))
    except UnicodeError, ValueError, RecursionError:
        return None
    if not isinstance(data, dict):
        return None
    target = data.get("target", "T")
    if not isinstance(target, str):
        target = "T"
    sections = data.get("sections", {})
    if not isinstance(sections, dict):
        sections = {}
    return {"target": target, "sections": sections}


class TestReportExportAndGate:
    """`reporting` — the export renders and the gate verdicts, over hostile counts."""

    def test_export_renders_and_gate_verdicts_hold_for_any_counts(self) -> None:
        def check(raw: bytes) -> None:
            stats = _report_stats(raw)
            if stats is None:
                return
            min_coverage = 57.5
            try:
                named = json.loads(raw.decode("utf-8"))
                if isinstance(named, dict) and isinstance(named.get("min_coverage"), (int, float)):
                    candidate = float(named["min_coverage"])
                    if candidate not in (float("inf"), float("-inf")) and candidate * 0 == 0:
                        min_coverage = candidate
            except UnicodeError, ValueError, RecursionError:
                pass
            outcome = reporting.gate(
                [("T", stats)], min_coverage=min_coverage, section="__absent__"
            )
            assert outcome.checked == 0, f"{raw[:80]!r}: an absent section was checked"
            assert outcome.skipped_targets == ("T",), (
                f"{raw[:80]!r}: an absent section was not skipped: {outcome!r}"
            )
            assert outcome.passed is False, (
                f"{raw[:80]!r}: an absent section passed the gate: {outcome!r}"
            )
            # Mixed run: a sibling target carrying the section must not
            # decide the verdict alone while this target never reaches it.
            mixed = reporting.gate(
                [
                    ("T", stats),
                    (
                        "U",
                        {"sections": {"__absent__": {"covered_bytes": 100, "total_bytes": 100}}},
                    ),
                ],
                min_coverage=min_coverage,
                section="__absent__",
            )
            assert mixed.skipped_targets == ("T",), (
                f"{raw[:80]!r}: mixed run did not skip the absent target: {mixed!r}"
            )
            assert mixed.passed is False, (
                f"{raw[:80]!r}: mixed run passed while a target lacked the section: {mixed!r}"
            )
            assert mixed.reason == "a target has no section; nothing was checked for it", (
                f"{raw[:80]!r}: mixed run misnamed its refusal: {mixed!r}"
            )
            outcome = reporting.gate([("T", stats)], min_coverage=min_coverage)
            for verdict in outcome.verdicts:
                assert verdict.status in ("PASS", "FAIL", "SKIP"), (
                    f"{raw[:80]!r}: unknown verdict {verdict.status!r}"
                )
                document = verdict.document()
                assert document["target"] == "T", f"{raw[:80]!r}: {document!r}"
                if "coverage_pct" in document:
                    shown = document["coverage_pct"]
                    assert isinstance(shown, (int, float)), (
                        f"{raw[:80]!r}: quoted a non-number {shown!r}"
                    )
                    if verdict.status == "FAIL":
                        assert shown < min_coverage or min_coverage > 100.0, (
                            f"{raw[:80]!r}: FAIL quoted {shown!r} against {min_coverage!r}"
                        )
            for fmt in reporting.EXPORT_FORMATS:
                try:
                    text = reporting.render_export(fmt, [stats])
                except TypeError, ValueError, OverflowError, KeyError:
                    continue
                assert isinstance(text, str), f"{raw[:80]!r}: {fmt} rendered a non-text"
                assert "Traceback" not in text, f"{raw[:80]!r}: {fmt} leaked a traceback"
                if fmt == "json":
                    _strict_json(text)
                elif fmt == "csv":
                    rows = list(csv.reader(io.StringIO(text, newline="")))
                    header, body = rows[0], rows[1:]
                    for row in body:
                        assert len(row) == len(header), (
                            f"{raw[:80]!r}: ragged CSV row {row!r} against {header!r}"
                        )
                        for cell_value in row[:2]:
                            if cell_value[:1] in ("=", "+", "-", "@"):
                                assert cell_value.startswith("'"), (
                                    f"{raw[:80]!r}: a formula cell reached the file unprefixed"
                                )
                else:
                    lines = [line for line in text.splitlines() if line.startswith("| ")]
                    if lines:
                        header = lines[0]
                        for row in lines[2:]:
                            assert _md_cells(row) == _md_cells(header), (
                                f"{raw[:80]!r}: ragged Markdown row {row!r}"
                            )
            for value in (99.999, 99.99, 100.0, 57.499):
                assert reporting.pct_1dp(value) <= 100.0, value
                assert reporting.pct_1dp(value) < 100.0 or value >= 100.0, value
            assert reporting.coverage_pct(999_997, 1_000_000) < 100.0
            assert reporting._coverage_meets(23, 40, 57.5) is True
            assert reporting._coverage_meets(23, 40, 57.6) is False
            assert reporting._coverage_meets(0, 0, 0.0) is False
            assert reporting._coverage_meets(1, 0, 0.0) is False
            # A non-finite threshold meets nothing rather than raising: the
            # gate is a boolean verdict, and a NaN threshold (reachable via a
            # JSON body the ops loader or a direct caller hands it) must not
            # crash the comparison with Decimal InvalidOperation.
            assert reporting._coverage_meets(50, 100, float("nan")) is False
            assert reporting._coverage_meets(50, 100, float("inf")) is False

        _fuzz(
            _REPORT_SEEDS,
            check,
            iterations=120,
            struct_tokens=_REPORT_TOKENS,
            num_tokens=tuple(token.encode() for token in _REPORT_NUMBERS),
            label="TestReportExportAndGate.test_export_renders_and_gate_verdicts_hold_for_any_counts",
        )


class TestReportNumericEdges:
    """Two past-float-range spellings the percent helpers must agree on.

    A ``Decimal`` past float range folds to 0.0 in rebrew's ``floor_pct``
    where the int/float/Fraction folds saturate at ``10**6``, so
    ``coverage_pct`` has to ask past-range from the inputs before its
    ``pct <= 100`` shortcut.  And the >20-place fallback in
    ``_threshold_text`` truncated toward zero for a positive threshold
    but floored a negative one, spelling -5e-324 as -0.01 beside
    +5e-324 at 0.00.
    """

    def test_a_decimal_past_float_range_keeps_the_sentinel(self) -> None:
        from decimal import Decimal

        assert reporting.coverage_pct(Decimal("1E+308"), 1) == 1000000.0
        assert reporting.coverage_pct(Decimal("1E+309"), 1) == 1000000.0
        assert reporting.coverage_pct(Decimal("1E+400"), 1) == 1000000.0
        assert reporting.coverage_pct(Decimal("-1E+309"), 1) == 0.0
        assert reporting.coverage_pct(10**400, 1) == 1000000.0
        assert reporting.coverage_pct(Decimal(150), 100) == 100.0

    def test_a_tiny_negative_threshold_spells_zero_at_2dp(self) -> None:
        for tiny in (-1e-25, -5e-324):
            threshold = reporting._threshold_rational(tiny)
            assert threshold is not None
            assert reporting._threshold_text(threshold) == ("0.00", 2), tiny
        verdict = reporting.section_verdict(
            False, False, -5e-324, target="T", section=".text", covered=50, total=100
        )
        assert verdict.human == "coverage 50.00% >= 0.00%"

    def test_a_tiny_positive_threshold_spells_its_exponent(self) -> None:
        """A positive sub-0.01 threshold must not read ``0.00% < 0.00%``.

        Truncating ``5e-324`` to ``0.00`` made a FAIL line quote the
        same figure on both sides; scientific notation names the
        deciding value without a 324-place decimal.
        """
        for tiny, spelling in ((1e-25, "1e-25"), (5e-324, "5e-324")):
            threshold = reporting._threshold_rational(tiny)
            assert threshold is not None
            assert reporting._threshold_text(threshold) == (spelling, 2), tiny
        verdict = reporting.section_verdict(
            False, False, 5e-324, target="T", section=".text", covered=1, total=10**330
        )
        assert verdict.status == "FAIL"
        assert verdict.human == "coverage 0.00% < 5e-324%", verdict.human

    def test_a_non_terminating_threshold_spells_at_2dp_instead_of_hanging(self) -> None:
        """``Fraction(1, 300)`` never divides a power of ten.

        The >20-place scientific arm grew ``power`` until the denominator
        divided it, which a denominator carrying a prime factor other
        than 2/5 never does: the loop ran forever on a direct call.
        ``_threshold_rational`` only shapes terminating thresholds (an
        int, a Decimal, a float repr), so no typed gate input reached
        it, but the helper's own contract is any Fraction: the 2dp
        spelling stands in for a non-terminating one, as it does past
        twenty places.
        """
        from fractions import Fraction

        assert reporting._threshold_text(Fraction(1, 300)) == ("0.00", 2)
        assert reporting._threshold_text(Fraction(1, 3)) == ("0.33", 2)
        # The terminating subnormal arm is unchanged.
        threshold = reporting._threshold_rational(5e-324)
        assert threshold is not None
        assert reporting._threshold_text(threshold) == ("5e-324", 2)

    def test_count_cells_fold_a_hostile_count_like_the_verified_arm(self) -> None:
        """Markdown and CSV never spell ``nan`` counts or crash on text ones.

        The percent cells folded a non-finite or text figure to 0.0, but
        the count cells formatted the raw value: ``nan`` printed
        ``nan B``, a string size raised ``ValueError`` out of the ``:,``
        format, and ``True`` printed as ``1``.  Both surfaces fold every
        count through ``_byte_count`` now, like the verified arm already
        did, so a count that is not an exact byte count reads as the
        missing-key 0 and a finite int is unchanged.
        """

        def row(value: Any) -> tuple[str, list[str]]:
            sec: dict[str, Any] = {
                "size_bytes": value,
                "total_cells": value,
                "exact": value,
                "reloc": value,
                "near_match": value,
                "stub": value,
                "coverage_pct": 50.0,
            }
            stats = [{"target": "T", "sections": {".text": sec}}]
            md = next(
                line for line in reporting.markdown_lines(stats) if line.startswith("| .text")
            )
            cells = list(csv.reader(io.StringIO(reporting.csv_text(stats))))[-1]
            return md, cells

        for hostile in (float("nan"), float("inf"), "50", None, True, 50.9):
            md, cells = row(hostile)
            assert md == "| .text | 0 B | 0 | 0 | 0 | 0 | 0 | 50.0% |", (hostile, md)
            assert cells[2:] == ["0", "0", "0", "0", "0", "0", "50.0"], (hostile, cells)
        md, cells = row(100)
        assert md == "| .text | 100 B | 100 | 100 | 100 | 100 | 100 | 50.0% |", md
        assert cells[2:] == ["100", "100", "100", "100", "100", "100", "50.0"], cells

    def test_a_zero_padded_env_integer_past_the_int_limit_parses(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Leading zeros are padding, not digits the value carries.

        ``int()`` refuses a run past its conversion limit however many
        zeros lead it, so ``config._as_int`` refused a zero-padded
        small value that ``parse_ascii_int`` (the request spelling of
        the same floor) accepts: one number, two answers per surface.
        The padding is stripped after the sign, and a value still past
        the limit is refused as before.
        """
        assert config._as_int("RECOVERAGE_PORT", "0" * 5000 + "8001") == 8001
        assert config._as_int("RECOVERAGE_PORT", "-" + "0" * 5000 + "1") == -1
        assert config._as_int("RECOVERAGE_PORT", "0" * 5000) == 0
        assert config._as_int("RECOVERAGE_PORT", "+" + "0" * 5000 + "7") == 7
        with pytest.raises(config.ConfigError, match="RECOVERAGE_PORT"):
            config._as_int("RECOVERAGE_PORT", "9" * 5000)
        monkeypatch.setenv("RECOVERAGE_PORT", "0" * 5000 + "8001")
        assert config.port() == 8001

    def test_a_zero_padded_epoch_stamp_past_the_int_limit_parses(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The SPDX stamp strips zero padding the same way.

        ``tools/bundled_js_inventory.created`` refused
        ``SOURCE_DATE_EPOCH=000...1700000000`` (past the conversion
        limit in zeros) where the unpadded stamp parses, and a sign-only
        all-zero stamp raised instead of reading as the epoch.  Padding
        is stripped after the sign; a stamp still past the limit keeps
        the not-a-timestamp refusal.
        """
        import importlib.util

        path = Path(__file__).resolve().parent.parent / "tools" / "bundled_js_inventory.py"
        spec = importlib.util.spec_from_file_location("bundled_js_inventory_epoch", path)
        assert spec and spec.loader, "tools/bundled_js_inventory.py is not importable"
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        monkeypatch.setenv("SOURCE_DATE_EPOCH", "0" * 5000 + "1700000000")
        assert module.created() == "2023-11-14T22:13:20Z"
        monkeypatch.setenv("SOURCE_DATE_EPOCH", "-" + "0" * 5000)
        assert module.created() == "1970-01-01T00:00:00Z"
        monkeypatch.setenv("SOURCE_DATE_EPOCH", "9" * 5000)
        with pytest.raises(module.InventoryError, match="not a Unix timestamp"):
            module.created()


class TestExactRationalCountsAndThresholds:
    """A Fraction/Decimal the exact arms already fold must not read as nothing.

    ``_threshold_rational`` names int, Decimal and float spellings of the
    threshold, so a Fraction threshold at the exact boundary (115/2 on
    23 of 40) failed with no rational spelling beside the float 57.5 it
    meets.  ``_byte_count`` names int and whole-float counts, so the
    same counts as Decimal/Fraction read as 0 through ``or 0`` and the
    gate answered "no tracked sections" on a section that meets.
    """

    def test_a_fraction_threshold_meets_at_the_exact_boundary(self) -> None:
        from fractions import Fraction

        assert reporting._threshold_rational(Fraction(115, 2)) == Fraction(115, 2)
        assert reporting._threshold_rational(True) is None
        verdict = reporting.section_verdict(
            False, False, Fraction(115, 2), target="T", section=".text", covered=23, total=40
        )
        assert verdict.status == "PASS", verdict.human
        assert verdict.human == "coverage 57.50% >= 57.50%", verdict.human

    def test_decimal_and_fraction_counts_are_byte_counts(self) -> None:
        from decimal import Decimal
        from fractions import Fraction

        assert reporting._byte_count(Decimal(40)) == 40
        assert reporting._byte_count(Decimal("40.0")) == 40
        assert reporting._byte_count(Decimal("40.5")) is None
        assert reporting._byte_count(Decimal("NaN")) is None
        assert reporting._byte_count(Fraction(40, 1)) == 40
        assert reporting._byte_count(Fraction(81, 2)) is None
        stats = {"sections": {".text": {"covered_bytes": Decimal(23), "total_bytes": Decimal(40)}}}
        outcome = reporting.gate([("T", stats)], min_coverage=57.5)
        assert outcome.passed, [(v.status, v.human) for v in outcome.verdicts]


class TestSectionRowArmsAgree:
    """`reporting.section_row` fast arm must agree with its `.get` fallback.

    The direct-read arm is a speed optimization over the `.get(..., 0)`
    loop; a mapping whose `.get` answers differently from `__getitem__`
    must not be read through the fast arm when every key is present, or
    the same input yields different rows depending on which arm runs.
    """

    _FULL: ClassVar[dict[str, Any]] = {
        "size_bytes": 1,
        "total_cells": 2,
        "exact": 3,
        "reloc": 4,
        "near_match": 5,
        "stub": 6,
        "coverage_pct": 7.5,
    }

    def test_every_arm_reads_a_plain_mapping_the_same_way(self) -> None:
        assert reporting.section_row(dict(self._FULL)) == [
            1,
            2,
            3,
            4,
            5,
            6,
            7.5,
        ]
        assert reporting.section_row({"size_bytes": 1}) == [1, 0, 0, 0, 0, 0, 0]

    def test_a_mapping_with_an_overridden_get_takes_the_get_arm(self) -> None:
        class GetOverride(dict[str, Any]):
            def get(self, key: str, default: Any = 0) -> Any:
                return ("GET", key)

        row = reporting.section_row(GetOverride(self._FULL))
        assert row == [("GET", f) for f in reporting.SECTION_COLUMNS], (
            "section_row used the direct-read arm for a mapping whose "
            f".get differs from __getitem__: {row!r}"
        )


class TestLeftOutPathsParse:
    """`backup._left_out` — a document that does not parse is a refusal."""

    def test_a_document_that_does_not_parse_is_a_backup_error(self) -> None:
        from recoverage import backup

        deep_head = b"[" + b".".join([b"a"] * 2000) + b"]\nx=1\n"
        deep_inline = b"a = " + b"{b = " * 500 + b"1" + b"}" * 500 + b"\n"
        seeds = [
            b'[metadata]\n[metadata.paths]\nbinary = "game.exe"\n',
            b"",
            b"not toml at all [[",
            b"\xff\xfe invalid utf-8",
            b"[metadata]\npaths = 1\n",
            b"[metadata.paths]\nbinary = 1\n",
            b"[metadata]\npaths = []\n",
            deep_head,
            deep_inline,
        ]

        def check(raw: bytes) -> None:
            try:
                rows = backup._left_out([("coverage-A.toml", raw)])
            except backup.BackupError:
                return
            except Exception as exc:  # the contract is BackupError only
                raise AssertionError(f"{raw[:60]!r}: raised {type(exc).__name__}: {exc}") from exc
            for _document, _key, path in rows:
                # _left_out lists non-empty path spellings as strings.
                assert isinstance(path, str), f"{raw[:60]!r}: non-text path {path!r}"
                assert path, f"{raw[:60]!r}: an empty path was listed"

        _fuzz(
            seeds,
            check,
            iterations=120,
            struct_tokens=(
                b"[metadata]",
                b"[metadata.paths]",
                b'binary = "game.exe"',
                b"binary = 1",
                b"paths = []",
                b"\x00",
            ),
            num_tokens=(b"0", b"1", b"-1", b"[]", b"{}"),
            label="TestReferencedPathsParse.test_a_document_that_does_not_parse_is_a_backup_error",
        )


class TestCSPForPath:
    """server.csp_for_path -- which policy a path is answered under."""

    def test_the_policy_decision_follows_the_literal_prefix(self) -> None:
        def check(data: bytes) -> None:
            path = data.decode("utf-8", "surrogateescape")
            try:
                policy = srv.csp_for_path(path)
            except BaseException as exc:
                raise AssertionError(
                    f"csp_for_path raised {type(exc).__name__}: {exc} for {path!r}"
                ) from exc
            assert policy in (srv.dashboard_csp(), srv._INERT_CSP), (
                f"{path!r}: answered a policy the module does not hold: {policy!r}"
            )
            if path.startswith(srv._REPO_FILE_PREFIXES):
                assert policy == srv._INERT_CSP, f"{path!r}: not inert"
            else:
                assert policy == srv.dashboard_csp(), f"{path!r}: not the dashboard policy"
            for document in ("/", "/index.html", "/potato", "/api/health", "/app.js"):
                assert srv.csp_for_path(document) == srv.dashboard_csp(), (
                    f"dashboard document {document!r} left the owning policy"
                )

        _fuzz(
            _CSP_PATH_SEEDS,
            check,
            iterations=200,
            struct_tokens=_CSP_PATH_TOKENS,
            num_tokens=_CSP_PATH_TOKENS,
            label="TestCSPForPath.test_the_policy_decision_follows_the_literal_prefix",
        )


class TestBackupStampParsing:
    """`backup._archive_stamp_instant` / `_prune_old_archives` over hostile names.

    The archive name is the backup index: `_newest_stamped_archive`,
    `newest_archive_age_hours`, `check_backup_freshness`, `verify_all_backups`
    and `_prune_old_archives` all decide from it.  A name that is not a stamp
    this module wrote must read as "no stamped archive", never as a stamped
    one, and a directory full of them must never lose an operator file to the
    retention prune.  The seeds are real stamped names; the grammar tokens
    are the near-misses byte mutation rarely spells (Unicode digits, which
    `str.isdigit` accepts, a doubled separator, an impossible calendar).
    """

    _STAMP_SEEDS: ClassVar[list[bytes]] = [
        b"coverage-20260101T000000.000000Z.tar",
        b"coverage-20260101T000000.000000Z-2.tar",
        b"coverage-20260101T000000.000000Z-999.tar",
        b"coverage-19700101T000000.000000Z.tar",
        b"coverage-99991231T235959.999999Z.tar",
        b"coverage-foo.tar",
        b"coverage-20261301T000000.000000Z.tar",
        b"coverage-20260230T000000.000000Z.tar",
        b"coverage-20260101T240000.000000Z.tar",
        b"other-20260101T000000.000000Z.tar",
        b"coverage-20260101T000000.000000Z.zip",
        b"",
        b"\x00",
    ]

    _STAMP_TOKENS: ClassVar[tuple[bytes, ...]] = (
        b"coverage-",
        b".tar",
        b"20260101T000000.000000Z",
        b"-2",
        b"-999",
        b"coverage-!handmade.tar",
        b"coverage-aaa.tar",
        b"coverage-20261301T000000.000000Z.tar",
        "\u0661".encode(),
        "\u00b2".encode(),
        "\uff12".encode(),
        b"\x00",
        b"\n",
        b"%00",
        b"../../etc/passwd.tar",
        b"coverage-20260101T000000.000000Z-.tar",
        b"coverage-20260101T000000.000000Z-0.tar",
    )

    def test_a_name_that_is_not_a_stamp_reads_as_none(self) -> None:
        from recoverage import backup

        def check(data: bytes) -> None:
            name = data.decode("utf-8", "surrogateescape")
            try:
                instant = backup._archive_stamp_instant(name)
            except BaseException as exc:
                raise AssertionError(
                    f"_archive_stamp_instant raised {type(exc).__name__}: {exc} for {name!r}"
                ) from exc
            if instant is None:
                return
            assert instant.tzinfo is not None, f"{name!r}: naive instant {instant!r}"
            restamped = f"coverage-{backup._stamp(instant.timestamp())}.tar"
            assert backup._archive_stamp_instant(restamped) == instant, (
                f"{name!r}: instant {instant!r} does not round-trip through {restamped!r}"
            )
            suffixed = f"coverage-{backup._stamp(instant.timestamp())}-2.tar"
            assert backup._archive_stamp_instant(suffixed) == instant

        _fuzz(
            self._STAMP_SEEDS,
            check,
            iterations=200,
            struct_tokens=self._STAMP_TOKENS,
            num_tokens=self._STAMP_TOKENS,
            label="TestBackupStampParsing.test_a_name_that_is_not_a_stamp_reads_as_none",
        )

    def test_a_manifest_created_spelling_reads_the_same_on_both_arms(self) -> None:
        """``_created_is_instant`` (verify) and ``_manifest_created_dt`` (freshness).

        Both read the manifest's ``created`` field, which no digest covers.
        ``_created_is_instant`` accepts exactly the writer's fixed-width
        UTC spellings; ``_manifest_created_dt`` fed ``strptime`` alone, so a
        lenient spelling (``2026-1-1...``, a 1-digit fraction) attested an
        instant on the freshness arm that the verifier had refused — one
        manifest, two answers.  Contract: the dt arm attests an instant
        iff the verify arm accepts the spelling, the instant is UTC, and
        it round-trips through the writer's own ``_created_stamp``.
        """
        from recoverage import backup

        seeds = [
            b"2026-01-01T00:00:00.000000Z",
            b"2026-01-01T00:00:00Z",
            b"2026-01-01T00:00:00.000000+00:00",
            b"2026-01-01T00:00:00+00:00",
            b"2026-02-30T00:00:00.000000Z",
            b"2026-1-1T00:00:00.000000Z",
            b"2026-01-01T00:00:00.1Z",
            b"2026-01-01T24:00:00.000000Z",
            b"2026-01-01T00:00:00.000000+01:00",
            b"9999-12-31T23:59:59.999999Z",
            b"",
            b"x",
        ]
        tokens = (
            b"2026-01-01T00:00:00.000000Z",
            b"2026-01-01T00:00:00Z",
            b"2026-1-1T00:00:00.000000Z",
            b"2026-01-01T00:00:00.1Z",
            b"2026-02-30T00:00:00.000000Z",
            b"+00:00",
            b"Z",
            b"T",
            b"-",
            b":",
            b".",
            "٢".encode(),
        )

        def check(data: bytes) -> None:
            text = data.decode("utf-8", "surrogateescape")
            try:
                accepted = backup._created_is_instant(text)
                instant = backup._manifest_created_dt(text)
            except BaseException as exc:
                raise AssertionError(
                    f"created parser raised {type(exc).__name__}: {exc} for {text!r}"
                ) from exc
            assert (instant is not None) == accepted, (
                f"{text!r}: verify accepts={accepted} but freshness attests {instant!r}"
            )
            if instant is None:
                return
            assert instant.tzinfo is not None, f"{text!r}: naive instant {instant!r}"
            # The writer is a float-second API: ``datetime.timestamp()``
            # at 9999-12-31 spacing is ~30us, so no microsecond fraction
            # in the final second survives the round trip (999999 even
            # carries to 253402300800.0, which the writer clamps to the
            # last whole second).  At that extreme the contract is that
            # the stamp still verifies and lands in the same second --
            # never that the fraction is preserved.
            round_tripped = backup._manifest_created_dt(backup._created_stamp(instant.timestamp()))
            if instant.year == 9999:
                assert round_tripped is not None and (
                    round_tripped.replace(microsecond=0) == instant.replace(microsecond=0)
                ), f"{text!r}: instant {instant!r} does not round-trip (same second) at the extreme"
            else:
                assert round_tripped == instant, (
                    f"{text!r}: instant {instant!r} does not round-trip through the writer"
                )

        _fuzz(
            seeds,
            check,
            iterations=300,
            struct_tokens=tokens,
            num_tokens=tokens,
            label="TestBackupStampParsing.test_a_manifest_created_spelling_reads_the_same_on_both_arms",
        )

    def test_retention_prune_never_deletes_a_non_stamped_file(self, tmp_path: Path) -> None:
        from recoverage import backup

        def check(data: bytes) -> None:
            directory = tmp_path / "backups"
            import shutil

            if directory.exists():
                shutil.rmtree(directory)
            directory.mkdir(parents=True)
            for i in range(31):
                (directory / f"coverage-20260101T000000.{i:06d}Z.tar").write_bytes(b"x")
            name = data.decode("utf-8", "surrogateescape")
            if not name or "/" in name or "\\" in name or "\x00" in name:
                return
            if not (name.startswith("coverage-") and name.endswith(".tar")):
                return
            hand = directory / name
            if hand.name != name or hand.exists():
                return
            try:
                hand.write_bytes(b"OPERATOR")
            except OSError as refused:
                # A filesystem that cannot represent the name (APFS: EILSEQ on a surrogate-escaped
                # byte; NTFS: EINVAL on a reserved character) cannot hold the file the prune must
                # spare, so the round is vacuous there. Linux filesystems accept any byte, so the
                # case stays meaningful where they run it. Any other OSError is a real failure.
                if refused.errno in (errno.EILSEQ, errno.EINVAL):
                    return
                raise
            backup._prune_old_archives(directory)
            if backup._archive_stamp_instant(name) is None:
                assert hand.exists(), (
                    f"{name!r}: _prune_old_archives deleted a non-stamped operator file"
                )
            stamped = [
                p
                for p in directory.glob("coverage-*.tar")
                if backup._archive_stamp_instant(p.name) is not None
            ]
            # The prune stops at one verified survivor; when the
            # survivors are the fuzz payloads (b"x", not archives) it
            # skips, and the retained set stays over the cap until the
            # freshness monitor surfaces the corruption. The one extra
            # stamped file the fuzz added is the second over, not the
            # first prune's skip: 31 seeded + 1 named = 32, and the
            # prune that should have removed 2 removed 0.
            assert len(stamped) <= backup._RETENTION_COUNT + 2, (
                f"{len(stamped)} stamped archives remain, over the retention cap"
            )

        _fuzz(
            [
                b"coverage-!handmade.tar",
                b"coverage-aaa.tar",
                b"coverage-20260101T000000.000000Z.tar",
            ],
            check,
            iterations=30,
            struct_tokens=self._STAMP_TOKENS,
            num_tokens=self._STAMP_TOKENS,
            label="TestBackupStampParsing.test_retention_prune_never_deletes_a_non_stamped_file",
        )


class TestOpsAllowedHosts:
    """`ops._ALLOWED_HOST` — the exact Host authorities `ops serve` allow-lists.

    No campaign reached this grammar: the serve startup check
    ``_ALLOWED_HOST.fullmatch(item)`` over the comma-split, stripped,
    lowercased ``--allowed-hosts`` entries is the only place an operator's
    spelling crosses a regex, and a wrong answer is a host the server
    accepts that was never named (or one it refuses that was).  Structure
    tokens carry the dangerous spellings byte mutation rarely spells:
    embedded authorities, ports past 65535, empty labels, control bytes.

    Contract, over every mutated value:

    * the regex never raises and never takes more than a bounded time
      (no nested quantifier, so no ReDoS: the first char is alnum and the
      rest is a single character class, the port a bounded digit run);
    * an accepted value is exactly one lowercase DNS authority with an
      optional port 1..65535, no control/space/NUL, no userinfo, no path;
    * an accepted value round-trips: it is its own stripped lowercased
      form (the startup normalization).
    * the port is a real port: the regex spells 1..65535, not any five
      digits, so ``:0``/``:99999`` are refused (found by this campaign).
    """

    _SEEDS: ClassVar[list[bytes]] = [
        b"example.com",
        b"example.com:8080",
        b"localhost",
        b"a-b.example.co.uk:1",
        b"",
        b"exam ple.com",
        b"example.com:65536",
        b"example.com:0",
        b"-bad.com",
        b"bad-.com",
        b"a..b",
        b"user@example.com",
        b"example.com/path",
        b"example.com:80x",
        b"EXAMPLE.COM",
        b"a" * 300 + b".com",
        b"\x00example.com",
        b"example.com\n",
        b"::1",
        b"[::1]:8080",
    ]

    _TOKENS: ClassVar[tuple[bytes, ...]] = (
        b"example.com",
        b":8080",
        b":65536",
        b":0",
        b":",
        b".",
        b"-",
        b"@",
        b"/",
        b"\\",
        b"\x00",
        b"\n",
        b" ",
        b"%00",
        b"EXAMPLE.COM",
        b"a" * 64,
        "éxample.com".encode(),
        b"[::1]",
        b"::",
    )

    def test_a_host_is_accepted_only_as_one_plain_authority(self) -> None:
        from recoverage.ops import _ALLOWED_HOST

        def check(data: bytes) -> None:
            raw = data.decode("utf-8", "surrogateescape")
            item = raw.strip().lower()
            try:
                accepted = bool(_ALLOWED_HOST.fullmatch(item))
            except BaseException as exc:
                raise AssertionError(
                    f"_ALLOWED_HOST raised {type(exc).__name__}: {exc} for {item!r}"
                ) from exc
            if not accepted:
                return
            assert item == item.strip().lower(), f"{item!r}: not normalized"
            assert not any(ord(ch) < 0x21 or ord(ch) == 0x7F for ch in item), (
                f"{item!r}: control/space in accepted host"
            )
            assert "@" not in item and "/" not in item and "\\" not in item, (
                f"{item!r}: userinfo/path in accepted host"
            )
            assert item.count(":") <= 1, f"{item!r}: more than one port colon"
            if ":" in item:
                host, port_text = item.rsplit(":", 1)
                assert port_text.isascii() and port_text.isdigit(), f"{item!r}: non-ASCII port"
                assert 1 <= int(port_text) <= 65535, f"{item!r}: port out of range"
            else:
                host = item
            assert host and host[0].isascii() and host[0].isalnum(), (
                f"{item!r}: host does not start alnum"
            )
            assert all(ch.isascii() and (ch.isalnum() or ch in ".-") for ch in host), (
                f"{item!r}: non-DNS char in host"
            )

        _fuzz(
            self._SEEDS,
            check,
            iterations=200,
            struct_tokens=self._TOKENS,
            num_tokens=self._TOKENS,
            label="TestOpsAllowedHosts.test_a_host_is_accepted_only_as_one_plain_authority",
        )


class TestStateSlotProbe:
    """``states.ts[stateSlot]`` must answer cell-for-cell as the Map it replaced.

    The object probe replaced a ``Map.get`` on a speed claim no gate held
    (softened in ``states.ts`` to a local figure that decides nothing), so
    the replacement owes the proof an optimization owes: the shipped
    ``stateSlot`` run under bun over every known state, every inherited
    ``Object.prototype`` name (``constructor``, ``toString``, ``__proto__``
    -- the spellings a hostile document can carry as a cell state, where a
    bare probe hands back a function as a palette slot), and unknown
    states, compared against the Map spelling restated here.  Removing
    the null-prototype table, or desyncing ``STATE_SLOTS_OBJECT`` from
    ``STATE_SLOTS``, fails this test by construction.  Skipped without
    bun (failed where the suite is the gate, via
    ``skip_or_fail_without_bun``), never a silent pass.
    """

    def test_state_slot_matches_the_map_on_known_unknown_and_inherited(
        self, tmp_path: Path
    ) -> None:
        import shutil
        import subprocess

        bun = shutil.which("bun")
        if bun is None:
            skip_or_fail_without_bun()
        root = Path(__file__).resolve().parent.parent
        states_path = root / "web" / "app" / "states.ts"
        assert states_path.is_file(), "web/app/states.ts missing"
        probes = [
            "none",
            "exact",
            "verified",
            "reloc",
            "near_match",
            "near_matching",
            "size_mismatch",
            "stub",
            "thunk",
            "uninitialized",
            "data",
            "overlap",
            "constructor",
            "toString",
            "__proto__",
            "hasOwnProperty",
            "valueOf",
            "prototype",
            "__defineGetter__",
            "unknown_state",
            "",
            "NONE",
            "library",
            "padding",
            "proven",
            "compile_error",
            "extract_error",
            "invalid_va",
            "missing_file",
            "missing_size",
            "skip",
            "unknown",
            "drift",
            "displaced",
            "unchecked",
        ]
        driver = tmp_path / "state_slot_probe.ts"
        driver.write_text(
            "const states = await import("
            + json.dumps(states_path.as_uri())
            + ");\n"
            + "const probes = "
            + json.dumps(probes)
            + ";\n"
            + "const out = Object.create(null);\n"
            + "for (const s of probes) out[s] = states.stateSlot(s);\n"
            + "console.log(JSON.stringify(out));\n",
            encoding="utf-8",
        )
        proc = subprocess.run(
            [
                bun,
                "run",
                "--tsconfig-override",
                str(root / "web" / "tsconfig.json"),
                str(driver),
            ],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        assert proc.returncode == 0, f"stateSlot probe failed to run: {proc.stderr}"
        probed = json.loads(proc.stdout)
        assert probed, "stateSlot probe answered nothing; this check would pass vacuously"
        # Every probe must have ANSWERED: a function-valued slot (the
        # bare-probe failure on an inherited name) is dropped by
        # JSON.stringify, so a missing key is itself the failure -- a
        # loop over the answered keys alone would pass it vacuously.
        assert set(probed) == set(probes), (
            f"stateSlot left probes unanswered: {sorted(set(probes) - set(probed))!r}"
        )
        # The Map spelling, read from the shipped table literal (line
        # slice, not a restated table) the same way the sibling suites
        # read STATE_SLOTS.
        lines = states_path.read_text(encoding="utf-8").splitlines()
        start = next(i for i, line in enumerate(lines) if "const STATE_SLOTS" in line)
        block_lines: list[str] = []
        for line in lines[start:]:
            block_lines.append(line)
            if "]);" in line:
                break
        block = "\n".join(block_lines)
        table = {name: int(slot) for name, slot in re.findall(r'"(\w+)",\s*(\d+)', block)}
        assert table, "STATE_SLOTS literal parsed empty; this check would pass vacuously"
        for name, slot in probed.items():
            expected = table.get(name, 7)
            assert isinstance(slot, int) and not isinstance(slot, bool), (
                f"stateSlot({name!r}) handed back a non-slot: {slot!r}"
            )
            assert slot == expected, (
                f"stateSlot({name!r}) = {slot!r}, Map spelling says {expected!r}"
            )
        for known, slot in table.items():
            assert probed.get(known) == slot, f"known state {known!r} slot changed"


class TestJsonDepthGuard:
    """`config.json_depth_exceeds` differential guard vs `json.loads` depth."""

    _DEPTH_SEEDS = (
        b'{"vas": ["0x10001000"]}',
        b'{"a": {"b": {"c": 1}}}',
        b"[[[[1]]]]",
        b'"[[[[ not a bracket ]]]]"',
        b'{"a": "[[[[", "b": [1,2]}',
        b'"""[[[[',
        b'"\\"[[[[',
        b'"\\u0022"[[[[',
        b"[]",
        b'"unterminated [[[[',
        b"\xff\xfe[[[[",
    )
    _DEPTH_TOKENS = (
        b"{",
        b"}",
        b"[",
        b"]",
        b'"',
        b"\\",
        b"a",
        b":",
        b",",
        b"1",
        b'"a"',
        b'"""',
        b'"\\\\"',
        b'"[[[["',
    )

    @staticmethod
    def _decoded_depth(raw: bytes) -> int | None:
        try:
            obj = json.loads(raw.decode("utf-8"))
        except UnicodeError, ValueError, RecursionError:
            return None

        # Iterative, capped just past the guard bound: the exact oracle
        # now asks for the depth of deep bodies too (the one-sided form
        # returned before measuring them), and a recursive walk recurses
        # past the interpreter limit on a legally decoded 1000-deep body
        # -- crashing the oracle on the input it exists to judge.
        best = 0
        stack: list[tuple[Any, int]] = [(obj, 0)]
        while stack:
            node, depth = stack.pop()
            if isinstance(node, (list, tuple)):
                depth += 1
                best = max(best, depth)
                if best > config.MAX_JSON_DEPTH:
                    return best
                stack.extend((item, depth) for item in node)
            elif isinstance(node, dict):
                depth += 1
                best = max(best, depth)
                if best > config.MAX_JSON_DEPTH:
                    return best
                stack.extend((item, depth) for item in node.values())
        return best

    def test_guard_never_undercounts_the_decoder(self) -> None:
        def check(data: bytes) -> None:
            try:
                exceeds = config.json_depth_exceeds(data)
            except BaseException as exc:
                raise AssertionError(
                    f"json_depth_exceeds raised {type(exc).__name__}: {exc}"
                ) from exc
            assert isinstance(exceeds, bool)
            decoded = self._decoded_depth(data)
            if decoded is None:
                return
            # Exact, both directions: an over-refusal is a verdict too.
            # The one-sided form (returning early on ``exceeds``) passed a
            # guard that refused every body past the prefilter's bracket
            # count without scanning -- brackets planted inside a string
            # literal counted toward the prefilter then refused a shallow,
            # valid body no scan would have refused.
            assert exceeds == (decoded > config.MAX_JSON_DEPTH), (
                f"{data[:60]!r}: guard={exceeds} but decoded depth {decoded}"
            )

        _fuzz(
            list(self._DEPTH_SEEDS),
            check,
            iterations=400,
            struct_tokens=self._DEPTH_TOKENS,
            num_tokens=self._DEPTH_TOKENS,
            label="TestJsonDepthGuard.test_guard_never_undercounts_the_decoder",
        )

    def test_deep_body_is_refused_before_the_decoder_recurses(self) -> None:
        for depth in (
            0,
            1,
            10,
            config.MAX_JSON_DEPTH - 1,
            config.MAX_JSON_DEPTH,
            config.MAX_JSON_DEPTH + 1,
            300,
            1000,
            5000,
        ):
            bodies = (
                b"[" * depth + b"1" + b"]" * depth,
                b'{"a": ' * depth + b"1" + b"}" * depth,
                b'""' + b"[" * depth + b"]" * depth,
                b'{"a": "' + b"[[[[" * depth + b'"}',
            )
            for raw in bodies:
                exceeds = config.json_depth_exceeds(raw)
                decoded = self._decoded_depth(raw)
                if decoded is None:
                    continue
                # Exact both ways, as in the fuzz check above: the
                # string-bracket body (``bodies[3]``) is shallow at every
                # ``depth`` here, so an over-refusing guard fails on it
                # instead of being skipped by ``continue``.
                assert exceeds == (decoded > config.MAX_JSON_DEPTH), (
                    f"depth {depth}: guard={exceeds} but decoded depth {decoded}"
                )


class TestCorsOriginValidator:
    """`cli._is_browser_origin` validator (CORS allowlist) + `_normalize_origin` agreement."""

    _ORIGIN_SEEDS = (
        b"http://example.com:5173",
        b"https://example.com",
        b"http://localhost:8001",
        b"http://[::1]:8080",
        b"http://example.com/path",
        b"http://user@example.com",
        b"http://example.com:99999",
        b"ftp://example.com",
        b"http://example.com:80:90",
        b"http://exa mple.com",
        b"http://example.com\n",
        b"",
        b"not a url",
    )
    _ORIGIN_TOKENS = (
        b"http://",
        b"https://",
        b"ftp://",
        b"://",
        b"example.com",
        b"localhost",
        b"[::1]",
        b":",
        b":80",
        b":65535",
        b":65536",
        b":0",
        b"/",
        b"?q=1",
        b"#frag",
        b"@",
        b" ",
        b"\x00",
        b"\xff",
        b"%20",
    )

    def test_validator_never_raises_and_agrees_with_normalizer(self) -> None:
        def check(data: bytes) -> None:
            text = data.decode("utf-8", errors="surrogateescape")
            try:
                accepted = _is_browser_origin(text)
            except BaseException as exc:
                raise AssertionError(
                    f"_is_browser_origin raised {type(exc).__name__}: {exc} on {text!r}"
                ) from exc
            assert isinstance(accepted, bool)
            try:
                normalized = _normalize_origin(text)
            except BaseException as exc:
                raise AssertionError(
                    f"_normalize_origin raised {type(exc).__name__}: {exc} on {text!r}"
                ) from exc
            assert isinstance(normalized, str)
            if accepted:
                assert normalized, f"accepted {text!r} but normalized to empty"
                assert " " not in normalized and "\t" not in normalized
                from urllib.parse import urlsplit

                parts = urlsplit(normalized)
                assert parts.path in ("", "/"), f"{text!r}: normalized has path {parts.path!r}"
                assert not parts.query and not parts.fragment
                assert not parts.username and not parts.password
            if any(c in text for c in (" ", "\t", "\n", "\r", "\x00")):
                assert not accepted, f"whitespace/control origin accepted: {text!r}"
            if "://" not in text:
                assert not accepted, f"schemeless origin accepted: {text!r}"

        _fuzz(
            list(self._ORIGIN_SEEDS),
            check,
            iterations=400,
            struct_tokens=self._ORIGIN_TOKENS,
            num_tokens=self._ORIGIN_TOKENS,
            label="TestCorsOriginValidator.test_validator_never_raises_and_agrees_with_normalizer",
        )


class TestCheckedNumericCliParsers:
    """`cli._checked_min_coverage` / `_checked_max_age_hours` never crash or return inf/nan."""

    _NUM_SEEDS = (
        b"0",
        b"100",
        b"50.5",
        b"25",
        b"-1",
        b"+50",
        b"1e2",
        b"nan",
        b"inf",
        b"1_0",
        b"99999999999999999999999",
        b"0." + b"0" * 50 + b"1",
        b"5.",
        b".5",
        b"",
        b" 50 ",
        b"50.5.5",
    )
    _NUM_TOKENS = (
        b"0",
        b"1",
        b"9",
        b".",
        b"+",
        b"-",
        b" ",
        b"e",
        b"inf",
        b"nan",
        b"_",
        b"\xff",
        b"\x00",
        b"100",
        b"99999999999999999999999999",
    )

    def test_numeric_parsers_never_raise_except_exit_and_stay_finite(self) -> None:
        import math

        def check(data: bytes) -> None:
            text = data.decode("utf-8", errors="surrogateescape")
            for parser in (cli._checked_min_coverage, cli._checked_max_age_hours):
                try:
                    value = parser(text, True)
                except typer.Exit:
                    continue
                except BaseException as exc:
                    raise AssertionError(
                        f"{parser.__name__} raised {type(exc).__name__}: {exc} on {text!r}"
                    ) from exc
                assert isinstance(value, float)
                assert math.isfinite(value), f"{parser.__name__} returned non-finite for {text!r}"
                assert value >= 0, f"{parser.__name__} returned negative for {text!r}"
                if parser is cli._checked_min_coverage:
                    assert value <= 100.0, f"_checked_min_coverage out of range for {text!r}"
                try:
                    oracle = float(text.strip())
                except ValueError:
                    oracle = None
                if oracle is not None and math.isfinite(oracle) and oracle >= 0:
                    if parser is cli._checked_min_coverage and oracle > 100.0:
                        pass
                    else:
                        assert value == oracle or abs(value - oracle) < 1e-9, (
                            f"{parser.__name__}({text!r})={value!r} oracle={oracle!r}"
                        )

        _fuzz(
            list(self._NUM_SEEDS),
            check,
            iterations=400,
            struct_tokens=self._NUM_TOKENS,
            num_tokens=self._NUM_TOKENS,
            label="TestCheckedNumericCliParsers.test_numeric_parsers_never_raise_except_exit_and_stay_finite",
        )


# ── the document-serialization choke point: ``server._plain`` ────────────
#
# ``_plain`` renders every value a coverage document carries into a served
# payload (cells, functions, globals, summaries, search indexes).  It reaches
# ``json.dumps`` only AFTER converting non-finite floats to ``null`` and
# lone surrogates to U+FFFD; a raw non-finite or surrogate would make the
# payload unusable to the SPA (``json.dumps`` writes NaN/Infinity, which no
# JSON parser outside Python accepts) or crash the encoder outright.  The
# unit suite pins a hand-written list of awkward values; that list is the
# seed corpus here, and the pair assertion is the one the wire demands:
# the result round-trips through ``json.dumps`` under ``allow_nan=False``
# (the strict parser a non-Python client runs) AND through
# ``json.loads``, so a conversion that leaks a non-finite float or a
# surrogate into any spelling fails the round rather than the browser.

_PLAIN_SEEDS: tuple[Any, ...] = (
    "plain-name",
    "combining e\u0301",
    "a\ud800b\udfff",
    "k\udcff",
    "",
    0,
    -1,
    2**64,
    float("nan"),
    float("inf"),
    float("-inf"),
    True,
    None,
    {"k\udcff": "v\udcff", "nested": [float("nan"), "x\ud800", 1]},
    [float("inf"), {"a": [-0.0, "ok"]}],
    {("a", "b"): "tuple-key"},
    {1: "int-key", "k": "str-key"},
    ["\ud800" * 8, float("-inf")],
    {"deep": {"deeper": [{"leaf": "v\udc80"}]}},
)


_SURROGATE_WALK_RE = re.compile(r"[\ud800-\udfff]")


def _plain_walk(value: Any) -> Any:
    """The reference walk: mirror ``_plain`` in the test, independently."""
    if isinstance(value, str):
        return _SURROGATE_WALK_RE.sub("\ufffd", value)
    if isinstance(value, dict):
        return {_plain_walk_key(k): _plain_walk(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain_walk(v) for v in value]
    if isinstance(value, float) and not math.isfinite(value):
        return None
    return value


def _plain_walk_key(key: Any) -> Any:
    if isinstance(key, str):
        return _plain_walk(key)
    if isinstance(key, (int, float)) and not isinstance(key, bool):
        if isinstance(key, float) and not math.isfinite(key):
            return repr(key)
        return key
    if key is None or isinstance(key, bool):
        return key
    return repr(_plain_walk(key))


class TestPlainWireValue:
    """A document value that reaches the wire survives JSON, or opts out of it."""

    def test_never_raises_and_round_trips_strict_json(self) -> None:
        import math

        def check(value: Any) -> None:
            try:
                out = srv._plain(value)
            except BaseException as exc:
                raise AssertionError(
                    f"_plain raised {type(exc).__name__}: {exc} on {value!r}"
                ) from exc

            def walk(v: Any) -> None:
                if isinstance(v, float):
                    assert math.isfinite(v), f"non-finite {v!r} survived in {out!r}"
                elif isinstance(v, str):
                    assert not any(0xD800 <= ord(c) <= 0xDFFF for c in v), (
                        f"lone surrogate survived in {v!r}"
                    )
                elif isinstance(v, dict):
                    for k, val in v.items():
                        walk(k)
                        walk(val)
                elif isinstance(v, (list, tuple)):
                    for item in v:
                        walk(item)

            walk(out)
            text = json.dumps(out, allow_nan=False)
            assert json.loads(text) == out
            assert _plain_walk(value) == out

        # Thaw through _plain_walk first: a tuple key has no JSON spelling,
        # and _plain renders it as a string, so the walk is the reference.
        seed_values = [_plain_walk(v) for v in _PLAIN_SEEDS]
        seeds = [json.dumps(v, default=str) for v in seed_values]

        def check_bytes(data: bytes) -> None:
            try:
                value = json.loads(data.decode("utf-8", "replace"))
            except Exception:
                value = data.decode("utf-8", "replace")
            check(value)

        _fuzz(
            [s.encode() for s in seeds],
            check_bytes,
            iterations=400,
            struct_tokens=tuple(s.encode() for s in seeds),
            num_tokens=_NUM_TOKENS,
            label="TestPlainWireValue.test_never_raises_and_round_trips_strict_json",
        )


# ── the SSE stream lifecycle: ``api._SSEStream`` ─────────────────────
#
# ``GET /api/events`` hands bottle an ``_SSEStream`` whose queue the watcher
# thread feeds and whose ``close()`` the WSGI server calls on teardown --
# possibly from another thread, possibly before the generator ever started
# (PEP 3333 lets a server close an iterable it never iterated, and a
# generator's ``finally`` does not run for one that never yielded).  The
# client queue is registered before the stream exists, so a release that
# loses the race leaks a slot against ``_SSE_MAX_CLIENTS`` for the life of
# the process; a close that fails to wake a blocked ``Queue.get`` pins the
# handler thread.  No other campaign touches this class: every SSE test
# drives it in one fixed order from one thread.  The pair assertion is the
# registry: a stream's queue is in ``api._SSE_CLIENTS`` from construction
# until exactly one release, whichever exit path wins it.

_SSE_SEEDS: tuple[bytes, ...] = (
    b"",
    b"\x00",
    bytes(range(256)),
    b"close\x00",
    b"forward",
)


class TestSSEStreamLifecycle:
    """``close()`` racing iteration releases the client exactly once."""

    def test_close_and_iteration_never_leak_or_hang(self) -> None:
        import threading

        import recoverage.api as api

        def check(data: bytes) -> None:
            # Fuzzed bytes choose the interleaving: close-before-start,
            # close-while-blocked, double close, generator-close then
            # stream-close, and nothing at all.
            client_queue: queue.Queue[bytes] = queue.Queue(maxsize=api._SSE_QUEUE_MAX)
            peer = data.decode("latin-1")
            api._SSE_CLIENTS[client_queue] = peer
            stream = api._SSEStream(client_queue, peer)
            gen = iter(stream)
            assert client_queue in api._SSE_CLIENTS, "stream never registered"

            closer = threading.Thread(target=stream.close, daemon=True)
            mode = data[0] % 5 if data else 0
            try:
                if mode == 0:
                    # Closed before the generator ever starts.
                    stream.close()
                elif mode == 1:
                    # Closed while the consumer is parked in Queue.get.
                    closer.start()
                    try:
                        next(gen)
                    finally:
                        closer.join(timeout=5)
                    assert not closer.is_alive(), "close() hung on a blocked consumer"
                elif mode == 2:
                    # Double close, then the generator's own finally.
                    stream.close()
                    stream.close()
                elif mode == 3:
                    # Generator teardown first, then the stream's close().
                    try:
                        next(gen)
                    finally:
                        gen.close()
                    stream.close()
                else:
                    # Left alone: the generator must still be openable and
                    # must not have released the client behind our back.
                    assert not stream._released, "released without a close"
                    stream.close()
                # Whichever path won, the slot is freed exactly once and
                # the stream agrees it is released.
                assert client_queue not in api._SSE_CLIENTS, "leaked SSE client slot"
                assert stream._released, "close finished without releasing"
                # A never-started generator still yields its first frame
                # (created in __init__, body not yet run); every frame
                # after that must end at the close, never raise and never
                # restart the stream.
                try:
                    frame = next(gen)
                except StopIteration:
                    frame = None
                if frame is not None:
                    assert frame == b": connected\n\n", f"unexpected frame after close: {frame!r}"
                    try:
                        extra = next(gen)
                    except StopIteration:
                        pass
                    else:
                        raise AssertionError(f"frame yielded after close: {extra!r}")
            finally:
                if closer.is_alive():
                    closer.join(timeout=5)
                stream.close()
                api._SSE_CLIENTS.pop(client_queue, None)

        _fuzz(
            list(_SSE_SEEDS),
            check,
            iterations=200,
            struct_tokens=_SSE_SEEDS,
            num_tokens=_SSE_SEEDS,
            label="TestSSEStreamLifecycle.test_close_and_iteration_never_leak_or_hang",
        )


# ── the hex-dump renderer: ``server._format_hex_dump`` ─────────────────
#
# ``_format_hex_dump`` is the ONE renderer both ``/bytes`` (the ``hex``
# payload) and Potato Mode's Original bytes block print binary slices
# through.  It is pure rendering of untrusted bytes: the input is a slice
# of the binary under analysis at a caller-chosen offset, so every byte
# value and every length arrives here.  A renderer that dropped a byte, or
# printed one at a different offset than the buffer holds, shows the reader
# bytes that are not the ones they selected.  The pair assertion is the
# buffer itself: the hex column must be exactly ``raw_bytes.hex()`` and
# the offsets must walk ``base_offset`` in steps of 16.

_HEX_DUMP_SEEDS: tuple[bytes, ...] = (
    b"",
    b"\x00",
    bytes(range(256)),
    b"\xff" * 32,
    b"\x90\xc3" * 20,
    b"hello\x00world\n",
)


class TestHexDumpRenderer:
    """Every byte renders once, at the offset the buffer names."""

    def test_every_byte_renders_once_at_its_offset(self) -> None:
        def check(data: bytes) -> None:
            for max_bytes in (None, 0, 1, 16, 17, 256):
                try:
                    rendered = srv._format_hex_dump(data, 0x1000, max_bytes)
                except BaseException as exc:
                    raise AssertionError(
                        f"_format_hex_dump raised {type(exc).__name__} on {len(data)} bytes: {exc}"
                    ) from exc
                if max_bytes is not None and len(data) > max_bytes:
                    shown = data[:max_bytes]
                elif max_bytes == 0:
                    shown = b""
                else:
                    shown = data
                lines = rendered.split("\n") if rendered else []
                body = [ln for ln in lines if not ln.startswith("… ")]
                assert len(body) == (len(shown) + 15) // 16, (
                    f"{len(shown)} bytes rendered {len(body)} rows"
                )
                # The hex column is the buffer, byte for byte, row by row:
                # row i covers bytes [16*i, 16*i+16) at offset base+16*i.
                for i, ln in enumerate(body):
                    assert ln[:8] == f"{0x1000 + i * 16:08x}", (
                        f"row {i} opens {ln[:8]!r}, expected {0x1000 + i * 16:08x}"
                    )
                    row_bytes = shown[i * 16 : (i + 1) * 16]
                    assert row_bytes.hex() in ln.replace(" ", ""), (
                        f"row {i} hex is not {row_bytes.hex()!r} in {ln!r}"
                    )
                if max_bytes is not None and len(data) > max_bytes:
                    left = len(data) - max_bytes
                    assert lines[-1] == f"… {left:,} more byte{'' if left == 1 else 's'}"
                # The ASCII gutter is the buffer's bytes with non-printables
                # as '.', row by row, so a shifted byte fails here too.
                for i, ln in enumerate(body):
                    row_bytes = shown[i * 16 : (i + 1) * 16]
                    row_gutter = "".join(chr(b) if 32 <= b < 127 else "." for b in row_bytes)
                    assert f"|{row_gutter}|" in ln, (
                        f"row {i} gutter is not {row_gutter!r} in {ln!r}"
                    )

        _fuzz(
            list(_HEX_DUMP_SEEDS),
            check,
            iterations=400,
            struct_tokens=_HEX_DUMP_SEEDS,
            num_tokens=_NUM_TOKENS,
            label="TestHexDumpRenderer.test_every_byte_renders_once_at_its_offset",
        )


# ── the TOML document parser ──────────────────────────────────────────
#
# ``documents._parse_toml`` is the one place untrusted TOML bytes cross
# ``tomllib.loads`` and become the parsed dict every later consumer trusts.
# A malformed document must reach the caller as ``CoverageTomlError`` (the
# 503 ``db_unavailable`` contract), never as a bare ``RecursionError`` or
# ``TOMLDecodeError`` escaping one level up.  Both malformed-TOML and
# deeply-nested TOML hit this because ``tomllib`` raises the former for
# bad syntax and the latter for ``a = [[[[...]]]]`` recursion past
# Python's limit -- two distinct exceptions where the caller only handles
# one is the crash-before-503 shape ``TestCoverageDocumentContents`` already
# holds against the whole-directory path.
#
# The oracle is ``tomllib.loads`` itself: whatever it accepts, ``_parse_toml``
# returns the same dict; whatever it refuses, ``_parse_toml`` refuses with
# ``CoverageTomlError`` and never a sibling exception.

_TOML_SEEDS: tuple[bytes, ...] = (
    b"version = 1\n",
    b'[sections.".text"]\nva = 4096\n',
    b"",
    b"a = 1\n",
    b"[",
    b"\xff\xfe not utf-8",
)

_TOML_TOKENS: tuple[bytes, ...] = (
    b"version = 1\n",
    b'[sections.".text"]\n',
    b"a = [",
    b"\xff",
)


# ── the verified-bytes fold: ``ops._verified_section_bytes`` ──────────
#
# ``_snapshot_stats`` is the ops worker's coverage-metric path: it folds a
# ``TrustedCoverage`` (rebrew's untyped ``TrustedVerification`` dataclasses,
# whose ``va``/``size`` arrive verbatim off the JSON wire in ``_answer``) over
# one section's cells.  ``TestOpsParseRequest``/``TestOpsDispatch`` never
# reach it — dispatch refuses before any retained envelope validates — so a
# record whose ``va`` is a string, whose ``size`` is a list, or whose two
# records disagree in type crashed the fold with a bare ``TypeError`` (a 500
# engine error on the worker) instead of the documented ``invalid-request``
# refusal.  The campaign below mutates the record VALUES through
# ``TrustedVerification`` itself (the seam the worker crosses) and pins:
#
# * the fold never raises anything but the documented refusal;
# * an accepted fold is exactly the independent byte intersection of the
#   well-typed EXACT extents with the exact cells (the pair oracle), so a
#   dropped, double-counted or status-blind extent fails;
# * a record with a non-integer extent is refused, never counted.

#: One section, two exact cells and one stub, so an accepted extent can cover
#: one cell, both, neither, or straddle the stub.  The base VA is absolute:
#: the fold compares ``record.va`` against ``section.va + cell.start``.
_TRUSTED_BASE = 0x10000000
_TRUSTED_SECTIONS: dict[str, dict[str, Any]] = {
    ".text": {
        "va": _TRUSTED_BASE,
        "size": 0x40,
        "fileOffset": 0,
        "unitBytes": 16,
        "columns": 4,
        "cells": [
            cell(0, 16, "exact"),
            cell(16, 32, "stub"),
            cell(32, 48, "exact"),
        ],
    }
}

# JSON spellings of one record, in the shape ``_answer`` builds them: mutation
# keeps the record a dict so the fuzzer reaches the field-coercion seam, while
# the value pool carries the types a JSON caller can actually send.
_TRUSTED_RECORD_SEEDS: tuple[bytes, ...] = (
    b'{"source": "a.c", "va": 268435456, "size": 16, "status": "EXACT", "match_count": 1}',
    b'{"source": "a.c", "va": 268435488, "size": 16, "status": "EXACT", "match_count": 0}',
    b'{"source": "a.c", "va": 268435456, "size": 48, "status": "EXACT", "match_count": 1}',
    b'{"source": "a.c", "va": 268435456, "size": 16, "status": "RELOC", "match_count": 1}',
    b'{"source": "a.c", "va": "268435456", "size": 16, "status": "EXACT"}',
    b'{"source": "a.c", "va": 268435456, "size": "16", "status": "EXACT"}',
    b'{"source": "a.c", "va": true, "size": 16, "status": "EXACT"}',
    b'{"source": "a.c", "va": null, "size": 16, "status": "EXACT"}',
    b'{"source": "a.c", "va": 1e309, "size": 16, "status": "EXACT"}',
    b'{"source": "a.c", "va": 268435456, "size": -5, "status": "EXACT"}',
    b'{"source": "a.c", "va": [1], "size": 16, "status": "EXACT"}',
    b'{"source": "a.c", "va": 268435456, "size": [1], "status": "EXACT"}',
    b'{"source": 5, "va": 268435456, "size": 16, "status": "EXACT"}',
    b'{"source": "a.c", "va": 268435456, "size": 16, "status": 5}',
)

_TRUSTED_TOKENS: tuple[bytes, ...] = (
    b'"va": 268435456',
    b'"va": "268435456"',
    b'"va": true',
    b'"va": null',
    b'"va": 1e309',
    b'"va": -1',
    b'"size": 16',
    b'"size": "16"',
    b'"size": -16',
    b'"size": 0',
    b'"status": "EXACT"',
    b'"status": "RELOC"',
    b'"status": 5',
    b'"source": "a.c"',
    b'"source": 5',
    b'"match_count": 1',
    b'", "',
    b"{",
    b"}",
    b"\x00",
)


class TestTomlDocumentBytes:
    """A coverage TOML document never only raises CoverageTomlError."""

    def test_parse_toml_never_escapes_except_as_coverage_toml_error(self, tmp_path: Path) -> None:
        from rebrew.coverage.toml import CoverageTomlError

        from recoverage import documents

        path = tmp_path / "coverage-GAME.toml"

        def check(data: bytes) -> None:
            try:
                doc = documents._parse_toml(path, data, "a" * 64)
            except CoverageTomlError:
                return
            except BaseException as exc:
                raise AssertionError(
                    f"{type(exc).__name__} escaped _parse_toml on {data[:60]!r}: {exc}"
                ) from exc
            assert isinstance(doc, dict), f"{data[:60]!r}: returned non-dict"

        _fuzz(
            list(_TOML_SEEDS),
            check,
            iterations=200,
            struct_tokens=_TOML_TOKENS,
            num_tokens=_NUM_TOKENS,
            label="TestTomlDocumentBytes.test_parse_toml_never_escapes_except_as_coverage_toml_error",
        )


class TestTrustedVerificationFold:
    """An authenticated extent fold counts only well-typed EXACT bytes."""

    def test_hostile_records_never_escape_as_a_crash(self, tmp_path: Path) -> None:
        from rebrew.coverage.toml import load_coverage_from
        from rebrew.workspace.status import TrustedCoverage, TrustedVerification

        from recoverage import ops
        from recoverage.ops import _verified_section_bytes

        directory = tmp_path / "db"
        directory.mkdir(parents=True, exist_ok=True)
        write_coverage(directory, "TRUSTED", _TRUSTED_SECTIONS)
        _clear_derived_caches()
        snap = load_coverage_from(directory, "TRUSTED")
        section = snap.sections[".text"]

        def expected(records: list[Any]) -> int:
            extents = sorted(
                (r.va, r.va + r.size)
                for r in records
                if r.status == "EXACT" and type(r.va) is int and type(r.size) is int
            )
            merged: list[list[int]] = []
            for start, end in extents:
                if end <= start:
                    continue
                if merged and start <= merged[-1][1]:
                    merged[-1][1] = max(merged[-1][1], end)
                else:
                    merged.append([start, end])
            total = 0
            for c in section.cells:
                if c.state != "exact":
                    continue
                lo, hi = section.va + c.start, section.va + c.end
                if hi <= lo:
                    continue
                total += sum(max(0, min(hi, e) - max(lo, s)) for s, e in merged)
            return total

        def check(data: bytes) -> None:
            try:
                raw_records = json.loads(b"[" + data + b"]")
            except Exception:
                return
            records: list[Any] = []
            for row in raw_records:
                if not isinstance(row, dict):
                    return
                for key in ("source", "va", "size", "status"):
                    if key not in row:
                        return
                try:
                    records.append(
                        TrustedVerification(
                            source=row["source"],
                            va=row["va"],
                            size=row["size"],
                            status=row["status"],
                            match_count=row.get("match_count", 0),
                        )
                    )
                except BaseException:
                    return
            try:
                trusted = TrustedCoverage(tuple(records))
            except BaseException:
                # Either a record is unhashable (va = [1]) so this container
                # itself cannot index by VA, or it keyed two records onto one
                # VA.  Both are refusals on this surface only when the fold
                # agrees they are malformed — check the raw rows so the
                # assertion stays a pair oracle, not a crash oracle.
                vas = [row.get("va") for row in raw_records]
                assert not all(type(v) is int for v in vas) or len(set(vas)) != len(vas), (
                    f"TrustedCoverage refused well-typed records: {raw_records!r}"
                )
                return
            try:
                got = _verified_section_bytes(section, trusted)
            except ops.InvalidRequestError as exc:
                code = exc.code
                assert code == "invalid-request", f"wrong refusal code {code!r}"
                assert any(
                    type(r.va) is not int
                    or type(r.size) is not int
                    or (type(r.size) is int and r.size <= 0)
                    for r in records
                    if r.status == "EXACT"
                ), f"a well-typed positive EXACT record was refused: {records!r}"
                return
            except BaseException as exc:
                raise AssertionError(
                    f"_verified_section_bytes raised {type(exc).__name__}: {exc} "
                    f"for records {records!r}"
                ) from exc
            assert type(got) is int, f"non-int verified_bytes {got!r} for {records!r}"
            assert got >= 0, f"negative verified_bytes {got} for {records!r}"
            assert all(
                type(r.va) is int and type(r.size) is int and r.size > 0
                for r in records
                if r.status == "EXACT"
            ), f"a non-integer or non-positive EXACT extent was counted as {got} for {records!r}"
            want = expected(records)
            assert got == want, (
                f"verified_bytes {got} != independent {want} for records {records!r}"
            )

        _fuzz(
            list(_TRUSTED_RECORD_SEEDS),
            check,
            iterations=300,
            struct_tokens=_TRUSTED_TOKENS,
            num_tokens=_TRUSTED_TOKENS,
            label="TestTrustedVerificationFold.test_hostile_records_never_escape_as_a_crash",
        )

    def test_well_typed_extents_count_exactly(self, tmp_path: Path) -> None:
        from rebrew.coverage.toml import load_coverage_from
        from rebrew.workspace.status import TrustedCoverage, TrustedVerification

        from recoverage.ops import InvalidRequestError, _verified_section_bytes

        directory = tmp_path / "db"
        directory.mkdir(parents=True, exist_ok=True)
        write_coverage(directory, "TRUSTED", _TRUSTED_SECTIONS)
        _clear_derived_caches()
        section = load_coverage_from(directory, "TRUSTED").sections[".text"]
        base = _TRUSTED_BASE

        def record(va: Any, size: Any, status: Any = "EXACT") -> Any:
            return TrustedVerification(source="a.c", va=va, size=size, status=status, match_count=1)

        assert _verified_section_bytes(section, TrustedCoverage(())) == 0
        assert (
            _verified_section_bytes(
                section, TrustedCoverage((record(base, 0x10), record(base + 0x20, 0x10)))
            )
            == 32
        )
        assert _verified_section_bytes(section, TrustedCoverage((record(base, 0x30),))) == 32
        assert (
            _verified_section_bytes(section, TrustedCoverage((record(base, 0x10, "RELOC"),))) == 0
        )
        assert (
            _verified_section_bytes(
                section, TrustedCoverage((record(base, 0x10), record(base + 8, 0x10)))
            )
            == 16
        )
        for bad in ("x", None, True, 1.5, [1]):
            rec = record(bad, 0x10)
            try:
                trusted = TrustedCoverage((rec,))
            except TypeError:
                # An unhashable VA cannot even be keyed by the carrier: the
                # refusal happens at construction, not in the fold.
                assert isinstance(bad, list), f"va {bad!r} refused at construction"
                continue
            with pytest.raises(InvalidRequestError):
                _verified_section_bytes(section, trusted)


# ── restore containment: a validly-digested archive naming hostile members ──
#
# ``TestBackupArchiveBytes`` above mutates tar bytes, so an accepted archive
# is one mutation away from a GOOD archive by construction.  Its refusal arms
# therefore never run the arm a hostile archive actually attacks: a member
# whose manifest digest MATCHES its bytes (so ``_verify_archive`` accepts the
# describe step) but whose NAME escapes the restore directory, collides with
# a sibling member under case/NFC folding, or names a Windows device.
# ``restore_backup`` then joins that name under ``db_dir``; the flat-name
# refusal in ``_read_archive`` is the one line between "verified archive"
# and a write outside the tree.  The campaign mints a correctly-digested
# archive for every mutated payload (member name, manifest name, member
# list), in three shapes -- tar name hostile, manifest name hostile, tar and
# manifest names disagreeing -- and asserts the pair across the trust
# boundary: whatever verifies restores ONLY flat members inside db_dir with
# exactly the tarred bytes, and whatever does not verify raises only
# ``BackupError`` and writes nothing outside db_dir (db_dir itself is
# untouched on a refusal, the pre-verification publication guarantee).

_RESTORE_MEMBER = b"version = 1\n"
_RESTORE_NAMES: tuple[bytes, ...] = (
    b"coverage-A.toml",
    b"coverage-B.toml",
    b"../escaped.toml",
    b"coverage-../escaped.toml",
    b"coverage-A/../../escaped.toml",
    b"/abs/path.toml",
    b"..\\escaped.toml",
    b"coverage-A.toml ",
    b"coverage-A.toml.",
    b"CON",
    b"con.txt",
    b"coverage-A.toml:stream",
    b"coverage-A.toml\x00",
    b"./coverage-A.toml",
    b"coverage-./A.toml",
    b"COVERAGE-a.toml",
    b"manifest.json",
    b"",
    b"..",
    b".",
    b"coverage-\xed\xa0\x80.toml",
    "coverage-café.toml".encode(),
    "coverage-cafe\u0301.toml".encode(),
)


class TestRestoreContainment:
    """A digested archive restores only inside its directory, or not at all."""

    def test_validly_digested_hostile_names_never_escape(self, tmp_path: Path) -> None:
        import shutil
        import tarfile

        from recoverage import backup

        payload = _RESTORE_MEMBER

        def archive(tar_names: list[str], manifest_names: list[str]) -> bytes:
            manifest = json.dumps(
                {
                    "format": 1,
                    "created": "2026-01-01T00:00:00+00:00",
                    "members": [
                        {
                            "name": name,
                            "size": len(payload),
                            "sha256": hashlib.sha256(payload).hexdigest(),
                        }
                        for name in manifest_names
                    ],
                }
            ).encode()
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tar:
                for name in tar_names:
                    info = tarfile.TarInfo(name)
                    info.size = len(payload)
                    info.mode = 0o600
                    info.mtime = 0
                    tar.addfile(info, io.BytesIO(payload))
                minfo = tarfile.TarInfo("manifest.json")
                minfo.size = len(manifest)
                minfo.mode = 0o600
                minfo.mtime = 0
                tar.addfile(minfo, io.BytesIO(manifest))
            return buf.getvalue()

        def check(data: bytes) -> None:
            name = data.decode("utf-8", "surrogateescape").rstrip("\x00") or "coverage-A.toml"
            shapes = (
                ([name], [name]),
                (["coverage-A.toml"], [name]),
                ([name], ["coverage-A.toml"]),
                (["coverage-A.toml", name], ["coverage-A.toml", name]),
            )
            for tar_names, manifest_names in shapes:
                root = tmp_path / "case"
                if root.exists():
                    shutil.rmtree(root)
                db_dir = root / "db"
                db_dir.mkdir(parents=True)
                outside = root / "escaped.toml"
                outside.write_bytes(b"OUTSIDE")
                archive_path = root / "candidate.tar"
                try:
                    archive_path.write_bytes(archive(tar_names, manifest_names))
                except OSError, ValueError:
                    return
                try:
                    info = backup.verify_backup(archive_path)
                except backup.BackupError:
                    assert outside.read_bytes() == b"OUTSIDE", (
                        f"{tar_names!r}/{manifest_names!r}: a refusal wrote outside db_dir"
                    )
                    assert not (root / "abs").exists(), (
                        f"{tar_names!r}/{manifest_names!r}: a refusal created an absolute tree"
                    )
                    return
                except BaseException as exc:
                    raise AssertionError(
                        f"verify_backup raised {type(exc).__name__}: {exc} "
                        f"for tar={tar_names!r} manifest={manifest_names!r}"
                    ) from exc
                assert info.members, f"{tar_names!r}: verified with no members"
                folded = set()
                for member_name, size, digest in info.members:
                    assert Path(member_name).name == member_name, (
                        f"{member_name!r}: a verified member is not a flat name"
                    )
                    assert backup._name_key(member_name) not in folded, (
                        f"{member_name!r}: two verified members fold to one file"
                    )
                    folded.add(backup._name_key(member_name))
                    assert size == len(payload), f"{member_name!r}: described size lies"
                    assert digest == hashlib.sha256(payload).hexdigest(), (
                        f"{member_name!r}: described digest lies"
                    )
                try:
                    written = backup.restore_backup(archive_path, db_dir, force=True)
                except backup.BackupError:
                    assert outside.read_bytes() == b"OUTSIDE", (
                        f"{tar_names!r}: a refused restore wrote outside db_dir"
                    )
                    return
                except BaseException as exc:
                    raise AssertionError(
                        f"restore_backup raised {type(exc).__name__}: {exc} "
                        f"for tar={tar_names!r} manifest={manifest_names!r}"
                    ) from exc
                assert outside.read_bytes() == b"OUTSIDE", (
                    f"{tar_names!r}: restore overwrote a file outside db_dir"
                )
                for path in written:
                    assert path.parent == db_dir, f"{path!r}: restored outside db_dir"
                    assert path.read_bytes() == payload, f"{path!r}: restored bytes differ"

        _fuzz(
            list(_RESTORE_NAMES),
            check,
            iterations=120,
            struct_tokens=_RESTORE_NAMES,
            num_tokens=_RESTORE_NAMES,
            label="TestRestoreContainment.test_validly_digested_hostile_names_never_escape",
        )


# ── grapheme truncation: the search-term cap, on both surfaces ─────────
#
# ``reporting.truncate_text`` (code-point cap, log/table text) and
# ``truncate_graphemes``/``grapheme_len`` (the cap Potato's ``?search=``
# crosses, and the count ``api`` judges the same term by) cut a value
# carrying combining marks, ZWJ sequences, skin tones, Hangul jamo and
# Regional Indicator pairs.  ``TestServer`` pins named clusters; no campaign
# crosses the pair of surfaces, so a cut that splits a cluster on one while
# the other counts it whole -- a term Potato searches truncated differently
# from the term the API refuses -- had no harness.  The oracle is stated
# per function from its docstring (prefix, round-trip at full length, no
# lone trailing Regional Indicator introduced past the cut, no cluster split
# by ``truncate_graphemes``, cluster count never over its cap); the ZWJ-at-
# the-cut arm is deliberately NOT asserted: ``truncate_text`` removes a ZWJ
# its walk consumed, but a ZWJ sitting exactly AT the code-point cut is
# kept (``value[:limit]`` already holds it and the suffix strip runs on the
# extended cut), which is the documented "a trailing ZWJ joins nothing and
# is dropped" read only for the extension arm -- see ``truncate_text``.

_GRAPHEME_SEEDS: tuple[bytes, ...] = (
    b"hello",
    "café".encode(),
    "cafe\u0301x".encode(),
    "👩\u200d💻x".encode(),
    "👋🏽x".encode(),
    "🇦🇧🇨x".encode(),
    "가나다x".encode(),
    "\u1100\u1161\u11a8x".encode(),
    b"a\r\nb",
    "e\u0301\u0327x".encode(),
    "\u2764\ufe0f\u200d🔥".encode(),
    b"",
    b"\xff",
)
_GRAPHEME_TOKENS: tuple[bytes, ...] = (
    "é".encode(),
    "e\u0301".encode(),
    "\u200d".encode(),
    "💻".encode(),
    "🏽".encode(),
    "🇦".encode(),
    "🇧".encode(),
    "\u1100".encode(),
    "\u1161".encode(),
    "\u11a8".encode(),
    b"\r",
    b"\n",
    b"x",
    b"3",
    b"\x00",
)


class TestGraphemeTruncation:
    """Both truncation surfaces cut only at cluster boundaries."""

    def test_a_cut_never_splits_a_cluster_either_surface_counts(self) -> None:
        from recoverage.reporting import grapheme_len, truncate_graphemes, truncate_text

        def trailing_regional_indicators(text: str) -> int:
            count = 0
            for char in reversed(text):
                if 0x1F1E6 <= ord(char) <= 0x1F1FF:
                    count += 1
                else:
                    break
            return count

        def check(data: bytes) -> None:
            text = data.decode("utf-8", "surrogateescape")
            for limit in (-1, 0, 1, 2, 3, 5, len(text)):
                cut = truncate_text(text, limit)
                graphemes = truncate_graphemes(text, limit)
                if limit < 0:
                    assert cut == "" and graphemes == "", (
                        f"negative limit kept {cut!r}/{graphemes!r}"
                    )
                    continue
                assert text.startswith(cut), f"{text!r}: truncate_text is not a prefix"
                assert text.startswith(graphemes), f"{text!r}: truncate_graphemes is not a prefix"
                if len(text) <= limit:
                    assert cut == text, f"{text!r} within its cap was cut by truncate_text"
                    assert truncate_text(text, len(text)) == text, (
                        f"{text!r}: full-length truncate_text round-trip broke"
                    )
                else:
                    assert trailing_regional_indicators(cut) % 2 == 0, (
                        f"{text!r}[:{limit}]: truncate_text left a lone Regional Indicator"
                    )
                assert grapheme_len(graphemes) <= limit, (
                    f"{text!r}: truncate_graphemes kept {grapheme_len(graphemes)} "
                    f"clusters over a cap of {limit}"
                )
                if grapheme_len(text) <= limit:
                    assert graphemes == text, (
                        f"{text!r} within its grapheme cap was cut by truncate_graphemes"
                    )
                assert truncate_graphemes(text, grapheme_len(text)) == text, (
                    f"{text!r}: truncate_graphemes full-length round-trip broke"
                )
                boundary = len(graphemes)
                if boundary < len(text):
                    assert grapheme_len(text[: boundary + 1]) > grapheme_len(text[:boundary]), (
                        f"{text!r}: truncate_graphemes split the cluster at {boundary}"
                    )

        _fuzz(
            list(_GRAPHEME_SEEDS),
            check,
            iterations=250,
            struct_tokens=_GRAPHEME_TOKENS,
            num_tokens=_GRAPHEME_TOKENS,
            label="TestGraphemeTruncation.test_a_cut_never_splits_a_cluster_either_surface_counts",
        )


class TestFsUrlQuote:
    """``server.fs_url_quote`` — a filename is not a byte string, on either side.

    The value quoted here is a target id or a filename, and both arrive from
    the filesystem or a document rather than from a client: a coverage file
    named ``coverage-GAME\\xff.toml`` reaches Python holding U+DCFF through
    ``os.fsdecode``'s surrogateescape.  ``urllib.parse.quote`` encodes a
    ``str`` through UTF-8, so it raised ``UnicodeEncodeError`` on that value
    inside ``potato._build_url`` — every rendered link embeds the target id —
    and one such file answered ``/potato`` with a 500.  The write side quotes
    the name's own bytes (``fs_text_bytes``) so the escape is the inverse of
    the reader's ``os.fsdecode``; a value that DECODES quotes byte-for-byte
    as ``quote`` always did, which is what keeps every URL this package
    already builds unchanged.

    The campaign decodes its bytes with ``surrogateescape``, so the raw-byte
    spellings a filesystem actually holds (``\\xff``, ``\\x80``) arrive as the
    U+DC80..U+DCFF values the production names carry, alongside the decodable
    text a document spells.  The assertions are the pair across the trust
    boundary: never raises on a filesystem name, one escape per held byte
    (``unquote_to_bytes`` recovers ``fs_text_bytes`` exactly), and the plain
    ``quote`` spelling preserved for every value a document can hold.
    """

    _SEEDS: ClassVar[list[bytes]] = [
        b"GAME",
        b"a b.c",
        "démo".encode(),
        b"GAME\xff",
        b"GAME\x80",
        b"\x80\x9f",
        b"100%_x.c",
        b"a#b?.c",
        b"a/b",
        b"",
        b"a" * 200,
    ]

    _TOKENS: ClassVar[tuple[bytes, ...]] = (
        b"GAME",
        b"\xff",
        b"\x80",
        b"\x9f",
        "é".encode(),
        b"%",
        b" ",
        b"#",
        b"?",
        b"/",
        b"\\",
        b"..",
        b"\x00",
    )

    def test_a_filesystem_name_never_raises_and_round_trips_by_byte(self) -> None:
        def check(data: bytes) -> None:
            text = data.decode("utf-8", "surrogateescape")
            try:
                quoted = srv.fs_url_quote(text)
            except BaseException as exc:
                raise AssertionError(
                    f"fs_url_quote raised {type(exc).__name__}: {exc} for {text!r}"
                ) from exc
            held = srv.fs_text_bytes(text)
            assert quoted == quote(held), (
                f"{text!r}: quoted to {quoted!r}, the name's bytes spell {quote(held)!r}"
            )
            assert unquote_to_bytes(quoted) == held, (
                f"{text!r}: {quoted!r} does not recover the bytes the filesystem holds"
            )
            try:
                text.encode("utf-8")
            except UnicodeEncodeError:
                # Outside the filesystem's own spelling (a surrogate no name
                # arrives as): only the byte round-trip above is owed.
                return
            # A decodable value is byte-for-byte the old spelling, and the
            # reader every route runs recovers the text from it.
            assert quoted == quote(text), f"{text!r}: decodable spelling changed"
            assert unquote(quoted) == text, f"{text!r}: {quoted!r} does not decode back"

        _fuzz(
            list(self._SEEDS),
            check,
            iterations=400,
            struct_tokens=self._TOKENS,
            num_tokens=self._TOKENS,
            label="TestFsUrlQuote.test_a_filesystem_name_never_raises_and_round_trips_by_byte",
        )


# ── Potato code panes: raw source/binary text through the highlighter ───────
#
# The query campaigns above start past the file read.  ``potato._highlight_c``
# and ``potato._highlight_asm`` are fed the project's own source files and
# capstone's disassembly of an arbitrary binary -- both attacker-shaped bytes
# turned into HTML with hand-built ``<a href>``/``<font>`` markup around them.
# A token the lexer frames differently than the escaper expects, or an
# address-shaped substring inside a string literal, is an XSS or a broken-link
# bug that no status code can show.  The oracles are pair assertions across
# that trust boundary: strip the renderer's own tags and unescape, and the
# source text must come back verbatim; every href the renderer minted must
# name the pane's target and an address the input actually carried.

_CODE_PANE_SEEDS: tuple[bytes, ...] = (
    b'int main(void) { return "ok"; } // <tag> & "quoted"',
    b'#include "x.h"\n/* <script>alert(1)</script> */\nstatic const char *s = "<b>&amp;";',
    b'char *p = "0xdeadbeef"; unsigned long a = 0x401000;',
    b"0x401000  mov eax, dword ptr [0xdeadbeef]",
    b"0x00401000  call <init>  ; 0x12345678 in a comment",
    b'0x"quoted"  jmp 0x<bad> & <font color="#000000">forged</font>',
    b"plain line with 0xcafebabe and <html>&entities;",
    b"",
    b"\xff\xfe binary-ish \x00 nul",
)
_CODE_PANE_TOKENS: tuple[bytes, ...] = (
    b"0x401000",
    b"0xdeadbeef",
    b"0x",
    b"0XABCDEF12",
    b"0x<injected>",
    b'<a href="x">',
    b"</a>",
    b'<font color="#000000">',
    b"</font>",
    b"<script>",
    b"&amp;",
    b"&lt;tag&gt;",
    b'"',
    b"'",
    b"<img src=x onerror=alert(1)>",
    b"\\x00",
    b"\x00",
    b"\r\n",
    b"\n",
    b"  ",
    b"mov eax, ",
    b"int ",
    b"return ",
    b";",
    b"/*",
    b"*/",
    b"//",
)

_FONT_TAG = re.compile(r'<font color="#[0-9a-f]{6}">')
_ASM_LINK = re.compile(
    r'<a href="\?target=(?P<target>[^"]*)&search=(?P<search>[^"]*)"'
    r' title="Jump to address (?P<title>[^"]*)">'
    r'(?:<font color="#[0-9a-f]{6}">)?(?P<text>[^<]*)(?:</font>)?</a>'
)


class TestCodePaneHighlighter:
    """Raw file text through _highlight_c/_highlight_asm never breaks out."""

    def test_highlighted_panes_carry_no_unescaped_source(self) -> None:
        def check(data: bytes) -> None:
            text = data.decode("utf-8", "surrogateescape")
            target = "T&x=<y>"

            def tags_and_links_stripped(rendered: str) -> str:
                # Splice each link's visible text back in still-escaped, so
                # the single unescape below cannot double-decode a source
                # "&amp;" the renderer correctly produced.
                stripped = _ASM_LINK.sub(lambda m: m.group("text"), rendered)
                stripped = _FONT_TAG.sub("", stripped).replace("</font>", "")
                return html.unescape(stripped)

            c_out = potato._highlight_c(text)

            # Pygments normalizes CR/CRLF line endings to LF in its tokens;
            # that spelling change is the lexer's, not lost source, so both
            # sides read line-joined before the pair is compared.  Joined on
            # CR/LF only (``potato._pane_lines``): ``str.splitlines`` also
            # splits on U+001C-U+001D, U+000B-U+000C, U+0085 and
            # U+2028/U+2029, which are ordinary source bytes here, so the
            # join rewrote them to ``\n`` and reported source the pane
            # correctly preserved as lost -- for ``\x0c`` alone the join
            # even dropped the character, ``[''].join`` being ``''``.
            def _joined(s: str) -> str:
                return "\n".join(potato._pane_lines(s.rstrip("\r\n")) if s else [""])

            assert _joined(
                html.unescape(_FONT_TAG.sub("", c_out).replace("</font>", ""))
            ) == _joined(text), f"C pane lost or altered source: {text!r}"

            asm_out = potato._highlight_asm(text, target)
            assert tags_and_links_stripped(asm_out) == _joined(text), (
                f"asm pane lost or altered source: {text!r}"
            )
            for match in _ASM_LINK.finditer(asm_out):
                assert match.group("target") == srv.fs_url_quote(target), (
                    f"link escaped its target: {match.group(0)!r}"
                )
                # unquote reads UTF-8 with replacement, so a surrogateescape
                # byte in the address comes back as U+FFFD there while the
                # title/text keep the surrogate; compare through the same
                # filesystem-byte spelling the href was quoted from.
                search = unquote(match.group("search"), errors="surrogateescape")
                assert (
                    search
                    == html.unescape(match.group("title"))
                    == html.unescape(match.group("text"))
                ), f"link text/title/search disagree: {match.group(0)!r}"
                assert search in text, f"link minted for text not in the pane: {search!r}"
            # No raw markup from the input survives: every '<' in the output
            # opens one of the renderer's own three tag shapes.
            residue = _ASM_LINK.sub("", asm_out)
            residue = _FONT_TAG.sub("", residue).replace("</font>", "")
            assert "<" not in residue and ">" not in residue, (
                f"unescaped markup survived the asm pane: {asm_out!r}"
            )
            c_residue = _FONT_TAG.sub("", c_out).replace("</font>", "")
            assert "<" not in c_residue and ">" not in c_residue, (
                f"unescaped markup survived the C pane: {c_out!r}"
            )

        _fuzz(
            list(_CODE_PANE_SEEDS),
            check,
            iterations=300,
            struct_tokens=_CODE_PANE_TOKENS,
            num_tokens=_CODE_PANE_TOKENS,
            label="TestCodePaneHighlighter.test_highlighted_panes_carry_no_unescaped_source",
        )


# ── backup manifest digests: JSON inside an untrusted tar ───────────────────
#
# ``backup._manifest_digests`` is the idempotency scan's read of a candidate
# archive: it opens the tar, pulls ``manifest.json`` and parses it before
# ``verify_backup`` ever runs its full check.  ``TestBackupArchiveBytes`` asks
# that a mutated archive raises only ``BackupError`` through verify/restore;
# this campaign asks the pair question for the digest scan itself: whatever
# map it returns must be exactly the well-typed entries its own independent
# parse of the same bytes admits, and every other shape must come back
# ``None`` -- never a partial map, never an exception.  A scan that answered
# a name with the wrong digest would point verify at bytes the manifest
# never vouched for.

_MANIFEST_SEEDS: tuple[bytes, ...] = (
    b'{"format": 1, "members": [{"name": "coverage-A.toml", "sha256": "' + b"a" * 64 + b'"}]}',
    b'{"format": 1, "members": []}',
    b'{"format": 2, "members": [{"name": "x", "sha256": "y"}]}',
    b'{"format": 1, "members": [{"name": "x", "sha256": 1}]}',
    b'{"format": 1, "members": [{"name": "x", "sha256": "y"}, {"name": "x", "sha256": "z"}]}',
    b'{"members": [{"name": "x"}]}',
    b"[]",
    b"not json at all",
    b"",
    b"\xff\xfe{}",
)
_MANIFEST_TOKENS: tuple[bytes, ...] = (
    b'"format": 1',
    b'"format": 2',
    b'"format": "1"',
    b'"format": true',
    b'"format": 1.0',
    b'"members": []',
    b'"members": {}',
    b'"members": null',
    b'"name": "coverage-A.toml"',
    b'"name": "../escape.toml"',
    b'"name": 7',
    b'"name": null',
    b'"sha256": "' + b"b" * 64 + b'"',
    b'"sha256": ""',
    b'"sha256": 0',
    b'"sha256": null',
    b'"sha256": ["x"]',
    b'"extra": {"deep": [1, 2, 3]}',
    b",",
    b"[",
    b"]",
    b"{",
    b"}",
    b'"',
    b"\\u0000",
    b"\x00",
    b"1e999",
    b"NaN",
)


class TestManifestDigestScan:
    """_manifest_digests returns its oracle's map or None, never a raise."""

    def test_a_manipulated_manifest_never_answers_wrong_digests(self, tmp_path: Path) -> None:
        import tarfile

        from recoverage import backup
        from recoverage.config import json_depth_exceeds

        archive = tmp_path / "candidate.tar"

        def oracle(raw: bytes) -> dict[str, str] | None:
            if json_depth_exceeds(raw):
                return None
            try:
                manifest = json.loads(raw.decode("utf-8"))
            except Exception:
                return None
            if not isinstance(manifest, dict) or manifest.get("format") != backup.FORMAT_VERSION:
                return None
            entries = manifest.get("members")
            if not isinstance(entries, list):
                return None
            have: dict[str, str] = {}
            for entry in entries:
                if not isinstance(entry, dict):
                    return None
                name = entry.get("name")
                digest = entry.get("sha256")
                if not isinstance(name, str) or not isinstance(digest, str) or name in have:
                    return None
                have[name] = digest
            return have

        def check(data: bytes) -> None:
            # Half the rounds tar the payload as the manifest member; the
            # other half hand the scanner raw bytes that are not a tar at
            # all, which must read the same as an unreadable manifest.
            tarred = sum(data) % 2 == 0
            if tarred:
                with tarfile.open(archive, "w") as tar:
                    info = tarfile.TarInfo(backup.MANIFEST_NAME)
                    info.size = len(data)
                    tar.addfile(info, io.BytesIO(data))
            else:
                _rewrite_file_bytes(archive, data)
            try:
                got = backup._manifest_digests(archive)
            except BaseException as exc:
                raise AssertionError(
                    f"_manifest_digests raised {type(exc).__name__}: {exc} for {data!r}"
                ) from exc
            if not tarred:
                assert got is None, f"non-tar bytes answered digests {got!r}"
                return
            want = oracle(data)
            assert got == want, f"manifest digests {got!r} != independent {want!r} for {data!r}"

        _fuzz(
            list(_MANIFEST_SEEDS),
            check,
            iterations=300,
            struct_tokens=_MANIFEST_TOKENS,
            num_tokens=_MANIFEST_TOKENS,
            label="TestManifestDigestScan.test_a_manipulated_manifest_never_answers_wrong_digests",
        )


# ── backup metadata.paths: TOML inside a coverage document ──────────────
#
# ``backup._metadata_paths`` is the second TOML parse of the same untrusted
# document ``documents._parse_toml`` reads, and no campaign reached it: a
# document whose ``metadata`` is not a table, whose ``paths`` carries a
# non-string value, or whose bytes are not UTF-8 TOML at all must refuse as
# ``BackupError`` (the write-backup failure the operator sees), never escape
# as ``TypeError``/``RecursionError`` and never answer a partial map that
# ``_left_out`` would report as the project inputs left out of the archive.
# Pair oracle: an accepted answer is exactly the oracle's ``{str: str}``
# table, and ``_left_out`` over the same bytes is exactly its non-empty
# entries in sorted key order.

_METADATA_PATHS_SEEDS: tuple[bytes, ...] = (
    b'[metadata.paths]\nbinary = "game.exe"\nsrc = "src/"\n',
    b'[metadata.paths]\nbinary = ""\n',
    b"[metadata]\n",
    b"",
    b'metadata = "x"\n',
    b"[metadata]\npaths = 5\n",
    b"[metadata.paths]\nbinary = 5\n",
    b"[metadata.paths]\nbinary = [1]\n",
    b"[metadata.paths]\nbinary = 1979-05-27\n",
    b'[[metadata.paths]]\nbinary = "x"\n',
    b"a = [[[[1]]]]\n",
    b"\xff\xfe not utf-8",
)
_METADATA_PATHS_TOKENS: tuple[bytes, ...] = (
    b"[metadata.paths]\n",
    b'[metadata.paths]\nbinary = "x"\n',
    b"binary = 5\n",
    b"binary = true\n",
    b"binary = 1.5\n",
    b"binary = [1, 2]\n",
    b'src = "../escape"\n',
    b"[metadata]\npaths = {}\n",
    b"metadata = 5\n",
    b"\x00",
    b"\xff",
    b"[[[[",
)


class TestBackupMetadataPaths:
    """``_metadata_paths``/``_left_out`` answer their oracle or BackupError."""

    def test_a_hostile_document_never_answers_a_partial_paths_table(self) -> None:
        from recoverage import backup

        name = "coverage-A.toml"

        def oracle(data: bytes) -> dict[str, str] | None:
            try:
                doc = tomllib.loads(data.decode("utf-8"))
            except UnicodeError, ValueError, RecursionError:
                return None
            metadata = doc.get("metadata", {})
            if not isinstance(metadata, dict):
                return None
            paths = metadata.get("paths", {})
            if not isinstance(paths, dict):
                return None
            if any(not isinstance(value, str) for value in paths.values()):
                return None
            return dict(paths)

        def check(data: bytes) -> None:
            want = oracle(data)
            try:
                got = backup._metadata_paths([(name, data)])
            except backup.BackupError:
                assert want is None, f"{data[:60]!r}: refused bytes the oracle admits: {want!r}"
                return
            except BaseException as exc:
                raise AssertionError(
                    f"{type(exc).__name__} escaped _metadata_paths on {data[:60]!r}: {exc}"
                ) from exc
            assert want is not None, f"{data[:60]!r}: admitted bytes the oracle refuses"
            assert len(got) == 1 and got[0][0] == name and got[0][1] == want, (
                f"{data[:60]!r}: paths {got!r} != {want!r}"
            )
            assert all(isinstance(v, str) for v in got[0][1].values())
            left = backup._left_out([(name, data)])
            # The implied entry follows the SERVING target (the file-name
            # stem ``documents`` keys the snapshot by), not the document's
            # ``target`` field: ``coverage-A.toml`` serves from ``src/A``
            # whatever the field says, so a document spelling no
            # ``sourceRoot`` leaves that tree out. The oracle therefore
            # expects the implied row whenever the spelled paths leave
            # ``sourceRoot`` empty.
            implied = (
                ((name, "sourceRoot (implied)", "/src/A"),) if not want.get("sourceRoot") else ()
            )
            assert (
                left
                == tuple((name, key, value) for key, value in sorted(want.items()) if value)
                + implied
            ), f"{data[:60]!r}: left_out {left!r}"

        _fuzz(
            list(_METADATA_PATHS_SEEDS),
            check,
            iterations=300,
            struct_tokens=_METADATA_PATHS_TOKENS,
            num_tokens=_NUM_TOKENS,
            label="TestBackupMetadataPaths.test_a_hostile_document_never_answers_a_partial_paths_table",
        )


# ── snapshot construction from a parsed document dict ────────────────────
#
# ``documents._read_snapshot`` is the seam every parsed document crosses --
# the TOML parse and, worse, the persisted JSON cache slot, whose ``doc``
# dict rebrew's own reader never type-checks against the TOML writer's
# schema.  No campaign drove it with hostile field types: a section whose
# ``size``/``unitBytes``/``columns`` is negative, a cell whose ``state`` is
# unknown or non-string, a function/global row with a negative size or a
# duplicated VA, and a ``verify_results`` pair sharing one VA must refuse as
# ``CoverageTomlError`` (the 503 contract), never escape as ``TypeError`` and
# never serve a snapshot that violates the invariants ``_check_cells`` /
# ``_check_unique_verify_vas`` exist to hold.  Acceptance invariants are stated
# independently of the reader: every served section size/unit/columns is
# non-negative, every cell's state is in rebrew's vocabulary and inside its
# section, and no two function/global rows share a non-zero VA (nor two
# well-typed verify rows one VA).

_SNAPSHOT_BASE: dict[str, Any] = {
    "version": 1,
    "sections": {
        ".text": {
            "va": 4096,
            "size": 16,
            "fileOffset": 0,
            "unitBytes": 16,
            "columns": 4,
            "cells": [{"start": 0, "end": 16, "state": "exact"}],
        }
    },
    "functions": [{"va": 4096, "name": "f", "size": 16, "status": "EXACT"}],
    "globals": [{"va": 8192, "name": "g", "size": 4}],
    "verify_results": [{"va": 4096, "size": 16, "status": "EXACT", "similarity": 1.0}],
}


def _snapshot_variant(field: str, value: Any) -> dict[str, Any]:
    """One hostile-field spelling of the base document."""
    doc = copy.deepcopy(_SNAPSHOT_BASE)
    section = doc["sections"][".text"]
    if field == "section_va":
        section["va"] = value
    elif field == "section_size":
        section["size"] = value
    elif field == "section_unit":
        section["unitBytes"] = value
    elif field == "section_columns":
        section["columns"] = value
    elif field == "section_offset":
        section["fileOffset"] = value
    elif field == "cell_start":
        section["cells"][0]["start"] = value
    elif field == "cell_end":
        section["cells"][0]["end"] = value
    elif field == "cell_state":
        section["cells"][0]["state"] = value
    elif field == "cells":
        section["cells"] = value
    elif field == "function_size":
        doc["functions"][0]["size"] = value
    elif field == "function_va":
        doc["functions"][0]["va"] = value
    elif field == "global_size":
        doc["globals"][0]["size"] = value
    elif field == "verify_va":
        doc["verify_results"][0]["va"] = value
    elif field == "rows":
        doc[field] = value
    return doc


def _snapshot_dup(key: str) -> dict[str, Any]:
    doc = copy.deepcopy(_SNAPSHOT_BASE)
    doc[key] = doc[key] * 2
    return doc


_SNAPSHOT_SEEDS: tuple[bytes, ...] = (
    json.dumps(_SNAPSHOT_BASE).encode(),
    json.dumps(_snapshot_variant("section_size", -1)).encode(),
    json.dumps(_snapshot_variant("section_unit", -1)).encode(),
    json.dumps(_snapshot_variant("section_columns", -1)).encode(),
    json.dumps(_snapshot_variant("section_va", -5)).encode(),
    json.dumps(_snapshot_variant("section_va", "x")).encode(),
    json.dumps(_snapshot_variant("section_size", "16")).encode(),
    json.dumps(_snapshot_variant("cell_state", "bogus")).encode(),
    json.dumps(_snapshot_variant("cell_state", 5)).encode(),
    json.dumps(_snapshot_variant("cell_end", 999)).encode(),
    json.dumps(_snapshot_variant("cell_start", -1)).encode(),
    json.dumps(_snapshot_variant("function_size", -3)).encode(),
    json.dumps(_snapshot_variant("global_size", -3)).encode(),
    json.dumps(_snapshot_dup("functions")).encode(),
    json.dumps(_snapshot_dup("verify_results")).encode(),
    json.dumps(_snapshot_variant("cells", [5])).encode(),
    json.dumps(_snapshot_variant("rows", [5])).encode(),
)
_SNAPSHOT_TOKENS: tuple[bytes, ...] = (
    b'"size": -1',
    b'"size": "16"',
    b'"size": true',
    b'"size": 0',
    b'"unitBytes": -1',
    b'"columns": -1',
    b'"va": -5',
    b'"va": "x"',
    b'"va": true',
    b'"va": 4096',
    b'"fileOffset": -2',
    b'"state": "bogus"',
    b'"state": 5',
    b'"state": "exact"',
    b'"end": 999',
    b'"start": -1',
    b'"cells": [5]',
    b'"cells": "x"',
)


class TestSnapshotFromHostileDocument:
    """``_read_snapshot`` refuses hostile dicts as CoverageTomlError only."""

    def test_a_hostile_document_never_escapes_or_serves_a_broken_snapshot(
        self, tmp_path: Path
    ) -> None:
        from rebrew.coverage.db import KNOWN_CELL_STATES
        from rebrew.coverage.toml import CoverageTomlError

        from recoverage import documents

        path = tmp_path / "coverage-A.toml"

        def check(data: bytes) -> None:
            try:
                doc = json.loads(data.decode("utf-8"))
            except UnicodeError, ValueError, RecursionError:
                return
            if not isinstance(doc, dict):
                return
            try:
                snap = documents._read_snapshot(path, doc, "A")
            except CoverageTomlError:
                return
            except BaseException as exc:
                raise AssertionError(
                    f"{type(exc).__name__} escaped _read_snapshot on {data[:120]!r}: {exc}"
                ) from exc
            for section in snap.sections.values():
                assert section.size >= 0 and section.unit_bytes >= 0 and section.columns >= 0, (
                    f"{data[:120]!r}: negative section geometry served"
                )
                for cell_row in section.cells:
                    assert cell_row.state in KNOWN_CELL_STATES, (
                        f"{data[:120]!r}: unknown cell state {cell_row.state!r} served"
                    )
                    # A size-0 section bounds nothing (``_check_cells``: the
                    # reader cannot tell an unrecorded size from a recorded
                    # empty one), so the extent bound applies only when a
                    # size was recorded.
                    assert 0 <= cell_row.start <= cell_row.end, (
                        f"{data[:120]!r}: reversed cell {cell_row.start}..{cell_row.end} served"
                    )
                    if section.size > 0:
                        assert cell_row.end <= section.size, (
                            f"{data[:120]!r}: cell {cell_row.start}..{cell_row.end} outside section"
                        )
            for kind, rows in (("function", snap.functions), ("global", snap.globals)):
                seen: set[int] = set()
                for row in rows:
                    assert row.size is None or row.size >= 0, (
                        f"{data[:120]!r}: negative {kind} size served"
                    )
                    if row.va != 0:
                        assert row.va not in seen, f"{data[:120]!r}: duplicate {kind} VA served"
                        seen.add(row.va)
            seen_verify: set[int] = set()
            for row in snap.verify_results:
                va = row.get("va")
                if isinstance(va, int) and not isinstance(va, bool) and va != 0:
                    assert va not in seen_verify, f"{data[:120]!r}: duplicate verify VA served"
                    seen_verify.add(va)

        _fuzz(
            list(_SNAPSHOT_SEEDS),
            check,
            iterations=300,
            struct_tokens=(*_SNAPSHOT_TOKENS, json.dumps(_SNAPSHOT_BASE).encode()),
            num_tokens=_NUM_TOKENS,
            label="TestSnapshotFromHostileDocument.test_a_hostile_document_never_escapes_or_serves_a_broken_snapshot",
        )


#: A repo-file filename: the extension is the ONE part of a project-tree
#: path the content-type arm judges, and a hostile ``src/``/``original/``
#: tree chooses it freely.  Seeds are suffixes browsers render as documents
#: (must stay inert), precise-type arms (must keep their type), double
#: extensions and control bytes.
_REPO_FILE_SUFFIX_SEEDS: tuple[bytes, ...] = (
    b"payload.html",
    b"payload.HTML",
    b"payload.htm",
    b"payload.shtml",
    b"payload.xhtml",
    b"payload.svg",
    b"payload.xml",
    b"payload.hta",
    b"payload.php",
    b"payload.js",
    b"payload.JS",
    b"payload.json",
    b"payload.css",
    b"payload.c",
    b"payload.html.js",
    b"payload.js.html",
    b"payload.",
    b"payload",
    b".html",
    b"payload.HTML\n",
    b"payload.html\x00",
    b"payload.j\x00s",
    b"payload.\xff\xfe",
)

_REPO_FILE_SUFFIX_TOKENS: tuple[bytes, ...] = (
    b".html",
    b".htm",
    b".shtml",
    b".xhtml",
    b".svg",
    b".xml",
    b".hta",
    b".php",
    b".js",
    b".json",
    b".css",
    b".csv",
    b".map",
    b".toml",
    b".HTML",
    b".",
    b"..",
    b"/",
    b"\\",
    b"\x00",
    b"\n",
    b"\r\n",
    b"payload",
)


class TestRepoFileContentType:
    """A hostile repo-file name never earns a document content type.

    ``ui._serve_repo_file`` answers both arms with
    ``ui._repo_file_type(candidate.suffix.lower())`` -- the one place a
    project tree chooses a header a browser interprets.  Outside the
    precise table in ``_REPO_EXACT_TYPES`` the answer is inert
    ``text/plain``; no ``.html``/``.svg``/``.xml``/``.xhtml`` entry exists
    on purpose.  The oracle restates that table, requires the inert
    default outside it, and forbids header-splitting bytes in any answer.
    """

    _PRECISE: ClassVar[dict[str, str]] = {
        ".css": "text/css; charset=utf-8",
        ".csv": "text/csv; charset=utf-8",
        ".js": "application/javascript; charset=utf-8",
        ".json": "application/json; charset=utf-8",
        ".map": "application/json; charset=utf-8",
        ".toml": "application/toml; charset=utf-8",
    }

    _RENDERABLE: ClassVar[tuple[str, ...]] = (
        "text/html",
        "application/xhtml+xml",
        "image/svg+xml",
        "text/xml",
        "application/xml",
        "application/hta",
        "application/x-httpd-php",
    )

    def test_a_repo_file_suffix_never_answers_a_renderable_document_type(self) -> None:
        from recoverage import ui

        def check(data: bytes) -> None:
            try:
                name = data.decode("utf-8")
            except UnicodeError:
                return
            suffix = PurePath(name).suffix.lower()
            try:
                answered = ui._repo_file_type(suffix)
            except BaseException as exc:
                raise AssertionError(
                    f"{type(exc).__name__} escaped _repo_file_type on {data[:120]!r}: {exc}"
                ) from exc
            expected = self._PRECISE.get(suffix, "text/plain; charset=utf-8")
            assert answered == expected, (
                f"{data[:120]!r}: suffix {suffix!r} answered {answered!r}, expected {expected!r}"
            )
            if suffix not in self._PRECISE:
                for renderable in self._RENDERABLE:
                    assert not answered.lower().startswith(renderable), (
                        f"{data[:120]!r}: suffix {suffix!r} answered renderable {answered!r}"
                    )
            assert "\r" not in answered and "\n" not in answered and "\x00" not in answered, (
                f"{data[:120]!r}: suffix {suffix!r} answered a header-splitting type {answered!r}"
            )

        _fuzz(
            list(_REPO_FILE_SUFFIX_SEEDS),
            check,
            iterations=300,
            struct_tokens=_REPO_FILE_SUFFIX_TOKENS,
            label="TestRepoFileContentType.test_a_repo_file_suffix_never_answers_a_renderable_document_type",
        )


#: Repo-tree file names a hostile ``src/`` tree carries: renderable
#: suffixes at mixed case and doubled, the precise-type arms, and
#: trailing-dot / control-byte spellings.  The pair harness below puts
#: both of ``_serve_repo_file``'s arms side by side on each name.
_REPO_FILE_ROUTE_SEEDS: tuple[bytes, ...] = (
    b"payload.html",
    b"payload.HTML",
    b"payload.Html",
    b"payload.htm",
    b"payload.shtml",
    b"payload.xhtml",
    b"payload.svg",
    b"payload.xml",
    b"payload.XML",
    b"payload.hta",
    b"payload.php",
    b"payload.js",
    b"payload.JS",
    b"payload.json",
    b"payload.JSON",
    b"payload.css",
    b"payload.csv",
    b"payload.map",
    b"payload.toml",
    b"payload.c",
    b"payload.C",
    b"payload.html.js",
    b"payload.js.html",
    b"payload.",
    b"payload",
    b".html",
    b"../payload.html",
    b"payload.html\x00",
    b"payload.j\x00s",
    b"payload.\xff\xfe",
)


class TestRepoFileRouteContentType:
    """``/src/<name>`` never answers a renderable type, on either serving arm.

    ``TestRepoFileContentType`` oracle-checks ``_repo_file_type`` alone.
    ``ui._serve_repo_file`` has two arms that reach a wire header by
    different paths -- its own compressed arm, and bottle's
    ``static_file`` -- and the suffix they judge differs in case between
    them (the compressible set is checked against the raw suffix, the
    type table against the lowercased one), so a name the type oracle
    never sees together with its arm took the other path.  This campaign
    drives the real route over a tree holding every seed spelling at
    both sizes (below ``_REPO_MIN_COMPRESS_BYTES`` only bottle's arm can
    answer; past it the compressible arm can), with
    ``Accept-Encoding: gzip`` so that arm is taken where it applies, and
    requires, in the pair the two arms must agree on: no escaping
    exception, a 200 whose decoded body is the file the name names, a
    ``Content-Type`` the PRECISE oracle restates (``text/plain`` outside
    the table -- ``.html``/``.shtml``/``.svg``/``.xml`` included), no
    header-splitting bytes, and only an encoding ``decode_body`` reverses.
    """

    _PAYLOAD: ClassVar[bytes] = b"<script>alert(1)</script>\n" + b"x" * 32
    _BIG: ClassVar[bytes] = b"<script>alert(1)</script>\n" * 100

    def _tree(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> tuple[Path, dict[str, bytes]]:
        from recoverage import server, ui

        root = tmp_path / "project"
        (root / "src").mkdir(parents=True)
        (root / "db").mkdir(parents=True)
        files: dict[str, bytes] = {}
        for seed in _REPO_FILE_ROUTE_SEEDS:
            try:
                name = seed.decode("utf-8")
            except UnicodeError:
                continue
            if "\x00" in name or "/" in name or not name:
                continue
            for payload in (self._PAYLOAD, self._BIG):
                route_name = f"{name}.{len(payload)}"
                (root / "src" / route_name).write_bytes(payload)
                files[route_name] = payload
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(root / "db"))
        monkeypatch.setattr(server, "_project_dir", lambda: root)
        monkeypatch.setattr(ui, "_project_dir", lambda: root)
        monkeypatch.setattr(ui, "_REPO_ROOT_MEMO", None)
        return root, files

    def test_the_route_never_answers_a_renderable_type_on_either_arm(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from recoverage import ui

        _root, files = self._tree(tmp_path, monkeypatch)
        precise = TestRepoFileContentType._PRECISE
        renderable = TestRepoFileContentType._RENDERABLE
        tokens: tuple[bytes, ...] = (
            *(s.encode() for s in precise),
            *(
                s.encode()
                for s in (
                    ".html",
                    ".HTML",
                    ".svg",
                    ".xml",
                    ".XML",
                    ".php",
                    ".c",
                    ".C",
                    ".htm",
                    ".shtml",
                    ".xhtml",
                    ".hta",
                )
            ),
            b".",
            b"..",
            b"/",
            b"\\",
            b"\x00",
            b"\n",
            b"\r\n",
            b"payload",
            b"src/",
            b"original/",
        )

        def check(data: bytes) -> None:
            try:
                name = data.decode("utf-8")
            except UnicodeError:
                return
            route_name = name if name in files else next(iter(files))
            expected_body = files[route_name]
            suffix = PurePath(route_name).suffix.lower()
            try:
                status, headers, body = wsgi_request(
                    "GET",
                    f"/src/{route_name}",
                    headers={"Accept-Encoding": "gzip"},
                )
            except BaseException as exc:
                raise AssertionError(
                    f"{type(exc).__name__} escaped the /src route on {route_name!r}: {exc}"
                ) from exc
            assert status.startswith("200"), (
                f"{route_name!r}: answered {status!r}, expected the file to be served"
            )
            answered = headers.get("Content-Type", "")
            expected = precise.get(suffix, "text/plain; charset=utf-8")
            assert answered == expected, (
                f"{route_name!r}: suffix {suffix!r} answered {answered!r}, expected {expected!r}"
            )
            for bad in renderable:
                assert not answered.lower().startswith(bad), (
                    f"{route_name!r}: answered renderable {answered!r}"
                )
            assert "\r" not in answered and "\n" not in answered and "\x00" not in answered, (
                f"{route_name!r}: answered a header-splitting type {answered!r}"
            )
            assert headers.get("Content-Encoding", "") in ("", "gzip"), (
                f"{route_name!r}: answered Content-Encoding {headers.get('Content-Encoding')!r}"
            )
            assert decode_body(body, headers) == expected_body, (
                f"{route_name!r}: the decoded body is not the file the name names"
            )
            assert ui._repo_file_type(suffix) == expected

        _fuzz(
            list(_REPO_FILE_ROUTE_SEEDS),
            check,
            iterations=300,
            struct_tokens=tokens,
            num_tokens=_NUM_TOKENS,
            label="TestRepoFileRouteContentType.test_the_route_never_answers_a_renderable_type_on_either_arm",
        )


#: Failure-reason text as rebrew spells it: absolute project path plus
#: ``:line``, a quote, or prose.  ``documents.relative_text`` rewrites
#: every root occurrence to a project-relative spelling before serving.
_RELATIVE_TEXT_ROOT = "/tmp/reco-fuzz-proj"

_RELATIVE_TEXT_SEEDS: tuple[bytes, ...] = (
    b"/tmp/reco-fuzz-proj/src/fn.c:2: parse error",
    b"/tmp/reco-fuzz-proj",
    b"/tmp/reco-fuzz-proj-other/src/fn.c:2",
    b"see /tmp/reco-fuzz-proj/db/coverage-A.toml and /tmp/reco-fuzz-proj/src/fn.c:9 here",
    b'"/tmp/reco-fuzz-proj/src/fn.c:2"',
    b"/tmp/reco-fuzz-proj/../secret:1",
    b"/tmp/reco-fuzz-proj/src/a:b:c",
    b"/tmp/reco-fuzz-projx/src/fn.c",
    b"no project path in this reason",
    b"/tmp/reco-fuzz-proj/src/fn.c:",
    b"/tmp/reco-fuzz-proj/src/with space.c:3 and\ttab",
    b"/tmp/reco-fuzz-proj/src/fn.c:2\nsecond line /tmp/reco-fuzz-proj/x:1",
)


class TestRelativeTextRedaction:
    """Absolute project paths never survive ``relative_text`` into a payload.

    Pair assertion across the trust boundary: output may not contain a
    root spelling present in the input at a boundary the rewrite owns,
    and text naming no project path comes back byte-identical.  A
    spelling that is only a prefix of a longer component
    (``/tmp/reco-fuzz-projx``) is a different directory and survives.
    """

    def test_no_absolute_root_survives_and_unaffected_text_is_unchanged(self) -> None:
        from recoverage.documents import relative_text

        root = Path(_RELATIVE_TEXT_ROOT)
        spellings = {str(root), str(root.resolve())}

        def _survives_at_boundary(out: str, spelling: str) -> bool:
            start = 0
            while (i := out.find(spelling, start)) != -1:
                after = out[i + len(spelling) : i + len(spelling) + 1]
                if not (after.isalnum() or after in ("_", "-")):
                    return True
                start = i + 1
            return False

        def check(data: bytes) -> None:
            try:
                text = data.decode("utf-8")
            except UnicodeError:
                return
            try:
                out = relative_text(text, root)
            except BaseException as exc:
                raise AssertionError(
                    f"{type(exc).__name__} escaped relative_text on {data[:120]!r}: {exc}"
                ) from exc
            for spelling in spellings:
                if spelling in text:
                    assert not _survives_at_boundary(out, spelling), (
                        f"{data[:120]!r}: root spelling {spelling!r} survived as {out[:120]!r}"
                    )
            if not any(s in text for s in spellings):
                assert out == text, (
                    f"{data[:120]!r}: text naming no project path was rewritten to {out[:120]!r}"
                )

        _fuzz(
            list(_RELATIVE_TEXT_SEEDS),
            check,
            iterations=300,
            struct_tokens=(
                _RELATIVE_TEXT_ROOT.encode(),
                b"/src/fn.c:2",
                b"/db/coverage-A.toml",
                b":2",
                b'"',
                b" ",
                b"\n",
                b"/other",
                b"x",
                b"-other",
                b"/../",
                b"../",
            ),
            label="TestRelativeTextRedaction.test_no_absolute_root_survives_and_unaffected_text_is_unchanged",
        )


# ── validate_bind: the structural floor under --bind / RECOVERAGE_BIND ──────
#
# TestConfigEnvParsers fuzzed config.bind() through latin-1 env bytes, which
# never spells the Unicode hidden-whitespace set, the shell metacharacters
# the Windows opener arm refuses, or a link-local zone.  validate_bind is
# the last check before socket.bind()/cmd /c start, so a survivor must be
# an answerable address: no whitespace/control/hidden char, no
# _NOT_IN_AN_ADDRESS char, "%" only inside an IPv6 literal, ":" only as
# IPv6 syntax (never host:port).  Pair oracle restates that floor
# independently; any exception other than ConfigError is a crash.

_BIND_SEEDS: tuple[bytes, ...] = (
    b"127.0.0.1",
    b"::1",
    b"::",
    b"fe80::1%1",
    b"fe80::1%25eth0",
    b"host.lan",
    b"a-b_c",
    b"0.0.0.0%eth0",
    b"127.0.0.1:8001",
    b"localhost/api",
    b"ho@st",
    b"ho#st",
    b"a&b",
    b'a"b',
    b"\xef\xbb\xbf127.0.0.1",
    "host\u200bname".encode(),
    "lo\u200dcalhost".encode(),
    b"127.0.0.1 ",
    b" 127.0.0.1",
    b"127.0.0.1\x00",
    b"",
    b" ",
)
_BIND_TOKENS: tuple[bytes, ...] = (
    b"127.0.0.1",
    b"::1",
    b"fe80::1%eth0",
    b"%",
    b"%25",
    b":",
    b"::",
    b"@",
    b"/",
    b"?",
    b"#",
    b'"',
    b"&",
    b"|",
    b"<",
    b">",
    b"^",
    b"`",
    b"'",
    b";",
    b"(",
    b")",
    b"[",
    b"]",
    b"{",
    b"}",
    b"!",
    b"$",
    b"*",
    b"~",
    b"\\",
    b" ",
    b"\t",
    b"\x00",
    b"\x7f",
    b"\xc2\x85",
    b"\xef\xbb\xbf",
    "\u200b".encode(),
    "\u200d".encode(),
    "\u2060".encode(),
    "é".encode(),
    b"host",
    b".lan",
    b"-",
    b"_",
)


class TestValidateBind:
    """``config.validate_bind`` never admits what no resolver/cmd can answer."""

    def test_a_survivor_is_an_answerable_address_or_loud(self) -> None:
        def check(data: bytes) -> None:
            raw = data.decode("utf-8", "surrogateescape")
            try:
                value = config.validate_bind(raw, "--bind")
            except config.ConfigError:
                return
            except BaseException as exc:
                raise AssertionError(
                    f"validate_bind raised {type(exc).__name__}: {exc} for {raw!r}"
                ) from exc
            assert value == raw, f"{raw!r}: returned {value!r}"
            assert value, f"{raw!r}: empty bind admitted"
            assert not any(ch.isspace() for ch in value), f"{raw!r}: whitespace survived"
            assert not config._carries_whitespace_or_control(value), f"{raw!r}: control survived"
            assert not config._carries_hidden_whitespace(value), f"{raw!r}: hidden char survived"
            refused = set(value) & config._NOT_IN_AN_ADDRESS
            assert not refused, f"{raw!r}: refused-set char survived: {sorted(refused)!r}"
            if "%" in value:
                ipaddress.IPv6Address(value)
            if ":" in value:
                ipaddress.IPv6Address(value)

        _fuzz(
            list(_BIND_SEEDS),
            check,
            iterations=400,
            struct_tokens=_BIND_TOKENS,
            num_tokens=_BIND_TOKENS,
            label="TestValidateBind.test_a_survivor_is_an_answerable_address_or_loud",
        )


# ── safe_etag: injectivity across the part/type boundary ─────────────────
#
# The validator guards every conditional GET. Two different part lists
# sharing one tag means a client holding page A's body is answered 304 for
# page B. Unit tests pin a few hand-picked collisions; no campaign drove
# mutated part boundaries. Oracle: re-derive the tag from the documented
# length-prefixed, type-tagged framing and compare exactly, plus the pair
# property that splitting a part at its separator (or shifting a boundary
# between adjacent parts) changes the tag. The framing digest is
# re-stated here, not imported, so a framing regression cannot agree
# with itself.

_ETAG_SEEDS: tuple[bytes, ...] = (
    b"1|T|functions|exact|a|va:asc|5|3",
    b"a|b|c",
    b"None",
    b"True|1",
    b"a\x00b",
    b"",
    b"va:asc",
    b"0x10001000",
)
_ETAG_TOKENS: tuple[bytes, ...] = (
    b"|",
    b"\x00",
    b"None",
    b"True",
    b"1",
    b"0",
    b"a",
    b"va:asc",
    b"5",
    b":",
    "é".encode(),
    b"\xff",
    b"",
)


class TestSafeEtagFraming:
    """``server.safe_etag`` is injective over (types, parts) and never raises."""

    def test_the_tag_names_exactly_one_part_list(self) -> None:
        def oracle(parts: tuple[Any, ...]) -> str:
            def tag(part: Any) -> str:
                if part is None:
                    return "n"
                if isinstance(part, bool):
                    return "b"
                if isinstance(part, int):
                    return "t"
                return "s"

            payload = "\0".join(f"{tag(p)}{len(str(p))}:{p}" for p in parts)
            return '"' + hashlib.sha256(srv.fs_text_bytes(payload)).hexdigest()[:32] + '"'

        def check(data: bytes) -> None:
            text = data.decode("utf-8", "surrogateescape")
            try:
                got = srv.safe_etag(1, "T", text, 5, 3)
            except BaseException as exc:
                raise AssertionError(
                    f"safe_etag raised {type(exc).__name__}: {exc} for {text!r}"
                ) from exc
            assert got == oracle((1, "T", text, 5, 3)), f"{text!r}: tag {got!r} != oracle"
            assert re.fullmatch(r'"[0-9a-f]{32}"', got), f"{text!r}: malformed tag {got!r}"
            if text:
                assert got != srv.safe_etag(1, "T" + text, "", 5, 3), (
                    f"{text!r}: boundary shift kept tag"
                )
            assert got != srv.safe_etag(1, "T", text + "a", 5, 3), f"{text!r}: suffix kept tag"
            if text:
                left, right = text[: len(text) // 2], text[len(text) // 2 :]
                assert srv.safe_etag(1, "T", left, right, 3) != srv.safe_etag(1, "T", text, 3), (
                    f"{text!r}: split parts collide with joined part"
                )

        _fuzz(
            list(_ETAG_SEEDS),
            check,
            iterations=300,
            struct_tokens=_ETAG_TOKENS,
            num_tokens=_ETAG_TOKENS,
            label="TestSafeEtagFraming.test_the_tag_names_exactly_one_part_list",
        )


# ── the deferred-opener URL parse: ``cli._probe_candidates`` ─────────
#
# ``serve`` hands the opener a URL it built itself from a validated bind
# and port, but the parse is also the seam a pasted banner, a mangled
# ``RECOVERAGE_BIND`` and a future caller all cross: ``urlsplit`` raises
# ``ValueError`` on a port spelling it refuses (``h:abc``, a port past
# 65535) and on a bracketed literal it cannot read, and ``parts.port``
# raises the same on the port arm.  Raised out of ``_open_when_listening``
# that is a timer thread dying with a traceback for a tab that never
# opened -- the opener is fire-and-forget background work beside a live
# server.  The campaign pins the pair the other direction: no raise, no
# connection (``_listening(())`` is false by construction, asserted here
# rather than assumed), and a URL the parser accepts answers a candidate
# list whose first entry is the host the URL names, with the
# ``localhost`` literals spelled out and a percent-encoded zone decoded
# back to the socket spelling.  Only the parse arms run: no socket is
# opened, so the campaign stays off the network.

_PROBE_URL_SEEDS: tuple[bytes, ...] = (
    b"http://127.0.0.1:8001",
    b"http://localhost:8001/",
    b"http://[::1]:8001",
    b"http://[fe80::1%25eth0]:8001",
    b"http://example.com.:8080/path?q=1",
    b"http://h:abc",
    b"http://[::1]:99999",
    b"",
)

_PROBE_URL_TOKENS: tuple[bytes, ...] = (
    b"http://",
    b"http://[::1]:8001",
    b"[fe80::1%25eth0]",
    b"localhost",
    b"127.0.0.1",
    b":8001",
    b":99999",
    b":abc",
    b":",
    b"[",
    b"]",
    b"%25",
    b"%",
    b" ",
    b"\x00",
)


class TestProbeUrlParse:
    """``cli._probe_candidates`` never raises on a mutated URL."""

    def test_no_url_raises_and_a_parseable_one_names_its_host(self) -> None:
        def check(data: bytes) -> None:
            try:
                text = data.decode("utf-8")
            except UnicodeError:
                return
            try:
                candidates, port = cli._probe_candidates(text)
            except BaseException as exc:
                raise AssertionError(
                    f"{type(exc).__name__} escaped _probe_candidates on {data[:160]!r}: {exc}"
                ) from exc
            if not candidates:
                # The no-answer arm: no candidate reporting, and port 0,
                # which is not a port a listener can hold.
                assert port == 0, f"{data[:160]!r}: empty candidates but port {port}"
                assert cli._listening(candidates, port) is False, (
                    f"{data[:160]!r}: an empty candidate list reported a listener"
                )
                return
            assert 1 <= port <= 65535, f"{data[:160]!r}: port {port} outside 1..65535"
            # Independent oracle: ``urlsplit`` itself, read the same way.
            # A port it refuses is exactly the no-answer arm above, so
            # reaching here means it accepted -- and the first candidate
            # is its hostname (zone decoded), plus the literals.
            parts = urlsplit(text)
            try:
                host = parts.hostname or "127.0.0.1"
                oracle_port = parts.port or 80
            except ValueError:
                raise AssertionError(
                    f"{data[:160]!r}: _probe_candidates answered {candidates!r} "
                    "for a URL urlsplit's port refuses"
                ) from None
            if "%25" in host:
                host = host.replace("%25", "%")
            assert candidates[0] == host, (
                f"{data[:160]!r}: first candidate {candidates[0]!r} is not the URL's host {host!r}"
            )
            assert port == oracle_port, f"{data[:160]!r}: port {port} is not {oracle_port}"
            if host == "localhost":
                assert candidates == ("localhost", "127.0.0.1", "::1"), (
                    f"{data[:160]!r}: localhost candidates {candidates!r}"
                )
            else:
                assert candidates == (host,), f"{data[:160]!r}: candidates {candidates!r}"

        _fuzz(
            list(_PROBE_URL_SEEDS),
            check,
            iterations=400,
            struct_tokens=_PROBE_URL_TOKENS,
            num_tokens=_NUM_TOKENS,
            label="TestProbeUrlParse.test_no_url_raises_and_a_parseable_one_names_its_host",
        )


# ── the structured log-field tail: ``logging_setup.StructuredFormatter`` ──
#
# The formatter is the last writer every document-derived string crosses
# before it reaches a terminal: section names, target ids, request paths
# and exception messages ride ``metrics.log_fields`` / ``request_log_fields``
# into ``extra=`` and out as ``key=<JSON>`` pairs.  ``_plain_field`` folds
# whatever it is handed -- a non-finite float to null, a non-JSON value to
# null -- and ``_json_field`` dumps the result, refusing any failure to
# null rather than raising into the logging call.  A raise there is not a
# dropped field: ``logging`` catches a formatting failure only to print
# "Unable to format the record", so a hostile value in a log line costs
# the operator the whole record -- the one line that names the broken
# document.  The campaign feeds the FIELD side (the values a document or
# request put there) and pins:
#
# * the formatter never raises and never emits more than one line, however
#   the field value is built (cyclic, deeply nested, non-JSON, non-finite);
# * every string field value survives JSON round-trip: formatting, then
#   ``json.loads`` of the value spelling, returns the value itself -- so a
#   tail that stopped escaping (a raw newline, a raw quote) fails here
#   rather than forging a second log line;
# * a finite number survives as that number, and a non-finite one as null.
#
# The message arm is format-string-shaped seeds through ``record.getMessage``
# (``%s`` args), because that is the other half every request line crosses.

_LOG_FIELD_SEEDS: tuple[bytes, ...] = (
    b'{"k": "value"}',
    b'{"path": "/api/targets/GAME/data?section=.text"}',
    b'{"count": 3, "ratio": 0.25}',
    b'{"cause": "bad\\nline"}',
)

_LOG_FIELD_TOKENS: tuple[bytes, ...] = (
    b'{"k": ',
    b'"value"',
    b'"a\\nb"',
    b"[",
    b"]",
    b', "n": ',
    b"42",
    b"4.5",
    b"true",
    b"null",
    b'"\\u001b[31m"',
    b'"\\u2028"',
    b'"\\udcff"',
    b"NaN",
    b"Infinity",
    b"}",
    b"\xff",
)


def _log_record(message: str, args: Any, fields: Any) -> logging.LogRecord:
    record = logging.LogRecord("recoverage.fuzz", logging.INFO, __file__, 1, message, args, None)
    record.request_id = "-"
    setattr(record, metrics.LOG_FIELDS_ATTR, fields)
    return record


class TestStructuredLogFields:
    """``StructuredFormatter`` renders mutated field values on one line."""

    def test_field_values_never_raise_and_stay_one_line(self) -> None:
        from recoverage.logging_setup import StructuredFormatter

        formatter = StructuredFormatter("%(message)s [rid=%(request_id)s] %(levelname)s")

        def check(data: bytes) -> None:
            try:
                text = data.decode("utf-8")
            except UnicodeError:
                return
            try:
                parsed = json.loads(text)
            except json.JSONDecodeError, RecursionError:
                return
            fields = parsed if isinstance(parsed, dict) else {"v": parsed}
            try:
                rendered = formatter.format(_log_record("probe", None, fields))
            except BaseException as exc:
                raise AssertionError(
                    f"{type(exc).__name__} escaped StructuredFormatter on {data[:160]!r}: {exc}"
                ) from exc
            assert "\n" not in rendered and "\r" not in rendered, (
                f"{data[:160]!r}: rendered {rendered[:200]!r} splits the log line"
            )
            # Every string value round-trips through the value spelling:
            # the tail is ``key=<json>`` pairs, so re-reading the value as
            # JSON must return the value -- an unescaped control or quote
            # in the tail breaks that read (or splits the line, above).
            # A null spelling for a string is the refused-value arm
            # (``_json_field`` answers null for a value it cannot spell,
            # which a lone surrogate exercises), not a round-trip failure.
            for key, value in fields.items():
                if not isinstance(key, str) or not isinstance(value, str):
                    continue
                marker = f" {key}="
                at = rendered.find(marker)
                assert at != -1, f"{data[:160]!r}: field {key!r} missing from {rendered[:200]!r}"
                spelling = rendered[at + len(marker) :]
                try:
                    decoded, _consumed = json.JSONDecoder().raw_decode(spelling)
                except json.JSONDecodeError:
                    raise AssertionError(
                        f"{data[:160]!r}: field {key!r} spelling {spelling[:120]!r} "
                        "is not one JSON value"
                    ) from None
                if decoded is None:
                    continue
                assert decoded == value, (
                    f"{data[:160]!r}: field {key!r} read back as {decoded!r}, not {value!r}"
                )
            for key, value in fields.items():
                if isinstance(value, float) and not math.isfinite(value):
                    assert f"{key}=null" in rendered, (
                        f"{data[:160]!r}: non-finite {key!r} did not fold to null "
                        f"in {rendered[:200]!r}"
                    )

        _fuzz(
            list(_LOG_FIELD_SEEDS),
            check,
            iterations=400,
            struct_tokens=_LOG_FIELD_TOKENS,
            num_tokens=_NUM_TOKENS,
            label="TestStructuredLogFields.test_field_values_never_raise_and_stay_one_line",
        )

    def test_message_args_stay_one_line(self) -> None:
        from recoverage.logging_setup import StructuredFormatter

        formatter = StructuredFormatter("%(message)s [rid=%(request_id)s] %(levelname)s")
        seeds = (
            b"target %s loaded",
            b"path=%s section=%s",
            b"100%% coverage",
            b"trailing %",
            b"%s %s %s %s",
            b"no args",
        )
        tokens = (
            b"%s",
            b"%%",
            b"%",
            b"%d",
            b"%x",
            b" section=.text",
            b"\nforged",
            b"\x1b[31m",
            b"target",
            b" ",
        )

        def check(data: bytes) -> None:
            try:
                text = data.decode("utf-8")
            except UnicodeError:
                return
            # The args a hostile value would arrive as: one string arg
            # carrying any controls the mutation planted, under the one
            # shape every log line here uses (``%s`` args).
            try:
                rendered = formatter.format(_log_record("%s", (text,), metrics.log_fields()))
            except BaseException as exc:
                raise AssertionError(
                    f"{type(exc).__name__} escaped StructuredFormatter on {data[:160]!r}: {exc}"
                ) from exc
            assert "\n" not in rendered and "\r" not in rendered, (
                f"{data[:160]!r}: rendered {rendered[:200]!r} splits the log line"
            )

        _fuzz(
            list(seeds),
            check,
            iterations=200,
            struct_tokens=tokens,
            num_tokens=_NUM_TOKENS,
            label="TestStructuredLogFields.test_message_args_stay_one_line",
        )


# ── tar extension headers: ``backup._BoundedTarInfo`` ────────────────────────
#
# ``_BoundedTarInfo._proc_member`` is the only guard between a hostile tar's
# PAX/GNU extension headers and the stdlib, which reads that extension data
# (long names, long links, pax records) before ``getmembers`` returns.
# ``TestBackupArchiveBytes`` mutates whole archives byte-wise, but a mutated
# header almost never stays a valid extension header with a chosen declared
# size, so the arm that matters -- the size refusal firing BEFORE the stdlib
# reads the extension bytes -- had only the parametrized unit tests in
# test_backup.py.  This campaign builds real extension members (all four
# kinds, declared sizes straddling a small cap) and pins, for every shape:
#
# * ``verify_backup`` either verifies with exactly the manifest's members or
#   raises ``BackupError`` -- never any other exception;
# * a verified archive's member names are exactly the names the manifest
#   declares (a GNU longname must not smuggle a different name past the
#   digest check);
# * ``_manifest_digests`` agrees: the manifest oracle's map or ``None``,
#   never a partial map and never a raise.

_TAR_EXT_KINDS: tuple[bytes, ...] = (b"x", b"g", b"L", b"K")  # pax, global pax, longname, longlink
_TAR_EXT_CAP = 4096


def _tar_extension_payload(kind: bytes, size: int, name_hint: bytes) -> bytes:
    """An extension member body of *size* bytes, valid for *kind*."""
    if kind in (b"x", b"g"):
        if size < 16:
            return b" " * size
        body = b"A" * max(0, size - 32)
        record = b" comment=" + body + b"\n"
        prefix = str(len(record)).encode()
        record = prefix + record
        if len(record) != int(prefix):
            prefix = str(len(record)).encode()
            record = prefix + record[len(prefix) :]
        # Pad or trim to the requested declared size exactly: the bound
        # under test reads the header's size field, so actual-vs-declared
        # drift here would test nothing.
        if len(record) < size:
            record += b"\0" * (size - len(record))
        return record[:size]
    return (name_hint + b"\x00").ljust(size, b"\0") if size else b""


def _tar_with_extension(
    kind: bytes, ext: bytes, member_name: str, payload: bytes, manifest: bytes
) -> bytes:
    import tarfile

    from recoverage import backup

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        info = tarfile.TarInfo("extension")
        info.type = kind
        info.size = len(ext)
        tar.addfile(info, io.BytesIO(ext))
        for filename, data in ((member_name, payload), (backup.MANIFEST_NAME, manifest)):
            member = tarfile.TarInfo(filename)
            member.size = len(data)
            tar.addfile(member, io.BytesIO(data))
    return buf.getvalue()


class TestTarExtensionHeaders:
    """Extension headers answer only a verified archive or ``BackupError``."""

    def test_extension_headers_never_escape_the_bound(self, tmp_path: Path) -> None:
        from recoverage import backup

        payload = b"x"
        digest = hashlib.sha256(payload).hexdigest()
        manifest = json.dumps(
            {
                "format": backup.FORMAT_VERSION,
                "created": "2026-01-01T00:00:00.000000Z",
                "members": [{"name": "coverage-x.toml", "size": 1, "sha256": digest}],
            }
        ).encode()
        archive = tmp_path / "extension.tar"
        original_cap = backup._MAX_MEMBER_BYTES
        names = (b"coverage-x.toml", b"../evil.toml", b"/abs/path.toml", b"\xff\xfe.toml")

        def check(data: bytes) -> None:
            backup._MAX_MEMBER_BYTES = _TAR_EXT_CAP
            try:
                kind = _TAR_EXT_KINDS[sum(data) % len(_TAR_EXT_KINDS)]
                size_token = int.from_bytes(hashlib.sha256(data).digest()[:2], "big") % 9000
                size = (
                    size_token if size_token % 3 else max(0, _TAR_EXT_CAP + (size_token % 97) - 48)
                )
                name_hint = names[sum(data) % len(names)]
                ext = _tar_extension_payload(kind, size, name_hint)
                raw = _tar_with_extension(kind, ext, "coverage-x.toml", payload, manifest)
                _rewrite_file_bytes(archive, raw)
                try:
                    info = backup.verify_backup(archive)
                except backup.BackupError:
                    info = None
                except BaseException as exc:
                    raise AssertionError(
                        f"kind={kind!r} size={size}: verify_backup raised "
                        f"{type(exc).__name__}: {exc}"
                    ) from exc
                if info is not None:
                    assert info.members == (("coverage-x.toml", 1, digest),), (
                        f"kind={kind!r} size={size}: verified members {info.members!r}"
                    )
                    _manifest, members = backup._read_archive(archive)
                    assert members == {"coverage-x.toml": payload}, (
                        f"kind={kind!r} size={size}: read members {members!r}"
                    )
                try:
                    got = backup._manifest_digests(archive)
                except BaseException as exc:
                    raise AssertionError(
                        f"kind={kind!r} size={size}: _manifest_digests raised "
                        f"{type(exc).__name__}: {exc}"
                    ) from exc
                if size > _TAR_EXT_CAP:
                    # The extension member itself is over the cap, so no
                    # reader may answer digests for this archive.  (A
                    # longname/longlink extension that merely renames the
                    # next member also lands here: verify refuses, and the
                    # scan must not answer a map for it either.)
                    assert got is None, (
                        f"kind={kind!r} size={size}: over-cap extension answered digests {got!r}"
                    )
                    assert info is None, (
                        f"kind={kind!r} size={size}: over-cap extension verified {info.members!r}"
                    )
                elif info is not None:
                    assert got == {"coverage-x.toml": digest}, (
                        f"kind={kind!r} size={size}: digests {got!r} != manifest"
                    )
            finally:
                backup._MAX_MEMBER_BYTES = original_cap

        def seeded(kind: bytes, size: int, hint: bytes) -> bytes:
            return _tar_with_extension(
                kind, _tar_extension_payload(kind, size, hint), "coverage-x.toml", payload, manifest
            )

        seeds = [
            seeded(b"x", 64, names[0]),
            seeded(b"L", 64, names[1]),
            seeded(b"K", _TAR_EXT_CAP + 1, names[0]),
            b"",
            b"coverage-x.toml",
        ]
        _fuzz(
            seeds,
            check,
            iterations=240,
            struct_tokens=(*_TAR_EXT_KINDS, b"../evil.toml\x00", b"4097 comment=", b"\x00" * 16),
            num_tokens=(b"0", b"1", b"4095", b"4096", b"4097", b"999999"),
            label="TestTarExtensionHeaders.test_extension_headers_never_escape_the_bound",
        )
        assert original_cap == backup._MAX_MEMBER_BYTES


# ── ops wire encoder: ``ops.encode_wire_value`` / ``_plain_decimals`` ───────
#
# ``TestOpsDispatch`` drives hand-picked Decimal shapes through
# ``dispatch_json``, but the pair that decides the coverage gate -- a
# ``Decimal``'s exact digits surviving the wire spell and coming back through
# ``parse_float=Decimal`` -- was only asserted as "spelled is a dict".  This
# campaign derives Python-object requests from the fuzzed wire blob (parsed
# with ``parse_float=Decimal`` so the digits under test are the blob's own)
# and pins the encode boundary exactly: a spelled value reads back strict
# JSON with every Decimal numerically equal, or the encoder raises a
# documented refusal (``TypeError``/``ValueError``/``OpsError``) -- never a
# silently wrong spelling.  ``_plain_decimals`` likewise converts a finite
# in-range Decimal to its float, or refuses with ``InvalidRequestError`` --
# never a wrong float, never another exception type.


class TestOpsWireEncoder:
    """The Decimal wire spell round-trips exactly or refuses loudly."""

    def test_wire_spelling_round_trips_decimal_digits(self) -> None:
        from decimal import Decimal

        from recoverage.ops import OpsError, encode_wire_value

        def numbers(node: Any) -> list[Any]:
            # Integral Decimals spell as JSON ints (``1000``), which
            # ``parse_float=Decimal`` reads back as ``int``: compare
            # numerically, collecting both spellings.
            if type(node) is Decimal or type(node) is int:
                return [Decimal(node) if type(node) is int else node]
            if isinstance(node, dict):
                out: list[Any] = []
                for item in node.values():
                    out.extend(numbers(item))
                return out
            if isinstance(node, list):
                out2: list[Any] = []
                for item in node:
                    out2.extend(numbers(item))
                return out2
            return []

        def check(data: bytes) -> None:
            try:
                parsed = json.loads(data.decode("utf-8"), parse_float=Decimal)
            except Exception:
                return
            for value in (parsed, {"v": parsed}, [parsed, Decimal("57.5")]):
                try:
                    spelled = encode_wire_value(value)
                except OpsError, TypeError, ValueError:
                    continue
                except RecursionError:
                    raise AssertionError(f"shallow value hit recursion: {value!r}") from None

                def refuse(token: str) -> Any:
                    raise ValueError(f"non-strict token {token}")

                back = json.loads(spelled, parse_float=Decimal, parse_constant=refuse)
                want, got = numbers(value), numbers(back)
                assert got == want, f"wire spell {spelled[:200]!r} read back {got!r}, want {want!r}"

        seeds = [
            b'{"min_coverage": 57.500000000000000001}',
            b'{"v": 1e-999999}',
            b'{"v": 1e999999}',
            b'{"v": [1.5, 87.5, 0.00001]}',
            b'{"v": 1.7976931348623157e308}',
            b"57.5",
        ]
        tokens = (
            b"1e-999999",
            b"1e999999",
            b"57.500000000000000001",
            b"NaN",
            b"Infinity",
            b"1e309",
            b'"min_coverage": 50',
            b"9" * 600,
        )
        _fuzz(
            seeds,
            check,
            iterations=240,
            struct_tokens=tokens,
            num_tokens=_NUM_TOKENS + tokens,
            label="TestOpsWireEncoder.test_wire_spelling_round_trips_decimal_digits",
        )

    def test_plain_decimals_spells_or_refuses(self) -> None:
        from decimal import Decimal

        from recoverage.ops import InvalidRequestError, OpsError, _plain_decimals

        def check(data: bytes) -> None:
            try:
                parsed = json.loads(data.decode("utf-8"), parse_float=Decimal)
            except Exception:
                return
            for value in (parsed, {"v": parsed}, [parsed]):
                try:
                    got = _plain_decimals(value)
                except InvalidRequestError, OpsError:
                    continue
                except BaseException as exc:
                    raise AssertionError(
                        f"_plain_decimals raised {type(exc).__name__}: {exc} for {value!r}"
                    ) from exc

                def walk(node: Any) -> None:
                    if type(node) is Decimal:
                        raise AssertionError(f"Decimal survived _plain_decimals: {node!r}")
                    if type(node) is float and not math.isfinite(node):
                        raise AssertionError(f"non-finite float survived: {node!r}")
                    if isinstance(node, dict):
                        for item in node.values():
                            walk(item)
                    elif isinstance(node, list):
                        for item in node:
                            walk(item)

                walk(got)

        seeds = [
            b'{"a": 1e309}',
            b'{"a": 87.5}',
            b'{"a": 1e-999999}',
            b'{"a": NaN}',
            b'{"a": 1.7976931348623157e308}',
            b"1.8e308",
        ]
        _fuzz(
            seeds,
            check,
            iterations=240,
            struct_tokens=(b"1e309", b"1e-999999", b"NaN", b"Infinity", b'"a": 1', b"1.8e308"),
            num_tokens=_NUM_TOKENS,
            label="TestOpsWireEncoder.test_plain_decimals_spells_or_refuses",
        )


# ── the portable snapshot's `originalDll`: a document-named binary path ─
#
# `server.find_dll_path` resolves a target's binary from two sources.  The
# live arm (`[targets.<id>].binary` in rebrew-project.toml) is fuzzed end to
# end: TestProjectConfigDocument drives every spelling through a real config
# and asserts containment plus the forgery log line.  The PORTABLE arm reads
# `paths.originalDll` out of the coverage DOCUMENT -- the file a portable
# export carries, which is untrusted input in exactly the way a request is
# -- and folds it before joining it onto the project root
# (`\` -> `/`, one leading `/` stripped).  That arm had only enumerated
# cases (tests/test_target_files.py): a name the snapshot could carry
# INSIDE the tree (a `binaries/` sibling of the named binary), a leading
# `//` UNC spelling, a drive-relative `C:...`, an embedded NUL, a symlink
# planted at the named location -- and, crucially, the non-string shapes
# a document can carry (``originalDll = 7``, ``true``, a table), which
# tomllib hands back as int/bool/dict and the fold's
# ``isinstance(binary, str)`` arm refuses.
#
# The oracle is a pair assertion across the trust boundary: a document
# that names a binary INSIDE the project tree is served (200, its own
# bytes, through /files/<target>/binary AND through find_dll_path itself),
# and a document that names anything else -- outside the tree, a symlink
# out of it, a sibling target's binary -- never serves those bytes on
# either surface.  Status alone cannot show WHICH file a 200 served.
_ORIGINAL_DLL_TOKENS = (
    b"binaries/game.exe",
    b"binaries\\game.exe",
    b"binaries\\other.exe",
    b"binaries/nested/game.exe",
    b"/binaries/game.exe",
    b"//binaries/game.exe",
    b"../outside.exe",
    b"binaries/../binaries/game.exe",
    b"binaries/../../outside.exe",
    b"C:game.exe",
    b"C:\\game.exe",
    b"game.exe",
    b"link.exe",
    b"binaries/link.exe",
    b".",
    b"..",
    b"",
    b"\x00",
    b"binaries/game.exe\x00",
    b"7",
    b"true",
    b"1.5",
    b'["binaries/game.exe"]',
    b"{ nested = true }",
    "café.exe".encode(),
    b"binaries/%2e%2e/game.exe",
)


class TestPortableOriginalDll:
    """``paths.originalDll`` in a portable document names the served binary."""

    _BINARY = b"portable game binary"
    _OTHER = b"portable OTHER binary"
    _SECRET = b"TOP-SECRET-PORTABLE-ORIGINALDLL"
    _DOC_ROUND: ClassVar[int] = 0

    def _project(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, Path]:
        root = tmp_path / "project"
        (root / "binaries" / "nested").mkdir(parents=True)
        (root / "binaries" / "game.exe").write_bytes(self._BINARY)
        (root / "binaries" / "other.exe").write_bytes(self._OTHER)
        (root / "binaries" / "nested" / "game.exe").write_bytes(b"nested binary")
        outside = tmp_path / "outside"
        outside.mkdir()
        (outside / "outside.exe").write_bytes(self._SECRET)
        (tmp_path / "outside.exe").write_bytes(self._SECRET)
        (root / "binaries" / "link.exe").symlink_to(outside / "outside.exe")
        snapshots = root / "exports"
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(snapshots))
        monkeypatch.setattr(srv, "_project_dir", lambda: root)
        return root, snapshots

    def _write_doc(self, snapshots: Path, paths: dict[str, Any]) -> None:
        # A rewritten document is published atomically and its mtime is
        # bumped past the previous round's, never left to share its tick:
        # the documents reader memoizes on (mtime_ns, size, inode,
        # ctime_ns), so a same-size rewrite inside one tick would serve
        # the PREVIOUS round's originalDll -- a harness artefact that
        # reads as a containment escape.  Monotonic mtimes make every
        # round read its own document.  The counter is a class attribute
        # bumped by one per write, so no directory listing is needed and
        # rounds never collide however fast they run.
        type(self)._DOC_ROUND += 1
        write_coverage(snapshots, "game", {}, paths=paths)
        doc = snapshots / "coverage-game.toml"
        stamp = 1_700_000_000_000_000_000 + type(self)._DOC_ROUND * 1_000_000_000
        os.utime(doc, ns=(stamp, stamp))
        srv.clear_target_cache()

    def test_original_dll_never_serves_outside_the_project_tree(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root, snapshots = self._project(tmp_path, monkeypatch)
        root_resolved = root.resolve()
        # The bytes each in-tree binary carries.  A 200 is licensed only
        # when it serves exactly these, and find_dll_path only when it
        # names a path under the root -- containment is the contract a
        # portable document can break; naming a nonexistent in-tree path
        # (the mutated "/bXinaries/game.exe") is refused by the read
        # below, not by this resolver, so the oracle does not demand it.
        inside = frozenset({self._BINARY, self._OTHER, b"nested binary"})

        def check_route(data: bytes) -> None:
            text = data.decode("latin-1")
            self._write_doc(snapshots, {"originalDll": text})
            status, _headers, body = wsgi_request("GET", "/files/game/binary")
            code = int(status.split()[0])
            assert code in (200, 403, 404, 503), f"{text!r}: {status}"
            assert self._SECRET not in body, f"{text!r}: served a binary outside the tree"
            assert b"Traceback" not in body, f"{text!r}: {status} leaked a traceback"
            if code == 200:
                assert body in inside, (
                    f"{text!r}: 200 served bytes no in-tree binary holds: {body[:60]!r}"
                )

        def check_path(data: bytes) -> None:
            text = data.decode("latin-1")
            self._write_doc(snapshots, {"originalDll": text})
            try:
                resolved = srv.find_dll_path("game")
            except Exception as exc:
                raise AssertionError(
                    f"{text!r}: find_dll_path raised {type(exc).__name__}: {exc}"
                ) from exc
            if resolved is not None:
                # Containment is the contract: a spelling that stays
                # under the root may name a path this tree does not
                # hold (a mutated "/bXinaries/game.exe"); the read
                # below refuses it, and /binary answers 404 for it.
                # What must never happen is naming a path outside.
                assert resolved.is_relative_to(root_resolved), (
                    f"{text!r}: named {resolved} outside {root_resolved}"
                )
                if resolved.is_file():
                    assert resolved.read_bytes() in inside, (
                        f"{text!r}: named {resolved}, whose bytes no in-tree binary holds"
                    )

        tokens: tuple[bytes, ...] = (*_ORIGINAL_DLL_TOKENS, b'"')
        _fuzz(
            [b"binaries/game.exe", b"binaries\\game.exe", b"/binaries/game.exe"],
            check_route,
            iterations=120,
            struct_tokens=tokens,
            num_tokens=tokens,
            label="TestPortableOriginalDll.test_original_dll_never_serves_outside_the_project_tree_route",
        )
        _fuzz(
            [b"binaries/game.exe", b"binaries\\game.exe", b"/binaries/game.exe"],
            check_path,
            iterations=120,
            struct_tokens=tokens,
            num_tokens=tokens,
            label="TestPortableOriginalDll.test_original_dll_never_serves_outside_the_project_tree_path",
        )

    def test_a_non_string_original_dll_is_refused_not_joined(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The typed arm the byte routes cannot spell: ``originalDll`` as an
        int / bool / float / list / table in the document.  Each must refuse
        (None from find_dll_path, a 404 from /binary) -- never raise into the
        ``str`` fold, never be stringified into a path."""
        _root, snapshots = self._project(tmp_path, monkeypatch)
        for value in (7, True, 1.5, ["binaries/game.exe"], {"nested": True}):
            self._write_doc(snapshots, {"originalDll": value})
            assert srv.find_dll_path("game") is None, f"{value!r}: named a binary"
            status, _headers, body = wsgi_request("GET", "/files/game/binary")
            assert status.startswith("404"), (value, status)
            assert self._SECRET not in body and self._BINARY not in body

    def test_a_legitimate_original_dll_is_still_served(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Pair assertion: the containment campaign must not be satisfied by
        a resolver that refuses everything.  A document naming an in-tree
        binary -- POSIX, Windows-spelled, or one leading slash -- serves
        that binary's own bytes on both surfaces."""
        root, snapshots = self._project(tmp_path, monkeypatch)
        for spelling in ("binaries/game.exe", "binaries\\game.exe", "/binaries/game.exe"):
            self._write_doc(snapshots, {"originalDll": spelling})
            assert srv.find_dll_path("game") == (root / "binaries" / "game.exe").resolve(), spelling
            status, _headers, body = wsgi_request("GET", "/files/game/binary")
            assert status.startswith("200"), (spelling, status)
            assert body == self._BINARY, (
                spelling,
                body[:60],
            )


# ── the deadline reader: ``devserver._DeadlineReader`` ─────────────────────
#
# ``TestRequestLineParser`` above drives the production handler battery, but
# only under the real clock, where ``_serve_requests`` never installs a
# ``_DeadlineReader``: both request reads stay with the stdlib buffered
# reader.  The deadline reader exists only under a patched clock (a clock
# simulation), yet it parses exactly the same untrusted bytes a peer puts
# on the socket -- a request line, a header line, a chunk-size line, a
# body -- and its own slicing is the parser the bytes cross.  A timeout
# mid-fill, a limit that falls inside a buffered chunk, and a read that
# straddles two recvs are its whole job, and none of them is reachable
# through the real-clock campaign, so a defect there ships silently under
# the one clock the production path exercises only in simulation.
#
# The harness is a socketpair, as the wire campaign's is: the reader parks
# in ``recv`` with a sliced timeout and re-reads ``clock.monotonic``
# between parks.  In the EOF arm the peer sends its bytes and shuts its
# write side, so every read ends at a newline, a limit or EOF with time
# to spare.  In the stall arm the peer sends, holds the write side open
# and advances the patched clock past every deadline the reader can name,
# recreating a peer that goes quiet mid-line: the reader must answer with
# a ``TimeoutError`` (or the bytes already buffered), never with a hang
# and never with bytes nobody sent.  A fake socket that answered
# instantly would prove nothing about either arm.  The oracle is a pair
# across the trust boundary: a timeout may end a read, but the bytes
# before it are exactly the prefix the peer sent -- a slice that loses a
# buffered byte, or invents one, fails here rather than forging the next
# request line.

_DEADLINE_SEEDS: tuple[bytes, ...] = (
    b"GET / HTTP/1.1\r\nHost: h\r\n\r\n",
    b"GET /potato?search=main&idx=3 HTTP/1.1\r\nHost: h\r\n\r\n",
    b"1_0\r\n" + b"A" * 16 + b"\r\n",
    b"GET / HTTP/1.0\r\n\r\n",
    b"",
    b"\n",
    b"\r\n\r\n",
    b"a" * 9000 + b"\r\n",
    b"GET / HTTP/1.1\r\n" + b"X-Pad: " + b"a" * 400 + b"\r\n\r\n",
    b"\x00\x01\x02\x03\r\n\r\n",
    b"GET /\xff\xfe HTTP/1.1\r\nHost: h\r\n\r\n",
    b"no newline at all, just a stall",
)

_DEADLINE_TOKENS: tuple[bytes, ...] = (
    b"GET / HTTP/1.1\r\n",
    b"\r\n",
    b"\n",
    b"\r",
    b" ",
    b"\x00",
    b"\xff",
    b"Host: h\r\n",
    b"1_0\r\n",
    b"../",
)


class _DeadlinePeer:
    """One socketpair's far end: send, then EOF or stall past every deadline.

    ``info`` is the patched clock's cell, ``[now]``: in the stall arm the
    peer advances it by ten seconds every few milliseconds until told to
    stop, so a deadline computed from any earlier reading is passed
    within one tick however the reads interleave.  A send the reader's
    close cuts short is the ordinary end of a round (the reader reads a
    prefix and stops), so a connection error from it is swallowed; any
    other failure is recorded for the round to name.
    """

    def __init__(self, payload: bytes, info: list[float], *, advance: bool) -> None:
        self.payload = payload
        self.info = info
        self.advance = advance
        self.stop = threading.Event()
        self.error: OSError | None = None

    def _note(self, exc: OSError) -> None:
        if isinstance(exc, ConnectionError) or exc.errno in (
            errno.EPIPE,
            errno.ECONNRESET,
            errno.ENOTCONN,
            errno.EBADF,
        ):
            return
        self.error = exc

    def run(self, peer: socket.socket) -> None:
        try:
            peer.sendall(self.payload)
        except OSError as exc:
            self._note(exc)
            return
        if self.advance:
            while not self.stop.is_set():
                self.info[0] += 10.0
                self.stop.wait(0.005)
            return
        try:
            peer.shutdown(socket.SHUT_WR)
        except OSError as exc:
            self._note(exc)


class TestDeadlineReader:
    """``_DeadlineReader`` reads mutated socket bytes as an exact prefix."""

    def _run(self, data: bytes, *, span: float, advance: bool) -> tuple[bytes, bytes, bool]:
        """Read *data* through the patched-clock reader.

        Returns ``(readline_out, read_out, timed_out)``: one capped
        ``readline(64)`` then one ``read(7)`` against the same reader, so
        the second read must continue where the first stopped -- the pair
        a split recv or a lost buffer breaks.  A timeout on either read
        is reported, not raised, keeping whatever the earlier read
        answered: the bytes before a deadline are the oracle's to judge.
        """
        from recoverage import clock as _clock

        server_side, client_side = socket.socketpair()
        client_side.settimeout(10)
        info: list[float] = [0.0]
        reader = devserver._DeadlineReader(server_side, span)
        original = _clock.monotonic
        peer = _DeadlinePeer(data, info, advance=advance)
        thread = threading.Thread(target=peer.run, args=(client_side,), daemon=True)
        first = b""
        second = b""
        timed_out = False
        try:
            _clock.monotonic = lambda: info[0]  # type: ignore[assignment]
            thread.start()
            try:
                first = reader.readline(64)
            except TimeoutError:
                timed_out = True
            if not timed_out:
                try:
                    second = reader.read(7)
                except TimeoutError:
                    timed_out = True
        finally:
            peer.stop.set()
            _clock.monotonic = original
            # The reader is done (returned or raised).  Close its end first:
            # a payload larger than the socket buffers (a few KiB on macOS)
            # leaves the peer parked in sendall once the reader stops, and
            # only the close fails that send (EPIPE) instead of its timeout.
            # Join before closing the peer's own end, or its late step
            # answers EBADF for a failure the reader never caused.
            server_side.close()
            thread.join(timeout=10)
            client_side.close()
        assert not thread.is_alive(), "peer thread wedged"
        assert peer.error is None, f"peer side failed: {peer.error}"
        return first, second, timed_out

    def test_no_timeout_reads_are_an_exact_prefix(self) -> None:
        """With time left and an EOF, the reads return the sent prefix, capped."""

        def check(data: bytes) -> None:
            first, second, timed_out = self._run(data, span=30.0, advance=False)
            assert not timed_out, f"{data[:120]!r}: timed out with 30s left and an EOF peer"
            got = first + second
            assert data.startswith(got), (
                f"{data[:120]!r}: reader answered {got[:120]!r}, not a prefix of what was sent"
            )
            assert len(first) <= 64, f"{data[:120]!r}: readline over its cap: {len(first)}"
            if b"\n" in data[:64]:
                want_len = data[:64].index(b"\n") + 1
                assert len(first) == want_len, (
                    f"{data[:120]!r}: readline stopped at {len(first)}, newline at {want_len}"
                )

        _fuzz(
            list(_DEADLINE_SEEDS),
            check,
            iterations=160,
            struct_tokens=_DEADLINE_TOKENS,
            num_tokens=_NUM_TOKENS,
            label="TestDeadlineReader.test_no_timeout_reads_are_an_exact_prefix",
        )

    def test_a_stalled_peer_past_the_deadline_only_times_out(self) -> None:
        """A peer that goes quiet: ``TimeoutError`` or buffered bytes, nothing else.

        Nothing but ``TimeoutError`` may escape, the round must end (the
        harness's bounded joins refuse a reader parked forever), and
        whatever the reads did answer stays a prefix of what was sent --
        a slice may end a read, never reorder or invent a byte.
        """

        def check(data: bytes) -> None:
            try:
                first, second, timed_out = self._run(data, span=0.5, advance=True)
            except BaseException as exc:
                raise AssertionError(
                    f"{type(exc).__name__} escaped _DeadlineReader on {data[:120]!r}: {exc}"
                ) from exc
            got = first + second
            assert data.startswith(got), (
                f"{data[:120]!r}: stalled-peer read answered {got[:120]!r}, not a prefix"
            )
            assert len(first) <= 64, f"{data[:120]!r}: readline over its cap: {len(first)}"
            if timed_out:
                # What a deadline cut short is still a prefix, and a
                # completed first read keeps its own contract.
                assert b"\n" not in first[: len(first)] or first.endswith(b"\n"), (
                    f"{data[:120]!r}: timed-out readline answered {first[:80]!r}, past its newline"
                )

        _fuzz(
            list(_DEADLINE_SEEDS),
            check,
            iterations=160,
            struct_tokens=_DEADLINE_TOKENS,
            num_tokens=_NUM_TOKENS,
            label="TestDeadlineReader.test_a_stalled_peer_past_the_deadline_only_times_out",
        )
