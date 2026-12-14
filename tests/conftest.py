"""Shared test fixtures and helpers for recoverage tests."""

from __future__ import annotations

import os
from io import BytesIO
from pathlib import Path
from typing import NoReturn, cast
from wsgiref.util import setup_testing_defaults
lazy from collections.abc import Iterator

import pytest
from coverage_fixture import TARGET, build_synthetic_coverage

from recoverage.api import _clear_derived_caches
from recoverage.webapp import app

# Captured at import, before the autouse fixture drops RECOVERAGE_*.
# `make test`/`make test-one` and the CI test job set these: a gate target
# that cannot run its bun/capstone proofs must fail, not skip green. A bare
# `pytest tests/` keeps the skips (clean clone without bun/capstone collects).
_REQUIRE_BUN = os.environ.get("RECOVERAGE_REQUIRE_BUN") == "1"
_REQUIRE_CAPSTONE = os.environ.get("RECOVERAGE_REQUIRE_CAPSTONE") == "1"
_REQUIRE_NODE = os.environ.get("RECOVERAGE_REQUIRE_NODE") == "1"
_REQUIRE_CONTRACT = os.environ.get("RECOVERAGE_REQUIRE_CONTRACT") == "1"
_REQUIRE_DB = os.environ.get("RECOVERAGE_REQUIRE_DB") == "1"
_REQUIRE_TIDY = os.environ.get("RECOVERAGE_REQUIRE_TIDY") == "1"

#: A gate run is any run that declared a requirement knob. `make test`,
#: `make test-one` and the CI test job set the four tool knobs above and
#: ``RECOVERAGE_REQUIRE_DB`` together; naming any one knob declares the
#: run a verdict, so a ``HAS_DB``-gated test that would skip must refuse
#: rather than read as covered. A bare ``pytest tests/`` sets none and
#: keeps every skip deliberate and printed under ``-rs``.
_GATE_ENV = (
    _REQUIRE_BUN
    or _REQUIRE_CAPSTONE
    or _REQUIRE_NODE
    or _REQUIRE_CONTRACT
    or _REQUIRE_DB
    or _REQUIRE_TIDY
)

_BUN_SKIP_REASON = "bun not on PATH; install the bun pinned in package.json and re-run"
_NODE_SKIP_REASON = "node not on PATH; install Node.js and re-run"
_MAKE_SKIP_REASON = "make not on PATH; install make and re-run (the build gate needs it)"


def skip_or_fail_without_make() -> NoReturn:
    """Fail where the suite is the gate, skip where it is a bare probe.

    The poisoned-environment build proof dry-runs `make -n build`; a bare
    skip there read green under `make test` (which sets the REQUIRE knobs)
    while the proof never ran -- the same silent green the bun/capstone
    knobs refuse. Any gate knob failing it, not only a make knob (none
    exists), keeps one `_GATE_ENV` definition of "this run is a verdict".
    """
    if _GATE_ENV:
        pytest.fail(_MAKE_SKIP_REASON)
    pytest.skip(_MAKE_SKIP_REASON)


def skip_or_fail_without_bun() -> NoReturn:
    """Fail where the suite is the gate, skip where it is a bare probe."""
    if _REQUIRE_BUN:
        pytest.fail(_BUN_SKIP_REASON)
    pytest.skip(_BUN_SKIP_REASON)


def skip_or_fail_without_node() -> NoReturn:
    if _REQUIRE_NODE:
        pytest.fail(_NODE_SKIP_REASON)
    pytest.skip(_NODE_SKIP_REASON)


_TIDY_SKIP_REASON = (
    "html5 tidy not available; install HTML Tidy 5 on PATH and re-run "
    "(the htacg/tidy-html5 release / brew install tidy-html5; CONTRIBUTING)"
)


def skip_or_fail_without_tidy(reason: str) -> NoReturn:
    """Fail where the suite is the gate, xfail where it is a bare probe.

    The tidy arm of `test_rendering_paths` already judged the render, so
    a bare probe keeps its loud INCONCLUSIVE xfail; a gate run
    (`RECOVERAGE_REQUIRE_TIDY=1`, set by `make test`/`make test-one` and
    the CI test job, which installs tidy) must fail instead, or the
    HTML-validity arm on every Potato render case reads covered while
    never running -- the same silent green the bun/capstone knobs refuse.
    """
    detail = reason or "html5 tidy not available"
    if _REQUIRE_TIDY:
        pytest.fail(f"{_TIDY_SKIP_REASON}: {detail}")
    pytest.xfail(f"INCONCLUSIVE html5 tidy ({detail}); {_TIDY_SKIP_REASON}")


def skip_or_fail_without_capstone(reason: str) -> NoReturn:
    """Fail where the suite is the gate, skip where it is a bare probe.

    Capstone ships transitively via rebrew, so a gate env synced with
    `--extra dev` normally has it; a gate that still lacks it must not
    read the disassembly proofs as covered.
    """
    message = (
        f"capstone unavailable: {reason}"
        "; install with 'make setup"
        ' UV_SYNC_FLAGS="--locked --extra dev --extra capstone"'
    )
    if _REQUIRE_CAPSTONE:
        pytest.fail(message)
    pytest.skip(message)


_CONTRACT_SKIP_REASON = (
    "requires Rebrew 6.23.1 with coverage_input_contract; install with 'make setup'"
)


def contract_module_level_gate() -> None:
    """Module-level gate for a whole module gated on the input contract.

    The in-test helper cannot run at import: a missing contract must
    skip (bare probe) or fail collection (gate) before any test runs.
    Named ``_CONTRACT_*`` here so the reason lives in one place.
    """
    if _REQUIRE_CONTRACT:
        pytest.fail(_CONTRACT_SKIP_REASON)
    pytest.skip(_CONTRACT_SKIP_REASON, allow_module_level=True)


@pytest.fixture(autouse=True)
def _clean_recovery_env(monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest) -> None:
    """Drop every RECOVERAGE_* variable before each test.

    `serve` reads its defaults from the environment, so an ambient
    RECOVERAGE_SNAPSHOTS (or a leftover token) would silently redirect a test's
    database path.  The suite must depend on the code, not the shell it runs
    from.
    """
    for name in [n for n in os.environ if n.startswith("RECOVERAGE_")]:
        monkeypatch.delenv(name)
    # Endpoint/transport fixtures exercise portable documents explicitly.
    # Workspace resolution and configuration tests retain the unset default.
    if (
        request.module.__name__
        in {
            "test_api",
            "test_server",
            "test_cli",
            "test_potato",
            "test_lifecycle",
            "test_fuzz",
            "test_concurrency",
            "test_coverage_map_once",
            "test_metrics",
        }
        and HAS_DB
        and "TestLiveRefresh" not in request.node.nodeid
    ):
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(SYNTHETIC_DB_DIR))
    elif request.module.__name__ == "test_perf":
        # The perf gates are work-counter verdicts, not document-gated
        # reads: they must run against the synthetic FAKEDLL documents
        # even inside a real project, where HAS_DB is false by design.
        # Gating them on HAS_DB left them resolving the live project
        # (no FAKEDLL, 404s) or, worse, shaped by unrelated project
        # data — a gate that passes/fails on the wrong workload
        # decides nothing about the code it claims to judge.
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(SYNTHETIC_DB_DIR))


@pytest.fixture(autouse=True)
def _clean_startup_policy() -> None:
    """Restore the startup request policy to its module defaults before each test.

    `cli.serve` calls `server.configure_security` once per run, so a test that
    drives `serve` (the CLI suite does) leaves the process-wide CORS flag, the
    origin allowlist, the bearer token and the Host allowlist installed for the
    rest of the session.  The leak is silent in file order and fatal in any
    other: with a loopback Host allowlist left over, the regen origin
    validation's `Host: box:80` case answers 400 where it means to answer 202.
    `configure_security` with no arguments IS the default state, so one call
    resets all four through the module's own entry point.
    """
    from recoverage import server

    server.configure_security()


def security_policy(
    *,
    cors: bool = False,
    origins: tuple[str, ...] = (),
    token: str = "",
    hosts: frozenset[str] | None = None,
) -> tuple[bool, tuple[str, ...], str, frozenset[str] | None]:
    """A `server._SECURITY_POLICY` value, for a test that installs one unvalidated.

    `configure_security` refuses a short or malformed token; a test of the
    comparison itself needs one, so it sets the tuple with monkeypatch.
    """
    return (cors, origins, token, hosts)


@pytest.fixture(autouse=True)
def _clean_regen_gate() -> None:
    """Reset the regen gate's process globals before each test.

    `api._regen_last_attempt` is stamped by every accepted POST, and the two
    idempotency ledgers outlive the request that filed them, so a test that
    drives `/api/regen` leaves a live cooldown timestamp and whatever keys it
    used behind it for every test that runs next.  The damage is invisible in
    file order and fatal in any other: the accepted-path assertions ask for a
    200 and a surviving timestamp answers 429, and a surviving completed key
    replays a stubbed run as a real one.  A few classes reset what they touch
    in their own fixtures; the rest of the file did not, and the suite only
    stayed green because the next regen test happened to reset the same
    global before it posted.
    """
    from recoverage import api

    with api._REGEN_LAST_ATTEMPT_LOCK:
        api._regen_last_attempt = None
    # Both ledgers are mutated by request threads under this lock (every
    # check/record/clear in api takes it); a bare clear() here races a
    # handler that records between the clear and the next test's first
    # POST, planting a stale in-flight/completed marker the next test then
    # answers from. Take the lock the owners take.
    with api._REGEN_COMPLETED_KEYS_LOCK:
        api._REGEN_COMPLETED_KEYS.clear()
        api._REGEN_ACTIVE_KEYS.clear()
    # The opened-tab ledger is the same shape: a claim filed by one `open`
    # test would make the next test's first `open` for the same URL a
    # duplicate that launches nothing, failing in file order only.  The
    # on-disk half lives under the per-test XDG cache dir
    # (`_isolated_document_cache`), which is already fresh per test, so
    # only the in-process dict needs clearing here.
    from recoverage import cli

    with cli._OPENED_URLS_LOCK:
        cli._OPENED_URLS.clear()


@pytest.fixture(autouse=True)
def _clean_request_counters() -> None:
    """Zero the RED registry before each test.

    `metrics.REQUESTS` is a process global, and the health probe now degrades
    on a 5xx inside its recent-error window: without this reset a test that
    answers one 500 (the unhandled-error contract cases do) degrades every
    health probe for the next minute of wall clock, so a healthy verdict
    asserted later in the file reads degraded in file order and passes
    shuffled.  `reset()` leaves the in-flight gauge alone for the request
    path's reason; no handler is running between tests, so the gauge is
    already at its paired zero.
    """
    from recoverage import metrics

    metrics.REQUESTS.reset()


@pytest.fixture(autouse=True)
def _no_db_watcher_left_running(request: pytest.FixtureRequest) -> Iterator[None]:
    """Fail a test that ends with the live-reload watcher thread still running.

    The watcher is a process global that polls the coverage documents while an
    SSE client is registered; one left behind keeps polling under the tests
    that follow and logs into their ``caplog`` whenever its poll fails, so the
    test that started it owns stopping it (``api._stop_db_watcher``).
    """
    import threading

    from recoverage import api

    yield
    leaked = any(t.name == "recoverage-db-watcher" for t in threading.enumerate())
    if leaked:
        # Stopped here so the leak fails only the test that caused it.
        api._stop_db_watcher()
    assert not leaked, f"{request.node.nodeid} left the DB watcher running"


@pytest.fixture(autouse=True)
def _clean_derived_caches() -> None:
    """Drop every coverage-document-derived cache before each test.

    Those caches are process globals keyed on nothing document-specific, so a test
    that re-points `coverage_source` at its own fixture directory (the Potato Mode
    NULL-va cases do) leaves its rows behind for the next test: the resolved
    target list memoized the fixture's single target, and the next test's
    `/api/targets/<id>/...` came back 404 against a target the memo no longer
    listed.  The suite only runs green when file order happens to hide it.
    """
    _clear_derived_caches()


@pytest.fixture(autouse=True)
def _isolated_document_cache(
    monkeypatch: pytest.MonkeyPatch, tmp_path_factory: pytest.TempPathFactory
) -> None:
    """Point the persisted document parse at a fresh directory per test.

    `documents` writes under `$XDG_CACHE_HOME`, so without this the suite would
    fill the developer's own `~/.cache` and one test's parse would answer the
    next one's read.
    """
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path_factory.mktemp("xdg-cache")))


# ── Synthetic coverage documents ────────────────────────────────────────────────────────
# The document-gated tests below read the directory `coverage_source()` resolves, and
# CI has no real rebrew project — so they silently never ran.  Write a minimal
# set of coverage documents matching rebrew's schema so those tests execute
# everywhere.  The files are gitignored (see .gitignore).  The documents
# themselves and the builder live in ``coverage_fixture``, which
# ``tools/_serve_harness`` imports for the same set without this module's
# pytest wiring or its import-time write.

#: Under the checkout (gitignored), never the working directory: the build
#: below deletes every ``coverage-*.toml`` it finds there first, and a suite
#: run from a directory holding a portable export destroyed it.
SYNTHETIC_DB_DIR = (
    next(p for p in Path(__file__).resolve().parents if (p / "pyproject.toml").is_file()) / "db"
)
_DB_FILE = SYNTHETIC_DB_DIR / f"coverage-{TARGET}.toml"


# Build the synthetic documents only when we are NOT inside a real rebrew
# workspace: a real project has a rebrew-project.toml and its own coverage,
# which the document-gated tests must never read (assertions would depend on
# unrelated project data, and building a synthetic set here could clobber the
# real one).
#
# Everywhere else the files are rebuilt on every session, not only when they
# are missing: db/coverage-*.toml is gitignored, so a copy left by an older
# checkout survives a rebase and a document-gated test then asserts against
# data this tree no longer produces while CI, which never has the file, stays
# green.
_IN_REAL_PROJECT = (Path.cwd() / "rebrew-project.toml").exists()

if not _IN_REAL_PROJECT:
    build_synthetic_coverage(SYNTHETIC_DB_DIR)

HAS_DB = _DB_FILE.exists() and not _IN_REAL_PROJECT

#: Why a ``HAS_DB``-gated test refused a gate run, spelled where the refusal
#: is raised so ``-rs``/the failure line carries the fix: rerun outside a
#: real project, where conftest builds the synthetic documents itself.
_REQUIRE_DB_REASON = (
    "no coverage documents (HAS_DB false inside a real project) on a gate run: "
    "the check would be skipped, not run — rerun outside a real project "
    "(make test / CI build the synthetic documents there)"
)


@pytest.hookimpl(tryfirst=True)
def pytest_runtest_setup(item: pytest.Item) -> None:
    """Refuse, do not skip, ``HAS_DB``-gated tests on a gate run.

    The synthetic documents are built by this module only outside a real
    project; inside one ``HAS_DB`` is false by design (a gated test must
    never read the live project's data). Every ``skipif(not HAS_DB)``
    class and test then skips, and a bare probe may keep that skip. A
    gate run may not: ``make test``/``make test-one``/CI set a
    ``RECOVERAGE_REQUIRE_*`` knob, and a green verdict over an
    unexercised surface is a silent pass. The test_cli import-time arm
    refused only that module and only under ``RECOVERAGE_REQUIRE_DB`` --
    a knob no gate set -- so the api/potato/server/concurrency/fuzz
    campaigns skipped green inside a real project while the gate read
    covered. This hook is the one arm for all of them.

    ``tryfirst`` is load-bearing: the skipping plugin's setup hook is
    also ``tryfirst`` and evaluates the skip marks there, so a plain
    hook in this module ran after it and never fired -- the collection
    hook this replaced struck the mark and added a strict xfail, which
    pytest reports as an expected failure (exit 0), so the gate stayed
    green either way. Failing here, before the skipping plugin
    evaluates, makes the item an ERROR and the run red with the fix in
    the reason. It fires only for an item whose chain carries a true
    ``skipif`` mark, so a test that builds its own documents and
    carries no such mark still runs in every working directory.
    """
    if HAS_DB or not _GATE_ENV:
        return
    for mark in item.iter_markers(name="skipif"):
        cond = mark.args[0] if mark.args else mark.kwargs.get("condition", False)
        if cond:
            pytest.fail(_REQUIRE_DB_REASON, pytrace=False)


#: The peer :data:`wsgi_request` addresses by default, named because the auth
#: failure window is keyed on it (``server._auth_throttle``): a test that
#: reserves or clears that window has to say which peer it means, or it is
#: clearing a bucket no request will ever land in.
WSGI_PEER = "127.0.0.1"


def wsgi_request(
    method: str,
    path: str,
    headers: dict[str, str] | None = None,
    remote_addr: str = WSGI_PEER,
    body: bytes | str = b"",
    wsgi_input: BytesIO | None = None,
    content_length: str | None = "",
    environ_extra: dict[str, str] | None = None,
) -> tuple[str, dict[str, str], bytes]:
    """Issue a WSGI request against the Bottle app and return (status, headers, body).

    *wsgi_input* replaces the ``wsgi.input`` stream (a test that needs to watch
    whether the handler read at all passes its own), and *content_length*
    overrides the ``CONTENT_LENGTH`` entry: None omits it entirely, which is
    what a chunked request looks like to a WSGI app.  *environ_extra* sets
    further WSGI entries verbatim (``wsgi.url_scheme`` for a request that
    reached the app over TLS), which no header spelling can express.
    """
    environ: dict[str, str | BytesIO] = {}
    setup_testing_defaults(environ)
    if environ_extra:
        environ.update(environ_extra)
    url_path, _, query = path.partition("?")
    environ["REQUEST_METHOD"] = method
    environ["PATH_INFO"] = url_path
    environ["QUERY_STRING"] = query
    environ["REMOTE_ADDR"] = remote_addr
    if isinstance(body, str):
        body = body.encode("utf-8")
    environ["wsgi.input"] = wsgi_input if wsgi_input is not None else BytesIO(body)
    if content_length is None:
        environ.pop("CONTENT_LENGTH", None)
    else:
        environ["CONTENT_LENGTH"] = content_length or str(len(body))
    if headers:
        for k, v in headers.items():
            # PEP 3333: Content-Type and Content-Length are not HTTP_*
            # headers, they are their own environ entries. Everything else
            # keeps the HTTP_ prefix a real WSGI server assigns.
            key = k.upper().replace("-", "_")
            if key in ("CONTENT_TYPE", "CONTENT_LENGTH"):
                environ[key] = v
            else:
                environ[f"HTTP_{key}"] = v

    status = ""
    response_headers: dict[str, str] = {}

    def _start_response(
        status_line: str,
        headers: list[tuple[str, str]],
        exc_info: object = None,
    ) -> None:
        nonlocal status, response_headers
        status = status_line
        response_headers = dict(headers)

    result = app(environ, _start_response)
    # PEP 3333: the server MUST call close() on the returned iterable when
    # provided — that is what closes handles behind responses like
    # static_file's open file object. Skipping it leaks fds until GC.
    try:
        body = b"".join(result)
    finally:
        close = getattr(result, "close", None)
        if close is not None:
            close()
    return status, response_headers, body


def wsgi_get(path: str, headers: dict[str, str] | None = None) -> tuple[str, dict[str, str], bytes]:
    return wsgi_request("GET", path, headers)


def wsgi_post(
    path: str,
    headers: dict[str, str] | None = None,
    remote_addr: str = "127.0.0.1",
    body: bytes | str = b"",
) -> tuple[str, dict[str, str], bytes]:
    return wsgi_request("POST", path, headers, remote_addr=remote_addr, body=body)


def decode_body(body: bytes, headers: dict[str, str]) -> bytes:
    """Decompress response body based on Content-Encoding header."""
    encoding = headers.get("Content-Encoding", "")
    if encoding == "gzip":
        import gzip

        return gzip.decompress(body)
    if encoding == "br":
        import brotli

        # brotli ships no py.typed, so this is the one untyped boundary
        # reaching a declared return in this file.
        return cast(bytes, brotli.decompress(body))
    if encoding == "zstd":
        import zstandard as zstd

        return zstd.ZstdDecompressor().decompress(body)
    return body


def get_first_target() -> str:
    """The first target the coverage directory holds."""
    from recoverage.server import db_target_ids

    found = db_target_ids()
    return found[0] if found else ""


def require_target() -> str:
    """The first target, failing the test when the coverage directory holds none.

    Every caller sits behind ``@pytest.mark.skipif(not HAS_DB)``, so an empty
    target list is not an absent fixture: it is a regression in the synthetic
    documents or in the directory resolution. A skip there reported a green
    suite with every assertion behind it unrun.
    """
    target = get_first_target()
    if not target:
        pytest.fail(f"no coverage target resolved from {SYNTHETIC_DB_DIR}")
    return target


def path_the_filesystem_holds(parent: Path, name: str | bytes) -> Path | None:
    """``parent / name`` when the filesystem can create that entry, else None.

    Windows refuses control characters and ``<>:"|?*`` in a name and has no
    spelling for a byte outside UTF-8, and APFS refuses the latter too; a test
    whose subject is such a name has nothing to exercise there.  The probe
    creates the entry and removes it, so the caller starts from the same empty
    ``parent`` it passed.
    """
    try:
        text = os.fsdecode(name)
    except UnicodeDecodeError:
        return None
    path = parent / text
    parent.mkdir(parents=True, exist_ok=True)
    try:
        path.touch()
    except OSError:
        return None
    path.unlink()
    return path


def pe_image(machine: int) -> bytes:
    """A minimal PE header declaring *machine* at the standard offsets."""
    head = bytearray(b"MZ" + bytes(58))
    head[60:64] = (128).to_bytes(4, "little")
    head += bytes(128 - len(head))
    head += b"PE\x00\x00" + machine.to_bytes(2, "little")
    return bytes(head)
