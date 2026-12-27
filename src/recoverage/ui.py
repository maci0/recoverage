"""UI routes for the recoverage dashboard.

The SPA shell (``/`` and ``/index.html``), the packaged static assets it pulls
in, and target-scoped project files (``/files/<target>/source/...`` and
``/files/<target>/binary``), plus the fixed ``/src`` and ``/original`` trees.
Every one of them mounts on ``recoverage.server.app`` at import time and takes
its containment, compression and validator helpers from there rather than
restating them; ``/potato`` is mounted by ``recoverage.potato``.
"""

from __future__ import annotations

import logging
import os
import re
import threading
from typing import Any, NamedTuple
lazy import hashlib
lazy from pathlib import Path, PurePath

lazy import rcssmin
lazy from bottle import static_file
lazy from rebrew.coverage.toml import CoverageSnapshot, CoverageTomlError

from recoverage._paths import project_dir as _project_dir
from recoverage.config import RecoError
from recoverage.server import (
    CACHE_REVALIDATE,
    CACHE_SHORT_LIVED,
    SUPPORTED_ENCODINGS,
    HTTPResponse,
    _finalized,
    _header,
    _if_none_match_matches,
    _opened_file_etag,
    app,
    assets_dir,
    compress_payload,
    compress_static_bodies,
    compress_static_variants,
    register_script_hash,
    request,
    response,
    safe_etag,
    select_static_variant,
    static_variant_key,
)
lazy import recoverage.metrics as _metrics
lazy import recoverage.server as _server
lazy from recoverage.logging_setup import log_safe as _log_safe

#: ``(cwd, resolver, roots)`` memo for :func:`_repo_tree_root`.  ``find_root``
#: walks the parents of the cwd stat-ing ``rebrew-project.toml`` at every
#: level, and every ``/src``/``/original`` request paid it.  Keyed on the
#: cwd because that is ``find_root``'s only input
#: when called with no start: a ``chdir`` re-resolves, a rebuild does not
#: move the root.  The resolver identity is in the key because this module's
#: ``_project_dir`` name is the seam tests patch: a patched resolver is a
#: different root under the same cwd, and answering from the memo would
#: serve one test's tree to another.  The hit path reads the tuple without
#: the lock: the tuple is replaced whole (never mutated in place across
#: cwds), so a reader either sees a memo keyed on its own cwd and resolver
#: or misses and takes the locked path; the lock guards the miss path's
#: check-then-publish so concurrent misses cannot file past each other.
__all__ = [
    "CACHED_INDEX_COMPRESSED",
    "CACHED_INDEX_PAYLOAD",
    "INDEX_LOCK",
    "MissingAssetError",
    "handle_index",
    "serve_repo_file",
    "serve_static_asset",
    "serve_target_binary",
    "serve_target_source",
    "warm_index_cache",
]

_REPO_ROOT_MEMO: tuple[str, object, dict[str, Path]] | None = None
_REPO_ROOT_LOCK = threading.Lock()


def _repo_tree_root(prefix: str) -> Path:
    """The resolved ``<project>/<prefix>`` tree root, memoized per cwd.

    Calls ``_project_dir`` (this module's name, the one tests patch) on a
    miss only; the walk it does is the cost the memo exists to skip.

    The resolved root must stay inside the resolved project directory.
    ``<project>/src`` (or ``original``) as a symlink out of the checkout
    makes the memoised root there, and every ``is_relative_to(root)``
    containment check in :func:`serve_repo_file` then passes trivially
    for files outside the project -- the same escape
    ``server.contained_source_base`` refuses for a document-supplied
    source root.  An escaping root falls back to its unresolved
    spelling, against which a resolved outside candidate is never
    relative, so the route answers 403 rather than serving the
    outside tree (and no project-root file becomes reachable instead).
    """
    global _REPO_ROOT_MEMO
    cwd = str(Path.cwd())
    resolver: object = _project_dir
    memo = _REPO_ROOT_MEMO
    if memo is not None and memo[0] == cwd and memo[1] is resolver:
        hit = memo[2].get(prefix)
        if hit is not None:
            return hit
    project = _project_dir().resolve()
    root = (project / prefix).resolve()
    if not root.is_relative_to(project):
        # The unresolved spelling: a candidate resolved out of the
        # escaping symlink is never relative to it, so containment
        # refuses, and no project-root file becomes reachable instead.
        root = project / prefix
    # The resolver walks from the process cwd, so a chdir landing between
    # the capture above and the walk makes the walk name the NEW cwd's
    # project while the key still names the old one.  Re-capture and refuse
    # to file a root whose project was resolved under a different cwd than
    # the key claims: returning it unfiled is the honest answer for this
    # caller (its own root was just computed), and the next caller
    # re-resolves under the cwd it actually started in.  The resolver
    # identity is re-read for the same reason: a swapped seam between the
    # capture and the walk must not file the new resolver's root under
    # the old resolver's key.  The check and the publish stay inside the
    # lock so a concurrent miss cannot file a stale root after it.
    with _REPO_ROOT_LOCK:
        if str(Path.cwd()) != cwd or _project_dir is not resolver:
            return root
        memo = _REPO_ROOT_MEMO
        if memo is not None and memo[0] == cwd and memo[1] is resolver:
            memo[2].setdefault(prefix, root)
            return memo[2][prefix]
        _REPO_ROOT_MEMO = (cwd, resolver, {prefix: root})
    return root


# ── Index caching ──────────────────────────────────────────────────


class MissingAssetError(RecoError, RuntimeError):
    """A packaged asset the dashboard cannot render without is unreadable.

    Its own type, distinct from the OSError underneath it, because the two
    siblings :func:`_build_index_payload` reads degrade around a missing file
    and this one cannot: a caller that wants to keep serving (the warm-up at
    the bottom of this module logs and carries on) can catch this and say what
    is absent, where catching OSError would also swallow a permission error or
    a decode failure on a file that is present.
    """


class _Variant(NamedTuple):
    """One compressed representation and the headers that name it.

    Both response caches in this module store this, and both are unpacked
    positionally, so the field order is a contract: a bytes and two str slots
    in a bare tuple let a swap compile and serve a body under another
    representation's ETag.
    """

    body: bytes
    encoding: str
    etag: str


#: Keyed by :func:`static_variant_key` (the set of encodings the client
#: accepts), NOT by a single chosen encoding: the shell is served as the
#: smallest body the client can decode, so the accepted set is what determines
#: the response.
CACHED_INDEX_PAYLOAD: bytes | None = None
CACHED_INDEX_COMPRESSED: dict[str, _Variant] = {}
INDEX_LOCK = threading.Lock()

#: The files a shell generation is built from, and the stat generation it
#: was built under.  :data:`_STATIC_CACHE` has always been stat-keyed, so a
#: ``make web-build`` under a running server re-compresses the assets it
#: serves by name; the inlined shell memo had no generation at all, so the
#: same rebuild left ``/`` serving the previous bundle until restart — and a
#: degraded build (``app.js`` unreadable, inlined as ``""``) pinned that
#: empty shell forever, because nothing ever asked again.  The generation
#: is the three files' ``(size, mtime_ns)`` stamps (``None`` for a file that
#: cannot be stat'ed, which is how the degraded arm stays recoverable: the
#: file appearing moves the stamp and the next hit rebuilds), taken under
#: ``INDEX_LOCK`` beside the read that publishes under it, the same
#: stat-then-read order ``_STATIC_CACHE`` uses.  A rebuild that lands
#: mid-read therefore files the old stamp beside at worst a mixed payload,
#: and the next hit sees a moved stamp and rebuilds again.
_INDEX_SOURCES = ("index.html", "style.css", "app.js")
_INDEX_GENERATION: tuple[str, tuple[tuple[int, int] | None, ...]] | None = None

#: The shell is a degraded build while any of its three sources is
#: unreadable: ``index.html`` missing refuses the page outright, and
#: ``style.css``/``app.js`` missing inlines as ``""`` (a usable page that
#: cannot function).  :func:`shell_asset_status` names which, so the
#: health probe can say the dashboard's own page is degraded -- every
#: other health reason there is about the coverage documents, so a
#: missing packaged asset read ``healthy`` while ``/`` served an empty
#: script tag.
_INDEX_REQUIRED = ("index.html", "app.js", "style.css")


def shell_asset_status() -> tuple[str, ...]:
    """Names of shell assets unreadable right now; empty is a whole shell.

    Reads no cache: a degraded build is memoized for the generation it
    was built under, so the status a cached payload was filed under is
    the one at build time, and this probe re-reads the stamps beside it.
    A file that appeared since the cached build still reads present here,
    so health recovers on the asset's return even before the next ``/``
    hit rebuilds the memo; the reverse (a file deleted after a whole
    build) reads degraded here while ``/`` still serves the cached whole
    shell until its generation moves -- the probe is then early, never
    silent, which is the direction a health verdict may err in.
    """
    assets = assets_dir()
    missing: list[str] = []
    for name in _INDEX_REQUIRED:
        try:
            (assets / name).stat()
        except OSError, ValueError:
            missing.append(name)
    return tuple(missing)


#: One template comment, never the two injection placeholders the shell is
#: assembled through: they are replaced after the strip, so naming them here
#: is what keeps the strip from eating the holes it exists to fill.
_SHELL_COMMENT = re.compile(r"<!--(?! INJECT_(?:CSS|JS) -->).*?-->", re.DOTALL)


def _index_etag(payload: bytes, encoding: str) -> str:
    """Strong validator for the SPA shell, from its source bytes and encoding.

    Derived from the uncompressed payload, not the served body, so the same
    validator holds for every representation of it; the encoding is folded in
    alongside for the same reason :func:`_asset_etag` folds it in — one shell
    compressed as brotli and as zstd is two bodies, and a strong validator must
    not match across them.
    """
    return _index_etag_for_digest(hashlib.sha256(payload).hexdigest(), encoding)


def _index_etag_for_digest(payload_digest: str, encoding: str) -> str:
    """One index variant's ETag from the shell digest, computed once per shell.

    A build names up to eight variants (identity plus seven ordered
    combinations), each a ``safe_etag`` over the same digest: hashing the
    shell once per variant re-read its bytes eight times per cold build for
    one digest.  The digest is the whole input the per-variant join reads,
    so hoisting it verbatim leaves every variant's ETag byte-identical.
    """
    return safe_etag("index", encoding, payload_digest)


def _read_index_payload() -> bytes:
    """Read the SPA shell, inline its stylesheet and its bundle, return it.

    The bundle is a single IIFE built by Vite from `web/` (`make web-build`), so
    the shell still paints without a render-blocking subresource request: the
    inline is what the first-paint contract buys.  The stylesheet is minified
    here; the bundle is inlined unchanged, because Vite already minifies it and
    rjsmin does not parse template literals (it ate the space in `` ` (${x})` ``).

    Pure: caching is the caller's job (it already holds INDEX_LOCK).
    """
    assets = assets_dir()
    try:
        html = (assets / "index.html").read_text(encoding="utf-8", newline="")
    except OSError as exc:
        # The shell itself has no degraded form: without it there is no page to
        # render, so there is nothing to fall back TO.  Its two siblings below
        # each degrade to an empty string because a missing one leaves a usable
        # page; this one raises, and it raises an error that names the file and
        # the cause, because the bare FileNotFoundError it used to propagate
        # answered `/` as a 500 whose log entry said only that some read failed
        # — an incomplete install (a wheel pruned by a broken MANIFEST rule, an
        # asset deleted from a checkout) reported nothing an operator could act
        # on.
        raise MissingAssetError(
            f"the SPA shell is unreadable at {assets / 'index.html'}: "
            f"{type(exc).__name__}: {exc}. The package is installed without one "
            "of its assets; reinstall recoverage or run `make web-build` in a "
            "source checkout."
        ) from exc
    try:
        css = (assets / "style.css").read_text(encoding="utf-8", newline="")
    except OSError as exc:
        # `%s: %s`, the arm above's own shape: the two degraded siblings answer
        # a page either way, so what this line has to carry is what the
        # operator acts on — WHICH file, and WHY the read failed.  A bare
        # "style.css missing" cannot tell a pruned wheel (FileNotFoundError)
        # from an install the process cannot read (PermissionError) or a
        # half-written asset (a decode error), and all three present to the
        # reader as an unstyled dashboard.  The path is escaped like every
        # other value reaching the log: it is built from the package's own
        # install location and the OSError message quotes it, and both are
        # untrusted text as far as the line-safety guarantee goes.
        _log.warning(
            "style.css unreadable at %s; dashboard SPA will render unstyled (%s: %s)",
            _log_safe(str(assets / "style.css")),
            type(exc).__name__,
            _log_safe(str(exc)),
            extra=_metrics.log_fields(
                event="spa_shell_degraded",
                asset="style.css",
                error=type(exc).__name__,
            ),
        )
        css = ""
    try:
        js = (assets / "app.js").read_text(encoding="utf-8", newline="")
    except OSError as exc:
        # A shipped package asset is missing or unreadable — the SPA renders
        # but does nothing.  Log it so a broken install is diagnosable, with
        # the path and the class for the reason the style arm above gives: the
        # one thing an operator needs before reinstalling is WHICH read failed
        # and WHY, and "app.js missing" is true of all three failure modes.
        _log.warning(
            "app.js unreadable at %s; dashboard SPA will not function (%s: %s)",
            _log_safe(str(assets / "app.js")),
            type(exc).__name__,
            _log_safe(str(exc)),
            extra=_metrics.log_fields(
                event="spa_shell_degraded",
                asset="app.js",
                error=type(exc).__name__,
            ),
        )
        js = ""
    # The shell's comments are for the reader of the template, not the wire:
    # bytes every first load pays for and no browser reads.  No size figure is
    # recorded here: the template's comment total moves with every edit to
    # index.html, and a stored byte count would read as a measurement of a
    # shell it no longer describes.  Strip them from the TEMPLATE, before
    # the bundle and stylesheet are inlined, so a `<!--` a future bundle holds
    # in a string can never be eaten here; the two injection placeholders are
    # comments themselves and survive by name.
    html = _SHELL_COMMENT.sub("", html)
    minified_css = rcssmin.cssmin(css)
    # Breakout escapes for the two inlined blocks.  A ``</script`` in a
    # bundle string/comment would close the element early and turn the
    # remainder into markup; spelled ``<\/script`` it is the same JS string
    # (``\/`` is ``/``) and the same regex literal, and outside a string or
    # comment that byte sequence cannot occur in valid JS at all, so the
    # escape changes nothing the bundle meant.  The CSS arm is the same
    # spelling for ``</style`` (a CSS string escape ``\/`` is ``/`` too).
    # Neither fires on the committed bundle today -- ``make check-bundle-clean``
    # rebuilds it byte-for-byte -- but the splice must not depend on that.
    safe_css = re.sub(r"</style", r"<\\/style", minified_css, flags=re.IGNORECASE)
    safe_js = re.sub(r"</script", r"<\\/script", js.strip(), flags=re.IGNORECASE)
    html = html.replace("<!-- INJECT_CSS -->", f"<style>{safe_css}</style>")
    html = html.replace("<!-- INJECT_JS -->", f"<script>{safe_js}</script>")
    # CSP registration is deliberately NOT here: building a payload does
    # not publish it (a cold-miss caller can lose a generation race, a
    # test can build over a patched asset directory and discard the
    # result), and a build-time replace would leave the policy naming the
    # discarded shell's scripts while the published shell runs under a
    # hash it never registered -- scriptless, or trusting scripts nobody
    # serves.  The publish sites below register the hashes of the exact
    # payload they file as the served shell.
    encoded = html.encode("utf-8")
    # A template revised to drop a placeholder inlines nothing for that
    # bundle (no sibling read failed, so the arms above said nothing) and
    # the result compresses under budget by leaving the work out.  The
    # budget check on the serving path refuses the same shape as
    # undecided; this arm names the placeholder case where the splice is
    # known.  A blank sibling already warned above and is not warned twice.
    if "<!-- INJECT_CSS -->" in html or "<!-- INJECT_JS -->" in html:
        _log.warning(
            "SPA shell carries no complete inlined bundle (INJECT placeholder left in shell); "
            "the payload budget cannot judge this shell",
            extra=_metrics.log_fields(event="spa_shell_degraded", asset="injected-bundle"),
        )
    return encoded


def _build_index_payload() -> bytes:
    """The shell payload, judged against the payload budget.

    The budget check compresses the payload in all three supported encodings
    at static effort — brotli at quality 11 alone is costly on the shipped
    shell — and warm-up then compressed it again to serve it.  Routing both
    through :func:`_build_index_payload_with_bodies` runs that compression
    once; this wrapper keeps the plain-bytes entry the other callers use.
    """
    return _build_index_payload_with_bodies(_read_index_payload())[0]


def _build_index_payload_with_bodies(
    payload: bytes,
) -> tuple[bytes, dict[str, bytes]]:
    """Judge *payload* against the budget, returning the bodies judged."""
    bodies = compress_static_bodies(payload)
    _check_payload_budget(payload, bodies)
    return payload, bodies


_real_build_index_payload = _build_index_payload


def _register_published_shell_scripts(payload: bytes) -> None:
    """Name the CSP hashes of the shell *payload* being published as served.

    Called only at the sites that file ``payload`` as
    ``CACHED_INDEX_PAYLOAD`` under ``INDEX_LOCK``, and only for the real
    builder's payloads: a patched builder (the tests' counting stub) is
    not a function of the asset files, generation ``None`` keys on no
    asset stat, and its payloads carry no inline scripts to hash -- so
    registering them would replace the real shell's hashes with an empty
    set (or a stub script's).  The texts are the payload's own
    ``<script>`` bodies as served bytes, which is what the browser hashes;
    the breakout escape ``_read_index_payload`` splices already ran, so
    no body holds a literal ``</script>`` terminator to end a match
    early.  Every inline script is hashed -- the template's boot/theme/
    watchdog blocks as well as the inlined bundle -- because a hash that
    named only the bundle would block the template scripts the shell
    cannot boot without.
    """
    register_script_hash(re.findall(rb"<script>(.*?)</script>", payload, flags=re.DOTALL))


def _index_generation() -> tuple[str, tuple[tuple[int, int] | None, ...]] | None:
    """The stat generation of the assets on disk now, or ``None`` when unchecked.

    ``None`` is the builder-seam answer: when a caller has replaced
    :func:`_build_index_payload` (the tests do, to count builds), the
    payload is not a function of the asset files at all, so there is no
    generation to key on and the memo keeps its pre-generation behaviour —
    serve what is cached until it is cleared.  The real builder always
    names a generation, degraded siblings included (an unstatable file
    stamps as ``None``, which still moves when the file appears).
    """
    if _build_index_payload is not _real_build_index_payload:
        return None
    assets = assets_dir()
    stamps: list[tuple[int, int] | None] = []
    for name in _INDEX_SOURCES:
        try:
            stat = (assets / name).stat()
        except OSError:
            stamps.append(None)
        else:
            stamps.append((stat.st_size, stat.st_mtime_ns))
    return (str(assets), tuple(stamps))


def _index_fresh(generation: tuple[str, tuple[tuple[int, int] | None, ...]] | None) -> bool:
    """Whether the cached shell was built under *generation* (reads no lock;
    both callers hold ``INDEX_LOCK``)."""
    return CACHED_INDEX_PAYLOAD is not None and (
        generation is None or generation == _INDEX_GENERATION
    )


#: The shell's own size budget.  It was 10 x 1460 bytes (RFC 6928's initial
#: congestion window) while the frontend was a ~14 KB script that painted the
#: map itself and deferred the rest.  The current frontend is one Preact +
#: Tailwind bundle: measured 40,285 B brotli dated 2026-12-13 for the inlined shell
#: on the committed bundle; `make payload-budget` re-derives it,
#: which no longer fits a round trip's initial window and is the price the port
#: was accepted at.  Preact rather than React is most of why it is that small.
#: The number below is the checked ceiling rather than the measurement, so a
#: dependency that doubles the bundle trips the warning instead of growing
#: silently.
_TCP_CWND_BUDGET = 90_000
_log = logging.getLogger("recoverage")


def _check_payload_budget(payload: bytes, bodies: dict[str, bytes] | None = None) -> None:
    """Warn if the inlined index payload exceeds the TCP cwnd budget.

    Measured on the body a modern browser actually receives: the server sends
    the smallest representation the client accepts, and every current browser
    accepts all three, so the served size is the minimum over the three.  That
    is the number that decides whether the shell fits the initial congestion
    window, so it is the number checked here.

    The shell ships as one inlined document so the first paint needs no
    render-blocking subresource request; this is the ratchet that says when that
    document has grown past its budget, naming the exact overage.  See
    ``_TCP_CWND_BUDGET`` for why the number is what it is, and docs/DESIGN.md
    for the measurement.

    Every served encoding is judged, not only the smallest: a client that
    accepts only an over-budget encoding still receives that body, so a
    best-only check lets it pass a regression it never sees.  This matches
    ``tools/payload_budget.py`` and ``tests/test_api.py``'s budget tests,
    which fail on any over-budget encoding.
    """
    # The same bodies the shell is served from, at the same effort, so the
    # measured figure is the one a client receives.  A caller that already
    # holds them passes them in rather than paying a second compression.
    if bodies is None:
        bodies = compress_static_bodies(payload)
    # Refuse a judged set that is not the served set, by name: a variant
    # dropped between compression and this check (or an extra one nobody
    # serves) shrinks the verdict to the bodies that still fit, and indexing
    # SUPPORTED_ENCODINGS then raised a bare KeyError that 500'd the shell
    # instead of naming the encoding the run never measured.  Same count
    # check as tools/payload_budget.py's gate; this one covers the live warn.
    missing = sorted(name for name in SUPPORTED_ENCODINGS if name not in bodies)
    extra = sorted(name for name in bodies if name not in SUPPORTED_ENCODINGS)
    if missing or extra:
        raise ValueError(
            "payload budget judged encodings "
            f"{sorted(bodies)} are not the served cases {sorted(SUPPORTED_ENCODINGS)} "
            f"(missing {missing}, extra {extra}); refusing to judge a partial set"
        )
    # An empty payload or body measured nothing: a degraded shell (missing
    # bundle inlined as "") compresses under the budget precisely because
    # the work was left out, so silence would read as a pass on a workload
    # never run. tools/payload_budget.py refuses such a run outright; the
    # live ratchet warns instead of raising, so this verdict decides
    # nothing rather than passing.
    # A placeholder surviving into the judged payload means the splice did
    # not run on this build: the payload is the template alone, which
    # compresses under budget precisely because the bundles were left out.
    # Same sink as tools/payload_budget.py's refusal; here it is a warning
    # because this check runs on the serving path.
    if not payload or b"<!-- INJECT_CSS -->" in payload or b"<!-- INJECT_JS -->" in payload:
        _log.warning(
            "Inlined index payload budget undecided: empty payload or INJECT placeholder "
            "left in payload (placeholder: %s, payload %d B, bodies %s); "
            "the shell was not measured",
            b"<!-- INJECT_CSS -->" in payload or b"<!-- INJECT_JS -->" in payload,
            len(payload),
            {name: len(bodies[name]) for name in sorted(SUPPORTED_ENCODINGS)},
            extra=_metrics.log_fields(
                event="spa_payload_budget_undecided", payload_bytes=len(payload)
            ),
        )
        return
    if any(not bodies[name] for name in SUPPORTED_ENCODINGS):
        _log.warning(
            "Inlined index payload budget undecided: empty payload/body "
            "(payload %d B, bodies %s); the shell was not measured",
            len(payload),
            {name: len(bodies[name]) for name in sorted(SUPPORTED_ENCODINGS)},
            extra=_metrics.log_fields(
                event="spa_payload_budget_undecided", payload_bytes=len(payload)
            ),
        )
        # No return here: an empty body must not mask an over-budget sibling.
        # The undecided arm above says this run measured nothing for the
        # empty encoding; falling through still names any encoding that DID
        # measure over budget, so a regression in it is not hidden behind
        # the empty one's refusal to decide.
    overs = [
        (name, len(bodies[name]) - _TCP_CWND_BUDGET)
        for name in SUPPORTED_ENCODINGS
        if len(bodies[name]) > _TCP_CWND_BUDGET
    ]
    if not overs:
        return

    over = ", ".join(f"{name} by {excess} bytes" for name, excess in overs)
    _log.warning(
        "Inlined index payload exceeds TCP cwnd budget (%d bytes) for %s"
        " (see docs/DESIGN.md, 'First draw without a render-blocking request')",
        _TCP_CWND_BUDGET,
        over,
        extra=_metrics.log_fields(
            event="spa_payload_over_budget",
            payload_bytes=len(payload),
            budget_bytes=_TCP_CWND_BUDGET,
            over=over,
        ),
    )


def warm_index_cache() -> None:
    """Pre-build the SPA shell payload and every compressed variant.

    ``handle_index`` otherwise pays the asset read + minify + three
    full-strength compressions on the FIRST client's request; the build runs
    outside INDEX_LOCK, so the cost is not lock contention but a first page
    load that waits on it.  ``serve`` runs this from a daemon thread before the
    listener starts so every first hit is a pure lookup.  Failures are logged
    and left lazy: the request path rebuilds whatever is missing.
    """
    global CACHED_INDEX_PAYLOAD
    global _INDEX_GENERATION
    try:
        # The whole build runs under INDEX_LOCK, not just its publication:
        # a herd of cold callers used to build (and compress) the entire
        # shell repeatedly, and the early-return check above the build could
        # not see the winner's payload until its compression finished.
        with INDEX_LOCK:
            # A warm-up over a stale generation (a web-build landed since the
            # last build) rebuilds like a cold one; the freshness check is
            # the generation, not mere presence, so neither a replaced
            # bundle nor a degraded build can stay pinned by the memo.
            generation = _index_generation()
            if _index_fresh(generation) and len(CACHED_INDEX_COMPRESSED) == (
                1 << len(SUPPORTED_ENCODINGS)
            ):
                return
            # The payload build and its budget check compress the shell in
            # every supported encoding; that single compression is also the
            # one the variants below are selected from, so brotli at
            # BROTLI_STATIC_QUALITY runs once per build rather than twice.
            if _build_index_payload is _real_build_index_payload:
                payload, bodies = _build_index_payload_with_bodies(_read_index_payload())
            else:
                payload = _build_index_payload()
                bodies = compress_static_bodies(payload)
            # One key per non-empty subset of the supported encodings, plus "" for
            # the identity response, so a cold first hit from any client is a
            # lookup rather than three full compressions.
            keys = [""]
            for mask in range(1, 1 << len(SUPPORTED_ENCODINGS)):
                subset = [name for i, name in enumerate(SUPPORTED_ENCODINGS) if mask & (1 << i)]
                keys.append(", ".join(subset))
            # Every key picks the smallest of the same three bodies, so the shell is
            # compressed three times for every key rather than once per key, and
            # brotli at BROTLI_STATIC_QUALITY — the most expensive compression in
            # the package, and the one every warm-up used to run four times over —
            # runs once.
            variants: dict[str, _Variant] = {}
            payload_digest = hashlib.sha256(payload).hexdigest()
            for key in keys:
                body, encoding = select_static_variant(bodies, key, payload)
                etag = _index_etag_for_digest(payload_digest, encoding)
                variants[key] = _Variant(body, encoding, etag)
            # Publish payload and variants as one generation: replacing
            # the map wholesale (not ``setdefault`` per key) is what keeps
            # a variant an earlier cold build filed beside the previous
            # payload from surviving beside this payload.  ``handle_index``
            # can win the lock first and file one key; this warm-up then
            # rebuilds because the variant set is incomplete, and a
            # ``setdefault`` kept that key's old-generation body and ETag
            # under the new payload while every other key served the new
            # shell -- two generations under one URL, split by
            # Accept-Encoding, the split ``_STATIC_CACHE``'s stat keying
            # exists to prevent.  Both publish sites hold ``INDEX_LOCK``
            # across the pair, so the replacement is atomic to readers.
            CACHED_INDEX_PAYLOAD = payload
            _INDEX_GENERATION = generation
            CACHED_INDEX_COMPRESSED.clear()
            CACHED_INDEX_COMPRESSED.update(variants)
            if _build_index_payload is _real_build_index_payload:
                # Published above: name this payload's scripts under the
                # policy, from the payload itself (see
                # _register_published_shell_scripts) -- not at build time,
                # where a discarded build could replace the hashes of the
                # shell actually being served.
                _register_published_shell_scripts(payload)
    except Exception:
        _log.warning(
            "SPA shell cache warm-up failed; the first index request builds it instead",
            exc_info=True,
            extra=_metrics.log_fields(event="spa_shell_warmup_failed"),
        )


# ── Routes ─────────────────────────────────────────────────────────


@app.get("/")
@app.get("/index.html")
def handle_index() -> bytes:
    """Serve the SPA shell at ``/`` and ``/index.html``.

    The bundle is inlined rather than linked, so the shell is one request
    with no build-time asset graph to resolve.
    """
    # When token auth is enabled, opening the dashboard as
    # http://host:port/?token=<TOKEN> sets an HttpOnly SameSite cookie so
    # the SPA's own fetch/EventSource calls authenticate without any
    # frontend change.  API clients can use Authorization: Bearer instead.
    # server.set_auth_cookie owns the spelling; Potato Mode calls it too.
    _server.set_auth_cookie()

    global CACHED_INDEX_PAYLOAD
    global _INDEX_GENERATION
    accept_encoding = _header("Accept-Encoding", "")
    key = static_variant_key(accept_encoding)

    # The lock covers the build itself, not just its publication: two cold
    # callers used to build (and compress) the whole shell twice, and the
    # loser's compressed variant was filed under the winner's payload.
    with INDEX_LOCK:
        # Freshness is the asset generation (see _INDEX_GENERATION), not
        # mere presence: a payload built from assets a later web-build
        # replaced — or from a degraded read with a sibling missing — is
        # stale however warm the variant map still looks, and rebuilds
        # below under the new generation.
        generation = _index_generation()
        fresh = _index_fresh(generation)
        cached = CACHED_INDEX_COMPRESSED.get(key)
        if fresh and cached is not None:
            return _finalized_shell(cached)
        # Build the payload only on a cold or stale-generation miss;
        # otherwise compress the cached payload for this (previously
        # unseen) key.  The build's budget check already compressed it in
        # every supported encoding, so the cold path selects this
        # request's body from those same bodies instead of compressing a
        # second time.
        payload_local = CACHED_INDEX_PAYLOAD if fresh else None
        bodies_local: dict[str, bytes] | None = None
        if payload_local is None:
            if _build_index_payload is _real_build_index_payload:
                payload_local, bodies_local = _build_index_payload_with_bodies(
                    _read_index_payload()
                )
            else:
                payload_local = _build_index_payload()
            CACHED_INDEX_PAYLOAD = payload_local
            _INDEX_GENERATION = generation
            # The previous generation's variants name its payload (body and
            # ETag); leaving them filed beside the new payload would serve
            # the old shell under keys this build has not re-filed yet.
            # Both publish sites hold INDEX_LOCK across the pair, so the
            # swap is atomic to readers.
            CACHED_INDEX_COMPRESSED.clear()
            if _build_index_payload is _real_build_index_payload:
                # Published above: name this payload's scripts under the
                # policy, from the payload itself (see
                # _register_published_shell_scripts) -- not at build time,
                # where a discarded build could replace the hashes of the
                # shell actually being served.
                _register_published_shell_scripts(payload_local)
        if bodies_local is not None:
            body, encoding = select_static_variant(bodies_local, accept_encoding, payload_local)
        else:
            body, encoding = compress_static_variants(payload_local, accept_encoding)
        etag = _index_etag(payload_local, encoding)
        CACHED_INDEX_COMPRESSED.setdefault(key, _Variant(body, encoding, etag))
        variant = CACHED_INDEX_COMPRESSED[key]
    return _finalized_shell(variant)


def _finalized_shell(variant: _Variant) -> bytes:
    """Answer a SPA-shell request: 304 when the client's copy is current.

    The shell is built from the package's own assets and memoized under
    their stat generation (see :data:`_INDEX_GENERATION`), so it belongs to
    the same class as the static assets below — but it was served
    ``no-store`` with no validator, which made
    it the one response in the set that a repeat visit could never skip.  Every
    reload re-downloaded the whole shell while the assets answered
    304.  Revalidate instead: the unchanged case now costs a header round trip
    and no body.

    max-age stays off for the reason the static assets document: the URL is not
    content-hashed, so a package upgrade changes the bytes under the same name
    and a long freshness lifetime would pin the browser to an old shell.
    """
    body, encoding, etag = variant
    if _if_none_match_matches(_header("If-None-Match", ""), etag):
        raise _not_modified(etag)
    return _finalized(
        response,
        body,
        "text/html; charset=utf-8",
        encoding,
        ETag=etag,
        Cache_Control=CACHE_REVALIDATE,
    )


# ── Static file serving ────────────────────────────────────────────


def _repo_file_forbidden(reason: str, filepath: str) -> HTTPResponse:
    """Answer a repo-file containment refusal, and write the audit line.

    A 403 here is a client walking out of the served tree, which is the one
    event on a file route an operator cannot reconstruct from anything else:
    the per-request line is DEBUG unless the request was slow, so a scanner
    running ``/src/../../etc/passwd`` left the log saying nothing at all.
    The other two security refusals in the package (a bad ``Host`` header, a
    bad bearer token) each write a line for the same reason.

    The requested path and the peer are escaped: both reach the log straight
    from the request, and a control byte in either would forge entries.
    """
    _log.warning(
        "Refused %s %s: %s (peer %s)",
        _log_safe(request.method),
        _log_safe(filepath),
        reason,
        _log_safe(request.environ.get("REMOTE_ADDR", "") or "unknown"),
        extra=_server.request_log_fields(403),
    )
    return _server.page_or_json_err(
        403,
        "This path leaves the project folder.",
        {
            "error": "Forbidden",
            "detail": "path escapes the project tree",
        },
    )


def _target_file_snapshot(target: str) -> CoverageSnapshot:
    """Resolve a known target and report unreadable coverage without serving a fallback.

    The 404 headline is the static ``Not found`` label the API family
    uses: one spelling of "that row is not there", with the target the
    caller asked for in ``detail`` rather than in the label.
    """
    try:
        known = _server.resolve_targets()
        # `any` over the memoized list with the one probed key folded once,
        # rather than a fresh folded-key set per file request: perf-review's
        # categorical win is eliminating per-request re-derivation, and the
        # target count is the config vocabulary (single digits), so the scan
        # is shorter than building the set it searches.
        wanted = _server.target_key(target)
        if not any(_server.target_key(row["id"]) == wanted for row in known):
            raise _server.page_or_json_err(
                404,
                f"No target named {target}.",
                {"error": "Not found", "detail": f"unknown target {target!r}"},
            )
        return _server.coverage_for(target)
    except CoverageTomlError as exc:
        raise _server.db_unavailable_err(exc) from None


@app.get("/files/<target>/source/<filepath:path>")
def serve_target_source(target: str, filepath: str) -> bytes | HTTPResponse:
    """Serve source beneath this target's configured, project-contained source root."""
    target = _server.path_param(target)
    snapshot = _target_file_snapshot(target)
    filepath = _server.path_param(filepath)
    candidate = _server.contained_source_path(
        _project_dir(), snapshot.paths, snapshot.target, [filepath]
    )
    if candidate is None:
        return _repo_file_forbidden("source path is outside the target tree", filepath)
    return _serve_repo_file(candidate.name, candidate, candidate.parent)


@app.get("/files/<target>/binary")
def serve_target_binary(target: str) -> bytes | HTTPResponse:
    """Serve only this target's configured binary within the serving project."""
    target = _server.path_param(target)
    _target_file_snapshot(target)
    candidate = _server.find_dll_path(target)
    if candidate is None:
        return _server.page_or_json_err(
            404,
            f"The project has no binary for {target}.",
            {
                "error": "Not found",
                "detail": f"target {target!r} has no available binary ([targets.{target}].binary)",
            },
        )
    return _serve_repo_file(candidate.name, candidate, candidate.parent)


@app.get("/src/<filepath:path>")
@app.get("/original/<filepath:path>")
def serve_repo_file(filepath: str) -> bytes | HTTPResponse:
    """Serve one file from the project's ``src/`` or ``original/`` tree.

    *filepath* is the route's ``<filepath:path>``, still percent-encoded;
    it is decoded through :func:`server.path_param` before the containment
    check, which refuses a path that escapes the tree it names.
    """
    prefix = "src" if request.path.startswith("/src/") else "original"
    root = _repo_tree_root(prefix)
    # The capture is the raw, still percent-encoded request path (PEP 3333),
    # so a source file whose name holds a space or a non-ASCII character
    # arrives as "weird%20name.c" and matches no file.  Decoded once, before
    # the containment check below, which then sees the real path — the
    # reverse order would decode after the check had passed.
    filepath = _server.path_param(filepath)
    # A NUL cannot appear in a filename, and os.realpath rejects one with
    # ValueError, so the containment check below would raise and answer a 500
    # with a traceback for a path no filesystem holds.  404 is the honest
    # answer: there is no such file.
    if "\x00" in filepath:
        return _server.page_or_json_err(
            404,
            "A file name cannot hold a NUL byte.",
            {
                "error": "Not found",
                "detail": "no such file: the path holds a NUL byte",
            },
        )
    # The plain-relative rule, the one the C-source reader applies to the same
    # `src/` tree: the resolve check below catches an escaped path either way,
    # but only after the join has already reinterpreted a drive-relative
    # segment as a path of its own, which is the form the rule refuses.
    if not _server.is_plain_relative(PurePath(filepath)):
        return _repo_file_forbidden("not plain-relative", filepath)
    # Defense-in-depth: bottle's static_file string-prefix check does NOT
    # resolve symlinks — a symlink inside src/ pointing outside the tree
    # would pass the root check and serve the target.  Resolve and verify
    # containment ourselves.
    #
    # Re-spelled first, and only here: a macOS tree holds the decomposed form
    # of a name carrying combining marks, the document spells it composed, and
    # the composed path misses a file that is on disk (match_filesystem_spelling).
    # The containment check below then judges the path actually opened, and
    # bottle's own static_file fallback gets the same spelling.
    filepath = _server.match_filesystem_spelling(root, filepath)
    candidate = (root / filepath).resolve()
    if not candidate.is_relative_to(root):
        return _repo_file_forbidden("resolves outside the tree", filepath)
    return _serve_repo_file(filepath, candidate, root)


#: Below this size compression is a loss, not a saving: gzip spends ~20 bytes
#: on framing and builds a dictionary before it emits anything, so a 300-byte
#: header file comes back LARGER compressed than it went in. The `src/` tree is
#: full of exactly that.
_REPO_MIN_COMPRESS_BYTES = 1024

#: Cap for the per-request repo-file read in :func:`_serve_repo_file`: the
#: read is bounded like the binary read in ``server.load_dll`` (stat check
#: plus a capped read through the opened descriptor, ``_MAX_DLL_SIZE + 1``),
#: so a file that grows between the stat and the read — or a hostile project
#: tree carrying a multi-gigabyte ``.json``/``.js`` — is never materialised
#: whole in memory on the request path. Past this bound bottle's
#: ``static_file`` answers instead, which streams from disk.
_REPO_MAX_COMPRESS_BYTES = 16 * 1024 * 1024

#: The suffixes the repo-file route squeezes. The `src/<target>` tree is what
#: the code panes download, whole, when a cell is selected, and it is text:
#: text compresses well under brotli, which is the difference between the
#: pane arriving inside a slow link's first round trip and not.  No ratio is
#: recorded here: no run over a representative source tree backs one, and a
#: figure on one file reads as a verdict on the pane's latency.
#:
#: What is left out is deliberate. Media and archives are already dense, so
#: squeezing them buys little for the CPU, and `/original/<target>.dll`
#: is a multi-megabyte PE the byte panes re-read from disk on every selection:
#: a per-request brotli at that size is the expensive side of the trade, and
#: the one file here that a rebuild replaces under the same path.
_REPO_COMPRESSIBLE = frozenset(
    {
        ".asm",
        ".c",
        ".cc",
        ".cfg",
        ".cmake",
        ".cpp",
        ".css",
        ".csv",
        ".def",
        ".h",
        ".hpp",
        ".html",
        ".inc",
        ".in",
        ".ini",
        ".js",
        ".json",
        ".ld",
        ".map",
        ".md",
        ".py",
        ".rc",
        ".s",
        ".sh",
        ".sql",
        ".textproto",
        ".toml",
        ".ts",
        ".tsx",
        ".txt",
        ".xml",
        ".yaml",
        ".yml",
    }
)


def _serve_repo_file(filepath: str, candidate: Path, root: Path) -> bytes | HTTPResponse:
    """Serve a resolved repo file, compressed when the client can decode it.

    Everything bottle's ``static_file`` already gets right (the 404, Range, the
    undecodable client) still goes to bottle. Only the plain 200 for a text
    file is answered here, and it is answered the way every other body in the
    package is: negotiated, compressed, and validated.

    The *dynamic* compressor, not the precompressed one the shell and the
    static assets use: a repo file is re-read from the project tree on every
    request and a recompile replaces its bytes, so there is nothing to compress
    once and cache. Per-request effort is the honest setting for bytes produced
    per request.
    """

    # A path that resolves inside the tree but names no file there is a 404
    # like every other miss on this route family (the NUL arm in
    # `serve_repo_file`, `_target_file_snapshot`'s files): bottle's
    # `static_file` below would answer a client with a page in place of the
    # `{"error", "code", "detail"}` envelope, and without
    # `Cache-Control: no-store`.  Checked
    # before either arm so the compressible and uncompressed paths answer
    # alike; a file vanishing after this check still falls through to
    # bottle, as the arms below already note.
    if not candidate.is_file():
        return _server.page_or_json_err(
            404,
            f"The project has no file named {filepath}.",
            {
                "error": "Not found",
                "detail": f"no such file: {_log_safe(filepath)}",
            },
        )

    # Bottle answers every case this handler does not compress, and there are
    # three of them: the file is not one it can compress, it is too small to
    # bother, or it vanished between the resolve and the read.  One call, so
    # the root and the escaping are spelled once.
    suffix = candidate.suffix.lower()

    def _uncompressed() -> HTTPResponse:
        # Every arm names its type: bottle's default guesses from the HOST's
        # mime database, so an unlisted suffix arrived as whatever that host
        # thinks it is — `.shtml` as text/html, `.hta` as application/hta,
        # `.php` as application/x-httpd-php — a document/script type for a
        # file this route serves inertly, and one a project tree plants.
        # `_repo_file_type` is the one answer: text/plain except the handful
        # with a narrower inert type, so no suffix this route serves can be
        # guessed into a renderable document by the host.
        # The tag is computed BEFORE bottle sees the file and handed in via
        # `etag=`, because bottle compares `If-None-Match` against the tag it
        # was given (or its own stat tag) and answers 304 itself — stamping a
        # content ETag onto its 200 after the fact can never fire that arm
        # (measured: the stamp landed, the repeat still returned 200 with the
        # whole body).  The hash STREAMS in 64 KiB chunks: `_repo_file_etag`
        # would slurp the whole PE (and its memo retains the bytes, capped at
        # 8 files), while bottle streams the body itself, so this arm keeps
        # neither copy.  The tag is keyed exactly as `_repo_file_etag("")`
        # keys it — `safe_etag("repofile", path, "", sha256)` — so both arms
        # name the same bytes with the same validator.  A file that changes
        # mid-hash (byte count moves off the fstat size) falls back to no tag
        # rather than a tag naming half-old bytes, and Cache-Control/Vary
        # ride in `headers=` so bottle's own 304 (from `If-Modified-Since`
        # too) and its Range 206 carry the same contract.
        etag: str | bool = False
        try:
            digest = hashlib.sha256()
            total = 0
            with candidate.open("rb") as fh:
                size = os.fstat(fh.fileno()).st_size
                while chunk := fh.read(65536):
                    digest.update(chunk)
                    total += len(chunk)
            if total == size:
                etag = _server.safe_etag("repofile", str(candidate), "", digest.hexdigest())
        except OSError as exc:
            # Bottle must not answer with its own weak stat tag for a file
            # whose hash could not be computed: a strong etag we could not
            # mint is no etag.  The missing validator is invisible on the
            # wire, so the failure is named on the log the way the
            # compressed arm below names the same unreadability.
            _log.debug(
                "Repo file %s: no ETag computed (%s: %s); serving without a validator",
                _log_safe(str(candidate)),
                type(exc).__name__,
                _log_safe(str(exc)),
            )
            etag = False
        return static_file(
            filepath,
            root=str(root),
            mimetype=_repo_file_type(suffix),
            etag=etag,
            headers={
                "Cache-Control": CACHE_REVALIDATE,
                "Vary": "Accept-Encoding",
            },
        )

    accept_encoding = _header("Accept-Encoding", "")
    # Parsed once: ``static_variant_key`` re-parses the header, and the
    # etag below folds the same set in, so a compressible pane paid two
    # parses of one header per request.  The variant key names the accepted
    # set exactly, which is what ``_repo_file_etag`` folds in.
    variant_key = static_variant_key(accept_encoding)
    if (
        suffix not in _REPO_COMPRESSIBLE
        or not variant_key
        # A Range request asks for a window of the file ON DISK, which a
        # compressed representation cannot describe; bottle answers it.
        or _header("Range", "") != ""
    ):
        return _uncompressed()
    try:
        # Bounded read through the opened descriptor, mirroring
        # ``server.load_dll``: the read itself is capped at
        # ``_REPO_MAX_COMPRESS_BYTES + 1`` and anything past the bound
        # falls through to bottle's streaming ``static_file``.  The size
        # is read from the opened descriptor (one ``fstat``), not by path:
        # no path stat bounds what a replacement between stat and open
        # can return, and re-resolving the path the open already walked
        # is a second component walk per request.
        with candidate.open("rb") as fh:
            size = os.fstat(fh.fileno()).st_size
            if size < _REPO_MIN_COMPRESS_BYTES or size > _REPO_MAX_COMPRESS_BYTES:
                return _uncompressed()
            raw = fh.read(_REPO_MAX_COMPRESS_BYTES + 1)
        if len(raw) > _REPO_MAX_COMPRESS_BYTES:
            return _uncompressed()
    except OSError as exc:
        # Vanished between the resolve above and the read: bottle's 404; a
        # file already missing at entry took the JSON arm at the top.
        _log.debug(
            "Repo file %s unreadable: %s: %s",
            _log_safe(str(candidate)),
            type(exc).__name__,
            _log_safe(str(exc)),
        )
        return _uncompressed()
    etag = _repo_file_etag(candidate, raw, accept_encoding, variant_key=variant_key)
    if _if_none_match_matches(_header("If-None-Match", ""), etag):
        return _not_modified(etag)
    body, encoding = compress_payload(raw, accept_encoding)
    return _finalized(
        response,
        body,
        _repo_file_type(suffix),
        encoding,
        ETag=etag,
        Cache_Control=CACHE_REVALIDATE,
    )


#: The precise types the handful of suffixes that have one. Everything else on
#: :data:`_REPO_COMPRESSIBLE` is text with no narrower answer, and
#: :func:`_repo_file_type` says so.
#:
#: No ``.html``/``.svg``/``.xml``/``.xhtml`` entry here on purpose: a project
#: file is untrusted input (the coverage document that placed it under
#: ``src/`` is untrusted), and a content type the browser renders as a document
#: gives it the dashboard origin.  ``_INERT_CSP`` in server.py is the second
#: layer (opaque origin, no scripts), but a precise type must not reintroduce
#: the document interpretation that hardening exists to neutralise.  Such a
#: file is served as inert text on both arms of :func:`_serve_repo_file`; a
#: reader who needs the document reads the bytes, not the rendering.
_REPO_EXACT_TYPES = {
    ".css": "text/css; charset=utf-8",
    ".csv": "text/csv; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".map": "application/json; charset=utf-8",
    ".toml": "application/toml; charset=utf-8",
}


def _repo_file_type(suffix: str) -> str:
    """The Content-Type for a served repo file, from the suffix alone.

    NOT ``mimetypes.guess_type``: that answers from the HOST's database, so
    the same ``.c`` file is ``text/plain`` under Linux's ``/etc/mime.types``,
    whatever the Windows registry has registered for ``.c``, and nothing at
    all for ``.def``/``.inc``/``.asm`` on a host that ships no such entry.  A
    pane's file therefore arrived with a different header per machine, and a
    compressed TEXT file with no guess fell through to
    ``application/octet-stream``, which is the one answer that says "download
    me" for a body this route had just decided was text.

    The type follows :data:`_REPO_COMPRESSIBLE`, the set that already answers
    "is this file text", so the header and the compression decision cannot
    disagree, and a suffix that reaches here without a narrower answer is
    served as the text it is.
    """
    return _REPO_EXACT_TYPES.get(suffix, "text/plain; charset=utf-8")


def _repo_file_etag(
    candidate: Path, raw: bytes, accept_encoding: str, *, variant_key: str | None = None
) -> str:
    """Strong validator for a repo file: its bytes and its representation.

    Hashed from the CONTENT rather than from the stat, because the stat is not
    a version: a rebuild can write a source file of the same length, and two
    writes inside one filesystem timestamp tick leave the mtime the same too,
    so a stat-derived tag answers 304 for a body the pane would then render
    from a copy the client still holds. The hash is computed once per opened
    file and reused until those bytes change, so a later selection of the same
    file does not hash the body again. The read still happens: the response is
    the file, and the cached validator is kept only while the bytes match.

    The accepted-encoding KEY is folded in rather than the chosen encoding, for
    the reason :func:`_asset_etag` gives: one file compressed two ways is two
    bodies, and a strong validator must not match across them. The key is a
    function of the same header that picks the encoding, so it separates every
    pair of bodies the two could ever differ over.
    """
    return _opened_file_etag(
        str(candidate),
        variant_key if variant_key is not None else static_variant_key(accept_encoding),
        raw,
    )


# Compressed static assets, memoized per (filename, accepted-encoding set).
# These files ship with the package and cannot change under a running server,
# so the compression is paid once per set and every later hit is a dict lookup
# — which is why this uses the precompressed path (maximum effort on every
# accepted encoding, smallest body wins) rather than the dynamic one.  The
# effort level is a size choice paid once per set, not a measured verdict:
# no saved run over the built bundle ranks q=11 against a lower quality, and
# `tools/payload_budget.py` is the rerunnable size reading.
#
# static_file served these raw.  The set is what the shell links beside
# itself; their sizes and brotli ratios move with every web build, so no
# figure is recorded here -- tools/payload_budget.py measures the inlined
# shell and `make payload-budget` is the rerunnable reading.
#
# Each entry carries a strong ETag next to the body.  CACHE_REVALIDATE alone
# ("no-cache") forces the browser back on every load, and with no validator to
# compare, the only answer is to re-send the whole compressed body: a repeat
# visit to the dashboard re-downloaded them.  With the ETag those repeat visits
# answer 304: no body, no decompression, no parse.
# max-age is deliberately NOT raised — the URLs are not content-hashed, so a
# package upgrade changes the bytes under the same name and a long-lived
# freshness lifetime would pin the browser to old JS.  Revalidate cheaply
# instead of guessing.
#: ``(filename, accepted-encoding key, file stat)`` ->
#: ``_Variant(body, encoding, etag)``.  The accepted-encoding key is the
#: whole accepted set, not one token, so with the per-filename purge below
#: the map is bounded by (route-matched filename) x
#: (server.static_variant_key spellings).  The stat rides in the key for
#: the same reason the identity arm below keys on it: without it an
#: in-place replacement of the asset (a `make web-build` while the server
#: runs) left the compressed arm serving the old body under the old ETag
#: for the life of the process while the identity arm served the new
#: bytes — two generations under one URL, split by Accept-Encoding.  The
#: encoding rides with the entry because the choice is made per accepted
#: set, not once per file: it is what Content-Encoding must name, and the
#: cache hit path needs it just as much as the build path.
_STATIC_CACHE: dict[tuple[str, str, tuple[int, int]], _Variant] = {}
_STATIC_LOCK = threading.Lock()

#: Hard ceilings beside the per-filename prune at each publish.  The prune
#: keeps one entry per (filename, variant) only on the arm that publishes
#: next, so a filename replaced and never requested again — or a stat many
#: rebuilds old, stranded by a peer that always won the race — stays filed
#: for the life of the process, one stale compressed body per stranded
#: stat.  Past the ceiling the oldest entry goes first, under the same
#: lock that files it, so the bound holds however the churn interleaves.
#: Eight routed filenames times the eight accepted-encoding spellings is
#: the steady-state count the prune already targets; the ceiling only ever
#: trims the stranded tail.
_STATIC_CACHE_MAX = 128
_IDENTITY_ETAG_MAX = 64
_UNREADABLE_ASSET_WARNED_MAX = 64

#: ``(filename, stat)`` -> identity ETag for the no-shared-encoding arm.  The
#: packaged bytes are immutable within a process (they ship with the wheel),
#: so the tag is rebuilt only when the file's stat moves — the same
#: stat-keying ``_OPENED_FILE_ETAGS`` and the binary memos use.  Without it
#: every identity/`Accept-Encoding`-less request re-read and re-hashed the
#: whole bundle only to compare one tag, and a changed file still re-tags
#: because the stat is its key.  Keyed by filename too, so the map is bounded
#: by the route's fixed filename set.
_IDENTITY_ETAGS: dict[tuple[str, Any], str] = {}

#: ``(filename, error type)`` already warned about in :func:`_unreadable_asset`.
#: A missing packaged asset is a packaging defect, not a per-request event:
#: every page load for every client repeats the same read and fail, and a
#: WARNING per attempt is the per-poll log flood /api/health's transition
#: logging exists to stop.  The closed route filename set bounds the map, and
#: a NEW error type for the same file (a permission change, say) is a new
#: failure and logs again.  Cleared under ``_STATIC_LOCK`` whenever an asset
#: is served, so a healed file that breaks again logs again too.
_UNREADABLE_ASSET_WARNED: dict[tuple[str, str], None] = {}

_STATIC_TYPES = {
    ".js": "application/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".svg": "image/svg+xml",
    ".woff2": "font/woff2",
}

#: The same types keyed by the route's closed filename set, so a hit pays
#: one dict lookup rather than a PurePosixPath parse plus a suffix lookup.
_STATIC_TYPE_BY_NAME = {
    "app.js": _STATIC_TYPES[".js"],
    "style.css": _STATIC_TYPES[".css"],
    "print.css": _STATIC_TYPES[".css"],
    "favicon.svg": _STATIC_TYPES[".svg"],
    "og-image.svg": _STATIC_TYPES[".svg"],
    "highlight.js": _STATIC_TYPES[".js"],
    "archivo.woff2": _STATIC_TYPES[".woff2"],
    "archivo-ext.woff2": _STATIC_TYPES[".woff2"],
    "archivo-display.woff2": _STATIC_TYPES[".woff2"],
    "archivo-display-ext.woff2": _STATIC_TYPES[".woff2"],
    "national-park.woff2": _STATIC_TYPES[".woff2"],
    "national-park-ext.woff2": _STATIC_TYPES[".woff2"],
    "jetbrains-mono.woff2": _STATIC_TYPES[".woff2"],
    "jetbrains-mono-ext.woff2": _STATIC_TYPES[".woff2"],
}


def _asset_etag(filename: str, encoding: str, raw: bytes) -> str:
    """Strong validator for a static asset, from its bytes and its encoding.

    The encoding is part of the tag because it is part of the representation:
    one file compressed as brotli and as zstd is two different bodies, and a
    strong validator must not match across them.  Vary: Accept-Encoding keeps
    shared caches from mixing them; this keeps client caches honest too.
    """
    return safe_etag("static", filename, encoding, hashlib.sha256(raw).hexdigest())


def _not_modified(etag: str, cache_control: str = CACHE_REVALIDATE) -> HTTPResponse:
    return HTTPResponse(
        status=304,
        headers={"ETag": etag, "Vary": "Accept-Encoding", "Cache-Control": cache_control},
    )


def _unreadable_asset(filename: str, exc: OSError) -> HTTPResponse:
    # Missing/unreadable asset: log it (once per failure, see
    # _UNREADABLE_ASSET_WARNED) and let bottle produce the 404, don't 500.
    key = (filename, type(exc).__name__)
    with _STATIC_LOCK:
        first = key not in _UNREADABLE_ASSET_WARNED
        _metrics.evict_oldest(_UNREADABLE_ASSET_WARNED, _UNREADABLE_ASSET_WARNED_MAX)
        _UNREADABLE_ASSET_WARNED[key] = None
    if first:
        _log.warning(
            "Static asset %s unreadable: %s: %s",
            _log_safe(filename),
            type(exc).__name__,
            _log_safe(str(exc)),
            extra=_server.request_log_fields(404),
        )
    return static_file(filename, root=str(assets_dir()))


def _note_asset_served(filename: str) -> None:
    """Forget which failures ``filename`` already warned about.

    A served asset has healed: the next unreadable read is a NEW failure
    after a working interval, and logging it again is one line per
    transition, not one per request.  Called on the success arms of
    :func:`serve_static_asset` only; the identity arm's ``HTTPResponse``
    return is bottle's own 404/304 spelling, so it does not clear.
    """
    with _STATIC_LOCK:
        for key in [key for key in _UNREADABLE_ASSET_WARNED if key[0] == filename]:
            del _UNREADABLE_ASSET_WARNED[key]


@app.get(
    "/<filename:re:(?:app\\.js|style\\.css|print\\.css|favicon\\.svg|og-image\\.svg|highlight\\.js"
    "|(?:archivo|archivo-display|national-park|jetbrains-mono)(?:-ext)?\\.woff2)>"
)
def serve_static_asset(filename: str) -> bytes | HTTPResponse:
    """Serve a packaged static asset (``app.js``, ``style.css``, the fonts).

    ``no-cache`` with a strong ``ETag``, negotiated against the encodings the
    client accepts; a font is already compressed and is served as the file.
    The standalone URLs (``app.js``/``style.css`` when a client asks for them
    directly, ``highlight.js``, the fonts, ``favicon.svg``) carry a one-hour
    freshness lifetime on top of the same ETag (``CACHE_SHORT_LIVED``): they
    are fetched on first use, not on the critical path, so a repeat pane or
    page load answers from cache with no round trip, and a deploy still
    lands within the hour. The inlined shell itself keeps ``no-cache``.
    """
    accept_encoding = _header("Accept-Encoding", "")
    # A woff2 font is already brotli inside, and compressing it again made it
    # larger, so it is always served as the file it is.
    precompressed = filename.endswith(".woff2")
    variant_key = "" if precompressed else static_variant_key(accept_encoding)
    if not variant_key:
        # No shared encoding: hand off to bottle, which still does Range and
        # If-Modified-Since on the raw file.  The validator is minted here
        # rather than left to bottle, which sends neither ETag nor
        # Cache-Control: the documented contract for these assets is
        # `no-cache` with a strong ETag, and a client that negotiates no
        # shared encoding (or sends `identity`, which `accepted_encodings`
        # counts as accepting nothing) got heuristic freshness instead of a
        # revalidate.  `identity` is the tag's encoding, because the raw file
        # is the representation those clients are being served.
        path = assets_dir() / filename
        try:
            stamp = path.stat()
        except OSError as exc:
            return _unreadable_asset(filename, exc)
        key = (filename, (stamp.st_mtime_ns, stamp.st_size))
        with _STATIC_LOCK:
            etag = _IDENTITY_ETAGS.get(key)
        if etag is None:
            # Re-read under the stamp: read the bytes, then re-stat, and file
            # the tag only when the stat still names the bytes read.  Filing
            # pre-rewrite bytes under the post-rewrite stamp served a 304 for
            # content the client never had.
            identity_bytes: bytes | None = None
            for _attempt in range(3):
                try:
                    # `stamp` (formerly ``before``) is the stat above: this
                    # comes first call, or `after` of the attempt that just
                    # failed the equality check.  A second stat of the same
                    # instant named the same fields the first read returned.
                    identity_bytes = path.read_bytes()
                    after = path.stat()
                except OSError as exc:
                    return _unreadable_asset(filename, exc)
                if (stamp.st_mtime_ns, stamp.st_size) == (after.st_mtime_ns, after.st_size):
                    stamp = after
                    break
                stamp = after
                identity_bytes = None
            if identity_bytes is None:
                return _unreadable_asset(
                    filename,
                    OSError(f"{filename} changed while its ETag was being computed"),
                )
            key = (filename, (stamp.st_mtime_ns, stamp.st_size))
            etag = _asset_etag(filename, "identity", identity_bytes)
            with _STATIC_LOCK:
                # Bounded by the route's filenames x stats seen; a rebuild's
                # new stat supersedes the old entry for that filename.  A
                # peer that read the NEWER stat and published first must not
                # be evicted by this older build landing second: the entry
                # kept is the newest stat seen for the filename, and this
                # caller adopts that tag, because ``static_file`` below
                # re-reads the file at response time -- filing (or serving)
                # the older tag would pair the new body with the old
                # validator, and a client cache would hold the new bytes
                # under a tag a later revert to the old bytes then matches
                # with a 304.
                newer = [k for k in _IDENTITY_ETAGS if k[0] == filename and k[1][0] > key[1][0]]
                if newer:
                    etag = _IDENTITY_ETAGS[max(newer, key=lambda k: k[1][0])]
                else:
                    for stale in [k for k in _IDENTITY_ETAGS if k[0] == filename]:
                        del _IDENTITY_ETAGS[stale]
                    _metrics.evict_oldest(_IDENTITY_ETAGS, _IDENTITY_ETAG_MAX)
                    _IDENTITY_ETAGS[key] = etag
        if _if_none_match_matches(_header("If-None-Match", ""), etag):
            return _not_modified(etag, CACHE_SHORT_LIVED)
        # The stdlib `mimetypes` table has no entry for woff2, so bottle's
        # guess would send the font with no Content-Type at all, and
        # `mimetype="auto"` does the same for every route file: bottle guesses
        # from the name and a miss is its bare `"auto"` sentinel on the wire.
        # The route's names are closed, so name the type from the same table
        # the compressed arm reads on every arm.  By name, not by suffix: the
        # closed-set table exists so this arm pays no Path parse for a type
        # the filename already names, on the arm every encoding-less
        # request takes.  No timing figure is recorded: a microsecond
        # comparison without a saved run reads as a verdict none backs.
        raw = static_file(
            filename,
            root=str(assets_dir()),
            mimetype=_STATIC_TYPE_BY_NAME[filename],
        )
        if not isinstance(raw, HTTPResponse):
            _note_asset_served(filename)
        if isinstance(raw, HTTPResponse):
            raw.set_header("Cache-Control", CACHE_SHORT_LIVED)
            raw.set_header("ETag", etag)
            raw.set_header("Vary", "Accept-Encoding")
        return raw

    path = assets_dir() / filename
    try:
        stamp = path.stat()
    except OSError as exc:
        return _unreadable_asset(filename, exc)
    key = (filename, variant_key, (stamp.st_mtime_ns, stamp.st_size))
    with _STATIC_LOCK:
        entry = _STATIC_CACHE.get(key)
    if entry is None:
        # Re-read under the stamp, as the identity arm does: file the
        # variant under the stat that still names the bytes read, so a
        # replacement landing between the stat above and this read cannot
        # be filed under the old stat (nor old bytes under the new one).
        raw: bytes | None = None
        for _attempt in range(3):
            try:
                raw = path.read_bytes()
                after = path.stat()
            except OSError as exc:
                return _unreadable_asset(filename, exc)
            if (stamp.st_mtime_ns, stamp.st_size) == (after.st_mtime_ns, after.st_size):
                stamp = after
                break
            stamp = after
            raw = None
        if raw is None:
            return _unreadable_asset(
                filename,
                OSError(f"{filename} changed while its variant was being built"),
            )
        key = (filename, variant_key, (stamp.st_mtime_ns, stamp.st_size))
        # The variant key IS the accepted set, spelled in SUPPORTED_ENCODINGS
        # order (server.static_variant_key): feeding it back as the header
        # selects the same bodies without re-parsing the client's header.
        body, encoding = compress_static_variants(raw, variant_key)
        # A racing thread may already have filled this key; keep whichever
        # landed first so every client sees one body under one ETag.  A
        # stat change supersedes this filename's older variants, as the
        # identity arm purges its stale tags: without the purge the map
        # would grow by one entry per asset replacement.
        with _STATIC_LOCK:
            entry = _STATIC_CACHE.get(key)
            if entry is None:
                # A peer that read a NEWER stat and published first wins
                # over this older build landing second, as on the identity
                # arm: evicting its entry here filed the superseded stat
                # and forced the next request to rebuild the variant the
                # peer already built.  Serve the peer's variant instead;
                # its body and tag are one generation.
                newer = [
                    k
                    for k in _STATIC_CACHE
                    if k[0] == filename and k[1] == variant_key and k[2][0] > key[2][0]
                ]
                if newer:
                    entry = _STATIC_CACHE[max(newer, key=lambda k: k[2][0])]
                else:
                    for stale in [
                        k
                        for k in _STATIC_CACHE
                        if k[0] == filename and k[1] == variant_key and k != key
                    ]:
                        del _STATIC_CACHE[stale]
                    _metrics.evict_oldest(_STATIC_CACHE, _STATIC_CACHE_MAX)
                    entry = _STATIC_CACHE[key] = _Variant(
                        body, encoding, _asset_etag(filename, encoding, raw)
                    )

    _note_asset_served(filename)
    body, encoding, etag = entry
    if _if_none_match_matches(_header("If-None-Match", ""), etag):
        return _not_modified(etag, CACHE_SHORT_LIVED)

    content_type = _STATIC_TYPE_BY_NAME[filename]
    return _finalized(
        response, body, content_type, encoding, ETag=etag, Cache_Control=CACHE_SHORT_LIVED
    )
