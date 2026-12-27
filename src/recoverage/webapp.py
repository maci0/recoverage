"""Composition root — the fully wired Bottle application.

``recoverage.server`` only defines the shared ``app`` (hooks, auth, error
handlers, and the CORS preflight catch-all); ``recoverage.api``,
``recoverage.ui`` and ``recoverage.potato`` mount their routes on it at import
time.  Those three imports live HERE, not at the bottom of server.py, so the
dependency graph stays one-directional:

    config ← _paths ← server ← disasm ← {api, potato, ui} ← webapp ← cli

The three route modules import each other NEVER: they share the kernel in
``server``, and the one relationship between two of them (api's rebuild
invalidation drops potato's grid memo) is registered below rather than
imported, because same-level edges are invisible to the level table in
``tests/test_import_graph.py``.

``disasm`` sits one level below the route modules, not beside them: it is a
pure capability (availability probe, thread-local ``Cs``, per-slice memo) that
reaches UP into ``server`` for the DLL byte cache.  It holds no route and
imports none of them, which ``tests/test_import_graph.py`` pins as a named
exception so a second capability module cannot spread the same reach.

``regen`` (an in-process coverage regeneration wrapper that imports
``config`` lazily, from inside its one write-path check) is a leaf both ``api``
and ``cli`` import; rebrew's heavy imports
stay off the dashboard's start path.  ``cli`` imports ``api`` and ``ui``
directly as well as through here, for their startup hooks
(``_ensure_db_watcher``, ``warm_index_cache``) — those run after this module is
imported, so they add no edge back into the composition root.

Import this module (or run the CLI) whenever you need an app with every
route registered; importing bare ``recoverage.server`` yields a routeless app.
"""

from __future__ import annotations

import threading
lazy from typing import Any

lazy import bottle

import recoverage.api as _api  # mounts /api/* routes on server.app
import recoverage.potato as _potato  # mounts /potato on server.app
import recoverage.ui  # mounts /files, /src, /original and static routes
from recoverage.config import RecoError
from recoverage.logging_setup import log_safe as _log_safe
from recoverage.server import (
    app,
    csp_for_path,
    dashboard_csp,
    html_error,
    json_err,
    request,
    wants_page,
)

__all__ = ["RecoError", "app"]

# api owns the one cache-invalidation entry point every rebuild path calls,
# and potato owns the grid memo it drops; the two are wired together here so
# neither route module has to import the other. Dropping the memo on a
# rebuild is correctness (a stale grid under a new snapshot), not a measured
# saving: no wall-clock figure is recorded for the warm-render memo and no
# gate reads one. The pin for this wiring in tests/test_potato.py counts
# work (a rebuilt grid), which decides whether the drop still happens --
# never that it is fast.
_api.register_cache_invalidator(_potato.clear_cells_cache)
_api.register_shell_probe(recoverage.ui.shell_asset_status)

_CATCHALL_METHODS = frozenset({"GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"})


_CATCHALL_RULE = "<path:path>"


def _build_method_probe(routes: list[bottle.Route]) -> bottle.Router:
    """A second router holding *routes*, for asking which verbs a path takes.

    The catch-alls below (and the CORS preflight in ``server``) make every
    path "routable", so bottle's own router never reaches its 404/405
    verdict.  This probe replays the real routes through bottle's matcher —
    the authority on wildcard syntax, filters, and the Allow header — so the
    answer cannot drift from the routing that actually serves requests.
    Catch-all rules are excluded: including them would make the probe match
    every path on every verb and never raise 405 (the snapshot built at
    import never saw them because it ran before they registered; the lazy
    rebuild must exclude them explicitly).
    """
    probe = bottle.Router()
    for route in routes:
        # Every catch-all (`<path:path>`) on a catch-all verb is dropped:
        # each matches every path, so bottle answers the first of them for
        # every mismatch and hides the real 404/405. The callbacks are
        # identified by rule and verb set, not by function, so a
        # host-mounted catch-all is excluded the same way; a
        # ``<path:path>`` route on a verb outside the catch-all set (a
        # host's TRACE handler) stays, because it is a real route the
        # probe must answer for.
        if route.rule == _CATCHALL_RULE and {route.method} <= _CATCHALL_METHODS:
            continue
        declared = route.method
        for method in [declared] if isinstance(declared, str) else declared:
            probe.add(route.rule, method, route.callback, None)
    return probe


# Built lazily on first use rather than at import: a snapshot taken here
# froze the route list at composition time, so any route registered after
# this module imported (a WSGI host mounting additional routes on the
# shared app, a test registering a fixture route) was invisible to the
# probe and answered 404 where the real router serves it, or dropped its
# verbs from a 405's Allow.  ``_METHOD_PROBE_ROUTES`` is the route tuple the
# built probe was taken from; a mismatch rebuilds it, so the probe tracks
# registrations whenever they happen.  Comparing the tuple itself, not its
# length, is what makes a remove-then-add swap (same count, different set)
# rebuild: a count alone read the swapped-in route as unseen and kept
# answering for the route it replaced.  The rebuild swaps the whole
# router object, which is atomic under the GIL like the documents memos'
# tuple swaps, so a concurrent reader holds one whole probe or the next,
# never a half-built one (the build itself runs to completion before the
# swap).
_METHOD_PROBE: bottle.Router | None = None
_METHOD_PROBE_ROUTES: tuple[object, ...] = ()

# Serializes the lazy probe build below. Without it two request threads
# cold-starting the probe both build, and a builder's two separate global
# stores could be observed torn by a reader (see _method_probe). The lock
# is taken also on the hit path so the read of the pair is one critical
# section; a route registration is not under this lock (bottle owns
# ``app.routes``), so the pre-build snapshot still decides staleness.
_METHOD_PROBE_LOCK = threading.Lock()


def _method_probe() -> bottle.Router:
    global _METHOD_PROBE, _METHOD_PROBE_ROUTES
    # One lock around the check, the build and the publish: the two
    # globals are a pair (probe, routes it was built from), and
    # storing/reading them separately let a reader pair a stale probe
    # with a fresh route tuple -- ``probe = _METHOD_PROBE`` read before a
    # concurrent rebuild, ``_METHOD_PROBE_ROUTES`` read after it, the
    # comparison passed on the new tuple and the old probe was returned,
    # answering 404/405 for a route the real router serves. GIL atomicity
    # of each store does not make the pair atomic. The stale-pair
    # interleaving is pinned by TestMethodProbePublicationIsAtomic.
    with _METHOD_PROBE_LOCK:
        probe = _METHOD_PROBE
        if probe is not None and tuple(app.routes) == _METHOD_PROBE_ROUTES:
            return probe
        routes = list(app.routes)
        built = _build_method_probe(routes)
        _METHOD_PROBE = built
        _METHOD_PROBE_ROUTES = tuple(routes)
        return built


def _allowed_methods(path: str) -> list[str]:
    """Verbs *path* accepts on the real routes, or ``[]`` when none match it.

    OPTIONS is dropped: the CORS preflight catch-all matches every path, so
    keeping it would put OPTIONS in the Allow of a URL that does not exist.
    HEAD is added alongside GET because the server really does dispatch it,
    while bottle's own router reports only the verbs a rule declares.
    """
    try:
        _method_probe().match({"REQUEST_METHOD": request.method, "PATH_INFO": path})
    except bottle.HTTPError as exc:
        if exc.status_code != 405:
            return []
        allow = exc.headers.get("Allow", "")
        methods = {m for m in (part.strip() for part in allow.split(",")) if m and m != "OPTIONS"}
        if "GET" in methods:
            methods.add("HEAD")
        return sorted(methods)
    return []


def _method_not_allowed(allow: list[str] | None = None) -> Any:
    """The shared 405 body: the verb, the path, and the verbs that do work."""
    if allow is None:
        allow = _allowed_methods(request.path)
    return json_err(
        405,
        {
            "error": "Method not allowed",
            "detail": f"{_log_safe(request.method)} is not allowed on "
            f"{_log_safe(request.path)}; allowed: {', '.join(allow) or 'none'}",
        },
        **({"Allow": ", ".join(allow)} if allow else {}),
    )


def _not_found() -> Any:
    """The 404 both misses answer: a page for a browser, else the JSON body."""
    if wants_page() and csp_for_path(request.path) == dashboard_csp():
        return html_error(404, f"No page at {_log_safe(request.path)}.")
    return json_err(
        404,
        {
            "error": "Not found",
            "detail": f"no such endpoint: {_log_safe(request.path)}",
        },
    )


# Registered LAST (after api+ui above), this fallback keeps unmatched paths a
# 404.  Without it, the CORS preflight catch-all in server.py — the only rule
# matching every path — makes bottle answer unknown GETs/POSTs with "405
# Method Not Allowed", which wrongly asserts the resource exists.
@app.route("<path:path>", method=["GET", "POST", "PUT", "DELETE", "PATCH"])
def _unmatched_route(path: str) -> Any:
    # Answering every miss with 404 also swallows the verb: `POST /api/health`
    # and `GET /api/regen` name resources that DO exist, so a client
    # branching on 404 (stop, drop the resource) against 405 (use another
    # verb) is mis-told either way.  A verb the catch-all does not list never
    # reaches it at all, so the two error handlers below cover that half.
    allow = _allowed_methods(request.path)
    if allow:
        return _method_not_allowed(allow)
    return _not_found()


# A verb outside the catch-all's list (OPTIONS aside, which the preflight rule
# owns) is rejected by bottle's router before any handler runs, so it lands on
# bottle's HTML error page.  /api/* consumers get the JSON envelope every other
# failure uses; browser paths keep the HTML page.
def _api_error(status: int, error: Any) -> Any:
    if not request.path.startswith("/api/"):
        # A browser path, so the answer is the accessible HTML page, not
        # Bottle's default: that page names no language, carries no <main>
        # landmark and prints the path unescaped (server.html_error).
        if status == 405:
            allow = _allowed_methods(request.path)
            detail = (
                f"{_log_safe(request.method)} is not allowed on "
                f"{_log_safe(request.path)}. Allowed: {', '.join(allow) or 'none'}."
            )
        else:
            detail = f"No page at {_log_safe(request.path)}."
        return html_error(status, detail)
    return _method_not_allowed() if status == 405 else _not_found()


@app.error(405)
def _handle_method_not_allowed(error: Any) -> Any:
    return _api_error(405, error)


@app.error(404)
def _handle_not_found(error: Any) -> Any:
    return _api_error(404, error)
