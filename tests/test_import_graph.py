"""The in-package import graph must stay acyclic and one-directional.

``recoverage.__init__`` carries the module map and ``recoverage.webapp`` draws
the graph, but prose drifts: this pins the shape those two describe, so a new
module has to declare where it sits and a new import that points the wrong way
fails instead of quietly layering the package the other direction.

Two rules, off one source of truth:

- every edge runs from a module at or above its dependency's level
  (:data:`_LEVELS`), so nothing below the transport imports a route module;
- the graph is acyclic.

A third pins the prose to the graph: every module in :data:`_LEVELS` is named
in the module map ``recoverage.__init__`` carries, so the map cannot fall
behind the level table.  A fourth covers the edges the level rule cannot see:
the route modules share one level, so a route importing its sibling passes
every level assertion while reaching into another route's state.

:data:`_LEVEL_ORDER_EXCEPTIONS` is the escape hatch and is meant to stay empty.
``disasm`` sits below the route modules and reaches up into ``server`` for the
DLL byte cache; :data:`_CAPABILITY_MODULES` names that band explicitly rather
than hiding the reach in the level numbers, so a SECOND capability module
reaching up the same way is a visible addition instead of a silent one.
"""

from __future__ import annotations

import ast
from collections.abc import Iterator
from pathlib import Path

import pytest

from recoverage import server, webapp

_PACKAGE = "recoverage"
_SRC = Path(__file__).resolve().parent.parent / "src" / _PACKAGE

#: Layer index per module: 0 is a leaf, higher numbers may import lower ones.
_LEVELS: dict[str, int] = {
    "__init__": 0,
    "clock": 0,
    "config": 0,
    "devserver": 0,
    "logging_setup": 0,
    "metrics": 0,
    "regen": 0,
    "status_colors": 0,
    "logfmt": 0,
    "_paths": 1,
    "documents": 1,
    "backup": 1,
    "server": 2,
    "reporting": 0,
    "logfmt": 0,
    "disasm": 3,
    "api": 4,
    "potato": 4,
    "ui": 4,
    "webapp": 5,
    "cli": 6,
    "ops": 6,
    "clispec": 0,
    "__main__": 7,
}

#: Edges that point the wrong way, and why each is allowed to.  Empty today;
#: a new entry is a deliberate layering decision that says so in its reason.
_LEVEL_ORDER_EXCEPTIONS: dict[tuple[str, str], str] = {}

#: The route modules, all at one level.  A same-level edge between two of them
#: is a route reaching into a sibling route's state, and the level assertion
#: above cannot see it (``4 >= 4`` holds).  Cross-route wiring belongs to the
#: composition root, which imports them all: ``webapp.register_...`` is how
#: ``api`` drops ``potato``'s grid memo on a rebuild.
_ROUTE_MODULES = frozenset({"api", "potato", "ui"})

#: Pure capability modules: one concern each, no routes, no app wiring.  They
#: may reach into the shared kernel below them, and that is the only upward
#: edge they get — importing a route module would invert the graph.
_CAPABILITY_MODULES = frozenset({"disasm"})

#: What a capability module may reach up into.  ``server`` owns the DLL byte
#: cache, the schema check and the compressor handles, so a capability that
#: needs one of those reads it from there.  ``config`` owns the error base
#: (``RecoError``) every capability exception derives from, and ``metrics`` is
#: a leaf (level 0) with no in-package deps, so reaching either is not an
#: upward edge at all.
_CAPABILITY_ALLOWED_UP = frozenset({"config", "server", "metrics"})

#: Names ``recoverage/__init__.py`` defines; every other ``from recoverage
#: import X`` is a submodule import, not a name.
_PACKAGE_EXPORTS = frozenset(
    {
        "__version__",
        "RecoError",
        "ConfigError",
        "BackupError",
        "CapstoneUnavailableError",
        "LOOPBACK_HOSTS",
        "MissingAssetError",
        "ConflictError",
        "InvalidRequestError",
        "NotFoundError",
        "OpsError",
        "RegenBusyError",
        "RegenError",
        "RequestBodyError",
        "RequestBodyMalformedError",
        "RequestBodyTooLargeError",
        "SourceRefusedError",
        "app",
        "configure_security",
        "configure_startup",
        "cors_allowed_origins",
        "cors_enabled",
        "allowed_hosts",
        "startup_config",
    }
)

#: The public library surface lives in ``recoverage/__init__.py`` and reaches
#: the composition root and the error base only lazily, through
#: ``__getattr__`` at first access.  A lazy import inside the getter still
#: names the target module to the AST walk below, but it is not a static
#: edge: the package stays importable (and the level table stays meaningful)
#: without Bottle or Rebrew.  The exception names every lazy target.
_LAZY_PACKAGE_EXPORTS = frozenset(
    {"backup", "config", "disasm", "ops", "regen", "server", "ui", "webapp"}
)

#: The package docstring, read once for the ~20 parametrized map claims below
#: instead of once per module.
_PACKAGE_DOC = (_SRC / "__init__.py").read_text(encoding="utf-8")


def _in_package_imports(path: Path) -> set[str]:
    """Modules under test that *path* imports, at any nesting depth.

    Function-local imports count: the CLI reaches for ``api`` and ``ui`` inside
    command bodies, and a wrong-direction import hidden in a function body is
    the same edge as one at the top.
    """
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    found: set[str] = set()
    # Bare-package bindings (`import recoverage [as rc]`) resolve through
    # attribute uses anywhere in the file. Both halves are collected in
    # this one walk -- bindings here, uses as (bound name, attr) pairs --
    # and resolved after it, rather than re-walking the whole tree once per
    # bare import (the old inner `ast.walk(tree)` paid a full-tree traversal
    # per binding, so K bare imports cost K walks).
    bare_bindings: set[str] = set()
    bare_uses: set[tuple[str, str]] = set()
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Attribute)
            and isinstance(node.value, ast.Name)
            and node.attr in _LEVELS
        ):
            bare_uses.add((node.value.id, node.attr))
        if isinstance(node, ast.ImportFrom):
            if node.level:
                # A relative import is invisible to the absolute-name rules
                # below, so `from . import server` in a route module passed
                # every level and sibling check while importing exactly what
                # those checks exist to refuse. One dots up means the
                # package; further dots leave it.
                if node.level == 1:
                    if node.module:
                        # `from .potato import x`: module is "potato", the
                        # submodule itself. `from .recoverage.potato ...`
                        # would be a package-prefixed spelling of the same.
                        head = node.module.split(".")
                        found.add(head[1] if len(head) >= 2 and head[0] == _PACKAGE else head[0])
                    else:
                        found.update(
                            name.name for name in node.names if name.name not in _PACKAGE_EXPORTS
                        )
                continue
            if not node.module:
                continue
            head = node.module.split(".")
            if len(head) >= 2 and head[0] == _PACKAGE:
                found.add(head[1])
            elif node.module == _PACKAGE:
                # The original name, not the asname: `from recoverage import
                # server as _server` still names the server module.
                found.update(n.name for n in node.names)
                found -= _PACKAGE_EXPORTS
        elif isinstance(node, ast.Import):
            for alias in node.names:
                head = alias.name.split(".")
                if len(head) >= 2 and head[0] == _PACKAGE:
                    found.add(head[1])
                elif alias.name == _PACKAGE:
                    # `import recoverage` alone names no submodule, but
                    # `recoverage.potato._render` in a sibling route module
                    # does, so the bare spelling must not pass every level
                    # and sibling check while reaching the same edge.
                    bare_bindings.add(alias.asname or _PACKAGE)
    found.update(attr for bound, attr in bare_uses if bound in bare_bindings)
    if path.stem == "__init__":
        # The package's own lazy re-exports (RecoError, app) are not static
        # edges; see _LAZY_PACKAGE_EXPORTS.
        found -= _LAZY_PACKAGE_EXPORTS
    return found - {path.stem}


_GRAPH_CACHE: dict[str, set[str]] | None = None


def _graph() -> dict[str, set[str]]:
    # Memoised, not recomputed per claim below: the parametrized tests call
    # this once each (~21 parses of every module per test run, ~115 ms each
    # whole-graph build), for a graph that cannot change while the suite runs.
    # tests/test_frontend_import_graph.py reuses _find_cycles over its own
    # graph, so this stays a plain function both suites can call.
    global _GRAPH_CACHE
    if _GRAPH_CACHE is None:
        _GRAPH_CACHE = {p.stem: _in_package_imports(p) for p in sorted(_SRC.glob("*.py"))}
    return _GRAPH_CACHE


def _find_cycles(graph: dict[str, set[str]]) -> list[tuple[str, ...]]:
    # Colour DFS per start node: white/grey/black, black nodes never
    # re-entered. The previous form re-walked every path from every start,
    # so its cost grew with the number of distinct paths (exponential on a
    # layered DAG -- a 20-node skip-edge chain already runs for minutes --
    # and it reported one cycle per distinct route into it). This reports
    # each back edge once, in sorted order, and visits each node once per
    # start: O(V * (V + E)) worst case, linear in practice on a DAG here.
    cycles: list[tuple[str, ...]] = []
    # Sorted neighbour lists once per node, shared by every per-start DFS:
    # the per-start walks re-sorted each node's edges on every entry.
    ordered = {node: sorted(neighbours) for node, neighbours in graph.items()}
    for start in sorted(graph):
        colour: dict[str, int] = {}  # absent=white, 1=grey (on stack), 2=black (done)
        colour[start] = 1
        # Each stack frame carries its neighbour iterator, so resuming a
        # node after a child finishes does not re-scan its edges.
        stack: list[tuple[str, tuple[str, ...], Iterator[str]]] = [
            (start, (start,), iter(ordered.get(start, ())))
        ]
        while stack:
            node, path, neighbours = stack[-1]
            advanced = False
            for nxt in neighbours:
                state = colour.get(nxt, 0)
                if state == 1:
                    cycles.append((*path[path.index(nxt) :], nxt))
                elif state == 0:
                    colour[nxt] = 1
                    stack.append((nxt, (*path, nxt), iter(ordered.get(nxt, ()))))
                    advanced = True
                    break
            if not advanced:
                colour[node] = 2
                stack.pop()
    return cycles


def test_a_relative_import_is_seen_as_an_edge(tmp_path: Path) -> None:
    probe = tmp_path / "api.py"
    probe.write_text(
        "from . import server\nfrom .potato import _render\nfrom . import __version__\n",
        encoding="utf-8",
    )
    assert _in_package_imports(probe) == {"server", "potato"}


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("import recoverage\nx = recoverage.potato._render\n", {"potato"}),
        ("import recoverage as rc\nx = rc.potato._render\n", {"potato"}),
        ("import recoverage\nx = recoverage.server.y\n", {"server"}),
    ],
)
def test_a_bare_package_import_is_seen_as_an_edge(
    tmp_path: Path, source: str, expected: set[str]
) -> None:
    """`import recoverage` reaches a submodule only through attribute use.

    The level and sibling checks judge edges, so a bare-package spelling that
    records none passes while importing exactly what they refuse: a route
    module reaching ``recoverage.potato`` by attribute is the same sibling
    edge as ``from recoverage import potato``.
    """
    probe = tmp_path / "api.py"
    probe.write_text(source, encoding="utf-8")
    assert _in_package_imports(probe) == expected


def test_every_module_declares_its_level() -> None:
    """A module missing from _LEVELS is one nobody has placed in the graph."""
    on_disk = {p.stem for p in _SRC.glob("*.py")}
    assert on_disk == set(_LEVELS), (
        f"unplaced: {sorted(on_disk - set(_LEVELS))}, "
        f"absent from disk: {sorted(set(_LEVELS) - on_disk)}"
    )


def test_the_graph_covers_every_declared_module() -> None:
    """The per-importer verdicts must not pass over zero cases.

    ``test_imports_point_one_way`` and its siblings iterate the edges of one
    importer per parametrized case.  A module whose edges were never read —
    a ``_SRC.glob`` miss, a ``_graph()`` memo keyed without it, a stem that
    no longer matches — passes every one of those cases vacuously: the loop
    body never runs, so a wrong-way import in an unread module is invisible
    to the gate that exists to refuse it.  The graph keys must therefore be
    exactly the declared level table, and every declared module must have
    been read at least once (an empty edge set for a genuine leaf is a real
    reading; a missing key is not).
    """
    graph = _graph()
    assert set(graph) == set(_LEVELS), (
        f"graph covers {sorted(graph)}, declared levels cover {sorted(_LEVELS)}; "
        "an importer absent from the graph passes its level verdict vacuously"
    )


@pytest.mark.parametrize("importer", sorted(_LEVELS))
def test_imports_point_one_way(importer: str) -> None:
    assert importer in _graph(), f"{importer} was never read; its level verdict checked nothing"
    for dependency in _graph()[importer]:
        if (importer, dependency) in _LEVEL_ORDER_EXCEPTIONS:
            continue
        assert _LEVELS[importer] >= _LEVELS[dependency], (
            f"{_PACKAGE}.{importer} (level {_LEVELS[importer]}) imports "
            f"{_PACKAGE}.{dependency} (level {_LEVELS[dependency]}), which points "
            f"the wrong way"
        )


@pytest.mark.parametrize("module", sorted(set(_LEVELS) - {"__init__"}))
def test_the_module_map_names_every_module(module: str) -> None:
    """``recoverage.__init__``'s map is where a reader looks first.

    A module placed in :data:`_LEVELS` but absent from that map is documented
    nowhere a newcomer reads, and nothing else would catch it: the level
    assertion above is about the graph, not about the prose describing it.  The
    package's own docstring is the map, so it is the one module it cannot name.
    """
    doc = _PACKAGE_DOC
    assert f"``{module}``" in doc, (
        f"{_PACKAGE}.{module} is missing from the module map in {_PACKAGE}/__init__.py"
    )


@pytest.mark.parametrize("importer", sorted(_CAPABILITY_MODULES))
def test_capability_modules_import_no_route_module(importer: str) -> None:
    assert importer in _graph(), (
        f"{importer} was never read; its capability verdict checked nothing"
    )
    for dependency in _graph()[importer]:
        assert dependency in _CAPABILITY_ALLOWED_UP, (
            f"{_PACKAGE}.{importer} is a capability module and may import only "
            f"{sorted(_CAPABILITY_ALLOWED_UP)}, not {_PACKAGE}.{dependency}"
        )


@pytest.mark.parametrize("importer", sorted(_ROUTE_MODULES))
def test_route_modules_import_no_sibling_route(importer: str) -> None:
    assert importer in _graph(), f"{importer} was never read; its sibling verdict checked nothing"
    siblings = _graph()[importer] & _ROUTE_MODULES
    assert not siblings, (
        f"{_PACKAGE}.{importer} imports {sorted(_ROUTE_MODULES & siblings)}, a "
        f"sibling route module. Both sit at level {_LEVELS[importer]}, so the "
        f"level rule cannot see this edge. Wire it from the composition root "
        f"({_PACKAGE}.webapp) or move the shared piece into {_PACKAGE}.server."
    )


def test_the_lazy_exemption_names_exactly_the_lazy_origins() -> None:
    """The exemption in :func:`_in_package_imports` must not outgrow its reason.

    ``__init__`` reaches upward only through ``__getattr__``'s lazy table, and
    the walk subtracts :data:`_LAZY_PACKAGE_EXPORTS` from its edges so the
    level rule stays meaningful. Nothing checked that set against the table
    it exempts: a new lazy target -- say ``app`` repointed at a route module,
    or a fresh name added to ``_LAZY_ORIGINS`` -- was subtracted sight unseen,
    and the one-way verdict passed on an edge it never counted. Pin the two
    spellings together, and every lazy target to a placed module.
    """
    import recoverage

    actual = {module.rsplit(".", 1)[-1] for module in recoverage._LAZY_ORIGINS.values()}
    assert actual == _LAZY_PACKAGE_EXPORTS, (
        f"lazy exemption drifts from _LAZY_ORIGINS: "
        f"exempted-only {sorted(_LAZY_PACKAGE_EXPORTS - actual)}, "
        f"origin-only {sorted(actual - _LAZY_PACKAGE_EXPORTS)}"
    )
    assert actual <= set(_LEVELS), f"lazy targets with no level: {sorted(actual - set(_LEVELS))}"


def test_every_recoerror_subclass_is_a_package_export() -> None:
    """Every ``RecoError`` subclass a consumer can catch is importable from the top level.

    ``recoverage.__init__`` promises ``RecoError`` ``(and its subclasses, listed
    in ``__all__``)``. Six subclasses -- the four ``OpsError`` leaves and the two
    ``RequestBodyError`` leaves -- were public in their own modules but absent
    from the package surface, so ``from recoverage import InvalidRequestError``
    failed while ``except RecoError`` caught it. Pin the promise against the
    class tree instead of a hand-kept list on either side.
    """
    import recoverage
    from recoverage.config import RecoError

    # Import every home first: __subclasses__() only knows loaded modules.
    for module_name in (
        "recoverage.backup",
        "recoverage.disasm",
        "recoverage.ops",
        "recoverage.regen",
        "recoverage.server",
        "recoverage.ui",
    ):
        __import__(module_name, fromlist=["x"])
    subclasses: set[str] = set()
    stack = list(RecoError.__subclasses__())
    while stack:
        cls = stack.pop()
        subclasses.add(cls.__name__)
        stack.extend(cls.__subclasses__())
    assert subclasses - set(recoverage.__all__) == set(), (
        f"RecoError subclasses missing from recoverage.__all__: "
        f"{sorted(subclasses - set(recoverage.__all__))}"
    )
    assert set(recoverage.__all__) == set(recoverage._LAZY_ORIGINS) | {"__version__"}


def test_coverage_document_error_bridges_recoerror_and_rebrew() -> None:
    """A broken coverage document is catchable as ``RecoError`` AND as rebrew's error.

    The README promises a single ``except RecoError`` handles any recoverage
    failure, but the data path raised rebrew's ``CoverageTomlError`` (a
    ``RebrewError``, not a ``RecoError``), so that handler missed the main
    failure. ``CoverageDocumentError`` multiply-inherits both, so neither
    handler changes meaning.
    """
    from rebrew.coverage.toml import CoverageTomlError

    import recoverage

    err = recoverage.CoverageDocumentError("coverage-GAME.toml: malformed TOML")
    assert isinstance(err, recoverage.RecoError)
    assert isinstance(err, CoverageTomlError)


def test_parse_and_render_refusals_are_recoerrors_and_valueerrors() -> None:
    """``parse_ascii_int``/``render_export`` refusals keep the ``ValueError`` catch.

    Both raised a bare ``ValueError`` — the one refusal shape the single
    ``except RecoError`` promise missed. They now raise ``ConfigError``
    (a ``ValueError``), so existing ``except ValueError`` handlers keep
    working and ``except RecoError`` catches them too.
    """
    import recoverage
    from recoverage.config import parse_ascii_int
    from recoverage.reporting import render_export

    with pytest.raises(recoverage.ConfigError):
        parse_ascii_int("1_0")
    with pytest.raises(ValueError, match="not an ASCII"):
        parse_ascii_int("١٢٣")
    with pytest.raises(recoverage.RecoError):
        render_export("bogus", [])


def test_no_import_cycles() -> None:
    cycles = _find_cycles(_graph())
    assert not cycles, f"import cycles: {cycles}"


def test_the_composition_root_wires_every_documented_route() -> None:
    """`recoverage.webapp.app` is what a WSGI host mounts, and it is complete.

    The composition root is the only import that mounts every route: importing
    `recoverage.server` alone registers none, which docs/REFERENCE.md says in as
    many words. A route added to a route module without the root being reached
    (a module dropped from `webapp`, a route registered on a second app object)
    would leave a documented endpoint answering 404 in a mounted deployment
    and nothing else in the suite would notice, so the table docs/REFERENCE.md prints
    is read back off the app object.
    """
    documented = {
        "GET /",
        "GET /index.html",
        "GET /src/<filepath:path>",
        "GET /original/<filepath:path>",
        "GET /potato",
        "GET /api/health",
        "GET /api/targets",
        "GET /api/targets/<target>/stats",
        "GET /api/targets/<target>/data",
        "GET /api/targets/<target>/functions",
        "POST /api/targets/<target>/functions",
        "GET /api/targets/<target>/functions/<va>",
        "GET /api/targets/<target>/asm",
        "GET /api/targets/<target>/sections/<section>/bytes",
        "GET /api/events",
        "POST /api/regen",
    }
    app = webapp.app
    assert app is server.app, (
        "the composition root must wire the SHARED app object: a second app "
        "leaves every hook and every route on the one the host does not mount"
    )
    mounted = {f"{route.method} {route.rule}" for route in app.routes}
    assert documented <= mounted, f"documented but not mounted: {sorted(documented - mounted)}"


def test_an_unconfigured_mount_is_the_documented_posture() -> None:
    """`configure_security()`'s defaults are what docs/REFERENCE.md tells a WSGI host.

    A host that mounts the app and forgets the call gets no token, no CORS and
    no `Host` allowlist, and docs/REFERENCE.md documents that as the loopback
    posture. If the defaults ever tighten, this fails and the prose is what has
    to change — an app whose default silently became remote-safe would not be
    wrong, but the paragraph would be.
    """
    server.configure_security()
    assert server.allowed_hosts() is None, "an unset Host allowlist means no Host validation"
    assert server.cors_enabled() is False
    assert server.cors_allowed_origins() == ()


def test_the_documented_mount_surface_is_top_level() -> None:
    """Every startup helper docs/REFERENCE.md tells a WSGI host to call is top-level.

    ``configure_security`` and its three readers were exported from
    ``recoverage`` while its sibling ``configure_startup`` (and any read-back
    for it) stayed only on the routeless ``recoverage.server`` kernel, so the
    documented mount walkthrough could not be written against the one import
    the README snippet shows. Pin the pair together: the top-level names the
    walkthrough names, each resolving to the ``server`` function.
    """
    import recoverage

    for name in (
        "configure_security",
        "allowed_hosts",
        "cors_enabled",
        "cors_allowed_origins",
        "configure_startup",
        "startup_config",
    ):
        assert name in recoverage.__all__, f"{name} missing from recoverage.__all__"
        assert getattr(recoverage, name) is getattr(server, name)
    assert server.startup_config() is server.ACTIVE_CONFIG
