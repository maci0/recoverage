"""The frontend import graph must stay acyclic and one-directional.

``tests/test_import_graph.py`` holds the same rule for the Python package, where
``recoverage.__init__``'s module map documents the layers.  The Preact tree has
no such map: nothing in ``web/`` says which directory may import which, so a
``@/hooks`` import inside ``@/lib`` (a hook the presentation layer owns, in the
pure-helper layer) type checks, bundles, and ships.  The bundler accepts it, so
the direction is held here instead.

One rule, one source of truth (:data:`_LEVELS`): every edge runs from a module
at or above its dependency's level, and the graph is acyclic.  A module missing
from the table is one nobody has placed, so :func:`test_every_module_declares_
its_level` fails rather than letting the table quietly under-cover the tree.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

_APP = Path(__file__).resolve().parent.parent / "web" / "app"

#: Layer index per module or directory: 0 is a leaf, higher numbers may import
#: lower ones.  A directory entry covers every module beneath it, and a module
#: named explicitly overrides the directory it sits in.
_LEVELS: dict[str, int] = {
    "api": 0,
    "grid": 0,
    "lib": 0,
    "states": 0,
    # The relumea design system, copied verbatim from ai.relumea.brand: tokens,
    # icons and the Icon component, which import nothing of this app.
    "system": 0,
    "hooks": 1,
    "components": 2,
    "App": 3,
    "main": 4,
    # The highlighter's own build entry: a second bundle the dashboard fetches
    # on the first code pane, so it sits with `main` as an entry point. It
    # imports no module of this app, so nothing points at it and nothing is
    # imported through it; the level is here because the table must place every
    # module, and an entry point is the top of the tree by definition.
    "highlight-entry": 4,
}

#: ``import ... from "<spec>"``, ``export ... from "<spec>"``, the bare
#: ``import "<spec>"`` form, and relative ``from "./<spec>"`` / ``"../<spec>"``.
#: The clause may span lines (``import {\n ... \n} from "@/grid/pack"`` in
#: CoverageMap), so ``[^'"\n]*`` cannot stand between keyword and ``from``:
#: it dropped every multiline clause's edge, and a wrong-way import spelled
#: that way passed this gate while reading as checked.  ``.*?`` across lines
#: reaches the ``from``; the quote class still bounds the specifier.
#: The dynamic form ``import("...")`` is an edge too: a wrong-way lazy import
#: spelled that way used to match nothing here and pass while reading checked.
_IMPORT = re.compile(
    r"""(?:(?:import|export)\s[^'"]*?\bfrom\s*|import\s*\(?\s*)['"]([^'"]+)['"]""",
    re.DOTALL,
)

_ALIAS = "@/"


def _find_cycles(graph: dict[str, set[str]]) -> list[tuple[str, ...]]:
    # Colour DFS: each node is entered once, so a cyclic graph reports in
    # O(V+E) instead of enumerating every simple path (exponential on a
    # diamond-heavy graph). Kept local so this module has no cross-test
    # import to drift from the Python graph test's copy.
    white, grey, black = 0, 1, 2
    colour = dict.fromkeys(graph, white)
    cycles: list[tuple[str, ...]] = []

    def visit(node: str, path: list[str]) -> None:
        colour[node] = grey
        path.append(node)
        for nxt in sorted(graph[node]):
            if nxt not in colour:
                continue
            if colour[nxt] == grey:
                cycles.append((*path[path.index(nxt) :], nxt))
            elif colour[nxt] == white:
                visit(nxt, path)
        path.pop()
        colour[node] = black

    for start in sorted(graph):
        if colour[start] == white:
            visit(start, [])
    return cycles


def _module_id(path: Path) -> str:
    """The module's key: its path under ``web/app``, extension dropped."""
    return path.relative_to(_APP).with_suffix("").as_posix()


def _level(module_id: str) -> int:
    """The layer of *module_id*, from its own entry or the directory holding it."""
    if module_id in _LEVELS:
        return _LEVELS[module_id]
    return _LEVELS[module_id.split("/", 1)[0]]


#: Every source text, read once per process. The parametrize below reads
#: the tree at import (its argument list), and each case used to re-read it
#: again, so the suite read the tree ~30 times for one import-direction
#: check. One memo serves the parametrize, every case and the graph.
_SOURCES: dict[str, str] | None = None


def _sources() -> dict[str, str]:
    # Read once per process, like `_shared_graph` below: collection already
    # materializes the importer list via `sorted(_sources())` in the
    # parametrize decorator, and `test_every_module_declares_its_level`
    # re-read the whole tree a second time to ask the same question.
    global _SOURCES
    if _SOURCES is None:
        # One walk, filtered by suffix: two ``rglob`` passes walk/stat the
        # tree twice for the same files a single pass finds.
        _SOURCES = {
            _module_id(p): p.read_text(encoding="utf-8")
            for p in sorted(q for q in _APP.rglob("*") if q.suffix in (".ts", ".tsx"))
        }
    return _SOURCES


def _relative_target(importer: str, spec: str) -> str | None:
    """Resolve ``./``/``../`` *spec* from *importer*'s directory, or None.

    A relative import is still an edge this gate judges: the ``system/``
    subtree (level 0, copied verbatim, never edited) imports ``./paths``
    relatively, and dropping it read as system importing nothing.  ``../``
    climbs are resolved lexically; a climb above ``web/app`` has no key in
    the table and ``_level`` refuses it loudly rather than skipping it.
    """
    parts = importer.split("/")[:-1]
    for segment in spec.split("/"):
        if segment in ("", "."):
            continue
        if segment == "..":
            if not parts:
                return "../" + "/".join(parts) or ".."
            parts.pop()
        else:
            parts.append(segment)
    target = "/".join(parts)
    if target.endswith(".css"):
        return None
    return target.removesuffix(".ts").removesuffix(".tsx") or None


def _in_app_imports(source: str, importer: str = "") -> set[str]:
    """Modules under ``web/app`` that *source* imports, by module key."""
    found: set[str] = set()
    for spec in _IMPORT.findall(source):
        if spec.startswith(_ALIAS):
            target = spec[len(_ALIAS) :]
            if target.endswith(".css"):
                continue
            found.add(target.removesuffix(".ts").removesuffix(".tsx"))
        elif spec.startswith(("./", "../")):
            resolved = _relative_target(importer, spec)
            if resolved is not None:
                found.add(resolved)
    return found


def _graph() -> dict[str, set[str]]:
    return {module_id: _in_app_imports(src, module_id) for module_id, src in _sources().items()}


#: The graph is built once per process from the shared texts above, rather
#: than once per parametrized case.
_GRAPH: dict[str, set[str]] | None = None


def _shared_graph() -> dict[str, set[str]]:
    global _GRAPH
    if _GRAPH is None:
        _GRAPH = _graph()
    return _GRAPH


def test_every_module_declares_its_level() -> None:
    """A module under no named directory is one the table does not cover."""
    # Refuse an empty tree: with no sources the parametrize generates no
    # cases and this test passes vacuously over a missing checkout.
    assert _sources(), f"no sources under {_APP}; the import gate judged nothing"
    unplaced = sorted(
        m for m in _sources() if m not in _LEVELS and m.split("/", 1)[0] not in _LEVELS
    )
    assert not unplaced, f"unplaced: {unplaced}"


@pytest.mark.parametrize("importer", sorted(_sources()))
def test_imports_point_one_way(importer: str) -> None:
    # The importer's own level is frame-constant for this case: hoisted
    # verbatim instead of re-derived per dependency (and again in the
    # message), so the comparisons and the failure text read the same value.
    importer_level = _level(importer)
    for dependency in sorted(_shared_graph()[importer]):
        assert importer_level >= _level(dependency), (
            f"web/app/{importer} (level {importer_level}) imports "
            f"web/app/{dependency} (level {_level(dependency)}), which points "
            f"the wrong way"
        )


def test_no_import_cycles() -> None:
    cycles = _find_cycles(_shared_graph())
    assert not cycles, f"import cycles: {cycles}"
