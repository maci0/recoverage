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
import threading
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
#: A template-literal specifier with no interpolation (``import(`@/x`)``) is
#: the same constant edge spelled in backticks, so the quote class carries
#: the backtick for the no-interpolation case only: the scanner walks a
#: template's ``${...}`` as code, and a specifier built from an interpolation
#: (``import(`@/x/${y}`)``) has no constant module to judge and stays
#: uncounted rather than guessed at.
_IMPORT = re.compile(
    r"""(?:(?:import|export)\s[^'"`]*?\bfrom\s*|import\s*\(?\s*)(?:['"]([^'"]+)['"]|`([^`$]+)`)(?![$\w])""",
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
    """The layer of *module_id*, from its own entry or the directory holding it.

    An escaped key (``../evil/sub``, from a climb above ``web/app``) is not
    its own entry and not under a named directory: splitting it would key
    the refusal on the bare ``..``, naming neither the importer nor the
    module it escaped to.  Refuse it by its whole key instead.
    """
    if module_id in _LEVELS:
        return _LEVELS[module_id]
    if module_id.startswith(("../", "..")):
        return _LEVELS[module_id]
    return _LEVELS[module_id.split("/", 1)[0]]


#: Every source text, read once per process. The parametrize below reads
#: the tree at import (its argument list), and each case used to re-read it
#: again, so the suite read the tree ~30 times for one import-direction
#: check. One memo serves the parametrize, every case and the graph.
_SOURCES: dict[str, str] | None = None

#: Guards both lazy memos below. Collection reads them at import and cases
#: run on worker threads under a threaded runner, so the None-check/build/
#: publish sequences must be one step: two racers otherwise both walk the
#: tree (and, free-threaded, race the publication itself). Leaf lock: the
#: builders under it take no other lock, so order cannot invert; reentrant
#: because ``_graph`` (under it) calls ``_sources`` (which takes it again).
_MEMO_LOCK = threading.RLock()


def _sources() -> dict[str, str]:
    # Read once per process, like `_shared_graph` below: collection already
    # materializes the importer list via `sorted(_sources())` in the
    # parametrize decorator, and `test_every_module_declares_its_level`
    # re-read the whole tree a second time to ask the same question.
    # The memo is handed out by reference and every caller reads it, so it
    # must be published complete — built into a local first, assigned once
    # under the lock — never mutated after publication.
    global _SOURCES
    with _MEMO_LOCK:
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
    escaped: list[str] = []
    for segment in spec.split("/"):
        if segment in ("", "."):
            continue
        if segment == "..":
            if parts:
                parts.pop()
            else:
                # Climbing above ``web/app``: keep the climb and every segment
                # after it, spelled ``../<rest>``.  Returning a bare ``../``
                # here dropped the escaped module's name, so the dependency
                # read ``..`` to ``_level`` (a KeyError naming neither the
                # importer nor the module it escaped to) and the cycle walk
                # skipped it as unknown -- the crossing was red for the wrong
                # reason in one case and invisible in the other.
                escaped.append(segment)
        elif escaped:
            escaped.append(segment)
        else:
            parts.append(segment)
    if escaped:
        return "/".join(escaped)
    target = "/".join(parts)
    if target.endswith(".css"):
        return None
    return target.removesuffix(".ts").removesuffix(".tsx") or None


def _specifiers_in_code(source: str) -> list[str]:
    """Import specifiers spelled in code, not in a literal or a comment.

    ``_IMPORT`` alone cannot tell code from a mention of code: a literal or
    a comment spelling ``import x from "@/evil"`` counted as an edge the
    gate judged (a wrong-way failure for prose), and a real edge quoted in
    a comment passed for the same reason in reverse.  One quote-aware scan:
    a match counts only while the scan is in code at its keyword, and a
    literal the scan walks past (including a real specifier's own quotes)
    is skipped whole, so ``@/api`` inside a string never counts and the
    real ``from "@/api"`` still does.  Template literals are walked whole
    too EXCEPT their ``${...}`` interpolations, which are code again: a
    dynamic import spelled inside one counted as template text and a
    wrong-way lazy import there passed this gate while reading checked.
    The interpolation body is scanned as code (nested templates
    included) up to its matching ``}``; the template text around it is
    not.

    Two more non-code spans the quote scan alone mistook for code, each
    able to swing the verdict either way.  A regex literal is not a
    string: import-shaped text inside one counted as a wrong-way edge,
    and a quote inside one (``/"/``) opened a phantom string that
    swallowed the real import after it.  JSX text is not code either:
    an apostrophe in it (``<p>don't</p>``) opened the same phantom, and
    prose spelling an import counted as an edge.  Both are skipped
    whole, told apart from their code lookalikes (division, comparison,
    generics) by the previous significant token, which the scan tracks:
    a ``/`` or ``<`` opens a literal or an element only where an operand
    is expected, never right after a value.
    """
    found: list[str] = []
    n = len(source)

    #: Keywords after which an operand (regex, JSX) may follow.
    operand_keywords = {
        "await",
        "case",
        "delete",
        "do",
        "else",
        "in",
        "instanceof",
        "new",
        "return",
        "throw",
        "typeof",
        "void",
        "yield",
    }

    def _operand_expected(prev: str | None) -> bool:
        return prev is None or prev == "operator" or prev in operand_keywords

    def _scan_regex(i: int) -> int:
        # A regex literal at *i* (``/``): return just past its flags.
        # ``[...]`` classes hold ``/`` and quotes alike; an unescaped
        # newline or EOF unterminates it (invalid JS), so bail to just
        # past the slash rather than swallowing the rest of the file.
        i += 1
        in_class = False
        while i < n:
            ch = source[i]
            if ch == "\\":
                i += 2
                continue
            if ch == "\n":
                return i - 1
            if ch == "[":
                in_class = True
            elif ch == "]":
                in_class = False
            elif ch == "/" and not in_class:
                i += 1
                while i < n and source[i].isalpha():
                    i += 1
                return i
            i += 1
        return i

    def _scan_jsx(i: int) -> int:
        # An element at *i* (``<``): return just past its closing tag.
        # Opening-tag attributes are scanned as code (strings skipped,
        # ``{...}`` containers scanned), then children are TEXT until
        # ``<`` or ``{``: quotes and backticks there are prose, which is
        # the whole point -- ``don't`` must not open a string.
        i += 1
        # A generic arrow ``<T,>``/``<T extends ...>`` is no element: a
        # tag name is a dotted ident with no comma, ``extends`` or
        # whitespace, so a ``<`` whose head runs into one of those is a
        # type-parameter list, not JSX -- hand it back as an operator
        # and let the caller scan the parameters as code.  Without this
        # the element scan swallowed everything to the next ``>`` and
        # the real import after it read as JSX children.
        _head = i
        while _head < n and (source[_head].isalnum() or source[_head] in "_$."):
            _head += 1
        if _head < n and source[_head] in ", ":
            _tail = source[_head:].lstrip()
            if _tail.startswith((",", "extends")):
                return i - 1
        if i < n and source[i] == ">":
            i += 1  # fragment open ``<>``
        else:
            self_closing = False
            while i < n:
                ch = source[i]
                if ch in "\"'":
                    quote = ch
                    i += 1
                    while i < n:
                        if source[i] == "\\":
                            i += 2
                            continue
                        if source[i] == quote:
                            i += 1
                            break
                        i += 1
                    continue
                if ch == "`":
                    i = _scan_template(i)
                    continue
                if ch == "/" and source[i + 1 : i + 2] == "/":
                    end = source.find("\n", i)
                    i = n if end < 0 else end
                    continue
                if ch == "/" and source[i + 1 : i + 2] == "*":
                    end = source.find("*/", i + 2)
                    i = n if end < 0 else end + 2
                    continue
                if ch == "{":
                    i = _scan_expr(i + 1)
                    if i < n and source[i] == "}":
                        i += 1
                    continue
                if ch == "/" and source[i + 1 : i + 2] == ">":
                    i += 2
                    self_closing = True
                    break
                if ch == ">":
                    i += 1
                    break
                i += 1
            if self_closing or i >= n:
                return i
        while i < n:
            ch = source[i]
            if ch == "<":
                nxt = source[i + 1 : i + 2]
                if nxt == "/":
                    end = source.find(">", i)
                    return n if end < 0 else end + 1
                if nxt in {">", "_"} or nxt.isalpha():
                    nxt_i = _scan_jsx(i)
                    i = nxt_i if nxt_i > i else i + 1
                    continue
                i += 1
                continue
            if ch == "{":
                i = _scan_expr(i + 1)
                if i < n and source[i] == "}":
                    i += 1
                continue
            i += 1
        return i

    def _scan_expr(i: int) -> int:
        # Scan JS expression code starting at *i*; return the index just
        # past the expression, or the ``}`` that closes an interpolation
        # (left for the caller) at brace depth zero.  ``${`` inside a
        # nested template re-enters here, so depth counts only braces
        # this expression opened itself.  ``prev`` is the last significant
        # token's class (``operator``, ``value``, ``member`` or a keyword),
        # which is what tells a regex from division and JSX from a
        # comparison or a generic's ``<...>``.
        depth = 0
        prev: str | None = None
        while i < n:
            ch = source[i]
            if ch == "/" and source[i + 1 : i + 2] == "/":
                end = source.find("\n", i)
                i = n if end < 0 else end
                continue
            if ch == "/" and source[i + 1 : i + 2] == "*":
                end = source.find("*/", i + 2)
                i = n if end < 0 else end + 2
                continue
            if ch == "/" and _operand_expected(prev):
                i = _scan_regex(i)
                prev = "value"
                continue
            if (
                ch == "<"
                and _operand_expected(prev)
                and (
                    source[i + 1 : i + 2] == ">"
                    or source[i + 1 : i + 2] == "_"
                    or source[i + 1 : i + 2].isalpha()
                )
            ):
                i = _scan_jsx(i)
                prev = "value"
                continue
            if ch in "\"'":
                quote = ch
                i += 1
                while i < n:
                    if source[i] == "\\":
                        i += 2
                        continue
                    if source[i] == quote:
                        i += 1
                        break
                    i += 1
                prev = "value"
                continue
            if ch == "`":
                i = _scan_template(i)
                prev = "value"
                continue
            if ch == "{":
                depth += 1
                prev = "operator"
                i += 1
                continue
            if ch == "}":
                if depth == 0:
                    return i
                depth -= 1
                prev = "value"
                i += 1
                continue
            if ch.isspace():
                i += 1
                continue
            # Every alternative of ``_IMPORT`` opens with ``import`` or
            # ``export``, so an anchored match can only start at ``i``/``e``:
            # trying it at every character paid a regex call per byte of
            # source (measured ~0.1 s of the ~0.22 s scan over this tree)
            # for a necessary-condition check the first character makes.
            match = _IMPORT.match(source, i) if ch in "ie" else None
            if match is not None:
                found.append(match.group(1) if match.group(1) is not None else match.group(2))
                prev = "value"
                i = match.end()
                continue
            if ch.isalpha() or ch in "_$":
                # Identifiers starting with ``i``/``e`` were just probed
                # above and missed, so the second regex call at this ``i``
                # is skipped for them; every other identifier probes as
                # before.  Verbatim -- ``match`` still names the anchored
                # result at ``i`` either way.
                if ch not in "ie":
                    match = _IMPORT.match(source, i)
                if match is not None:
                    found.append(match.group(1) if match.group(1) is not None else match.group(2))
                    prev = "value"
                    i = match.end()
                    continue
                start = i
                while i < n and (source[i].isalnum() or source[i] in "_$"):
                    i += 1
                word = source[start:i]
                prev = word if prev != "member" and word in operand_keywords else "value"
                continue
            if ch.isdigit():
                while i < n and (source[i].isalnum() or source[i] in "._"):
                    i += 1
                prev = "value"
                continue
            if ch == "." and source.startswith("...", i):
                prev = "operator"
                i += 3
                continue
            if ch == ".":
                prev = "member"
                i += 1
                continue
            if ch in ")]":
                prev = "value"
                i += 1
                continue
            if ch in "+-" and source.startswith(("++", "--"), i):
                prev = "value"
                i += 2
                continue
            if ch in "(,[;?:=<>+-*%&|^~!":
                prev = "operator"
                i += 1
                continue
            # A ``/`` division (operand not expected) and anything else:
            # one significant operator step.
            prev = "operator"
            i += 1
        return i

    def _scan_template(i: int) -> int:
        # Scan a template literal starting at its backtick; return the
        # index just past the closing backtick.  Text is skipped; each
        # ``${...}`` interpolation is scanned as expression code.
        i += 1
        while i < n:
            ch = source[i]
            if ch == "\\":
                i += 2
                continue
            if ch == "`":
                return i + 1
            if ch == "$" and source[i + 1 : i + 2] == "{":
                i = _scan_expr(i + 2)
                if i < n and source[i] == "}":
                    i += 1
                continue
            i += 1
        return i

    # Top level is one expression scan with no enclosing brace: a ``}``
    # at depth zero there is stray text the gate has no business
    # stopping on, so advance past it and keep scanning.
    i = 0
    while i < n:
        before = i
        i = _scan_expr(i)
        if i < n and source[i] == "}":
            i += 1
        if i <= before:  # pragma: no cover - _scan_expr always advances
            i = before + 1
    return found


def _in_app_imports(source: str, importer: str = "") -> set[str]:
    """Modules under ``web/app`` that *source* imports, by module key."""
    found: set[str] = set()
    for spec in _specifiers_in_code(source):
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
    # Same publication rule as ``_sources``: one lock, one assignment, and
    # the published graph (and its edge sets) are never mutated afterwards —
    # every case only reads them.
    global _GRAPH
    with _MEMO_LOCK:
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
    # The converse: a named module/entry with no source is a case this gate
    # never ran (its parametrize case vanishes with the file), so deleting
    # ``main``/``App``/``highlight-entry`` passed while reading as checked.
    # A level is covered by its own source or, for a directory level, by
    # any source beneath it.
    _src = _sources()
    missing = sorted(
        k for k in _LEVELS if k not in _src and not any(s.startswith(k + "/") for s in _src)
    )
    assert not missing, f"levelled modules with no source: {missing}"


def test_every_imported_module_exists() -> None:
    """An edge to a module no source carries is a case the gate never ran.

    ``_level`` keys a dependency on its top segment alone, so
    ``@/lib/does-not-exist`` read as level 0 and passed the one-way check
    while the cycle walk skipped it as unknown (``nxt not in colour``):
    a wrong-way import spelled to a missing module passed while reading
    as checked.  Refuse every dependency outside the source set first;
    the climb-above-``web/app`` spellings stay in this set too, so that
    refusal keeps naming the module it escapes to.
    """
    sources = set(_sources())
    unknown = sorted(
        (importer, dependency)
        for importer, dependencies in _shared_graph().items()
        for dependency in dependencies
        if dependency not in sources
    )
    assert not unknown, f"imports of modules with no source: {unknown}"


# An empty tree parametrizes to zero cases, which pytest reports as a skip
# rather than a failure: the one-way verdict would read as passed-over
# nothing on a missing checkout. The sentinel case keeps one failing case
# in that state, so the refusal lives on the test that was vacuous, not
# only on its sibling guard.
_IMPORTERS = sorted(_sources()) or [pytest.param("", id="no-sources")]


@pytest.mark.parametrize("importer", _IMPORTERS)
def test_imports_point_one_way(importer: str) -> None:
    assert importer, f"no sources under {_APP}; the import gate judged nothing"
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


def test_a_climb_above_app_names_the_module_it_escapes_to() -> None:
    """A ``../`` crossing out of ``web/app`` keeps the escaped module's name.

    The old spelling returned a bare ``../`` for every escape, so ``_level``
    refused it with a ``KeyError`` naming only ``..`` -- neither the importer
    nor the module outside the tree -- and the cycle walk treated the edge
    as an unknown dependency and skipped it.  The escape must stay spelled
    ``../<rest>`` so the refusal names what crossed.
    """
    assert _relative_target("App", "../evil/sub") == "../evil/sub"
    assert _relative_target("lib/foo", "../../evil/sub") == "../evil/sub"
    assert _relative_target("a/b/c", "../../../x/y") == "../x/y"
    assert "../evil/sub" in _in_app_imports('import x from "../evil/sub"', "App")
    with pytest.raises(KeyError, match=r"\.\./evil"):
        _level("../evil/sub")


def test_import_pattern_inside_a_string_or_comment_is_not_an_edge() -> None:
    """The regex gate judges code, not mentions of code.

    Stripping non-code first keeps a string literal or a comment that merely
    spells an import from counting as work the gate judged: a wrong-way edge
    named only in prose failed the gate, and a real edge quoted in a doc
    comment was judged for the same reason in reverse.
    """
    source = (
        "const s = \"import x from '@/evil'\";\n"
        "// import y from '@/lib/x'\n"
        "import z from '@/api';\n"
    )
    assert _in_app_imports(source, "App") == {"api"}


def test_an_unknown_dependency_is_refused_not_levelled() -> None:
    """The planted case for :func:`test_every_imported_module_exists`.

    A dependency spelled to a module no source carries used to inherit
    its top segment's level (``lib/...`` read as level 0) and pass
    ``test_imports_point_one_way`` from App, while ``_find_cycles``
    skipped it as not in ``colour`` -- both arms reading checked over
    work neither ran.  Pin the two behaviours the new refusal rests on:
    the unknown edge is outside the source set, and the level it used to
    borrow is exactly what let it pass.
    """
    unknown = _in_app_imports('import x from "@/lib/does-not-exist"', "App")
    assert unknown == {"lib/does-not-exist"}
    assert unknown.isdisjoint(_sources())
    assert _level("lib/does-not-exist") == _LEVELS["lib"]
    assert _find_cycles({"App": unknown}) == []


def test_a_dynamic_import_inside_a_template_interpolation_is_an_edge() -> None:
    tick = chr(96)
    interp = (
        f"const p = {tick}"
        + chr(36)
        + "{import("
        + chr(34)
        + "@/components/evil"
        + chr(34)
        + ")}"
        + f"{tick};"
    )
    assert _in_app_imports(interp, "lib/foo") == {"components/evil"}
    text = f"const p = {tick}import x from " + chr(34) + "@/components/evil" + chr(34) + f"{tick};"
    assert _in_app_imports(text, "lib/foo") == set()
    inner = (
        tick + "x" + chr(36) + "{import(" + chr(34) + "@/components/evil" + chr(34) + ")}y" + tick
    )
    nested = tick + chr(36) + "{" + inner + "}" + tick
    assert _in_app_imports(nested, "lib/foo") == {"components/evil"}


def test_a_template_literal_dynamic_import_is_an_edge() -> None:
    """A constant template-literal specifier is the quoted edge in backticks."""
    tick = chr(96)
    assert _in_app_imports(f"await import({tick}@/components/evil{tick});", "lib/foo") == {
        "components/evil"
    }
    assert _in_app_imports(f"await import({tick}@/components/${{name}}{tick});", "lib/foo") == set()
    text = f"const p = {tick}import x from " + chr(34) + "@/components/evil" + chr(34) + f"{tick};"
    assert _in_app_imports(text, "lib/foo") == set()


def test_a_regex_literal_or_jsx_text_is_not_an_edge() -> None:
    """Planted regressions for the two non-code spans beside strings.

    A regex literal spelling an import counted as a wrong-way edge, and
    a quote inside one opened a phantom string that swallowed the real
    import after it -- the gate failed an unchanged build in the first
    shape and passed a wrong-way import in the second.  JSX text is
    prose too: an apostrophe in it opened the same phantom, and
    import-shaped prose counted as an edge.  Division and generics are
    code lookalikes that must keep scanning as code past them.
    """
    assert _in_app_imports('const r = /import x from "@/components/evil"/;\n', "lib/foo") == set()
    assert _in_app_imports('const r = /"/; import z from "@/components/evil";\n', "lib/foo") == {
        "components/evil"
    }
    assert _in_app_imports(
        'const e = <div>don\'t</div>;\nimport z from "@/components/evil";\n', "lib/foo"
    ) == {"components/evil"}
    assert (
        _in_app_imports('const e = <div>import x from "@/components/evil"</div>;\n', "lib/foo")
        == set()
    )
    assert _in_app_imports('const q = a / b; import z from "@/components/evil";\n', "lib/foo") == {
        "components/evil"
    }
    assert _in_app_imports(
        'const f = <T,>(x: T) => x; import y from "@/components/evil";\n', "lib/foo"
    ) == {"components/evil"}
    assert _in_app_imports('const e = <div>{import("@/components/evil")}</div>;\n', "lib/foo") == {
        "components/evil"
    }
