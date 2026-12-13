"""Print the inlined SPA shell's compressed size at each static encoding.

docs/DESIGN.md quotes these three numbers to justify smallest-wins static
compression, and they move every time the bundle does, so the document points
here rather than at a hand-copied figure nobody can re-derive.  The encoding
that wins is the one `ui.select_static_variant` serves to a client accepting
all three; the budget it is checked against is `ui._TCP_CWND_BUDGET`.

The exit code judges EVERY served encoding, not only the winner: a client
accepting only gzip (or only zstd) is served that body, so a regression that
pushes it over budget while brotli still fits must fail here — matching
`ui._check_payload_budget`, which warns on any over-budget served variant.
The smallest encoding is the winner only for size comparison; it never
decides a pass.

A shell built from a partial asset set (``app.js`` or ``style.css`` unreadable,
the degraded arms in ``ui._build_index_payload`` that substitute an empty
string) did not do the measured work, so its sizes are a verdict on nothing:
a truncated shell compresses under the budget precisely because the bundle
that would bust it was left out.  The tool refuses such a run (exit 1) by
checking the assets ``_build_index_payload`` inlines are present and non-empty
before measuring, rather than reporting the degraded sizes as a pass.  The
same refusal covers a shell template whose ``INJECT_CSS``/``INJECT_JS``
placeholders are gone: the build then inlines neither bundle, and a template
large enough to compress under the budget made the tool report a pass over a
workload the shipped shell never was.

Run it from the repository root through the locked interpreter:

    uv run --frozen --extra dev --no-env-file --config-file uv.toml python tools/payload_budget.py
"""

from __future__ import annotations

lazy import sys

lazy import rcssmin

lazy from recoverage import server, ui


def main() -> int:
    """Print one row per static encoding, plus the smallest and the budget."""
    # Refuse a degraded install before measuring: a missing sibling is
    # substituted with "" by _build_index_payload (a usable page, not a
    # measurable one), so its compressed sizes pass the budget by leaving
    # the bundle out.  The shell itself already raises; the two siblings are
    # the ones that would otherwise read as a pass.
    assets = ui._assets_dir()

    # Refuse a template that inlines nothing: ``_read_index_payload`` splices
    # the bundles at ``<!-- INJECT_CSS -->``/``<!-- INJECT_JS -->``, so a
    # template without them drops both bundles and measures only itself --
    # and itself alone can compress under the budget while the shipped shell
    # (template plus both bundles) would not.  The placeholders are the sink
    # that proves the measured payload carried the bundles: present, the
    # splice is unconditional; absent, no compressed size is a verdict on
    # the shell.  A whitespace-only bundle is the empty arm again (``js`` is
    # stripped before splicing, and minified whitespace CSS is empty), so it
    # is refused on content, not on the byte count above.
    # One read per asset is the missing/empty/content check alike: the
    # build re-reads the same three files below, and the torn-shell
    # refusal after it compares against these reads, so a stat pass ahead
    # of them was a fourth syscall per sibling buying nothing the read
    # does not already prove -- an unreadable sibling refuses here, an
    # empty one at the blank check below.
    def _read_one(name: str) -> str | None:
        try:
            return (assets / name).read_text(encoding="utf-8", newline="")
        except FileNotFoundError:
            print(
                f"REFUSED ({name}): missing at {assets / name}; the inlined shell was not measured",
                file=sys.stderr,
            )
        except OSError as exc:
            print(
                f"REFUSED: shell asset unreadable ({type(exc).__name__}: {exc}); "
                "the inlined shell was not measured",
                file=sys.stderr,
            )
        return None

    template = _read_one("index.html")
    js_text = _read_one("app.js")
    css_text = _read_one("style.css")
    if template is None or js_text is None or css_text is None:
        return 1
    absent = [
        marker for marker in ("<!-- INJECT_CSS -->", "<!-- INJECT_JS -->") if marker not in template
    ]
    if absent:
        print(
            f"REFUSED: index.html carries no {absent} placeholder(s); "
            "the bundles would not be inlined and the shell was not measured",
            file=sys.stderr,
        )
        return 1
    # A BOM is not content: ``str.strip`` leaves U+FEFF, so a bundle holding
    # only a byte-order mark would pass the whitespace test while inlining
    # nothing a browser can run or style with.
    # An empty sibling reads blank here too (the stat pass this replaced
    # named it "empty"; the refusal wording below is keyed to the shape).
    js_blank = not js_text.replace("\ufeff", "").strip()
    css_blank = not css_text.replace("\ufeff", "").strip()
    if js_blank or css_blank:
        blank = "app.js" if js_blank else "style.css"
        print(
            f"REFUSED ({blank}): whitespace-only at {assets / blank}; "
            "the inlined shell was not measured",
            file=sys.stderr,
        )
        return 1
    # The build's budget check compresses the payload in every supported
    # encoding (brotli at quality 11 alone is costly on the shipped shell);
    # taking those same bodies back means this tool compresses once, not
    # twice over one payload.  A replaced ``_build_index_payload`` (the test
    # seam ``warm_index_cache``/``handle_index`` already honour the same way)
    # keeps the plain-bytes entry, and the bodies are compressed below.
    bodies: dict[str, bytes] | None = None
    if ui._build_index_payload is ui._real_build_index_payload:
        payload, bodies = ui._build_index_payload_with_bodies(ui._read_index_payload())
    else:
        payload = ui._build_index_payload()
    # The three reads above were checked for presence and content, and
    # ``_build_index_payload`` has just re-read the same three files to
    # build the payload: a ``make web-build`` (or a hand edit) landing
    # anywhere across that span makes the verdict one about a shell that
    # was never on disk at one instant -- the checks passed on one
    # template while the measured payload spliced another template's
    # bundles.  Re-read all three now and refuse when any differs from
    # the checked reads, so the gate measures one shell or none.  The
    # window between the build's reads and this re-read stays open (no
    # lock is held across either pair); a swap landing there fails the
    # ``js_text``/minified-CSS sink checks below when the bundles differ,
    # and when they do not differ the measured payload is byte-identical
    # to the checked shell either way.
    try:
        reread = (
            (assets / "index.html").read_text(encoding="utf-8", newline=""),
            (assets / "app.js").read_text(encoding="utf-8", newline=""),
            (assets / "style.css").read_text(encoding="utf-8", newline=""),
        )
    except OSError as exc:
        print(
            f"REFUSED: shell asset unreadable ({type(exc).__name__}: {exc}); "
            "the inlined shell was not measured",
            file=sys.stderr,
        )
        return 1
    if reread != (template, js_text, css_text):
        print(
            "REFUSED: shell assets changed during the measurement; "
            "the inlined shell was not measured",
            file=sys.stderr,
        )
        return 1
    # The sink one level down: the spliced payload must carry the shipped
    # bundle byte for byte (``js`` enters stripped, as the budget tests in
    # test_api.py already require of the cached shell).  A payload without
    # it measured a shell that never loaded the dashboard.
    stripped_js = js_text.strip().encode("utf-8")
    if stripped_js not in payload:
        print(
            "REFUSED: built shell does not carry app.js; the inlined shell was not measured",
            file=sys.stderr,
        )
        return 1
    # The CSS sink, the same level down: minified, ``css`` enters the payload
    # as ``rcssmin.cssmin(css_text)`` inside ``<style>…</style>``.  A
    # comment-only (or otherwise minifies-to-empty) stylesheet passes the
    # whitespace check above yet inlines nothing, so the measured shell
    # would carry no CSS at all and read under budget for that reason alone.
    # Refuse both the empty minification and a payload that does not carry
    # the minified bytes.
    minified_css = rcssmin.cssmin(css_text)
    minified_css_bytes = minified_css.encode("utf-8")
    if not minified_css.strip() or minified_css_bytes not in payload:
        print(
            "REFUSED: built shell does not carry style.css (minified); "
            "the inlined shell was not measured",
            file=sys.stderr,
        )
        return 1
    # A placeholder surviving into the payload means the splice did not run
    # on this build (template changed between the read above and the build);
    # a measured shell that inlines by a different route is not the shipped
    # shell.  The shipped bundles carry neither marker, so this cannot fire
    # on an intact shell.
    if b"<!-- INJECT_CSS -->" in payload or b"<!-- INJECT_JS -->" in payload:
        print(
            "REFUSED: built shell still carries an INJECT placeholder; "
            "the inlined shell was not measured",
            file=sys.stderr,
        )
        return 1
    if bodies is None:
        bodies = server.compress_static_bodies(payload)
    # Refuse fewer results than cases: every supported encoding is a served
    # case (a client accepting only that encoding receives that body), so a
    # variant dropped or renamed upstream of this tool must fail here rather
    # than shrink the judged set to the sizes that still fit.  ``test_api.py``
    # refuses the same drop on the cached variants; this tool is the CI gate
    # (`make payload-budget`), so its verdict needs the same count check.
    missing_cases = sorted(name for name in server.SUPPORTED_ENCODINGS if name not in bodies)
    extra_cases = sorted(name for name in bodies if name not in server.SUPPORTED_ENCODINGS)
    if missing_cases or extra_cases:
        print(
            f"REFUSED: judged encodings {sorted(bodies)} are not the served cases "
            f"{sorted(server.SUPPORTED_ENCODINGS)} (missing {missing_cases}, "
            f"extra {extra_cases}); the shell was not fully measured",
            file=sys.stderr,
        )
        return 1
    # A variant that did not shrink the shell is not a measurement of it: an
    # empty or incompressible stand-in body would otherwise fail (or, at zero
    # bytes, pass) the budget on a workload that was never the shell.  The
    # serving path legitimately serves incompressible bytes; only this
    # verdict refuses them.
    unshortened = {name: len(v) for name, v in bodies.items() if len(v) >= len(payload)}
    if unshortened:
        print(
            f"REFUSED: static compression did not shorten the shell for "
            f"{sorted(unshortened)}: input {len(payload)} B, got {unshortened}",
            file=sys.stderr,
        )
        return 1
    sizes = {name: len(body) for name, body in bodies.items()}
    winner = min(sizes, key=lambda name: sizes[name])
    print(f"inlined shell: {len(payload)} B uncompressed")
    for name in sorted(sizes, key=lambda key: sizes[key]):
        print(f"  {name:<5} {sizes[name]:>8,} B")
    print(f"smallest: {winner} ({sizes[winner]:,} B)")
    print(f"budget:   ui._TCP_CWND_BUDGET = {ui._TCP_CWND_BUDGET:,} B")
    over = {name: size for name, size in sizes.items() if size > ui._TCP_CWND_BUDGET}
    if over:
        for name in sorted(over, key=lambda key: sizes[key]):
            print(f"OVER ({name}): by {over[name] - ui._TCP_CWND_BUDGET:,} B", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
