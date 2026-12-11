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
before measuring, rather than reporting the degraded sizes as a pass.

Run it from the repository root through the locked interpreter:

    uv run --frozen --extra dev python tools/payload_budget.py
"""

from __future__ import annotations

lazy import sys

lazy from recoverage import server, ui


def main() -> int:
    """Print one row per static encoding, plus the smallest and the budget."""
    # Refuse a degraded install before measuring: a missing sibling is
    # substituted with "" by _build_index_payload (a usable page, not a
    # measurable one), so its compressed sizes pass the budget by leaving
    # the bundle out.  The shell itself already raises; the two siblings are
    # the ones that would otherwise read as a pass.
    assets = ui._assets_dir()
    # One stat per sibling: the file/missing test and the size read were two
    # syscalls per asset (is_file, then stat again in the empty arm).
    missing: list[str] = []
    empty: list[str] = []
    for name in ("style.css", "app.js"):
        try:
            size = (assets / name).stat().st_size
        except OSError:
            missing.append(name)
        else:
            if size == 0:
                empty.append(name)
    if missing or empty:
        for name in sorted([*missing, *empty]):
            why = "missing" if name in missing else "empty"
            print(
                f"REFUSED ({name}): {why} at {assets / name}; the inlined shell was not measured",
                file=sys.stderr,
            )
        return 1
    payload = ui._build_index_payload()
    bodies = server.compress_static_bodies(payload)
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
