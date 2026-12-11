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

Run it from the repository root through the locked interpreter:

    uv run --frozen --extra dev python tools/payload_budget.py
"""

from __future__ import annotations

lazy import sys

lazy from recoverage import server, ui


def main() -> int:
    """Print one row per static encoding, plus the smallest and the budget."""
    payload = ui._build_index_payload()
    sizes = {name: len(body) for name, body in server.compress_static_bodies(payload).items()}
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
