"""Prove a backup drills: write one, drill-restore it, read it back.

Synthetic: builds the sample coverage in a scratch directory, writes a
verified archive of it, drill-restores into a fresh directory, and reads
the restored set back through the coverage loader. Never reads or writes
``RECOVERAGE_SNAPSHOTS`` -- the live selection is untouched, so the drill
runs beside a serving instance. Used by ``make backup-drill``; a failed
proof exits nonzero naming the step, rather than reporting success over
an archive nothing restored.
"""

from __future__ import annotations

import sys
from pathlib import Path

if __package__ in (None, ""):  # tools/ is not a package; run as a script
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tests"))

from _serve_harness import build_sample_db

from recoverage.backup import check_backup_freshness, drill_restore, write_backup
from recoverage.documents import load_all


def _require(condition: bool, detail: str) -> None:
    if not condition:
        raise SystemExit(f"backup-drill: {detail}")


def main() -> int:
    import tempfile
    from time import monotonic

    started = monotonic()
    with tempfile.TemporaryDirectory(prefix="recoverage-drill-") as scratch:
        root = Path(scratch)
        rebuilt = build_sample_db(root)
        _require(
            rebuilt.name.startswith("coverage-") and rebuilt.suffix == ".toml",
            f"sample coverage not built under {root}",
        )
        source = rebuilt.parent
        # A sibling of the scratch root, not inside it: a backup inside
        # the tree it backs up shares the failure domain the warning in
        # backup.py names, and the drill should model the layout it
        # recommends rather than warn about itself.
        backups = root.parent / f"{root.name}-backups"
        backups.mkdir()
        archive = write_backup(source, backups).path
        check_backup_freshness(backups)
        restored = root / "restored"
        restored.mkdir()
        written, info = drill_restore(archive, restored)
        print(f"backup-drill: left_out={list(info.left_out)}")
        _require(
            sorted(p.name for p in written)
            == sorted(p.name for p in source.glob("coverage-*.toml") if p.is_file()),
            f"drill restored {[p.name for p in written]}",
        )
        for member in written:
            _require(
                member.read_bytes() == (source / member.name).read_bytes(),
                f"restored {member.name} differs from the source",
            )
        snapshots = load_all(restored)
        _require(bool(snapshots), "drilled restore loaded no snapshot")
        # RTO is measured, not assumed (`docs/RECOVERY.md`): print the drill's
        # own elapsed time so the CI log carries a figure a sized-up drill
        # can be compared against, rather than only a pass.
        elapsed = monotonic() - started
        print(
            f"backup-drill OK: {archive.name} -> {len(written)} document(s) load "
            f"in {elapsed:.2f}s ({archive.stat().st_size:,} bytes)"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
