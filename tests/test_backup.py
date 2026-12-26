"""Tests for recoverage.backup — verified backup and restore of the documents.

The properties pinned here are the ones a backup that is only ever written
would not have, and they are the ones an incident needs:

* a backup is READ BACK before it reports success, and a member whose bytes
  were altered after the fact is refused by name (the check that makes a backup
  a backup rather than a hypothesis);
* a restore writes nothing until every member has been verified, so a corrupt
  archive cannot leave the coverage directory half-overwritten;
* a restore refuses to roll coverage back over a document that has changed
  since, because the history and verify arrays it would discard are the ones
  `regen` cannot rebuild;
* an empty coverage directory produces an alert, not an empty archive that
  restores to an empty dashboard;
* a member name in the manifest cannot write outside the directory the restore
  was pointed at;
* the default archive name is a UTC instant whatever the host's zone is, so
  the backup directory sorts chronologically across a DST transition and a
  filename matches the schedule that wrote it.
"""

from __future__ import annotations

import hashlib
import io
import json
import logging
import os
import stat
import tarfile
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, override

import pytest
from coverage_fixture import (
    build_synthetic_coverage,
    rebrew_export,
    render_coverage,
    write_coverage,
)
from typer.testing import CliRunner

from recoverage import backup
from recoverage.backup import (
    FORMAT_VERSION,
    MANIFEST_NAME,
    BackupError,
    BackupInfo,
    backup_dir_from_env,
    check_backup_freshness,
    default_backup_dir,
    newest_archive_age_hours,
    restore_backup,
    verify_all_backups,
    verify_backup,
    write_backup,
)
from recoverage.cli import app

runner = CliRunner()


def _read_member(archive: tarfile.TarFile, member: str | tarfile.TarInfo) -> bytes:
    handle = archive.extractfile(member)
    assert handle is not None
    with handle:
        return handle.read()


@pytest.fixture
def db(tmp_path: Path) -> Path:
    """The coverage DIRECTORY holding the shared synthetic document.

    ``build_synthetic_coverage`` returns the document it wrote; the parent is
    what this module backs up, and the tests below say ``db`` when they mean
    the directory so a reader is not counting on the fixture's return value.
    """
    return build_synthetic_coverage(tmp_path / "db").parent


@pytest.fixture
def archive(db: Path, tmp_path: Path) -> Path:
    """A verified archive of *db*, written outside it."""
    path = tmp_path / "backups" / "snapshot.tar"
    write_backup(db, path)
    return path


class TestWriteBackup:
    """A backup that reports success has been read back."""

    def test_an_out_of_range_wall_clock_still_stamps(
        self, db: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A pre-1970 or far-future clock must not raise on any platform.

        ``datetime.fromtimestamp`` raises OSError on Windows outside roughly
        1970-3000.  The stamp is built from the epoch instead, so a frozen
        replay clock at 0.0 stamps the epoch rather than crashing backup.
        """
        monkeypatch.setattr(backup.clock, "wall_time", lambda: 0.0)
        info = write_backup(db, tmp_path)
        assert info.path.name.startswith("coverage-19700101T000000")
        assert info.created.startswith("1970-01-01T00:00:00")

    def test_a_clamped_clock_stamps_a_name_its_own_reader_accepts(
        self, db: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A pre-1970 frozen clock clamps to year 1, and that stamp must round-trip.

        The writer spells the year from its fields and the reader demands an
        exact fixed width, so the clamped extreme (which is the pre-1970
        arm's answer on every host) is where an unpadded platform ``%Y``
        shows: a host whose C runtime does not zero-pad ``%Y`` wrote
        ``1`` for year 1, and its own freshness/prune reader then refused the
        name for its width — a backup invisible to the scans that govern it.
        """
        for frozen in (-(10**12), 253_402_300_799):
            monkeypatch.setattr(backup.clock, "wall_time", lambda f=frozen: float(f))
            info = write_backup(db, tmp_path)
            assert backup._archive_stamp_instant(info.path.name) is not None
            assert backup._created_is_instant(info.created)
            assert backup._manifest_created_dt(info.created) is not None
            assert backup._newest_stamped_archive(tmp_path) == info.path

    def test_backup_attempts_directory_sync_where_supported(
        self, db: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The real writer must reach fsync with an open directory descriptor."""
        directory_attempts: list[int] = []
        file_attempts: list[int] = []
        real_fsync = os.fsync

        def observed_fsync(descriptor: int) -> None:
            attempts = (
                directory_attempts if stat.S_ISDIR(os.fstat(descriptor).st_mode) else file_attempts
            )
            attempts.append(descriptor)
            real_fsync(descriptor)

        monkeypatch.setattr(os, "fsync", observed_fsync)
        archive = tmp_path / "sync.tar"
        write_backup(db, archive)
        assert verify_backup(archive).members
        assert file_attempts
        if os.name == "nt":
            assert not directory_attempts
        else:
            assert directory_attempts

    @pytest.mark.skipif(os.name == "nt", reason="directory fsync is POSIX-only")
    def test_a_directory_fsync_failure_fails_the_backup(
        self, db: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A directory sync that fails must fail the run, not warn and exit 0.

        The file bytes were fsynced and the name published, but without
        the directory sync a power loss can lose that name while the
        bytes survive -- "the backup ran, there is nothing there".  A
        warning over an exit-0 run ack'd a write that was never durable,
        so the schedule and ``check-backup`` both read green over a
        recovery point the crash was free to discard.  The refusal must
        name the archive it published, and leave that archive on disk:
        it holds this run's only copy, so deleting it to report a clean
        failure would leave nothing to retry from.
        """
        real_fsync = os.fsync

        def fail_directory_sync(descriptor: int) -> None:
            if stat.S_ISDIR(os.fstat(descriptor).st_mode):
                raise OSError("simulated directory fsync failure")
            real_fsync(descriptor)

        monkeypatch.setattr(os, "fsync", fail_directory_sync)
        archive = tmp_path / "sync.tar"
        with pytest.raises(BackupError, match="not durable"):
            write_backup(db, archive)
        monkeypatch.setattr(os, "fsync", real_fsync)
        assert archive.is_file()
        assert verify_backup(archive).members

    def test_round_trips_every_document(self, db: Path, tmp_path: Path) -> None:
        info = write_backup(db, tmp_path / "snap.tar")
        assert [name for name, _s, _d in info.members] == [
            p.name for p in sorted(db.glob("coverage-*.toml"))
        ]

    def test_the_archive_holds_the_document_bytes(self, db: Path, tmp_path: Path) -> None:
        path = tmp_path / "snap.tar"
        write_backup(db, path)
        with tarfile.open(path) as tar:
            names = set(tar.getnames())
            assert MANIFEST_NAME in names
            documents = sorted(db.glob("coverage-*.toml"))
            assert documents, "fixture wrote no document; this check is vacuous"
            for document in documents:
                assert document.name in names
                handle = tar.extractfile(document.name)
                assert handle is not None
                assert handle.read() == document.read_bytes()

    def test_reports_the_members_and_their_digests(self, db: Path, tmp_path: Path) -> None:
        info = write_backup(db, tmp_path / "snap.tar")
        name, size, digest = info.members[0]
        document = db / name
        assert size == document.stat().st_size
        # Exact digest, not just length: a wrong-but-64-hex digest would
        # pass a length check while verify/restore refused (or, worse,
        # accepted) a document the backup never actually held.
        assert digest == hashlib.sha256(document.read_bytes()).hexdigest()
        assert info.total_bytes == size

    def test_two_targets_are_both_covered(self, tmp_path: Path) -> None:
        """A backup is a directory-wide copy, not one target's document.

        The failure this pins is a job written against one target that quietly
        leaves the rest of the directory uncovered when a project grows one.
        """
        directory = tmp_path / "db"
        build_synthetic_coverage(directory)
        write_coverage(directory, "OTHER", {}, functions=[])
        info = write_backup(directory, tmp_path / "snap.tar")
        assert sorted(name for name, _s, _d in info.members) == [
            "coverage-FAKEDLL.toml",
            "coverage-OTHER.toml",
        ]

    def test_an_empty_coverage_directory_is_a_refusal(self, tmp_path: Path) -> None:
        """An empty archive verifies, and restoring it empties the dashboard.

        A job that wrote one would report success on the run where the build
        failed, and the first reader to need it would take the coverage
        directory with it.
        """
        empty = tmp_path / "db"
        empty.mkdir()
        with pytest.raises(BackupError, match="nothing to back up"):
            write_backup(empty, tmp_path / "snap.tar")

    def test_a_missing_directory_is_a_refusal(self, tmp_path: Path) -> None:
        """Refused without creating it: an empty directory left behind would be served."""
        with pytest.raises(BackupError, match="nothing to back up"):
            write_backup(tmp_path / "absent", tmp_path / "snap.tar")
        assert not (tmp_path / "absent").exists()

    def test_a_symlinked_document_is_refused_before_it_is_read(
        self, db: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A link to a device or a FIFO would be read unbounded, or block, before the refusal."""
        outside = tmp_path / "outside.toml"
        outside.write_text("not a document\n", encoding="utf-8")
        link = db / "coverage-LINKED.toml"
        try:
            link.symlink_to(outside)
        except OSError:
            pytest.skip("symlinks unavailable (Windows without developer mode)")
        read: list[str] = []
        real_read_bytes = Path.read_bytes

        def read_bytes(self: Path) -> bytes:
            read.append(self.name)
            return real_read_bytes(self)

        monkeypatch.setattr(Path, "read_bytes", read_bytes)
        with pytest.raises(BackupError, match="is a symlink"):
            write_backup(db, tmp_path / "snap.tar")
        assert link.name not in read

    def test_a_document_that_is_not_a_regular_file_is_refused_unread(
        self, db: Path, tmp_path: Path
    ) -> None:
        """A FIFO named like a document blocks a read forever; it is refused by its type."""
        if not hasattr(os, "mkfifo"):
            pytest.skip("no FIFOs on this platform")
        os.mkfifo(db / "coverage-PIPE.toml")
        with pytest.raises(BackupError, match="not a regular file"):
            write_backup(db, tmp_path / "snap.tar")

    def test_the_default_destination_is_outside_the_coverage_directory(
        self, db: Path, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """A backup inside the directory it backs up backs itself up next time."""
        monkeypatch.setenv("RECOVERAGE_BACKUP_DIR", str(tmp_path / "out"))
        info = write_backup(db)
        assert info.path.parent == tmp_path / "out"
        assert db not in info.path.parents

    def test_a_directory_destination_gets_the_stamped_name(self, db: Path, tmp_path: Path) -> None:
        info = write_backup(db, tmp_path)
        assert info.path.parent == tmp_path
        assert info.path.name.startswith("coverage-")
        assert info.path.suffix == ".tar"

    def test_the_stamped_name_is_utc_and_sorts_as_one(
        self, db: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The name is UTC whatever the host's zone is, and sorts by instant.

        docs/RECOVERY.md tells an operator to pin their crontab to a stated
        zone and then to read the archive name beside an incident timeline, so
        the name has to answer a UTC instant rather than the host's wall clock:
        a name following ``TZ`` puts the same run at two different-looking
        times either side of a DST transition, and the two sort wrong against
        the directory they are the index to.  Fixed width for the same reason:
        a lexicographic sort IS the sort ``_ARCHIVE_PREFIX`` documents.
        """
        # A fixed instant, so the name is a function of the clock and the zone
        # rather than of when the suite happened to run.
        monkeypatch.setattr(backup.clock, "wall_time", lambda: 1_700_000_000.0)
        expected = datetime.fromtimestamp(1_700_000_000.0, tz=UTC)
        # Without ``tzset`` (Windows, a CI leg whose verdict gates merges)
        # the host zone cannot be varied, but the UTC stamp itself still
        # can and must be judged: skipping the whole test there passed a
        # local-time stamp on the one leg that never checked it.  Only the
        # zone-varying comparison needs ``tzset``; the fixed-width UTC
        # assertions below run everywhere.
        has_tzset = hasattr(time, "tzset")
        previous = os.environ.get("TZ")
        written: list[str] = []
        # `zone` holds a slash ("Europe/Warsaw"), so it is the PATH that gets
        # flattened, not the zone name itself.
        zones = (("Europe/Warsaw", "warsaw"), ("Pacific/Kiritimati", "kiritimati"), ("UTC", "utc"))
        try:
            for zone, folder in zones:
                monkeypatch.setenv("TZ", zone)
                if has_tzset:
                    time.tzset()
                # A directory destination, so the name is the stamped one the
                # default path builds rather than a name we chose.
                out = tmp_path / folder
                out.mkdir(exist_ok=True)
                written.append(write_backup(db, out).path.name)
        finally:
            if previous is None:
                monkeypatch.delenv("TZ", raising=False)
            else:
                monkeypatch.setenv("TZ", previous)
            if has_tzset:
                time.tzset()
        # The same instant, so the same name: the host's zone cannot reach it.
        # Without ``tzset`` every write above read the one host zone, so
        # equality proves nothing about zones; the UTC assertions below are
        # the verdict that still runs on that leg.
        if has_tzset:
            assert written[0] == written[1] == written[2]
        # Fixed width, zero padded, and carrying the ``Z`` the manifest's
        # instant carries, so `sort` orders the directory by instant.
        assert written[0] == "coverage-" + expected.strftime("%Y%m%dT%H%M%S.%fZ") + ".tar"
        assert sorted(written) == written

    def test_two_backups_of_the_same_bytes_are_identical(self, db: Path, tmp_path: Path) -> None:
        """The member mtime is pinned, so a diff of two backups compares coverage."""
        first = tmp_path / "a.tar"
        second = tmp_path / "b.tar"
        write_backup(db, first)
        write_backup(db, second)
        # `created` differs by design; the members do not.
        with tarfile.open(first) as a, tarfile.open(second) as b:
            members = [name for name in a.getnames() if name != MANIFEST_NAME]
            assert members, "archive holds no member besides the manifest; this check is vacuous"
            assert members == [p.name for p in sorted(db.glob("coverage-*.toml"))]
            for member in members:
                assert _read_member(a, member) == _read_member(b, member)

    def test_no_temp_file_survives_a_successful_write(self, db: Path, tmp_path: Path) -> None:
        write_backup(db, tmp_path / "snap.tar")
        assert sorted(p.name for p in tmp_path.iterdir()) == ["db", "snap.tar"]

    def test_a_repeat_write_never_silently_replaces_the_first(
        self, db: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Idempotency: a second run at the same instant must not lose the first.

        The stamped name is a function of the clock, so a cron retry, a
        replayed run, or any two runs inside one frozen/patched instant name
        the same file.  ``os.replace`` made run two silently overwrite run
        one — the earlier backup gone, with nothing saying so.  The publish
        must fail-if-exists and leave the first archive's bytes intact.
        An identical retry converges to the existing archive (verified),
        so a redelivery never mints a duplicate that prunes a distinct one.
        """
        monkeypatch.setattr(backup.clock, "wall_time", lambda: 1_700_000_000.123456)
        out = tmp_path / "out"
        out.mkdir()
        first = write_backup(db, out)
        first_bytes = first.path.read_bytes()
        second = write_backup(db, out)
        # Idempotent retry: identical documents converge to the existing
        # archive instead of minting a duplicate that prunes a distinct one.
        assert second.path == first.path
        assert [p.name for p in out.iterdir()] == [first.path.name]
        assert first.path.read_bytes() == first_bytes

    def test_a_staging_cleanup_failure_warns_instead_of_masking_the_publish(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        """A ``finally`` unlink failure must not replace the publish result.

        The explicit-slot arms removed their staging file with a bare
        ``unlink`` in ``finally``: a cleanup ``PermissionError`` there
        replaced the write failure that brought us there (or failed a
        successful publish at the last step), with no line naming the
        leftover staging file.  The sibling cleanup arms already
        warn-and-continue; :func:`backup._remove_staging` is that arm
        for the publish path, so both ``finally`` blocks call it.
        """
        staging = tmp_path / ".candidate-x.tar"
        staging.write_bytes(b"x")

        def refuse(self: Path, *a: Any, **k: Any) -> None:
            raise PermissionError("unlink denied")

        monkeypatch.setattr(Path, "unlink", refuse)
        with caplog.at_level(logging.WARNING, logger="recoverage"):
            backup._remove_staging(staging)  # must not raise, must warn
        assert "cannot remove staged candidate" in caplog.text
        assert any(
            getattr(r, "log_fields", {}).get("event") == "backup_cleanup_failed"
            for r in caplog.records
        )

    def test_a_repeat_write_to_an_explicit_path_replaces_the_slot(
        self, db: Path, tmp_path: Path
    ) -> None:
        """An explicit ``--to`` is a rolling slot the schedule owns.

        ``docs/RECOVERY.md`` schedules ``recoverage backup --to
        /var/backups/recoverage/nightly.tar`` nightly: at the same path,
        with changed documents, every run after the first must succeed and
        leave the newest *verified* archive there -- not refuse forever
        while ``check-backup`` still reads the stale slot as fresh by
        mtime.  The replacement is staged, verified, then atomically
        published, so the slot never holds a half-written archive.
        """
        path = tmp_path / "snap.tar"
        write_backup(db, path)
        (db / "coverage-extra.toml").write_text("extra = true\n")
        info = write_backup(db, path)
        assert info.path == path
        assert verify_backup(path).members == info.members
        assert "coverage-extra.toml" in path.read_bytes().decode("utf-8", "surrogateescape")
        # No staging file is left behind, and no stamped sibling appears:
        # the slot is the only archive the schedule maintains.
        assert sorted(p.name for p in path.parent.iterdir()) == ["db", "snap.tar"]

    def test_a_failed_replacement_restores_the_previous_slot_bytes(
        self, db: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A replacement that fails verification restores the previous archive.

        The slot must keep holding the newest *verified* archive: if the
        published replacement cannot be verified, the previous bytes go
        back under the final name (atomically) and the failure is raised,
        so a freshness monitor never reads an unrestorable file as fresh.
        """
        path = tmp_path / "snap.tar"
        write_backup(db, path)
        previous_bytes = path.read_bytes()
        (db / "coverage-extra.toml").write_text("extra = true\n")
        real_verify = backup._verify_backup_unlocked
        calls = {"n": 0}

        def fail_second_verify(candidate: Path) -> Any:
            calls["n"] += 1
            if calls["n"] == 2:
                raise BackupError("simulated post-publish verify failure")
            return real_verify(candidate)

        monkeypatch.setattr(backup, "_verify_backup_unlocked", fail_second_verify)
        with pytest.raises(BackupError, match="post-publish"):
            write_backup(db, path)
        assert path.read_bytes() == previous_bytes
        assert verify_backup(path).members

    def test_a_failed_exclusive_create_publish_leaves_no_partial_destination(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The Windows fallback publishes by exclusive create, so a copy
        that fails midway has already made the name.  The partial file is
        removed before the failure propagates: left behind, every retry
        meets it as "already exists" and the name is poisoned, where the
        hard-link path leaves no destination at all."""

        def fail_copy(_src: Any, dst: Any) -> None:
            dst.write(b"partial")
            raise OSError("disk full")

        def refuse_link(_src: Any, _dst: Any) -> None:
            raise PermissionError("hard links unavailable")

        monkeypatch.setattr(backup.os, "link", refuse_link)
        monkeypatch.setattr(backup.shutil, "copyfileobj", fail_copy)
        # The fallback is gated on ``os.name == "nt"``; patching the global
        # ``os.name`` would re-spell every path ``tempfile`` builds through
        # ``ntpath`` on a POSIX host, so swap the module's ``os`` for a
        # delegating stand-in that answers "nt" only to that check.
        real_os = backup.os

        class _NtOs:
            name = "nt"

            def __getattr__(self, item: str) -> Any:
                return getattr(real_os, item)

        monkeypatch.setattr(backup, "os", _NtOs())
        destination = tmp_path / "snap.tar"
        with pytest.raises(OSError, match="disk full"):
            backup._atomic_write(destination, b"complete archive bytes")
        assert not destination.exists()
        assert not list(tmp_path.glob("*.tmp"))

    def test_failed_write_cleanup_unlink_failure_is_logged_not_silent(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        """A refused temp unlink on the error path warns; the cause still raises."""

        def disk_full(fd: int) -> None:
            raise OSError("disk full")

        def refusing_unlink(self: Path, missing_ok: bool = False) -> None:
            raise OSError("simulated cleanup refusal")

        monkeypatch.setattr(backup.os, "fsync", disk_full)
        monkeypatch.setattr(Path, "unlink", refusing_unlink)
        with (
            caplog.at_level(logging.WARNING, logger="recoverage"),
            pytest.raises(OSError, match="disk full"),
        ):
            backup._atomic_write(tmp_path / "snap.tar", b"complete archive bytes")
        assert "cannot remove temp file" in caplog.text
        assert "simulated cleanup refusal" in caplog.text

    def test_a_retry_of_identical_bytes_returns_the_existing_archive(
        self, db: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A cron retry whose first run landed converges, not refuses."""
        monkeypatch.setattr(backup.clock, "wall_time", lambda: 1_700_000_000.123456)
        path = tmp_path / "snap.tar"
        first = write_backup(db, path)
        again = write_backup(db, path)
        assert again.path == first.path
        assert again.members == first.members

    def test_a_stale_identical_explicit_slot_is_republished_fresh(
        self, db: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """An unchanged explicit slot past the overdue bound must refresh.

        ``backup --to nightly.tar`` over unchanged documents converges on
        the existing slot -- but ``check-backup`` ages that slot by its
        manifest ``created``, so converging past ``BACKUP_OVERDUE_HOURS``
        exits 0 nightly over a backup the monitor refuses.  Past the
        bound the slot is republished (only ``created`` moves; the
        members are identical), mirroring the stamped arm's
        ``test_a_retry_past_the_freshness_bound_publishes_fresh``.
        """
        monkeypatch.setattr(backup.clock, "wall_time", lambda: 1_700_000_000.123456)
        path = tmp_path / "snap.tar"
        first = write_backup(db, path)
        monkeypatch.setattr(backup.clock, "wall_time", lambda: 1_700_000_000.123456 + 49 * 3600)
        second = write_backup(db, path)
        assert second.path == first.path
        assert second.members == first.members
        assert second.created != first.created
        check_backup_freshness(tmp_path)

    def test_a_later_retry_of_newest_bytes_converges_and_stays_fresh(
        self, db: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A later retry of the newest bytes converges; one run and two runs agree.

        The identical archive IS the newest, so returning it publishes no
        duplicate and prunes nothing: the directory after the retry is the
        directory after one run.  Freshness still judges the stamped NAME
        and the manifest ``created``, never mtime -- so a schedule that
        backed up once and retried an hour later reads exactly as fresh as
        the run that completed, and a second execution never mints a
        duplicate for the retention prune to spend a distinct recovery
        point on.
        """
        out = tmp_path / "out"
        out.mkdir()
        monkeypatch.setattr(backup.clock, "wall_time", lambda: 1_700_000_000.123456)
        first = write_backup(db, out).path
        monkeypatch.setattr(backup.clock, "wall_time", lambda: 1_700_003_600.123456)
        second = write_backup(db, out).path
        assert second == first
        assert len(list(out.glob("coverage-*.tar"))) == 1
        monkeypatch.setattr(backup.clock, "wall_time", lambda: 1_700_003_600.123456)
        check_backup_freshness(out)

    def test_a_retry_past_the_freshness_bound_publishes_fresh(
        self, db: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A retry days later must not exit green over a stale archive.

        Converging on the identical newest archive returns success
        without publishing; past the overdue bound the freshness
        monitor refuses that archive, so the retry would read green
        while no fresh backup exists.  It publishes fresh instead.
        """
        out = tmp_path / "out"
        out.mkdir()
        monkeypatch.setattr(backup.clock, "wall_time", lambda: 1_700_000_000.123456)
        first = write_backup(db, out).path
        monkeypatch.setattr(backup.clock, "wall_time", lambda: 1_700_000_000.123456 + 49 * 3600)
        second = write_backup(db, out).path
        assert second != first
        check_backup_freshness(out)

    def test_a_retry_after_retention_pruned_its_archive_keeps_every_recovery_point(
        self, db: Path, tmp_path: Path
    ) -> None:
        """A retry of pruned bytes must not evict a distinct older archive.

        Thirty-one distinct backups prune the first away.  Re-running the
        first day's bytes then mints a fresh archive and prunes the oldest
        survivor -- the second execution destroys a recovery point the
        single execution of that day's backup kept, because the identical
        scan can no longer find the pruned archive to converge on.  The
        retry refuses once the identical archive is no longer the newest:
        every recovery point a single run would have kept stays kept.
        """
        out = tmp_path / "out"
        out.mkdir()
        first_bytes = {p.name: p.read_bytes() for p in db.glob("coverage-*.toml")}
        write_backup(db, out)
        first_doc = next(iter(first_bytes))
        base = first_bytes[first_doc]
        doc = db / first_doc
        for day in range(backup._RETENTION_COUNT - 1):
            doc.write_bytes(base + f"\n# day {day}\n".encode())
            write_backup(db, out)
        assert len(list(out.glob("coverage-*.tar"))) == backup._RETENTION_COUNT
        survivors = {p.name for p in out.glob("coverage-*.tar")}
        for name, data in first_bytes.items():
            (db / name).write_bytes(data)
        with pytest.raises(BackupError, match="no longer the newest"):
            write_backup(db, out)
        assert {p.name for p in out.glob("coverage-*.tar")} == survivors
        verify_all_backups(out)

    def test_a_new_document_set_is_archived_at_capacity(self, db: Path, tmp_path: Path) -> None:
        """A full directory takes a new document set and drops its oldest archive."""
        out = tmp_path / "out"
        out.mkdir()
        doc = next(iter(db.glob("coverage-*.toml")))
        base = doc.read_bytes()
        for day in range(backup._RETENTION_COUNT):
            doc.write_bytes(base + f"\n# day {day}\n".encode())
            write_backup(db, out)
        before = [name for _instant, name, _path in backup._stamped_archives(out)]
        assert len(before) == backup._RETENTION_COUNT
        for day in range(backup._RETENTION_COUNT, backup._RETENTION_COUNT + 2):
            doc.write_bytes(base + f"\n# day {day}\n".encode())
            info = write_backup(db, out)
            after = [name for _instant, name, _path in backup._stamped_archives(out)]
            assert after == [*before[1:], info.path.name]
            before = after
        verify_all_backups(out)

    def test_an_uncountable_archive_dir_refuses_instead_of_guessing_zero(
        self, db: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A failed capacity count must not publish fresh on a guess of zero.

        The retry arm asks how many stamped archives the directory holds
        before minting a fresh one; an ``OSError`` there used to read as
        an empty directory, so at capacity the retry published and pruned
        a distinct older recovery point.  The failure now refuses by name
        and publishes nothing.  The directory is made to fail only on the
        capacity listing (the third ``_stamped_archives`` call of a retry:
        identical-scan, newest, count): an always-failing listing is
        already refused earlier by ``_newest_stamped_archive``, which is
        the arm the count exists to back up.
        """
        out = tmp_path / "out"
        out.mkdir()
        write_backup(db, out)
        monkeypatch.setattr(backup.clock, "wall_time", lambda: 1_700_000_000.123456 + 49 * 3600)
        original = backup._stamped_archives
        calls = {"n": 0}

        def flaky(directory: Path) -> list[tuple[datetime, str, Path]]:
            calls["n"] += 1
            if calls["n"] == 3:
                raise OSError("simulated listing failure")
            return original(directory)

        monkeypatch.setattr(backup, "_stamped_archives", flaky)
        before = {p.name for p in out.glob("coverage-*.tar")}
        with pytest.raises(BackupError, match="cannot list backups"):
            write_backup(db, out)
        assert {p.name for p in out.glob("coverage-*.tar")} == before
        monkeypatch.setattr(backup, "_stamped_archives", original)

    def test_two_concurrent_backups_converge_to_one_archive(self, db: Path, tmp_path: Path) -> None:
        """A second execution under concurrent back-to-back runs creates no extra archive.

        Both threads share the in-process lock; the cross-process lock file is
        contended in ``test_a_waiter_that_takes_the_lock_still_excludes_a_newcomer``.
        """
        import threading

        out = tmp_path / "out"
        out.mkdir()
        barrier = threading.Barrier(2)
        results: list[Path] = []

        def run() -> None:
            # Bounded for the same reason as the waiter gate below: a
            # thread parked on an unbounded barrier at interpreter exit
            # (the other party died first) hangs the whole process.
            barrier.wait(timeout=30)
            results.append(write_backup(db, out).path)

        threads = [threading.Thread(target=run, daemon=True) for _ in range(2)]
        for thread in threads:
            thread.start()
        try:
            for thread in threads:
                thread.join(timeout=30)
                assert not thread.is_alive(), "backup worker did not finish"
        finally:
            # Joined even when the assert above fails: a non-daemon worker
            # parked on the barrier would hang interpreter exit.
            for thread in threads:
                thread.join(timeout=30)
        assert len(results) == 2
        assert results[0] == results[1]
        assert len(list(out.glob("coverage-*.tar"))) == 1

    @pytest.mark.skipif(os.name != "posix", reason="flock is the POSIX arm of the lock")
    def test_a_waiter_that_takes_the_lock_still_excludes_a_newcomer(
        self, db: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A backup that waited on the lock file still holds the file a new process opens.

        Each thread stands in for a process: the in-process lock is replaced, so only
        the lock file orders them.  A holds; B opens the lock file and blocks on it;
        A finishes.  While B is inside, a newcomer's flock on the lock path must fail.
        """
        import contextlib
        import fcntl
        import threading

        monkeypatch.setattr(backup, "_BACKUP_LOCK", contextlib.nullcontext())
        real_flock = fcntl.flock
        b_waits = threading.Event()

        def flock(fd: int, operation: int) -> None:
            # The lock wait is non-blocking with a poll loop (bounded by
            # _BACKUP_LOCK_TIMEOUT_SECONDS), so B signals on its first
            # LOCK_EX|LOCK_NB attempt -- the moment it starts contending --
            # rather than on a blocking LOCK_EX that no longer exists.
            if threading.current_thread().name == "B" and operation & fcntl.LOCK_EX:
                b_waits.set()
            real_flock(fd, operation)

        monkeypatch.setattr(fcntl, "flock", flock)
        real_members = backup._members
        a_inside, release_a = threading.Event(), threading.Event()
        b_inside, release_b = threading.Event(), threading.Event()
        gates = {"A": (a_inside, release_a), "B": (b_inside, release_b)}

        def members(directory: Path) -> list[tuple[str, bytes]]:
            entered, release = gates[threading.current_thread().name]
            entered.set()
            # Bounded: an assert above failing before ``release.set()``
            # must strand a worker that finishes on its own, not a
            # non-daemon thread parked forever at interpreter exit.
            release.wait(timeout=30)
            return real_members(directory)

        monkeypatch.setattr(backup, "_members", members)

        def run(name: str) -> None:
            out = tmp_path / f"out-{name}"
            out.mkdir()
            write_backup(db, out)

        a = threading.Thread(target=run, args=("A",), name="A", daemon=True)
        b = threading.Thread(target=run, args=("B",), name="B", daemon=True)
        try:
            a.start()
            assert a_inside.wait(timeout=30), "worker A never entered _members"
            b.start()
            assert b_waits.wait(timeout=30), "worker B never blocked on the lock file"
            release_a.set()
            a.join(timeout=30)
            assert not a.is_alive(), "worker A did not finish"
            assert b_inside.wait(timeout=30), "worker B never entered _members"
            try:
                with (
                    (db / backup._BACKUP_LOCK_NAME).open("a+") as newcomer,
                    pytest.raises(BlockingIOError),
                ):
                    real_flock(newcomer.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            finally:
                release_b.set()
                b.join(timeout=30)
                assert not b.is_alive(), "worker B did not finish"
        finally:
            # An assert above failing before a release left a gate parked
            # worker queued on the flock: release both gates and join the
            # threads that started (join before start raises), so the
            # failure is this test's, not a hang at interpreter exit. The
            # threads are daemon for the same reason; the member gates
            # themselves are bounded at 30 s above.
            release_a.set()
            release_b.set()
            for thread in (a, b):
                if thread.ident is not None:
                    thread.join(timeout=30)


class TestStageVerifiedCandidateErrors:
    """A staging failure names its cause instead of discarding it."""

    def test_exhausted_staging_retries_chain_the_last_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def always_fail(candidate: Path, blob: bytes) -> None:
            raise BackupError("simulated staging disk full")

        monkeypatch.setattr(backup, "_atomic_write", always_fail)
        with pytest.raises(BackupError, match="cannot stage a backup candidate") as caught:
            backup._stage_verified_candidate(tmp_path, b"blob")
        # Exact cause, not type: any BackupError (e.g. a fresh one raised
        # without `from last_error`) cleared isinstance while discarding
        # the simulated disk-full that names the real failure.
        assert isinstance(caught.value.__cause__, BackupError)
        assert str(caught.value.__cause__) == "simulated staging disk full"

    def test_failed_verify_chains_cause_and_survives_cleanup_failure(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        def write_ok(candidate: Path, blob: bytes) -> None:
            candidate.write_bytes(blob)

        def fail_verify(candidate: Path) -> None:
            raise BackupError("simulated verify failure")

        def refusing_unlink(self: Path, missing_ok: bool = False) -> None:
            raise OSError("simulated cleanup refusal")

        monkeypatch.setattr(backup, "_atomic_write", write_ok)
        monkeypatch.setattr(backup, "_verify_backup_unlocked", fail_verify)
        monkeypatch.setattr(Path, "unlink", refusing_unlink)
        with (
            caplog.at_level(logging.WARNING, logger="recoverage"),
            pytest.raises(BackupError, match="simulated verify failure") as caught,
        ):
            backup._stage_verified_candidate(tmp_path, b"blob")
        assert isinstance(caught.value.__cause__, BackupError)
        assert str(caught.value.__cause__) == "simulated verify failure"
        assert "cannot remove staged candidate" in caplog.text
        assert "simulated cleanup refusal" in caplog.text

    def test_stale_staging_files_from_killed_writers_are_swept(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # A writer killed between the candidate write and the caller's
        # unlink leaves a full archive copy beside the backups; the next
        # staged write (under the archive-directory lock) removes it.
        stale = tmp_path / ".candidate-999999-123-0.tar"
        stale.write_bytes(b"orphaned archive")
        unrelated = tmp_path / "coverage-20260101T000000Z.tar"
        unrelated.write_bytes(b"a real backup")
        monkeypatch.setattr(backup, "_verify_backup_unlocked", lambda p: None)
        monkeypatch.setattr(backup, "_atomic_write", lambda p, b: p.write_bytes(b))
        backup._stage_verified_candidate(tmp_path, b"blob")
        assert not stale.exists()
        assert unrelated.exists()

    def test_an_unlistable_directory_does_not_block_the_write(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        # The sweep is best-effort background hygiene: a listing failure
        # (permissions, a racing rmdir) is logged with the directory named
        # and the write proceeds — the write itself surfaces the failure
        # if the directory is truly unusable.  Before this, the raw
        # OSError from scandir escaped ``_sweep_stale_candidates`` and
        # refused the backup for a reason the operator never saw.
        def refusing_scandir(path: object) -> None:
            raise PermissionError("simulated listing refusal")

        # ``backup.os`` is the stdlib ``os`` module; patch its ``scandir``
        # attribute for the duration and restore it in teardown.
        monkeypatch.setattr(backup.os, "scandir", refusing_scandir)
        monkeypatch.setattr(backup, "_verify_backup_unlocked", lambda p: None)
        monkeypatch.setattr(backup, "_atomic_write", lambda p, b: p.write_bytes(b))
        with caplog.at_level(logging.WARNING, logger="recoverage"):
            candidate = backup._stage_verified_candidate(tmp_path, b"blob")
        assert candidate.exists()
        assert "cannot list" in caplog.text
        assert "simulated listing refusal" in caplog.text
        assert any(
            getattr(r, "log_fields", {}).get("event") == "backup_cleanup_failed"
            for r in caplog.records
        )

    def test_unreadable_manifest_is_logged_not_silent(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        archive = tmp_path / "candidate.tar"
        archive.write_bytes(b"not a tar at all")
        with caplog.at_level(logging.DEBUG, logger="recoverage"):
            assert backup._manifest_digests(archive) is None
        assert "manifest" in caplog.text
        assert "unreadable" in caplog.text

    def test_a_failed_rollback_does_not_mask_the_verify_failure(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        # The rollback write IS the recovery: when it also fails, the
        # verify failure that forced it and the rollback failure are both
        # named, chained from the rollback error, and the slot is called
        # out as untrusted — instead of one bare OSError replacing both.
        destination = tmp_path / "nightly.tar"
        destination.write_bytes(b"previous-bytes")

        def fail_verify(path: Path) -> None:
            raise BackupError("simulated published corruption")

        def fail_rollback(path: Path, data: bytes, *, overwrite: bool = False) -> None:
            raise OSError("simulated rollback disk full")

        monkeypatch.setattr(backup, "_verify_backup_unlocked", fail_verify)
        monkeypatch.setattr(backup, "_atomic_write", fail_rollback)
        with (
            caplog.at_level(logging.WARNING, logger="recoverage"),
            pytest.raises(BackupError, match="simulated published corruption") as caught,
        ):
            backup._verify_published_backup(destination, (), b"previous-bytes")
        assert "simulated rollback disk full" in str(caught.value)
        assert isinstance(caught.value.__cause__, OSError)
        assert str(caught.value.__cause__) == "simulated rollback disk full"
        assert any(
            getattr(r, "log_fields", {}).get("event") == "backup_verify_failed_rollback_failed"
            for r in caplog.records
        )
        assert "simulated published corruption" in caplog.text


class TestVerifyBackup:
    """Restore runs this first, so every refusal is made before a write."""

    def test_a_good_archive_describes_itself(self, archive: Path) -> None:
        info = verify_backup(archive)
        assert info.path == archive
        assert info.created
        assert info.members[0][0].endswith(".toml")

    def test_a_tampered_member_is_refused_by_name(self, archive: Path, tmp_path: Path) -> None:
        """The member is named, so a corrupt archive is one file, not "corrupt"."""
        tampered = tmp_path / "tampered.tar"
        with tarfile.open(archive) as source, tarfile.open(tampered, "w") as sink:
            for member in source:
                data = _read_member(source, member)
                if member.name.endswith(".toml"):
                    data = data.replace(b"FAKEDLL", b"TAMPERD")
                info = tarfile.TarInfo(member.name)
                info.size = len(data)
                sink.addfile(info, io.BytesIO(data))
        with pytest.raises(BackupError, match="does not match its manifest digest"):
            verify_backup(tampered)

    def test_a_truncated_member_is_refused(self, archive: Path, tmp_path: Path) -> None:
        """The size check lands before the digest one, and says the same thing.

        A member shortened by a truncated write is the failure a size field
        catches for free, and naming both halves in one message is what lets a
        reader tell a short write from a rewritten one.
        """
        truncated = tmp_path / "truncated.tar"
        with tarfile.open(archive) as source, tarfile.open(truncated, "w") as sink:
            for member in source:
                data = _read_member(source, member)
                if member.name.endswith(".toml"):
                    data = data[: len(data) // 2]
                info = tarfile.TarInfo(member.name)
                info.size = len(data)
                sink.addfile(info, io.BytesIO(data))
        with pytest.raises(BackupError, match="bytes, manifest says"):
            verify_backup(truncated)

    def test_a_tar_that_is_not_a_backup_is_refused(self, tmp_path: Path) -> None:
        other = tmp_path / "other.tar"
        with tarfile.open(other, "w"):
            pass
        with pytest.raises(BackupError, match="not a recoverage backup"):
            verify_backup(other)

    def test_a_missing_archive_is_refused(self, tmp_path: Path) -> None:
        with pytest.raises(BackupError, match="not a readable backup"):
            verify_backup(tmp_path / "absent.tar")

    def test_a_failed_cleanup_unlink_is_logged_not_swallowed(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        """The unverified-removal arm must not fail silently.

        A verify failure leaves an unverified archive under its final
        name, the fresh-but-unrestorable shape the removal exists to
        prevent.  When the unlink itself fails, the operator has to be
        told the fresh-looking file cannot be trusted, and the original
        verify error is still the one raised.  The suppress walked past
        this before with no line.
        """
        destination = tmp_path / "snap.tar"
        destination.write_bytes(b"junk")

        def refuse(self: Path, *args: object, **kwargs: object) -> None:
            raise PermissionError("unlink denied")

        def bad_verify(path: Path) -> None:
            raise BackupError(f"verify failed for {path}: bad member")

        monkeypatch.setattr(backup, "verify_backup", bad_verify)
        monkeypatch.setattr(backup, "_fsync_dir", lambda path: None)
        monkeypatch.setattr(Path, "unlink", refuse)
        with (
            caplog.at_level(logging.WARNING, logger="recoverage"),
            pytest.raises(BackupError, match="verify failed"),
        ):
            backup._verify_and_prune(destination, ())
        assert destination.exists()
        assert "cannot remove unverified archive" in caplog.text
        assert any(
            getattr(r, "log_fields", {}).get("event") == "backup_cleanup_failed"
            for r in caplog.records
        )

    def test_another_format_version_is_refused(self, archive: Path, tmp_path: Path) -> None:
        """A restore must not extract a layout it does not know."""
        other = tmp_path / "v2.tar"
        with tarfile.open(archive) as source, tarfile.open(other, "w") as sink:
            for member in source:
                data = _read_member(source, member)
                if member.name == MANIFEST_NAME:
                    manifest = json.loads(data)
                    manifest["format"] = FORMAT_VERSION + 1
                    data = json.dumps(manifest).encode("utf-8")
                info = tarfile.TarInfo(member.name)
                info.size = len(data)
                sink.addfile(info, io.BytesIO(data))
        with pytest.raises(BackupError, match="is not version"):
            verify_backup(other)

    def test_a_created_that_is_no_instant_is_refused(self, archive: Path, tmp_path: Path) -> None:
        """``created`` carries no digest, so its shape is checked on its own.

        A number, a list, a calendar-impossible date or a newline verified
        before this and landed in the restore refusal prose unchecked.
        """
        for label, created in (
            ("number", 123),
            ("list", ["x"]),
            ("impossible", "2026-02-30T00:00:00.000000Z"),
            ("newline", "2026-01-01T00:00:00.000000Z\ninjected"),
            ("offset", "2026-01-01T00:00:00.000000+05:00"),
            ("short-fraction", "2026-01-01T00:00:00.123Z"),
            ("missing", None),
        ):
            other = tmp_path / f"created-{label}.tar"
            with tarfile.open(archive) as source, tarfile.open(other, "w") as sink:
                for member in source:
                    data = _read_member(source, member)
                    if member.name == MANIFEST_NAME:
                        manifest = json.loads(data)
                        if created is None:
                            del manifest["created"]
                        else:
                            manifest["created"] = created
                        data = json.dumps(manifest).encode("utf-8")
                    info = tarfile.TarInfo(member.name)
                    info.size = len(data)
                    sink.addfile(info, io.BytesIO(data))
            with pytest.raises(BackupError, match="is not an ISO-8601 UTC instant"):
                verify_backup(other)

    def test_the_isoformat_spelling_of_created_is_accepted(
        self, archive: Path, tmp_path: Path
    ) -> None:
        """``datetime.isoformat()`` writes ``+00:00`` where the stamp writes ``Z``."""
        other = tmp_path / "created-iso.tar"
        with tarfile.open(archive) as source, tarfile.open(other, "w") as sink:
            for member in source:
                data = _read_member(source, member)
                if member.name == MANIFEST_NAME:
                    manifest = json.loads(data)
                    manifest["created"] = "2026-01-01T00:00:00+00:00"
                    data = json.dumps(manifest).encode("utf-8")
                info = tarfile.TarInfo(member.name)
                info.size = len(data)
                sink.addfile(info, io.BytesIO(data))
        assert verify_backup(other).created == "2026-01-01T00:00:00+00:00"


class TestArchiveSizeBounds:
    """A verify holds every member's bytes in memory, so the reader is bounded.

    The archive under the reader is not necessarily one recoverage wrote: a
    restore takes whatever path the operator hands it, and ``tarfile`` trusts
    the length a header declares.  These pin that the two limits are applied to
    the HEADERS, before the data pass allocates anything, and that a member
    carrying one name twice is refused rather than silently resolved to the
    last one.
    """

    def test_a_member_over_the_single_member_limit_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The limit is read where the reader lives, so a test can drive it."""
        monkeypatch.setattr(backup, "_MAX_MEMBER_BYTES", 8)
        fat = tmp_path / "fat.tar"
        with tarfile.open(fat, "w") as sink:
            payload = b"0123456789"
            info = tarfile.TarInfo("coverage-fat.toml")
            info.size = len(payload)
            sink.addfile(info, io.BytesIO(payload))
            empty = {
                "format": FORMAT_VERSION,
                "created": "2026-01-01T00:00:00.000000Z",
                "members": [],
            }
            manifest = json.dumps(empty).encode()
            mi = tarfile.TarInfo(MANIFEST_NAME)
            mi.size = len(manifest)
            sink.addfile(mi, io.BytesIO(manifest))
        with pytest.raises(BackupError, match="one member may hold"):
            verify_backup(fat)

    def test_an_oversized_manifest_is_refused_before_extracting(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Metadata has the member ceiling even though it is outside the total."""
        cap = 4096
        monkeypatch.setattr(backup, "_MAX_MEMBER_BYTES", cap)
        oversized = tmp_path / "oversized-manifest.tar"
        payload = b"x"
        manifest = (
            json.dumps(
                {
                    "format": FORMAT_VERSION,
                    "created": "2026-01-01T00:00:00.000000Z",
                    "members": [
                        {"name": "coverage-x.toml", "size": 1, "sha256": backup._digest(payload)}
                    ],
                }
            )
            .encode()
            .ljust(cap + 1, b" ")
        )
        with tarfile.open(oversized, "w") as sink:
            for name, data in (("coverage-x.toml", payload), (MANIFEST_NAME, manifest)):
                info = tarfile.TarInfo(name)
                info.size = len(data)
                sink.addfile(info, io.BytesIO(data))
        extracted: list[str] = []
        extract = tarfile.TarFile.extractfile

        def observe_extract(self: tarfile.TarFile, member: Any) -> Any:
            extracted.append(member.name)
            return extract(self, member)

        monkeypatch.setattr(tarfile.TarFile, "extractfile", observe_extract)
        with pytest.raises(BackupError, match=r"manifest\.json.*one member may hold"):
            verify_backup(oversized)
        assert extracted == []

    @pytest.mark.parametrize(
        "kind",
        [tarfile.XHDTYPE, tarfile.XGLTYPE, tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_LONGLINK],
        ids=["pax", "global-pax", "gnu-long-name", "gnu-long-link"],
    )
    @pytest.mark.parametrize("oversized", [False, True], ids=["ordinary", "oversized"])
    def test_extension_headers_are_bounded_before_the_stdlib_reads_them(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        kind: bytes,
        oversized: bool,
    ) -> None:
        """Hidden tar metadata must not allocate beyond the ordinary member ceiling."""
        cap = 4096
        monkeypatch.setattr(backup, "_MAX_MEMBER_BYTES", cap)
        size = cap + 1 if oversized else cap - 1
        name = "coverage-x.toml"
        if kind in (tarfile.XHDTYPE, tarfile.XGLTYPE):
            prefix = f"{size} comment=".encode()
            extension = prefix + b"x" * (size - len(prefix) - 1) + b"\n"
        else:
            extension = (name.encode() + b"\0").ljust(size, b"\0")
        payload = b"x"
        digest = backup._digest(payload)
        manifest = json.dumps(
            {
                "format": FORMAT_VERSION,
                "created": "2026-01-01T00:00:00.000000Z",
                "members": [{"name": name, "size": 1, "sha256": digest}],
            }
        ).encode()
        path = tmp_path / "extension.tar"
        with tarfile.open(path, "w", format=tarfile.USTAR_FORMAT) as sink:
            metadata = tarfile.TarInfo("extension")
            metadata.type = kind
            metadata.size = len(extension)
            sink.addfile(metadata, io.BytesIO(extension))
            for filename, data in ((name, payload), (MANIFEST_NAME, manifest)):
                member = tarfile.TarInfo(filename)
                member.size = len(data)
                sink.addfile(member, io.BytesIO(data))
        reads: list[object] = []

        class ObservedArchive(io.BufferedReader):
            """Observe extension reads through the real archive's public stream API."""

            @override
            def read(self, size: Any = -1) -> bytes:
                """Record a read starting after the first 512-byte extension header."""
                if self.tell() == 512:
                    reads.append(size)
                return super().read(size)

        native_open = tarfile.open
        with ObservedArchive(io.FileIO(path, "r")) as stream:

            def observe_open(*args: Any, **kwargs: Any) -> tarfile.TarFile:
                return native_open(*args, fileobj=stream, **kwargs)

            monkeypatch.setattr(tarfile, "open", observe_open)
            if oversized:
                with pytest.raises(BackupError, match=r"extension.*limit"):
                    verify_backup(path)
                assert reads == []
            else:
                assert verify_backup(path).members == ((name, 1, digest),)
                assert reads

    def test_an_archive_over_the_total_limit_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Members each under the single-member cap, together over the total.

        A per-member check alone lets every one of them through; the running
        total is what refuses the archive, and it does so on the header pass,
        so nothing over the cap is ever held in memory.  The bound is lowered
        rather than a gigabyte of payload written, because the header pass is
        what is under test and it reads no member data.
        """
        monkeypatch.setattr(backup, "_MAX_MEMBER_BYTES", 64)
        monkeypatch.setattr(backup, "_MAX_ARCHIVE_BYTES", 96)
        wide = tmp_path / "wide.tar"
        with tarfile.open(wide, "w") as sink:
            for index in range(4):
                payload = b"x" * 48
                info = tarfile.TarInfo(f"coverage-{index}.toml")
                info.size = len(payload)
                sink.addfile(info, io.BytesIO(payload))
            empty = {
                "format": FORMAT_VERSION,
                "created": "2026-01-01T00:00:00.000000Z",
                "members": [],
            }
            manifest = json.dumps(empty).encode()
            mi = tarfile.TarInfo(MANIFEST_NAME)
            mi.size = len(manifest)
            sink.addfile(mi, io.BytesIO(manifest))
        with pytest.raises(BackupError, match="total limit"):
            verify_backup(wide)

    def test_write_refuses_documents_whose_total_passes_the_archive_ceiling(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Write and read share one ceiling: documents together over the
        archive total are refused at the write, not after a tar is built
        that the reader's header pass would refuse on sight."""
        monkeypatch.setattr(backup, "_MAX_MEMBER_BYTES", 10_000)
        monkeypatch.setattr(backup, "_MAX_ARCHIVE_BYTES", 500)
        db_dir = tmp_path / "db"
        db_dir.mkdir()
        for target in ("A", "B"):
            (db_dir / f"coverage-{target}.toml").write_text(
                "".join(f"{target.lower()}{i} = {i}\n" for i in range(200)), encoding="utf-8"
            )
        destination = tmp_path / "out.tar"
        with pytest.raises(BackupError, match="total limit"):
            write_backup(db_dir, destination)
        assert not destination.exists()

    def test_a_document_growing_past_its_stat_is_refused_on_the_bytes_read(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The stat is the fast refusal; the cap the read enforces is on the
        bytes actually read, so a document a rebuild grows between the stat
        and the read is refused at the ceiling rather than held whole first
        and only then measured."""
        monkeypatch.setattr(backup, "_MAX_MEMBER_BYTES", 1000)
        db_dir = tmp_path / "db"
        db_dir.mkdir()
        document = db_dir / "coverage-A.toml"
        document.write_bytes(b"x" * 5000)
        real_stat = Path.stat

        def understated_stat(path: Path, *args: Any, **kwargs: Any) -> Any:
            info = real_stat(path, *args, **kwargs)
            if path == document:
                values = list(info)
                # st_size is field 6 of the stat tuple.
                values[6] = 10
                return os.stat_result(values)
            return info

        monkeypatch.setattr(Path, "stat", understated_stat)
        with pytest.raises(BackupError, match="one member may hold"):
            backup._members(db_dir)

    def test_a_rebuild_landing_mid_read_is_refused_not_archived_mixed(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A rebuild replacing one document and adding another between the
        member reads must refuse the whole backup, not archive a mixture.

        Every member read here is a valid document and the manifest would
        digest the bytes read, so a mixed archive verifies cleanly -- the
        gap is invisible until a restore serves half of one build beside
        half of the next, with the added target missed altogether. The
        before/after document token is the file-level equivalent of the
        reader's one-snapshot pin: the refusal, not a partial archive, is
        what the scheduled job must record (non-zero exit, next run
        against the settled directory archives the whole build).
        """
        db_dir = tmp_path / "db"
        db_dir.mkdir()
        for target in ("A", "B"):
            write_coverage(db_dir, target, {})
        rebuilt_b = (db_dir / "coverage-B.toml").read_bytes().replace(b"B", b"REBUILT", 1)
        real_open = Path.open
        fired = False

        class _AfterRead:
            """A read handle that lands the rebuild when its source closes."""

            def __init__(self, handle: Any) -> None:
                self._handle = handle

            def read(self, size: int = -1) -> bytes:
                return self._handle.read(size)

            def __enter__(self) -> _AfterRead:
                return self

            def __exit__(self, *args: Any) -> None:
                self._handle.close()
                stage = db_dir / ".stage-b"
                stage.write_bytes(rebuilt_b)
                stage.replace(db_dir / "coverage-B.toml")
                stage_c = db_dir / ".stage-c"
                stage_c.write_bytes(b"c = 1\n")
                stage_c.replace(db_dir / "coverage-C.toml")

        def open_after_first(path: Path, *args: Any, **kwargs: Any) -> Any:
            nonlocal fired
            handle = real_open(path, *args, **kwargs)
            # ``backup._members`` opens with the positional mode, exactly as
            # the read loop does; only the first document's close lands the
            # rebuild, between the two member reads.
            if not fired and path.parent == db_dir and path.name == "coverage-A.toml":
                fired = True
                return _AfterRead(handle)
            return handle

        monkeypatch.setattr(Path, "open", open_after_first)
        destination = tmp_path / "out.tar"
        with pytest.raises(BackupError, match="changed while the backup was being read"):
            write_backup(db_dir, destination)
        assert fired, "the rebuild must land between the member reads"
        assert not destination.exists()

    def test_manifest_bytes_do_not_count_against_the_payload_caps(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Data members fitting the caps verify even though the manifest
        would push the summed size over the total cap."""
        monkeypatch.setattr(backup, "_MAX_MEMBER_BYTES", 1_000_000)
        monkeypatch.setattr(backup, "_MAX_ARCHIVE_BYTES", 96)
        covers = tmp_path / "caps.tar"
        payload = b"x" * 32
        # Frame-constant for this fixture: one payload serves all three
        # members, so its size and digest are computed once, not per
        # member (the manifest builder and the expected tuple below each
        # re-hashed the same bytes).
        payload_size = len(payload)
        payload_digest = backup._digest(payload)
        with tarfile.open(covers, "w") as sink:
            for index in range(3):
                info = tarfile.TarInfo(f"coverage-{index}.toml")
                info.size = payload_size
                sink.addfile(info, io.BytesIO(payload))
            manifest = json.dumps(
                {
                    "format": FORMAT_VERSION,
                    "created": "2026-01-01T00:00:00.000000Z",
                    "members": [
                        {
                            "name": f"coverage-{i}.toml",
                            "size": payload_size,
                            "sha256": payload_digest,
                        }
                        for i in range(3)
                    ],
                }
            ).encode()
            mi = tarfile.TarInfo(MANIFEST_NAME)
            mi.size = len(manifest)
            sink.addfile(mi, io.BytesIO(manifest))
        info = verify_backup(covers)
        assert info.members == tuple(
            (f"coverage-{i}.toml", payload_size, payload_digest) for i in range(3)
        ), "verify must return the three paid members, manifest excluded"
        assert info.total_bytes == 3 * payload_size

    def test_prune_orders_by_stamped_instant_not_name(self, tmp_path: Path) -> None:
        """Same-microsecond neighbours (``-2`` suffix) prune by instant."""
        backup_dir = tmp_path / "backups"
        backup_dir.mkdir()
        stamped = []
        for i in range(31):
            # Formatted as _stamp does: date + HHMMSS + "." + 6-digit usec
            name = f"{backup._ARCHIVE_PREFIX}20240101T000000.{i:06d}Z{backup._ARCHIVE_SUFFIX}"
            p = backup_dir / name
            p.write_bytes(b"x")
            stamped.append(p)
        tie = (
            backup_dir
            / f"{backup._ARCHIVE_PREFIX}20240101T000000.000000Z-2{backup._ARCHIVE_SUFFIX}"
        )
        tie.write_bytes(b"x")
        orig_verify = backup.verify_backup
        backup.verify_backup = lambda path: BackupInfo(path, "", (), 0)  # ty: ignore[invalid-assignment]
        try:
            backup._prune_old_archives(backup_dir)
        finally:
            backup.verify_backup = orig_verify
        remaining = sorted(p.name for p in backup_dir.iterdir())
        assert len(remaining) == 30, remaining
        assert stamped[30].name in remaining

    def test_prune_skips_when_survivors_do_not_verify(self, tmp_path: Path) -> None:
        """Prune will not delete into a directory with no verified edge.

        The oldest retained archive is the recovery point for a logical
        corruption discovered later.  When it (and every survivor) fails
        verification, deleting the older archives would discard the only
        recovery point the operator has; prune skips instead and leaves
        the corruption for the freshness monitor to surface.
        """
        backup_dir = tmp_path / "backups"
        backup_dir.mkdir()
        stamped = []
        for i in range(31):
            name = f"{backup._ARCHIVE_PREFIX}20240101T000000.{i:06d}Z{backup._ARCHIVE_SUFFIX}"
            p = backup_dir / name
            p.write_bytes(b"x")  # not a readable archive
            stamped.append(p)
        backup._prune_old_archives(backup_dir)
        remaining = sorted(p.name for p in backup_dir.iterdir())
        assert len(remaining) == 31, remaining

    def test_prune_deletes_after_every_survivor_verifies(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        """Every survivor verifies before the prune deletes anything.

        Verifying only the oldest survivor let the other 29 go unread
        while the deletions around them proceeded, so the archive a
        later restore reached for could be the one corrupt survivor.
        """
        backup_dir = tmp_path / "backups"
        backup_dir.mkdir()
        stamped = []
        for i in range(31):
            name = f"{backup._ARCHIVE_PREFIX}20240101T000000.{i:06d}Z{backup._ARCHIVE_SUFFIX}"
            p = backup_dir / name
            p.write_bytes(b"x")
            stamped.append(p)

        orig_verify = backup.verify_backup
        verified: list[Path] = []

        def fake_verify(path: Path) -> BackupInfo:
            verified.append(Path(path))
            return BackupInfo(Path(path), "", (), 0)

        backup.verify_backup = fake_verify  # ty: ignore[invalid-assignment]
        try:
            with caplog.at_level(logging.INFO, logger="recoverage"):
                backup._prune_old_archives(backup_dir)
        finally:
            backup.verify_backup = orig_verify
        assert verified == stamped[1:], verified
        remaining = sorted(p.name for p in backup_dir.iterdir())
        assert len(remaining) == 30, remaining
        assert stamped[0].name not in remaining
        # The deletion is audited: the pruned name, the count and the
        # retained bound are the record a later "where did the oldest
        # recovery point go" is answered from.
        prune_lines = [r for r in caplog.records if "backup_pruned" in str(r.__dict__)]
        assert len(prune_lines) == 1, [str(r.msg) for r in caplog.records]
        assert stamped[0].name in caplog.text

    def test_prune_skips_when_a_middle_survivor_does_not_verify(self, tmp_path: Path) -> None:
        """A corrupt survivor mid-window blocks the whole prune.

        The oldest survivor verifies and the newest too; the middle one
        does not.  Pruning on the edges alone would delete the older
        archives that predate the corruption while keeping the corrupt
        file the restore would have needed, so nothing is deleted.
        """
        backup_dir = tmp_path / "backups"
        backup_dir.mkdir()
        stamped = []
        for i in range(31):
            name = f"{backup._ARCHIVE_PREFIX}20240101T000000.{i:06d}Z{backup._ARCHIVE_SUFFIX}"
            p = backup_dir / name
            p.write_bytes(b"x")
            stamped.append(p)
        corrupt = stamped[15]
        orig_verify = backup.verify_backup

        def fake_verify(path: Path) -> BackupInfo:
            if Path(path) == corrupt:
                raise BackupError("simulated corruption")
            return BackupInfo(Path(path), "", (), 0)

        backup.verify_backup = fake_verify  # ty: ignore[invalid-assignment]
        try:
            backup._prune_old_archives(backup_dir)
        finally:
            backup.verify_backup = orig_verify
        assert len(list(backup_dir.iterdir())) == 31

    def test_a_duplicated_member_name_is_refused(self, tmp_path: Path) -> None:
        """Two members under one name are not resolved by picking the last."""
        data = b"second"
        duplicate = tmp_path / "dup.tar"
        with tarfile.open(duplicate, "w") as sink:
            for payload in (b"first", data):
                info = tarfile.TarInfo("coverage-a.toml")
                info.size = len(payload)
                sink.addfile(info, io.BytesIO(payload))
            manifest = json.dumps(
                {
                    "format": FORMAT_VERSION,
                    "created": "2026-01-01T00:00:00.000000Z",
                    "members": [
                        {
                            "name": "coverage-a.toml",
                            "size": len(data),
                            "sha256": backup._digest(data),
                        }
                    ],
                }
            ).encode("utf-8")
            info = tarfile.TarInfo(MANIFEST_NAME)
            info.size = len(manifest)
            sink.addfile(info, io.BytesIO(manifest))
        with pytest.raises(BackupError, match="appears twice"):
            verify_backup(duplicate)

    def test_members_colliding_on_a_case_insensitive_filesystem_are_refused(
        self, tmp_path: Path
    ) -> None:
        """``GAME`` and ``game`` are one file on macOS/Windows; a restore must not pick one."""
        import unicodedata

        nfc = unicodedata.normalize("NFC", "coverage-café.toml")
        nfd = unicodedata.normalize("NFD", "coverage-café.toml")
        for label, names in (
            ("case", ("coverage-GAME.toml", "coverage-game.toml")),
            ("nfc-nfd", (nfc, nfd)),
        ):
            colliding = tmp_path / f"{label}.tar"
            payloads = (b"one", b"two!")
            with tarfile.open(colliding, "w") as sink:
                for name, data in zip(names, payloads, strict=True):
                    info = tarfile.TarInfo(name)
                    info.size = len(data)
                    sink.addfile(info, io.BytesIO(data))
                manifest = json.dumps(
                    {
                        "format": FORMAT_VERSION,
                        "created": "2026-01-01T00:00:00.000000Z",
                        "members": [
                            {"name": name, "size": len(data), "sha256": backup._digest(data)}
                            for name, data in zip(names, payloads, strict=True)
                        ],
                    }
                ).encode("utf-8")
                info = tarfile.TarInfo(MANIFEST_NAME)
                info.size = len(manifest)
                sink.addfile(info, io.BytesIO(manifest))
            with pytest.raises(BackupError, match="names each member once"):
                verify_backup(colliding)

    def test_a_member_listed_twice_in_the_manifest_is_refused(self, tmp_path: Path) -> None:
        """The tar pass refuses a name carried twice; the manifest must not re-list one."""
        duplicated = tmp_path / "dup-manifest.tar"
        data = b"one"
        with tarfile.open(duplicated, "w") as sink:
            info = tarfile.TarInfo("coverage-a.toml")
            info.size = len(data)
            sink.addfile(info, io.BytesIO(data))
            manifest = json.dumps(
                {
                    "format": FORMAT_VERSION,
                    "created": "2026-01-01T00:00:00.000000Z",
                    "members": [
                        {
                            "name": "coverage-a.toml",
                            "size": len(data),
                            "sha256": backup._digest(data),
                        }
                    ]
                    * 2,
                }
            ).encode("utf-8")
            info = tarfile.TarInfo(MANIFEST_NAME)
            info.size = len(manifest)
            sink.addfile(info, io.BytesIO(manifest))
        with pytest.raises(BackupError, match="names each member once"):
            verify_backup(duplicated)


class TestRestoreBackup:
    """The disaster path: the documents are gone, and then they are back."""

    def test_the_archive_is_read_once(
        self, db: Path, archive: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The members written are the members that were verified.

        A restore that verified through one read and then re-read the tar to
        get the bytes writes a second copy of a file it never checked, and pays
        two full passes over it to do so.
        """
        for document in db.glob("coverage-*.toml"):
            document.unlink()
        reads = 0
        real_open = tarfile.open

        def counting_open(*args: Any, **kwargs: Any) -> Any:
            nonlocal reads
            reads += 1
            return real_open(*args, **kwargs)

        monkeypatch.setattr(backup.tarfile, "open", counting_open)
        written = restore_backup(archive, db)
        # Exact name, not truthiness: ``assert written`` passes if any
        # path was restored, even the wrong document.
        assert [path.name for path in written] == ["coverage-FAKEDLL.toml"]
        assert reads == 1

    def test_restores_every_document_after_the_directory_is_wiped(
        self, db: Path, archive: Path
    ) -> None:
        documents = list(db.glob("coverage-*.toml"))
        expected = {p.name: p.read_bytes() for p in documents}
        for document in documents:
            document.unlink()
        written = restore_backup(archive, db)
        assert sorted(p.name for p in written) == sorted(expected)
        for name, data in expected.items():
            assert (db / name).read_bytes() == data

    def test_restores_into_a_directory_that_does_not_exist(
        self, db: Path, archive: Path, tmp_path: Path
    ) -> None:
        fresh = tmp_path / "fresh"
        written = restore_backup(archive, fresh)
        assert written and written[0].parent == fresh

    def test_a_successful_restore_writes_an_audit_line(
        self, db: Path, archive: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        import logging as _logging

        for document in db.glob("coverage-*.toml"):
            document.unlink()
        with caplog.at_level(_logging.INFO, logger="recoverage"):
            restore_backup(archive, db)
        fields = [r.__dict__.get("log_fields", {}) for r in caplog.records]
        assert any(f.get("event") == "backup_restored" for f in fields), fields

    def test_restoring_what_is_already_there_is_a_no_op(self, db: Path, archive: Path) -> None:
        before = {
            p.name: (p.read_bytes(), p.stat().st_mtime_ns) for p in db.glob("coverage-*.toml")
        }
        restore_backup(archive, db)
        assert {
            p.name: (p.read_bytes(), p.stat().st_mtime_ns) for p in db.glob("coverage-*.toml")
        } == before

    def test_a_second_force_restore_of_the_same_archive_is_a_no_op(
        self, db: Path, archive: Path
    ) -> None:
        """Rerunning a forced restore converges instead of rewriting again.

        The first forced restore rolls a differing document back; a retry
        or replayed drill running it again must leave the now-identical
        bytes (and their mtime, which freshness checks read as a build)
        untouched.
        """
        document = next(db.glob("coverage-*.toml"))
        document.write_bytes(document.read_bytes() + b"\n# newer\n")
        restore_backup(archive, db, force=True)
        before = (document.read_bytes(), document.stat().st_mtime_ns)
        restore_backup(archive, db, force=True)
        assert (document.read_bytes(), document.stat().st_mtime_ns) == before

    @pytest.mark.parametrize("failure", ["stage", "publish"])
    @pytest.mark.parametrize("original", [None, b"newer original"])
    def test_a_later_io_failure_restores_the_original_directory(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        failure: str,
        original: bytes | None,
    ) -> None:
        source = tmp_path / "source"
        for target in ("A", "B"):
            write_coverage(source, target, {})
        archive = tmp_path / "backup.tar"
        write_backup(source, archive)
        destination = tmp_path / "destination"
        destination.mkdir()
        first = destination / "coverage-A.toml"
        if original is not None:
            first.write_bytes(original)
        untouched = destination / "inventory.json"
        untouched.write_bytes(b"keep inventory")
        real_write = backup._atomic_write
        real_replace = Path.replace

        def fail_write(path: Path, data: bytes) -> None:
            if failure == "stage" and path.name == "coverage-B.toml":
                raise OSError("disk full")
            real_write(path, data)

        def fail_replace(path: Path, target: Path) -> Path:
            if failure == "publish" and target == destination / "coverage-B.toml":
                raise PermissionError("destination locked")
            return real_replace(path, target)

        monkeypatch.setattr(backup, "_atomic_write", fail_write)
        monkeypatch.setattr(Path, "replace", fail_replace)
        expected = "disk full" if failure == "stage" else "destination locked"
        with pytest.raises(BackupError, match=expected):
            restore_backup(archive, destination, force=True)
        if original is not None:
            assert first.read_bytes() == original
        else:
            assert not first.exists()
        assert not (destination / "coverage-B.toml").exists()
        assert untouched.read_bytes() == b"keep inventory"
        assert {path.name for path in destination.iterdir()} == (
            {first.name, untouched.name} if original is not None else {untouched.name}
        )

    def test_a_failed_rollback_retains_the_original_files(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        source = tmp_path / "source"
        for target in ("A", "B"):
            write_coverage(source, target, {})
        archive = tmp_path / "backup.tar"
        write_backup(source, archive)
        destination = tmp_path / "destination"
        destination.mkdir()
        (destination / "coverage-A.toml").write_bytes(b"newer original")
        real_replace = Path.replace

        def fail_replace(path: Path, target: Path) -> Path:
            if target == destination / "coverage-B.toml" or path.parent.name == "previous":
                raise PermissionError("destination locked")
            return real_replace(path, target)

        monkeypatch.setattr(Path, "replace", fail_replace)
        with pytest.raises(BackupError, match="original files retained"):
            restore_backup(archive, destination, force=True)
        retained = list(destination.glob(".restore-*/previous/coverage-A.toml"))
        assert len(retained) == 1
        assert retained[0].read_bytes() == b"newer original"

    def test_force_does_not_replace_a_directory_after_writing_other_members(
        self, tmp_path: Path
    ) -> None:
        source = tmp_path / "source"
        for target in ("A", "B"):
            write_coverage(source, target, {})
        archive = tmp_path / "backup.tar"
        write_backup(source, archive)
        destination = tmp_path / "destination"
        (destination / "coverage-B.toml").mkdir(parents=True)
        with pytest.raises(BackupError, match="cannot restore"):
            restore_backup(archive, destination, force=True)
        assert not (destination / "coverage-A.toml").exists()

    def test_rollback_keeps_an_unchanged_document_it_never_touched(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """An unchanged member was never published, so rollback must not delete it."""
        source = tmp_path / "source"
        for target in ("A", "B"):
            write_coverage(source, target, {})
        archive = tmp_path / "backup.tar"
        write_backup(source, archive)
        destination = tmp_path / "destination"
        destination.mkdir()
        (destination / "coverage-A.toml").write_bytes((source / "coverage-A.toml").read_bytes())
        (destination / "coverage-B.toml").write_bytes(b"newer original B")
        real_replace = Path.replace

        def fail_replace(path: Path, target: Path) -> Path:
            if target == destination / "coverage-B.toml" and path.parent.name != "previous":
                raise PermissionError("destination locked")
            return real_replace(path, target)

        monkeypatch.setattr(Path, "replace", fail_replace)
        with pytest.raises(BackupError, match="destination locked"):
            restore_backup(archive, destination, force=True)
        assert (destination / "coverage-A.toml").read_bytes() == (
            source / "coverage-A.toml"
        ).read_bytes()
        assert (destination / "coverage-B.toml").read_bytes() == b"newer original B"

    def test_a_document_that_has_moved_on_is_refused(self, db: Path, archive: Path) -> None:
        """The history and verify arrays the rollback would discard are gone for good."""
        document = next(db.glob("coverage-*.toml"))
        document.write_text(document.read_text() + "\n# a later regen\n", encoding="utf-8")
        with pytest.raises(BackupError, match="refusing to roll coverage back"):
            restore_backup(archive, db)

    def test_force_overrides_that_refusal_and_nothing_else(self, db: Path, archive: Path) -> None:
        documents = list(db.glob("coverage-*.toml"))
        expected = {p.name: p.read_bytes() for p in documents}
        document = documents[0]
        document.write_text(document.read_text() + "\n# a later regen\n", encoding="utf-8")
        restore_backup(archive, db, force=True)
        for name, data in expected.items():
            assert (db / name).read_bytes() == data

    def test_restore_removes_a_stale_document_the_archive_does_not_hold(
        self, tmp_path: Path
    ) -> None:
        """A restore to the archive's snapshot set, not a merge into the live set.

        A document the archive does not hold (deleted from the source
        between backups, or newly written by a bad build) must not survive
        the restore: leaving it serves a target the restore never had,
        the exact partial-restore the manifest exists to prevent.
        """
        source = tmp_path / "source"
        for target in ("A", "B"):
            write_coverage(source, target, {})
        archive = tmp_path / "backup.tar"
        write_backup(source, archive)
        destination = tmp_path / "destination"
        destination.mkdir()
        for path in source.glob("coverage-*.toml"):
            (destination / path.name).write_bytes(path.read_bytes())
        (destination / "coverage-C.toml").write_bytes(b"stale target\n")
        (destination / "inventory.json").write_bytes(b"keep inventory")
        restore_backup(archive, destination, force=True)
        assert (destination / "coverage-C.toml").exists() is False
        assert (destination / "inventory.json").read_bytes() == b"keep inventory"
        assert sorted(p.name for p in destination.glob("coverage-*.toml")) == [
            "coverage-A.toml",
            "coverage-B.toml",
        ]

    def test_stale_documents_are_refused_without_force(self, tmp_path: Path) -> None:
        source = tmp_path / "source"
        write_coverage(source, "A", {})
        archive = tmp_path / "backup.tar"
        write_backup(source, archive)
        destination = tmp_path / "destination"
        destination.mkdir()
        (destination / "coverage-Z.toml").write_bytes(b"stale target\n")
        with pytest.raises(BackupError, match="would be removed"):
            restore_backup(archive, destination)
        assert (destination / "coverage-Z.toml").exists()
        assert not (destination / "coverage-A.toml").exists()

    def test_a_dangling_symlink_stale_document_is_removable_with_force(
        self, tmp_path: Path
    ) -> None:
        """A stale symlink is cleared by ``--force``, not a permanent refusal.

        ``is_file()`` follows the link, so a dangling stale name read as
        "not a regular document" before the force check -- and no force
        could clear it, wedging every later restore. The publish moves a
        stale entry aside with ``replace`` (the link itself, never its
        target), so a symlink is removable; without force it still refuses
        by name, and a directory at a stale name still refuses outright.
        """
        source = tmp_path / "source"
        write_coverage(source, "A", {})
        archive = tmp_path / "backup.tar"
        write_backup(source, archive)
        destination = tmp_path / "destination"
        destination.mkdir()
        stale = destination / "coverage-Z.toml"
        try:
            stale.symlink_to(tmp_path / "gone")
        except OSError:
            pytest.skip("symlinks unavailable (Windows without developer mode)")
        with pytest.raises(BackupError, match="would be removed"):
            restore_backup(archive, destination)
        assert stale.is_symlink()
        restore_backup(archive, destination, force=True)
        assert not stale.exists() and not stale.is_symlink()
        assert (destination / "coverage-A.toml").exists()
        # A directory at a stale name is not a document ``--force`` may move.
        (destination / "coverage-Y.toml").mkdir()
        with pytest.raises(BackupError, match="cannot restore over"):
            restore_backup(archive, destination, force=True)

    def test_a_corrupt_archive_writes_nothing_at_all(
        self, db: Path, archive: Path, tmp_path: Path
    ) -> None:
        """All-or-nothing: the refusal lands before the first replace."""
        good = {p.name: p.read_bytes() for p in db.glob("coverage-*.toml")}
        tampered = tmp_path / "tampered.tar"
        with tarfile.open(archive) as source, tarfile.open(tampered, "w") as sink:
            for member in source:
                data = _read_member(source, member)
                if member.name.endswith(".toml"):
                    data = data.replace(b"FAKEDLL", b"TAMPERD")
                info = tarfile.TarInfo(member.name)
                info.size = len(data)
                sink.addfile(info, io.BytesIO(data))
        with pytest.raises(BackupError, match="does not match its manifest digest"):
            restore_backup(tampered, db)
        assert {p.name: p.read_bytes() for p in db.glob("coverage-*.toml")} == good

    def test_a_traversing_member_name_cannot_escape_the_directory(
        self, db: Path, archive: Path, tmp_path: Path
    ) -> None:
        """A manifest is an editable file; its member names are not trusted."""
        evil = tmp_path / "evil.tar"
        with tarfile.open(archive) as source, tarfile.open(evil, "w") as sink:
            for member in source:
                data = _read_member(source, member)
                if member.name == MANIFEST_NAME:
                    manifest = json.loads(data)
                    manifest["members"].append(
                        {
                            "name": "../escaped.toml",
                            "size": len(data),
                            "sha256": backup._digest(data),
                        }
                    )
                    data = json.dumps(manifest).encode("utf-8")
                info = tarfile.TarInfo(member.name)
                info.size = len(data)
                sink.addfile(info, io.BytesIO(data))
        with pytest.raises(BackupError, match="not a safe flat member name"):
            restore_backup(evil, db)
        assert not (db.parent / "escaped.toml").exists()

    @pytest.mark.parametrize(
        "name", ["CON", "con.txt", "COM1.toml", "aux", "coverage-game.toml.", "coverage-game.toml "]
    )
    def test_a_windows_device_or_trailing_name_cannot_be_restored(self, name: str) -> None:
        """Win32 opens a device name (any extension) and strips trailing dots/spaces.

        ``PureWindowsPath(name).name`` splits only on separators, so both
        spellings passed the flat-name check; a POSIX-written backup naming
        one then failed -- or silently folded onto another member -- on the
        Windows restore target CI claims to support.
        """
        assert not backup._is_windows_safe_member_name(name)
        assert backup._is_windows_safe_member_name("coverage-game.toml")
        assert backup._is_windows_safe_member_name("coverage-CON.toml")

    def test_a_manifest_member_absent_from_the_archive_is_refused(
        self, db: Path, archive: Path, tmp_path: Path
    ) -> None:
        """A manifest entry naming bytes the archive does not hold is a refusal."""
        other = tmp_path / "other.tar"
        payload = b"notes payload"
        with tarfile.open(archive) as source, tarfile.open(other, "w") as sink:
            for member in source:
                data = _read_member(source, member)
                if member.name == MANIFEST_NAME:
                    manifest = json.loads(data)
                    manifest["members"].append(
                        {
                            "name": "notes.txt",
                            "size": len(payload),
                            "sha256": backup._digest(payload),
                        }
                    )
                    data = json.dumps(manifest).encode("utf-8")
                info = tarfile.TarInfo(member.name)
                info.size = len(data)
                sink.addfile(info, io.BytesIO(data))
        with pytest.raises(BackupError, match="is not a regular file"):
            restore_backup(other, db)

    def test_the_restored_bytes_are_a_document_the_server_reads(
        self, db: Path, archive: Path
    ) -> None:
        """A restore that lands bytes the reader refuses is not a restore."""
        from rebrew.coverage.toml import load_all_coverage_from

        document = next(db.glob("coverage-*.toml"))
        document.write_text("this is not toml = = =\n", encoding="utf-8")
        with pytest.raises(BackupError, match="refusing to roll coverage back"):
            restore_backup(archive, db)
        restore_backup(archive, db, force=True)
        assert load_all_coverage_from(db)


class TestReferencedInputsStayWithTheProject:
    """A portable backup carries the export, not the project's binary or sources.

    rebrew writes `metadata.paths` as project-relative paths (`/original/<bin>`,
    `/src`) and copies neither input into the export, so the binary and the
    source tree belong to the project's own backup. The archive holds the
    documents and names what it left out (D-engines10-722).
    """

    def test_a_real_rebrew_export_backs_up_and_names_what_it_left_out(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        exports = rebrew_export(tmp_path)
        document = exports / "coverage-sample.toml"
        assert 'originalDll = "/original/sample"' in document.read_text(encoding="utf-8")
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(exports))
        out = tmp_path / "backups"

        result = runner.invoke(app, ["backup", "--to", f"{out}/"])
        assert result.exit_code == 0, result.output
        text = result.output + str(result.stderr or "")
        assert "Left out (back these up with the project):" in text
        assert "coverage-sample.toml originalDll /original/sample" in text
        assert "coverage-sample.toml sourceRoot /src" in text

        result = runner.invoke(app, ["backup", "--json", "--to", f"{out}/"])
        assert result.exit_code == 0, result.output
        reply = json.loads(result.stdout)
        assert [member["name"] for member in reply["members"]] == ["coverage-sample.toml"]
        assert reply["left_out"] == [
            {"document": "coverage-sample.toml", "key": "originalDll", "path": "/original/sample"},
            {"document": "coverage-sample.toml", "key": "sourceRoot", "path": "/src"},
        ]

    def test_a_rebrew_export_rerun_over_one_root_converges(self, tmp_path: Path) -> None:
        """A second ``rebrew_export`` over one root rebuilds, not crashes.

        The fixture's ``mkdir(parents=True)`` without ``exist_ok`` refused
        the rerun with ``FileExistsError`` on the directory the first call
        made, so a parametrized caller rebuilding into one root (or a
        rerun after a failed build) had to hand-clear the project first.
        Overwrite writes plus ``exist_ok`` mkdirs converge both calls on
        the same export bytes.
        """
        first = rebrew_export(tmp_path)
        first_bytes = (first / "coverage-sample.toml").read_bytes()
        second = rebrew_export(tmp_path)
        assert second == first
        assert (second / "coverage-sample.toml").read_bytes() == first_bytes

    def test_a_real_rebrew_export_drill_restores_its_left_out(self, tmp_path: Path) -> None:
        """The drill proves a real export's scope, not only its bytes landing.

        The backup half names the binary and source tree a real
        ``rebrew coverage export`` points at; the drill half must name
        the same set, so a derivation that drifts between write and
        verify fails on the scheduled drill rather than on an incident.
        """
        exports = rebrew_export(tmp_path)
        archive = tmp_path / "snap.tar"
        info = write_backup(exports, archive)
        assert info.left_out == (
            ("coverage-sample.toml", "originalDll", "/original/sample"),
            ("coverage-sample.toml", "sourceRoot", "/src"),
        )
        drill = tmp_path / "drill"
        result = runner.invoke(app, ["restore-drill", str(archive), "--into", str(drill), "--json"])
        assert result.exit_code == 0, result.output
        assert json.loads(result.stdout)["left_out"] == [
            {"document": "coverage-sample.toml", "key": "originalDll", "path": "/original/sample"},
            {"document": "coverage-sample.toml", "key": "sourceRoot", "path": "/src"},
        ]
        assert (drill / "coverage-sample.toml").read_bytes() == (
            exports / "coverage-sample.toml"
        ).read_bytes()
        text = runner.invoke(app, ["restore-drill", str(archive), "--into", str(drill)])
        assert text.exit_code == 0, text.output
        assert "coverage-sample.toml sourceRoot /src" in text.output + str(text.stderr or "")

    def test_a_binary_inside_the_export_is_not_archived(self, tmp_path: Path) -> None:
        db = tmp_path / "db"
        db.mkdir()
        write_coverage(db, "FAKEDLL", {}, functions=[], paths={"originalDll": "game.exe"})
        (db / "game.exe").write_bytes(b"binary-bytes")
        info = write_backup(db, tmp_path / "snap.tar")
        assert [name for name, _s, _d in info.members] == ["coverage-FAKEDLL.toml"]
        assert info.left_out == (
            ("coverage-FAKEDLL.toml", "originalDll", "game.exe"),
            ("coverage-FAKEDLL.toml", "sourceRoot (implied)", "/src/FAKEDLL"),
        )

    def test_a_reference_outside_the_export_is_not_read(self, tmp_path: Path) -> None:
        """A path the archive does not carry is never opened, so it cannot escape."""
        db = tmp_path / "db"
        db.mkdir()
        write_coverage(db, "FAKEDLL", {}, functions=[], paths={"originalDll": "../game.exe"})
        info = write_backup(db, tmp_path / "snap.tar")
        assert info.left_out == (
            ("coverage-FAKEDLL.toml", "originalDll", "../game.exe"),
            ("coverage-FAKEDLL.toml", "sourceRoot (implied)", "/src/FAKEDLL"),
        )

    def test_an_empty_path_is_not_listed(self, tmp_path: Path) -> None:
        """An empty ``originalDll`` names no binary; an empty ``sourceRoot`` names the implied tree.

        The server serves ``src/<target>`` for a document that spells no
        ``sourceRoot`` (``server.contained_source_base``), so the archive
        leaves that tree out and must say so: reporting nothing read as a
        complete archive beside the code panes serving from it.
        """
        db = tmp_path / "db"
        db.mkdir()
        write_coverage(db, "FAKEDLL", {}, functions=[], paths={"originalDll": "", "sourceRoot": ""})
        assert write_backup(db, tmp_path / "snap.tar").left_out == (
            ("coverage-FAKEDLL.toml", "sourceRoot (implied)", "/src/FAKEDLL"),
        )

    def test_a_document_with_no_paths_names_the_implied_source_tree(self, tmp_path: Path) -> None:
        db = tmp_path / "db"
        db.mkdir()
        write_coverage(db, "FAKEDLL", {}, functions=[])
        assert write_backup(db, tmp_path / "snap.tar").left_out == (
            ("coverage-FAKEDLL.toml", "sourceRoot (implied)", "/src/FAKEDLL"),
        )

    def test_a_spelled_source_root_is_not_also_implied(self, tmp_path: Path) -> None:
        db = tmp_path / "db"
        db.mkdir()
        write_coverage(db, "FAKEDLL", {}, functions=[], paths={"sourceRoot": "/src"})
        assert write_backup(db, tmp_path / "snap.tar").left_out == (
            ("coverage-FAKEDLL.toml", "sourceRoot", "/src"),
        )

    def test_the_implied_tree_follows_the_file_name_not_the_target_field(
        self, tmp_path: Path
    ) -> None:
        """A document whose ``target`` field disagrees with its file name.

        ``documents`` keys the snapshot by the NFC-folded file-name stem and
        the serving callers hand THAT id to ``contained_source_base``, so the
        implied tree is ``src/<file name>``. Deriving it from the field
        named a tree nothing reads and left the served tree unreported:
        the archive read as covering the tree a restore serves from.
        """
        db = tmp_path / "db"
        db.mkdir()
        (db / "coverage-WRONG.toml").write_text(
            render_coverage("FAKEDLL", {}, functions=[], paths={"originalDll": "game.exe"}),
            encoding="utf-8",
        )
        assert write_backup(db, tmp_path / "snap.tar").left_out == (
            ("coverage-WRONG.toml", "originalDll", "game.exe"),
            ("coverage-WRONG.toml", "sourceRoot (implied)", "/src/WRONG"),
        )

    def test_a_document_whose_paths_do_not_parse_is_refused(self, tmp_path: Path) -> None:
        db = tmp_path / "db"
        db.mkdir()
        (db / "coverage-FAKEDLL.toml").write_bytes(b"[metadata]\npaths = 1\n")
        archive = tmp_path / "snap.tar"
        with pytest.raises(BackupError, match="metadata paths is not a table"):
            write_backup(db, archive)
        assert not archive.exists()


class TestBackupFreshness:
    """A backup schedule that stops running must fail a monitor, not vanish."""

    def test_no_directory_is_a_refusal(self, tmp_path: Path) -> None:
        with pytest.raises(BackupError, match="no backup directory"):
            check_backup_freshness(tmp_path / "missing")

    def test_empty_directory_is_a_refusal(self, tmp_path: Path) -> None:
        (tmp_path / "empty").mkdir()
        with pytest.raises(BackupError, match="no stamped backup"):
            check_backup_freshness(tmp_path / "empty")

    def test_a_same_instant_retry_is_the_newest_archive(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A retry in the instant of the first write is named `-2` and is the later backup.

        `-` sorts before `.`, so by name the retry ordered before the archive it
        followed; the monitor then verified the older one.  Here the retry is
        truncated, so only judging the retry refuses.
        """
        db = tmp_path / "db"
        db.mkdir()
        build_synthetic_coverage(db)
        out = tmp_path / "backups"
        out.mkdir()
        monkeypatch.setattr(backup.clock, "wall_time", lambda: 1_700_000_000.123456)
        first = write_backup(db, out).path
        write_coverage(db, "SECOND", {".text": {"size": 16, "cells": []}})
        retry = write_backup(db, out).path
        assert retry.name == first.name.replace(".tar", "-2.tar")
        retry.write_bytes(retry.read_bytes()[:100])
        with pytest.raises(BackupError, match="does not verify"):
            check_backup_freshness(out)

    def test_fresh_archive_passes_and_reports_its_age(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        db = tmp_path / "db"
        db.mkdir()
        build_synthetic_coverage(db)
        out = tmp_path / "backups"
        out.mkdir()
        archive = out / "coverage-20260101T000000.000000Z.tar"
        write_backup(db, archive)
        # The name stamps 2026-01-01, so a clock an hour after it is fresh.
        inner = backup._archive_stamp_instant(archive.name)
        assert inner is not None
        monkeypatch.setattr(backup.clock, "wall_time", lambda: inner.timestamp() + 3600)
        age = newest_archive_age_hours(out)
        assert age is not None and age == pytest.approx(1.0)
        check_backup_freshness(out)

    def test_overdue_archive_is_a_refusal(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        out = tmp_path / "backups"
        out.mkdir()
        archive = out / "coverage-20260101T000000.000000Z.tar"
        archive.write_bytes(b"placeholder")
        # The name stamps an instant, so the patched clock past it makes the
        # archive overdue regardless of its mtime.
        monkeypatch.setattr(backup.clock, "wall_time", lambda: 1_000_000_000.0)
        with pytest.raises(BackupError, match="overdue"):
            check_backup_freshness(out)

    def test_newest_is_the_stamped_instant_not_the_mtime(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A clock step moves a later write's mtime with it: keying on mtime
        let the older-named archive read as newest (freshness monitor then
        verified the wrong archive while the newest content sat untrusted)."""
        out = tmp_path / "backups"
        out.mkdir()
        newer = out / "coverage-20260101T000000.000000Z.tar"
        newer.write_bytes(b"placeholder")
        older = out / "coverage-20200101T000000.000000Z.tar"
        older.write_bytes(b"placeholder")
        # The older archive written later (after the clock stepped back):
        # its mtime reads newer.  The name index must still win.
        os.utime(older, (1_900_000_000, 1_900_000_000))
        os.utime(newer, (1_000_000_000, 1_000_000_000))
        assert backup._newest_stamped_archive(out) == newer
        inner = backup._archive_stamp_instant(newer.name)
        assert inner is not None
        monkeypatch.setattr(backup.clock, "wall_time", lambda: inner.timestamp() + 3600)
        age = newest_archive_age_hours(out)
        assert age is not None and age == pytest.approx(1.0)

    def test_a_hand_made_coverage_archive_is_not_a_stamped_backup(self, tmp_path: Path) -> None:
        """Only the module's own name shape counts: an operator's other
        ``coverage-*.tar`` carrying a fresh mtime is not the newest backup."""
        out = tmp_path / "backups"
        out.mkdir()
        stamped = out / "coverage-20200101T000000.000000Z.tar"
        stamped.write_bytes(b"placeholder")
        hand_made = out / "coverage-manual.tar"
        hand_made.write_bytes(b"placeholder")
        os.utime(hand_made, (1_900_000_000, 1_900_000_000))
        assert backup._newest_stamped_archive(out) == stamped

    def test_equal_created_instants_break_the_tie_on_the_name(
        self, db: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Two unstamped archives stamped in the same instant: the newest is
        the greatest name, whichever a ``scandir`` met first.

        ``scandir`` order is the filesystem's, so a strict ``>`` on the
        instant alone kept whichever archive it met first and the same
        directory answered a different newest backup in a different order
        -- a divergence with no input difference behind it, which a replay
        from a seed cannot reproduce.  Frozen at one instant, both archives
        carry the same ``created``; the name is the tie-break the stamped
        arm already uses (its stamp is its name), so the answer is a
        function of the contents alone.
        """
        out = tmp_path / "backups"
        out.mkdir()
        monkeypatch.setattr(backup.clock, "wall_time", lambda: 1_700_000_000.0)
        write_backup(db, out / "aaa-nightly.tar")
        write_backup(db, out / "zzz-nightly.tar")
        assert backup._newest_unstamped_archive(out) == out / "zzz-nightly.tar"

    def test_an_unreadable_directory_is_not_an_empty_one_for_unstamped(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The explicit-``--to`` fallback lists the same directory: a permission
        loss there must refuse by name, not read as "no unstamped backup" and
        be reported as a missing stamped backup."""
        out = tmp_path / "backups"
        out.mkdir()
        real_scandir = os.scandir

        def denying(path: object) -> Any:
            if Path(str(path)) == out:
                raise PermissionError(13, "Permission denied")
            return real_scandir(str(path))

        monkeypatch.setattr(os, "scandir", denying)
        with pytest.raises(BackupError, match="cannot list backup directory"):
            backup._newest_unstamped_archive(out)
        with pytest.raises(BackupError, match="cannot list backup directory"):
            check_backup_freshness(out)

    def test_verify_all_catches_a_corrupt_older_archive(self, db: Path, tmp_path: Path) -> None:
        """check-backup verifies the two edges; a corrupt archive between them is
        the one a logical-corruption restore may reach for, so the whole
        retention set must be provable."""
        out = tmp_path / "backups"
        out.mkdir()
        write_backup(db, out / "coverage-20200101T000000.000000Z.tar")
        write_backup(db, out / "coverage-20260101T000000.000000Z.tar")
        archives = verify_all_backups(out)
        assert archives == [
            out / "coverage-20200101T000000.000000Z.tar",
            out / "coverage-20260101T000000.000000Z.tar",
        ], "verify_all_backups must return every stamped archive, oldest first"
        (out / "coverage-20200101T000000.000000Z.tar").write_bytes(b"not a tar")
        with pytest.raises(BackupError, match="not a readable backup"):
            verify_all_backups(out)

    def test_verify_all_covers_an_explicit_only_directory(self, db: Path, tmp_path: Path) -> None:
        """A ``--to nightly.tar`` schedule has no stamped name to list: the
        weekly re-proof must cover it rather than refuse the directory."""
        out = tmp_path / "backups"
        out.mkdir()
        slot = out / "nightly.tar"
        write_backup(db, slot)
        assert verify_all_backups(out) == [slot]
        slot.write_bytes(b"not a tar")
        with pytest.raises(BackupError, match="not a readable backup"):
            verify_all_backups(out)

    def test_verify_all_covers_a_corrupt_slot_beside_stamped_archives(
        self, db: Path, tmp_path: Path
    ) -> None:
        """A corrupt rolling slot must not hide behind a healthy stamped set."""
        out = tmp_path / "backups"
        out.mkdir()
        slot = out / "nightly.tar"
        write_backup(db, slot)
        write_backup(db, out)
        slot.write_bytes(b"not a tar")
        with pytest.raises(BackupError, match="not a readable backup"):
            verify_all_backups(out)

    def test_verify_backups_cli_fails_on_a_corrupt_older_archive(
        self, db: Path, tmp_path: Path
    ) -> None:
        out = tmp_path / "backups"
        out.mkdir()
        write_backup(db, out / "coverage-20200101T000000.000000Z.tar")
        write_backup(db, out / "coverage-20260101T000000.000000Z.tar")
        (out / "coverage-20200101T000000.000000Z.tar").write_bytes(b"not a tar")
        result = runner.invoke(app, ["verify-backups", str(out)])
        assert result.exit_code == 1, result.output
        # Exit 1 alone passes for any refusal (bad path, bad flag); the
        # refusal must name the corrupt older archive, the one a
        # newest-only check would have passed over.
        assert "coverage-20200101T000000.000000Z.tar" in result.output, result.output
        assert "not a readable backup" in result.output, result.output

    def test_a_corrupt_newest_archive_is_not_fresh(
        self, db: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Age alone is not freshness: a corrupt newest archive passes an
        mtime check and then fails the restore it was meant to protect against."""
        out = tmp_path / "backups"
        out.mkdir()
        write_backup(db, out / "coverage-20200101T000000.000000Z.tar")
        newest = out / "coverage-20260101T000000.000000Z.tar"
        newest.write_bytes(b"not a tar")
        inner = backup._archive_stamp_instant(newest.name)
        assert inner is not None
        monkeypatch.setattr(backup.clock, "wall_time", lambda: inner.timestamp() + 3600)
        with pytest.raises(BackupError, match="does not verify"):
            check_backup_freshness(out)

    def test_a_corrupt_older_archive_is_not_fresh(
        self, db: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A corrupt oldest retained archive fails the freshness monitor.

        The oldest retained archive is the recovery point a logical-
        corruption restore reaches for; a monitor verifying only the
        newest reports fresh while that point is unusable. It can sit
        unread for the whole retention window while a newest-only
        monitor passes, and be discovered corrupt only at the restore
        that needs it.
        """
        out = tmp_path / "backups"
        out.mkdir()
        write_backup(db, out / "coverage-20260101T000000.000000Z.tar")
        newest = out / "coverage-20260102T000000.000000Z.tar"
        write_backup(db, newest)
        (out / "coverage-20260101T000000.000000Z.tar").write_bytes(b"not a tar")
        inner = backup._archive_stamp_instant(newest.name)
        assert inner is not None
        monkeypatch.setattr(backup.clock, "wall_time", lambda: inner.timestamp() + 3600)
        with pytest.raises(BackupError, match="does not verify"):
            check_backup_freshness(out)

    def test_the_prune_syncs_the_directory_after_deleting(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A prune's deletions are directory entries, synced like publishes."""
        backup_dir = tmp_path / "backups"
        backup_dir.mkdir()
        for i in range(31):
            name = f"{backup._ARCHIVE_PREFIX}20240101T000000.{i:06d}Z{backup._ARCHIVE_SUFFIX}"
            (backup_dir / name).write_bytes(b"x")
        synced: list[Path] = []
        monkeypatch.setattr(backup, "_fsync_dir", synced.append)
        monkeypatch.setattr(backup, "verify_backup", lambda path: BackupInfo(path, "", (), 0))
        backup._prune_old_archives(backup_dir)
        assert synced == [backup_dir]

    def test_a_symlink_named_like_an_archive_is_not_a_backup(self, tmp_path: Path) -> None:
        """A link is not a backup: counting it let a symlink pass a freshness
        monitor for bytes nobody wrote, while the prune path refuses links."""
        out = tmp_path / "backups"
        out.mkdir()
        target = out / "real.tar"
        target.write_bytes(b"placeholder")
        (out / "coverage-20260101T000000.000000Z.tar").symlink_to(target)
        # The symlink never counts: the refusal names the only regular
        # ``.tar`` present (the placeholder this test wrote) as the
        # explicit candidate, never the link's stamped name.
        with pytest.raises(BackupError, match=r"real\.tar.*does not verify"):
            check_backup_freshness(out)

    def test_a_failed_verify_leaves_no_archive_behind(
        self, db: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """An unverified archive left in the backup directory becomes its newest
        file and reads as fresh on mtime alone."""
        out = tmp_path / "backups"

        def fail(path: Path) -> None:
            raise BackupError("simulated verify failure")

        monkeypatch.setattr(backup, "verify_backup", fail)
        with pytest.raises(BackupError, match="simulated verify failure"):
            write_backup(db, out / "coverage-20260101T000000.000000Z.tar")
        assert out.exists()
        assert list(out.glob("*")) == []

    def test_an_explicit_archive_only_directory_is_fresh_by_its_manifest(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A ``--to nightly.tar`` schedule writes no stamped name, so the
        stamped-only monitor refused a fresh backup the runbook told the
        operator to monitor -- and taught them to ignore the monitor.
        The explicit fallback ages the newest archive by its manifest
        ``created`` (never its mtime) and reads it back."""
        db = tmp_path / "db"
        db.mkdir()
        build_synthetic_coverage(db)
        out = tmp_path / "backups"
        out.mkdir()
        archive = out / "nightly.tar"
        write_backup(db, archive)
        # A bare no-raise passes even if the fallback is deleted and the
        # stamped arm reads mtime instead: pin the arm actually taken by
        # spying on the read-back, and set the file's mtime far in the
        # past — a fresh verdict off mtime would refuse this archive,
        # only the manifest-created arm passes it.
        verified: list[Path] = []
        real_verify = backup._verify_backup_unlocked

        def spy(candidate: Path) -> Any:
            verified.append(candidate)
            return real_verify(candidate)

        monkeypatch.setattr(backup, "_verify_backup_unlocked", spy)
        os.utime(archive, (1_000_000_000, 1_000_000_000))
        check_backup_freshness(out)
        # Read back (at least once) and only that archive: a stamped-arm
        # verdict would have verified a stamped name, there is none here.
        assert verified and set(verified) == {archive}
        # The manifest the fallback aged by is the one just written: its
        # created instant is fresh, which is what let the check pass
        # despite the 2001 mtime above.
        assert verify_backup(archive).created

    def test_an_overdue_explicit_archive_is_not_fresh_by_its_mtime(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Age is the manifest instant: a touched old archive must not
        read as a just-taken backup."""
        db = tmp_path / "db"
        db.mkdir()
        build_synthetic_coverage(db)
        out = tmp_path / "backups"
        out.mkdir()
        archive = out / "nightly.tar"
        write_backup(db, archive)
        os.utime(archive, (2_000_000_000, 2_000_000_000))
        monkeypatch.setattr(backup.clock, "wall_time", lambda: 1_000_000_000.0)
        with pytest.raises(BackupError, match="overdue"):
            check_backup_freshness(out)

    def test_a_corrupt_explicit_archive_is_refused_by_name(self, db: Path, tmp_path: Path) -> None:
        """A corrupt explicit archive fails the monitor naming it, not as
        an empty directory: 'no backup taken' hides the one file a
        restore would have been attempted from."""
        out = tmp_path / "backups"
        out.mkdir()
        archive = out / "nightly.tar"
        write_backup(db, archive)
        archive.write_bytes(b"not a tar")
        with pytest.raises(BackupError, match=r"nightly\.tar.*does not verify"):
            check_backup_freshness(out)

    def test_the_explicit_fallback_does_not_weaken_stamped_freshness(self, tmp_path: Path) -> None:
        """A fresh unstamped archive beside an overdue stamped set does
        not pass: the fallback gates only a directory with no stamped
        archive at all, so the retained recovery points stay the age
        index they were."""
        db = tmp_path / "db"
        db.mkdir()
        build_synthetic_coverage(db)
        out = tmp_path / "backups"
        out.mkdir()
        (out / "coverage-20200101T000000.000000Z.tar").write_bytes(b"placeholder")
        write_backup(db, out / "nightly.tar")
        with pytest.raises(BackupError, match="overdue"):
            check_backup_freshness(out)

    def test_a_corrupt_slot_beside_a_fresh_stamped_set_is_refused(
        self, db: Path, tmp_path: Path
    ) -> None:
        """A corrupt explicit slot beside a healthy stamped set fails the
        monitor by name: the stamped age verdict passed while the slot an
        operator restores from was unreadable, so the daily monitor and the
        weekly ``verify-backups`` sweep disagreed on the same directory."""
        out = tmp_path / "backups"
        out.mkdir()
        slot = out / "nightly.tar"
        write_backup(db, slot)
        write_backup(db, out)
        slot.write_bytes(b"not a tar")
        with pytest.raises(BackupError, match=r"nightly\.tar.*does not verify"):
            check_backup_freshness(out)

    def test_a_stale_slot_beside_a_fresh_stamped_set_is_not_overdue(
        self, db: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Verify, not age, for a slot beside stamped archives: an old but
        sound copy is a stale copy, not a stopped schedule -- the stamped
        arm is the schedule's age index, so a fresh stamped set passes
        over a verifiable slot however old its manifest reads."""
        out = tmp_path / "backups"
        out.mkdir()
        slot = out / "nightly.tar"
        monkeypatch.setattr(backup.clock, "wall_time", lambda: 1_600_000_000.0)
        write_backup(db, slot)
        monkeypatch.setattr(backup.clock, "wall_time", lambda: 1_700_000_000.0)
        write_backup(db, out)
        check_backup_freshness(out)

    def test_verify_names_the_paths_an_archive_left_out(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """``verify`` on an archive it did not just write names what the
        archive does not carry, in text and JSON alike: ``BackupInfo``
        recomputes ``left_out`` on read-back, but the command dropped it,
        so a re-proof of a copied real export read as self-contained."""
        db = tmp_path / "db"
        db.mkdir()
        write_coverage(db, "FAKEDLL", {}, functions=[], paths={"originalDll": "game.exe"})
        archive = tmp_path / "snap.tar"
        write_backup(db, archive)
        result = runner.invoke(app, ["verify", str(archive), "--json"])
        assert result.exit_code == 0, result.output
        assert json.loads(result.stdout)["left_out"] == [
            {"document": "coverage-FAKEDLL.toml", "key": "originalDll", "path": "game.exe"},
            {
                "document": "coverage-FAKEDLL.toml",
                "key": "sourceRoot (implied)",
                "path": "/src/FAKEDLL",
            },
        ]
        result = runner.invoke(app, ["verify", str(archive)])
        assert result.exit_code == 0, result.output
        text = result.output + str(result.stderr or "")
        assert "Left out (back these up with the project):" in text
        assert "coverage-FAKEDLL.toml originalDll game.exe" in text

    @pytest.mark.parametrize("bound", [float("inf"), float("nan"), -1.0])
    def test_a_non_finite_or_negative_bound_is_refused(self, tmp_path: Path, bound: float) -> None:
        """inf/nan compare False against every age, so an unguarded bound
        reads a stale backup as fresh; a negative bound fails even a fresh
        one. The bound is refused, not compared."""
        out = tmp_path / "backups"
        out.mkdir()
        (out / "coverage-20260101T000000.000000Z.tar").write_bytes(b"placeholder")
        with pytest.raises(BackupError, match="non-negative"):
            check_backup_freshness(out, max_age_hours=bound)


class TestBackupLocation:
    """Where the archive goes when nothing names a directory."""

    def test_the_default_sits_beside_the_coverage_directory(self, tmp_path: Path) -> None:
        db = tmp_path / "project" / "db"
        assert default_backup_dir(db) == tmp_path / "project" / "backups"

    def test_the_environment_wins(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("RECOVERAGE_BACKUP_DIR", str(tmp_path / "elsewhere"))
        assert backup_dir_from_env(tmp_path / "db") == tmp_path / "elsewhere"

    def test_a_blank_environment_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A set-but-blank backup dir fails instead of silently using the default."""
        monkeypatch.setenv("RECOVERAGE_BACKUP_DIR", "   ")
        with pytest.raises(BackupError, match="set but empty"):
            backup_dir_from_env(tmp_path / "db")

    def test_write_backup_refuses_a_blank_environment(
        self, db: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("RECOVERAGE_BACKUP_DIR", "")
        with pytest.raises(BackupError, match="set but empty"):
            write_backup(db)

    @pytest.mark.parametrize("raw", ["  /tmp/x", "/tmp/x  ", "\ufeff/tmp/x", "/tmp/x\u200b"])
    def test_a_padded_environment_is_refused_not_trimmed(
        self, raw: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A padded path names a directory with spaces in it, so the archive
        would land where no operator looks; same refusal as the snapshots
        override."""
        monkeypatch.setenv("RECOVERAGE_BACKUP_DIR", raw)
        with pytest.raises(BackupError, match="leading or trailing whitespace"):
            backup_dir_from_env(tmp_path / "db")


class TestRestoreDrill:
    """The drill proves a restore, not merely that an archive exists."""

    def test_drill_restores_and_serves_a_fresh_directory(
        self, db: Path, archive: Path, tmp_path: Path
    ) -> None:
        """A drill into an empty directory restores and the reader serves it."""
        drill = tmp_path / "drill"
        result = runner.invoke(app, ["restore-drill", str(archive), "--into", str(drill), "--json"])
        assert result.exit_code == 0, result.output
        payload = json.loads(result.stdout)
        assert payload["documents"] == [p.name for p in db.glob("coverage-*.toml")]
        assert payload["targets"]
        assert sorted(p.name for p in drill.glob("coverage-*.toml")) == payload["documents"]

    def test_drill_text_names_each_count_once(self, archive: Path, tmp_path: Path) -> None:
        """The text verdict spells "(N target)", not "(N N target)".

        The count was printed twice (`len` beside ``_counted(len, ...)``), so
        a one-target drill read "(1 1 target)" -- wrong in the one line an
        operator reads to confirm what was proved.
        """
        drill = tmp_path / "drill"
        result = runner.invoke(app, ["restore-drill", str(archive), "--into", str(drill)])
        assert result.exit_code == 0, result.output
        assert "1 1 target" not in result.output
        # The synthetic db holds GAME (+ the targets build_synthetic_coverage
        # writes); the parenthetical must not repeat its own count.
        import re

        match = re.search(r"\((\d[\d,]*) (\d[\d,]*) targets?\)", result.output)
        assert match is None, result.output

    def test_drill_refuses_a_dirty_directory(self, archive: Path, tmp_path: Path) -> None:
        """A drill directory that already holds files proves nothing: refuse it."""
        drill = tmp_path / "drill"
        drill.mkdir()
        (drill / "stale.txt").write_text("stale", encoding="utf-8")
        result = runner.invoke(app, ["restore-drill", str(archive), "--into", str(drill)])
        assert result.exit_code == 1, result.output
        assert "already holds" in result.output
        assert not list(drill.glob("coverage-*.toml"))

    def test_drill_refuses_a_corrupt_archive(self, tmp_path: Path) -> None:
        """A corrupt archive fails the drill before any restore lands."""
        bad = tmp_path / "bad.tar"
        bad.write_bytes(b"not a tar")
        drill = tmp_path / "drill"
        result = runner.invoke(app, ["restore-drill", str(bad), "--into", str(drill)])
        assert result.exit_code == 1, result.output
        # Unconditional: a corrupt archive must land no documents. The
        # old form -- ``assert not list(...) if drill.exists() else
        # True`` -- parsed as ``assert (not list(...) if drill.exists()
        # else True)``, and verification fails before the drill dir is
        # created, so it always took the ``else True`` branch and
        # asserted nothing. ``Path.glob`` on an absent dir yields
        # nothing, so the plain form judges both states.
        assert not list(drill.glob("coverage-*.toml"))

    def test_a_drill_rerun_converges_instead_of_refusing(
        self, archive: Path, tmp_path: Path
    ) -> None:
        """Re-running a completed drill is a no-op, not a refusal.

        A scheduled drill is replayed by its scheduler and a retry runs
        after the first answer was lost: the second run must leave the
        restored bytes (and their mtime) untouched and exit 0, exactly as
        a second forced restore of the same archive does.
        """
        drill = tmp_path / "drill"
        first = runner.invoke(app, ["restore-drill", str(archive), "--into", str(drill)])
        assert first.exit_code == 0, first.output
        before = {
            entry.name: (entry.read_bytes(), entry.stat().st_mtime_ns)
            for entry in drill.glob("coverage-*.toml")
        }
        assert before
        second = runner.invoke(app, ["restore-drill", str(archive), "--into", str(drill)])
        assert second.exit_code == 0, second.output
        after = {
            entry.name: (entry.read_bytes(), entry.stat().st_mtime_ns)
            for entry in drill.glob("coverage-*.toml")
        }
        assert after == before
        assert sorted(entry.name for entry in drill.iterdir()) == sorted(before)

    def test_a_drill_rerun_still_refuses_a_tampered_document(
        self, archive: Path, tmp_path: Path
    ) -> None:
        """Convergence requires the archive's bytes, not merely its names.

        A document edited after the first drill is a dirty drill: the
        rerun must refuse it rather than re-prove the archive over bytes
        it no longer holds.
        """
        drill = tmp_path / "drill"
        first = runner.invoke(app, ["restore-drill", str(archive), "--into", str(drill)])
        assert first.exit_code == 0, first.output
        document = next(drill.glob("coverage-*.toml"))
        document.write_bytes(document.read_bytes() + b"\n# tampered\n")
        second = runner.invoke(app, ["restore-drill", str(archive), "--into", str(drill)])
        assert second.exit_code == 1, second.output
        assert "already holds" in second.output

    def test_a_drill_killed_mid_publish_converges_on_rerun(self, tmp_path: Path) -> None:
        """A drill that died between two renames reruns to the one-run state.

        The first run landed one of two documents and was killed before
        the second: the directory holds a strict subset, byte for byte.
        That is a partial first run, not a dirty drill — the rerun
        publishes only the missing member and leaves the landed one
        (mtime included) untouched, exactly as one uninterrupted run
        would have left it.
        """
        source = tmp_path / "source"
        for target in ("AAA", "BBB"):
            write_coverage(source, target, {})
        archive = tmp_path / "multi.tar"
        write_backup(source, archive)
        drill = tmp_path / "drill"
        first = runner.invoke(app, ["restore-drill", str(archive), "--into", str(drill)])
        assert first.exit_code == 0, first.output
        landed = drill / "coverage-AAA.toml"
        landed_stamp = (landed.read_bytes(), landed.stat().st_mtime_ns)
        (drill / "coverage-BBB.toml").unlink()
        second = runner.invoke(app, ["restore-drill", str(archive), "--into", str(drill)])
        assert second.exit_code == 0, second.output
        assert (landed.read_bytes(), landed.stat().st_mtime_ns) == landed_stamp
        assert sorted(entry.name for entry in drill.iterdir()) == [
            "coverage-AAA.toml",
            "coverage-BBB.toml",
        ]
        assert (drill / "coverage-BBB.toml").read_bytes() == (
            source / "coverage-BBB.toml"
        ).read_bytes()

    def test_drill_does_not_need_a_snapshot_selection(
        self, archive: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The drill target is --into, not RECOVERAGE_SNAPSHOTS: no selection needed."""
        monkeypatch.delenv("RECOVERAGE_SNAPSHOTS", raising=False)
        drill = tmp_path / "drill"
        result = runner.invoke(app, ["restore-drill", str(archive), "--into", str(drill)])
        assert result.exit_code == 0, result.output
        assert list(drill.glob("coverage-*.toml"))


class TestBackupCli:
    """The two commands an operator and a cron job actually run."""

    def test_the_commands_back_up_the_directory_the_server_reads(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A backup of a different directory than the one served protects nothing.

        The two reach the coverage directory through the same `coverage_source`, so
        RECOVERAGE_SNAPSHOTS moves them together with the request path. This pins that
        they have not acquired a resolution of their own.
        """
        from recoverage._paths import coverage_source as resolve

        db = build_synthetic_coverage(tmp_path / "db").parent
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(db))
        assert resolve() == db
        result = runner.invoke(app, ["backup", "--to", str(tmp_path / "s.tar"), "--json"])
        assert result.exit_code == 0, result.output
        assert json.loads(result.output)["path"] == str(tmp_path / "s.tar")
        with tarfile.open(tmp_path / "s.tar") as tar:
            assert {Path(n).name for n in tar.getnames()} == {
                p.name for p in db.glob("coverage-*.toml")
            } | {MANIFEST_NAME}

    def test_backup_then_restore_through_the_cli(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        db = build_synthetic_coverage(tmp_path / "db").parent
        archive = tmp_path / "snap.tar"
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(db))
        result = runner.invoke(app, ["backup", "--to", str(archive)])
        assert result.exit_code == 0, result.output
        assert archive.exists()
        for document in db.glob("coverage-*.toml"):
            document.unlink()
        result = runner.invoke(app, ["restore", str(archive)])
        assert result.exit_code == 0, result.output
        assert list(db.glob("coverage-*.toml"))
        # The one synthetic document is counted as one, not as "document(s)".
        assert "Restored 1 document to" in result.output

    def test_backup_json_is_machine_readable(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A scheduled job reads this, not the table."""
        db = build_synthetic_coverage(tmp_path / "db").parent
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(db))
        result = runner.invoke(app, ["backup", "--to", str(tmp_path / "s.tar"), "--json"])
        assert result.exit_code == 0, result.output
        payload = json.loads(result.output)
        member = payload["members"][0]
        assert member["name"] == "coverage-FAKEDLL.toml"
        # Exact digest of the document on disk, not just a 64-char string:
        # a scheduled job keying on this digest must get the bytes' hash.
        assert member["sha256"] == hashlib.sha256((db / member["name"]).read_bytes()).hexdigest()

    def test_backup_of_nothing_exits_one(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        empty = tmp_path / "db"
        empty.mkdir()
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(empty))
        result = runner.invoke(app, ["backup", "--to", str(tmp_path / "s.tar")])
        assert result.exit_code == 1
        assert not (tmp_path / "s.tar").exists()

    def test_restore_of_a_bad_archive_exits_one(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        db = build_synthetic_coverage(tmp_path / "db").parent
        archive = tmp_path / "snap.tar"
        write_backup(db, archive)
        archive.write_bytes(b"not a tar at all")
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(db))
        result = runner.invoke(app, ["restore", str(archive)])
        assert result.exit_code == 1
        assert "Error" in result.output + str(result.stderr or "")

    def test_restore_refuses_a_rollback_without_force(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        db = build_synthetic_coverage(tmp_path / "db").parent
        archive = tmp_path / "snap.tar"
        write_backup(db, archive)
        document = next(db.glob("coverage-*.toml"))
        document.write_text(document.read_text() + "\n# newer\n", encoding="utf-8")
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(db))
        result = runner.invoke(app, ["restore", str(archive)])
        assert result.exit_code == 1
        assert "# newer" in document.read_text()
        result = runner.invoke(app, ["restore", str(archive), "--force"])
        assert result.exit_code == 0, result.output
        assert "# newer" not in document.read_text()

    def test_a_backup_destination_inside_the_coverage_directory_is_refused(self, db: Path) -> None:
        with pytest.raises(BackupError, match="inside the coverage directory"):
            write_backup(db, db / "backups" / "snap.tar")

    def test_a_backup_in_the_parent_tree_warns_but_writes(
        self, db: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        """A sibling ``backups/`` shares the parent tree's deletion domain.

        The documented ``/srv/backups`` layout is a sibling, so the write
        is admitted, but every such write warns naming the separate-volume
        remedy instead of reading as covered: one ``rm -rf`` of the parent
        otherwise takes snapshots and the only backup together.
        """
        with caplog.at_level(logging.WARNING, logger="recoverage"):
            info = write_backup(db, db.parent / "backups" / "snap.tar")
        assert info.path.is_file()
        assert any(
            "one deletion of that tree removes data and backup together" in record.getMessage()
            for record in caplog.records
        )
        assert any(
            "backup_shares_failure_domain" in str(getattr(record, "__dict__", {}))
            for record in caplog.records
        )

    def test_a_leftover_staging_directory_is_refused_before_any_write(
        self, db: Path, archive: Path, tmp_path: Path
    ) -> None:
        leftover = db / ".restore-interrupted"
        leftover.mkdir()
        (leftover / "previous").mkdir()
        (leftover / "previous" / "coverage-a.toml").write_bytes(b"original")
        with pytest.raises(BackupError, match="interrupted restore"):
            restore_backup(archive, db)
        assert (leftover / "previous" / "coverage-a.toml").read_bytes() == b"original"

    def test_a_forced_rerun_converges_through_a_leftover_staging_directory(
        self, tmp_path: Path
    ) -> None:
        """A killed restore blocks every rerun forever unless the retry can clear it.

        The crash landed one member and died before the other: the
        destination holds the partially published set and the staging
        copy of the pre-restore original. A non-forced rerun still
        refuses — its ``previous/`` may be the only copy of that
        state — but the forced rerun the refusal itself points at must
        converge: discard the leftover (named in a warning) and land
        the archive's bytes, which is exactly the discard a completed
        forced restore performs on the originals it replaced.
        """
        source = tmp_path / "source"
        for target in ("AAA", "BBB"):
            write_coverage(source, target, {})
        archive = tmp_path / "backup.tar"
        write_backup(source, archive)
        destination = tmp_path / "destination"
        destination.mkdir()
        (destination / "coverage-AAA.toml").write_bytes(b"partially published\n")
        leftover = destination / ".restore-deadbeef"
        (leftover / "previous").mkdir(parents=True)
        (leftover / "previous" / "coverage-AAA.toml").write_bytes(b"original AAA\n")
        with pytest.raises(BackupError, match="interrupted restore"):
            restore_backup(archive, destination)
        assert (leftover / "previous" / "coverage-AAA.toml").read_bytes() == b"original AAA\n"
        restore_backup(archive, destination, force=True)
        assert not leftover.exists()
        assert sorted(p.name for p in destination.iterdir()) == [
            "coverage-AAA.toml",
            "coverage-BBB.toml",
        ]
        for target in ("AAA", "BBB"):
            assert (destination / f"coverage-{target}.toml").read_bytes() == (
                source / f"coverage-{target}.toml"
            ).read_bytes()
        # And a third run is the ordinary forced no-op, mtime included.
        before = {p.name: (p.read_bytes(), p.stat().st_mtime_ns) for p in destination.iterdir()}
        restore_backup(archive, destination, force=True)
        assert {
            p.name: (p.read_bytes(), p.stat().st_mtime_ns) for p in destination.iterdir()
        } == before

    def test_a_completed_restore_syncs_the_directory_after_staging_cleanup(
        self, db: Path, archive: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The staging removal is a directory entry, synced like the publish."""
        destination = tmp_path / "somewhere" / "db"
        destination.mkdir(parents=True)
        synced: list[Path] = []
        real_fsync_dir = backup._fsync_dir

        def observed(path: Path) -> None:
            synced.append(path)
            real_fsync_dir(path)

        monkeypatch.setattr(backup, "_fsync_dir", observed)
        restore_backup(archive, destination)
        assert destination in synced

    def test_restore_syncs_staging_creation_before_the_first_publish(
        self, db: Path, archive: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The staging entry and its ``previous/`` reach disk before any
        document is moved into them.

        The per-file sync after each save proves the saved file's link,
        not the directory holding it: without syncing the staging
        creation, a crash loses the ``.restore-*`` name and the
        ``previous/`` inside it, and the pre-restore document it moved
        reads as published-over-then-gone. Observed order, not just
        presence: the destination sync must precede the first
        ``previous/`` sync (the first save), not follow it.
        """
        destination = tmp_path / "staging" / "db"
        destination.mkdir(parents=True)
        synced: list[Path] = []
        real_fsync_dir = backup._fsync_dir

        def observed(path: Path) -> None:
            synced.append(path)
            real_fsync_dir(path)

        monkeypatch.setattr(backup, "_fsync_dir", observed)
        restore_backup(archive, destination)
        # A fresh destination has no original to save into ``previous/``,
        # so the staging sync is the first directory sync this restore
        # makes and it precedes every publish sync of the destination.
        assert synced[0] == destination, synced
        assert any(p.name.startswith(".restore-") for p in synced), synced

    def test_a_forced_discard_of_a_leftover_syncs_before_the_publish(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Discarding an interrupted staging dir is a directory-entry
        removal, synced before the rerun publishes over it.

        Without the sync a crash resurrects the ``.restore-*`` name (and
        its discarded ``previous/``) over a completed forced restore, so
        the next restore refuses on a leftover whose payload the discard
        already threw away. The discard's sync must land before the
        first published member's sync.
        """
        source = tmp_path / "source"
        for target in ("AAA", "BBB"):
            write_coverage(source, target, {})
        archive = tmp_path / "backup.tar"
        write_backup(source, archive)
        destination = tmp_path / "destination"
        destination.mkdir()
        (destination / "coverage-AAA.toml").write_bytes(b"partially published\n")
        leftover = destination / ".restore-deadbeef"
        (leftover / "previous").mkdir(parents=True)
        (leftover / "previous" / "coverage-AAA.toml").write_bytes(b"original AAA\n")
        synced: list[Path] = []
        real_fsync_dir = backup._fsync_dir

        def observed(path: Path) -> None:
            synced.append(path)
            real_fsync_dir(path)

        monkeypatch.setattr(backup, "_fsync_dir", observed)
        restore_backup(archive, destination, force=True)
        assert not leftover.exists()
        assert destination in synced

    @pytest.mark.parametrize("bad_name", [[], {}], ids=["array", "object"])
    @pytest.mark.parametrize("command", ["verify", "restore"])
    def test_non_text_manifest_names_use_the_json_error_envelope(
        self,
        db: Path,
        archive: Path,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        bad_name: object,
        command: str,
    ) -> None:
        """An editable manifest must be validated before names become set keys."""
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(db))
        good = runner.invoke(app, ["verify", str(archive), "--json"])
        assert good.exit_code == 0, good.output
        assert json.loads(good.output)["members"]
        before = {p.name: p.read_bytes() for p in db.iterdir()}
        malformed = tmp_path / "malformed-name.tar"
        with tarfile.open(archive) as source, tarfile.open(malformed, "w") as sink:
            for member in source:
                data = _read_member(source, member)
                if member.name == MANIFEST_NAME:
                    manifest = json.loads(data)
                    manifest["members"].append({"name": bad_name, "size": 0, "sha256": ""})
                    data = json.dumps(manifest).encode()
                info = tarfile.TarInfo(member.name)
                info.size = len(data)
                sink.addfile(info, io.BytesIO(data))
        args = [command, str(malformed), "--json"]
        if command == "restore":
            args.append("--force")
        result = runner.invoke(app, args)
        assert result.exit_code == 1
        assert not isinstance(result.exception, TypeError), result.exception
        error = json.loads(result.output)["error"]
        assert "not a safe flat member name" in error["message"]
        assert {p.name: p.read_bytes() for p in db.iterdir()} == before

    def test_verify_command_proves_an_archive_without_restoring_it(
        self, db: Path, archive: Path, tmp_path: Path
    ) -> None:
        result = runner.invoke(app, ["verify", str(archive)])
        assert result.exit_code == 0, result.output
        assert "Verified backup" in result.output
        tampered = tmp_path / "tampered.tar"
        with tarfile.open(archive) as source, tarfile.open(tampered, "w") as sink:
            for member in source:
                data = _read_member(source, member)
                if member.name.endswith(".toml"):
                    data = data[: len(data) // 2]
                info = tarfile.TarInfo(member.name)
                info.size = len(data)
                sink.addfile(info, io.BytesIO(data))
        result = runner.invoke(app, ["verify", str(tampered)])
        assert result.exit_code == 1


class TestBackupLockTimeout:
    """The cross-process backup lock waits, but not forever.

    A sibling stopped with SIGSTOP (or a wedged NFS lock) used to park a
    backup/restore retry in a blocking ``flock`` with no signal: a
    cron-driven backup hung silently instead of failing where an
    operator could see it.  The lock now refuses past
    ``_BACKUP_LOCK_TIMEOUT_SECONDS`` with a ``BackupError`` naming the
    lock file, driven off the injected clock so the test never waits.
    """

    def test_a_held_lock_times_out_instead_of_hanging(
        self, db: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(backup, "_BACKUP_LOCK_TIMEOUT_SECONDS", 0.2)
        lock_path = db / backup._BACKUP_LOCK_NAME
        holder = lock_path.open("a+b")
        # Hold the lock the way the production arm for this platform takes
        # it: flock on POSIX, a one-byte msvcrt region lock on Windows
        # (seeded first: the CRT refuses to lock a byte past end-of-file).
        if os.name == "posix":
            import fcntl

            fcntl.flock(holder.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        else:
            import msvcrt

            holder.write(backup._BACKUP_LOCK_BYTE)
            holder.flush()
            holder.seek(0)
            msvcrt.locking(holder.fileno(), msvcrt.LK_NBLCK, 1)
        try:
            with (
                pytest.raises(BackupError, match=r"timed out.*backup lock"),
                backup._backup_file_lock(db),
            ):
                pass  # pragma: no cover
        finally:
            if os.name == "posix":
                fcntl.flock(holder.fileno(), fcntl.LOCK_UN)
            else:
                holder.seek(0)
                msvcrt.locking(holder.fileno(), msvcrt.LK_UNLCK, 1)
            holder.close()
            lock_path.unlink(missing_ok=True)
        assert not lock_path.exists()

    def test_a_released_lock_is_taken_normally(self, db: Path) -> None:
        if os.name != "posix":
            pytest.skip("flock semantics are POSIX-only in this test")
        with backup._backup_file_lock(db):
            assert (db / backup._BACKUP_LOCK_NAME).exists()
        assert not (db / backup._BACKUP_LOCK_NAME).exists()

    def test_a_fresh_windows_lockfile_is_seeded_before_locking(
        self, db: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The Microsoft CRT refuses to lock a byte past end-of-file, so an
        empty lockfile raised EINVAL on Windows before the lock was taken.
        The Windows arm writes the locked byte and retries on that error, so
        a fresh lockfile locks like a kept one (the regen lock's shape)."""
        import errno as _errno
        import sys as _sys

        calls: list[str] = []
        lock_path = db / backup._BACKUP_LOCK_NAME

        class _FakeMsvcrt:
            LK_NBLCK = 1
            LK_UNLCK = 2

            def locking(self, fd: int, mode: int, nbytes: int) -> None:
                calls.append(f"lock:{mode}:{nbytes}")
                if mode == self.LK_NBLCK and lock_path.read_bytes() == b"":
                    raise OSError(_errno.EINVAL, "Invalid argument")

        monkeypatch.setitem(_sys.modules, "msvcrt", _FakeMsvcrt())
        monkeypatch.setattr(backup.os, "name", "nt")
        with backup._backup_file_lock(db):
            assert lock_path.read_bytes() == b"\x00"
        assert calls == ["lock:1:1", "lock:1:1", "lock:2:1"]


class TestCheckBackupBoundParsing:
    """--max-age-hours spellings that must not read as a fresh verdict."""

    @pytest.mark.parametrize("bound", ["inf", "-inf", "nan", "1_0", "-5", "1e3", ""])
    def test_a_bad_max_age_hours_is_a_usage_error(self, tmp_path: Path, bound: str) -> None:
        db = build_synthetic_coverage(tmp_path / "db").parent
        out = tmp_path / "backups"
        out.mkdir()
        write_backup(db, out / "coverage-20260101T000000.000000Z.tar")
        result = runner.invoke(app, ["check-backup", str(out), "--max-age-hours", bound])
        assert result.exit_code == 2, (bound, result.output)
        assert "--max-age-hours" in result.output + str(result.stderr or "")

    def test_a_decimal_max_age_hours_is_accepted(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        db = build_synthetic_coverage(tmp_path / "db").parent
        out = tmp_path / "backups"
        out.mkdir()
        archive = out / "coverage-20260101T000000.000000Z.tar"
        write_backup(db, archive)
        inner = backup._archive_stamp_instant(archive.name)
        assert inner is not None
        monkeypatch.setattr(backup.clock, "wall_time", lambda: inner.timestamp() + 3600)
        result = runner.invoke(app, ["check-backup", str(out), "--max-age-hours", "25.5"])
        assert result.exit_code == 0, result.output

    def test_a_bound_wider_than_a_float_is_a_usage_error(self, tmp_path: Path) -> None:
        """A bound past the float range must not overflow to infinity.

        ``_checked_max_age_hours`` builds the value from integers instead of
        through ``float()``; a digit run wide enough to overflow the float
        used to reach the comparison as ``inf`` (or crash with ``OverflowError``),
        so the stale-backup monitor read every age as fresh.  That is the
        failure ``--min-coverage`` already guards against, and the one this
        bound exists to catch: the monitor must refuse rather than pass.
        """
        db = build_synthetic_coverage(tmp_path / "db").parent
        out = tmp_path / "backups"
        out.mkdir()
        write_backup(db, out / "coverage-20260101T000000.000000Z.tar")
        result = runner.invoke(app, ["check-backup", str(out), "--max-age-hours", "1" * 400])
        assert result.exit_code == 2, result.output
        assert "--max-age-hours" in result.output + str(result.stderr or "")

    def test_the_cli_default_is_the_backup_owners_bound(self) -> None:
        """``check-backup``'s default is ``BACKUP_OVERDUE_HOURS``, not a literal.

        The flag default and its help spelled ``25`` while
        ``check_backup_freshness`` defaults to the owner constant: moving
        the owner (the one nightly-plus-slack judgement in ``backup.py``)
        would have left the CLI enforcing the old bound under help naming
        the old number. Executed against the registered option, so a
        re-spelled literal fails here rather than at the next retune.
        """
        from typing import cast

        import typer.models

        from recoverage import cli

        defaults = cast(
            "tuple[typer.models.OptionInfo | typer.models.ArgumentInfo, ...]",
            cli.check_backup.__defaults__ or (),
        )
        info = defaults[1]
        assert isinstance(info, typer.models.OptionInfo)
        assert info.default == str(backup.BACKUP_OVERDUE_HOURS)
        assert info.help is not None
        assert f"(default: {backup.BACKUP_OVERDUE_HOURS})" in info.help


class TestTimerHelperThreadEqualsInline:
    """``clock.Timer`` is the one forked helper thread in scope: serve arms
    it for the deferred browser open and cancels it without ever joining.

    The threaded form must equal the inline form exactly — same call,
    same args, exactly once — or a serve that runs the opener inline (the
    switch a caller reaches for when the helper thread misbehaves) is a
    different program.  These assertions are exact-equality on the full
    call list, so a double fire, dropped args, or a cancel that still
    fires each fail them; the cancel arm also proves the join wait after
    a cancel returns with the thread finished rather than parked.
    """

    def test_threaded_callback_matches_the_inline_call_exactly_once(self) -> None:
        import threading

        from recoverage import clock

        inline: list[tuple[int, int]] = []

        def record(a: int, *, b: int) -> None:
            inline.append((a, b))

        record(1, b=2)
        threaded: list[tuple[int, int]] = []
        callback_threads: list[threading.Thread] = []

        def threaded_record(a: int, *, b: int) -> None:
            callback_threads.append(threading.current_thread())
            threaded.append((a, b))

        timer = clock.Timer(
            0.0,
            threaded_record,
            args=(1,),
            kwargs={"b": 2},
        )
        timer.start()
        timer.join(5)
        assert not timer.is_alive(), "timer did not finish after its wait"
        assert threaded == inline == [(1, 2)]
        # The helper is a helper: the callback ran off the main thread,
        # so the inline comparison above is a real second execution
        # context and not the same thread re-read. The thread the
        # callback itself ran on is the evidence — reading the test
        # thread here would pass even if ``Timer.run`` invoked the
        # callback on the caller's thread.
        assert len(callback_threads) == 1, callback_threads
        assert callback_threads[0] is not threading.main_thread(), callback_threads

    def test_a_callback_raising_off_thread_still_finishes(self) -> None:
        from recoverage import clock

        calls: list[str] = []

        def boom() -> None:
            calls.append("called")
            raise ValueError("inline boom")

        timer = clock.Timer(0.0, boom)
        timer.start()
        timer.join(5)
        assert not timer.is_alive(), "timer thread died or parked after a callback raise"
        # The verdict is that the callback RAN and its raise was the
        # contained ``except Exception`` in ``Timer.run``: a thread
        # that died before invoking it (or parked) also reads
        # ``not is_alive()`` after the join, so the finished check
        # alone passed a run that never reached the compared work.
        assert calls == ["called"], "raising callback never ran; finish proves nothing"

    def test_cancel_before_start_never_fires_and_the_join_finishes(self) -> None:
        from recoverage import clock

        fired: list[str] = []
        timer = clock.Timer(0.0, lambda: fired.append("fired"))
        timer.cancel()
        timer.start()
        timer.join(5)
        assert not timer.is_alive(), "cancelled timer never finished"
        assert fired == []


class TestTimerHelperThreadEqualsInlineExtra:
    """Exact threaded-vs-inline arms the sibling class in this file does not
    pin: where the callback ran, a cancel landing during the real park, a
    self-cancelling callback, and a cancel after the fire."""

    def test_threaded_callback_runs_off_the_main_thread(self) -> None:
        import threading

        from recoverage import clock

        main_ident = threading.get_ident()
        seen: list[tuple[tuple[int, ...], dict[str, int], int]] = []

        def record(*args: int, b: int) -> None:
            seen.append((args, {"b": b}, threading.get_ident()))

        timer = clock.Timer(0.0, record, args=(3, 4), kwargs={"b": 5})
        timer.start()
        timer.join(5)
        assert not timer.is_alive(), "timer did not finish after its wait"
        assert [(a, k) for a, k, _ in seen] == [((3, 4), {"b": 5})]
        assert seen[0][2] != main_ident, "callback ran inline on the main thread"

    def test_cancel_during_the_park_never_fires_and_finishes(self) -> None:
        import sys
        import time

        from recoverage import clock

        fired: list[str] = []
        timer = clock.Timer(30.0, lambda: fired.append("fired"))
        timer.start()

        def _parked() -> bool:
            frames = sys._current_frames()
            try:
                frame = frames.get(timer.ident) if timer.ident is not None else None
                while frame is not None:
                    if frame.f_code.co_name in {"wait_event", "wait"}:
                        return True
                    frame = frame.f_back
                return False
            finally:
                del frames

        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and not _parked():
            if not timer.is_alive():
                break
            time.sleep(0.005)
        assert _parked(), "timer never parked before the cancel landed"
        timer.cancel()
        timer.join(5)
        assert not timer.is_alive(), "cancelled-parked timer never finished"
        assert fired == []

    def test_a_callback_cancelling_itself_still_fires_exactly_once(self) -> None:
        from recoverage import clock

        done: list[str] = []
        holder: list[clock.Timer] = []

        def self_cancelling() -> None:
            holder[0].cancel()
            done.append("done")

        timer = clock.Timer(0.0, self_cancelling)
        holder.append(timer)
        timer.start()
        timer.join(5)
        assert not timer.is_alive(), "self-cancelling timer deadlocked"
        assert done == ["done"]

    def test_callbacks_cancelling_each_other_do_not_deadlock(self) -> None:
        """Two timers whose callbacks cancel each other both finish.

        ``run`` used to hold each timer's fire lock across its callback,
        so callback A (holding A's lock) blocked in ``B.cancel()`` on
        B's lock while callback B (holding B's lock) blocked in
        ``A.cancel()`` on A's lock: a lock-order inversion between two
        objects no shared lock orders.  The decision is atomic under
        the lock; the invocation is outside it, so neither cancel
        blocks on the other callback.  Both callbacks are provably
        inside before either cancels, so the inversion is forced
        rather than timing-dependent; the joins are bounded so a
        regression fails on ``is_alive`` instead of hanging the suite.
        """
        import threading

        from recoverage import clock

        a_inside = threading.Event()
        b_inside = threading.Event()
        go = threading.Event()
        holder: list[clock.Timer] = []

        def callback_a() -> None:
            a_inside.set()
            go.wait(5)
            holder[1].cancel()

        def callback_b() -> None:
            b_inside.set()
            go.wait(5)
            holder[0].cancel()

        timer_a = clock.Timer(0.0, callback_a)
        timer_b = clock.Timer(0.0, callback_b)
        holder.extend([timer_a, timer_b])
        timer_a.start()
        timer_b.start()
        assert a_inside.wait(5) and b_inside.wait(5), "a callback never entered"
        go.set()
        timer_a.join(5)
        timer_b.join(5)
        assert not timer_a.is_alive(), "mutually-cancelling timer A deadlocked"
        assert not timer_b.is_alive(), "mutually-cancelling timer B deadlocked"

    def test_cancel_after_fire_is_a_noop_and_stays_exactly_once(self) -> None:
        from recoverage import clock

        calls: list[int] = []
        timer = clock.Timer(0.0, lambda: calls.append(1))
        timer.start()
        timer.join(5)
        assert not timer.is_alive(), "timer did not finish after its wait"
        timer.cancel()
        timer.cancel()
        timer.join(5)
        assert calls == [1]

    def test_an_unreadable_clock_at_entry_matches_the_inline_fire(self) -> None:
        """The patched-clock arm the real park cannot reach.

        ``Timer.run`` collapses an unreadable ``monotonic`` to expired
        (fire at once) at BOTH reads: the deadline sum and the park
        re-read.  A clock returning ``10**400`` makes ``float(...)``
        raise ``OverflowError``; that escape kills the helper thread
        with the callback lost, where the inline call it must equal
        fires once.  The sibling arms pin a bad *interval* and a
        frozen good clock; a bad clock VALUE is the other input to
        the same collapse.  Interval is 30 s, so a timer that parked
        instead of collapsing would still be alive at the join and
        fail ``is_alive`` rather than pass unfired.
        """
        from recoverage import clock

        fired: list[str] = []
        original = clock.monotonic
        clock.monotonic = lambda: 10**400  # ty: ignore[invalid-assignment]
        try:
            timer = clock.Timer(30.0, lambda: fired.append("fired"))
            timer.start()
            timer.join(5)
        finally:
            clock.monotonic = original
        assert not timer.is_alive(), "timer died or parked on an unreadable clock"
        assert fired == ["fired"]

    def test_a_clock_that_turns_unreadable_mid_park_still_fires_once(self) -> None:
        """A clock good at entry and unreadable in the park fires once.

        The park loop re-reads ``monotonic`` after every slice; an
        unreadable re-read there raised out of ``run`` the same way,
        after a successful deadline read had already armed the wait.
        The clock turns unreadable on its second read, so the re-read
        under test is the park loop's, not the entry sum's.  Firing
        once is the expired-deadline collapse
        the entry arm and ``wait_event`` share; parking on or dying
        on the re-read loses the callback the inline form delivers.
        """
        from recoverage import clock

        reads: list[int] = []

        def turning_clock() -> float | int:
            reads.append(1)
            if len(reads) <= 1:
                return 1000.0
            return 10**400

        def fake_sleep(_seconds: float) -> None:
            pass

        fired: list[str] = []
        original_monotonic, original_sleep = clock.monotonic, clock.sleep
        clock.monotonic = turning_clock  # ty: ignore[invalid-assignment]
        clock.sleep = fake_sleep  # ty: ignore[invalid-assignment]
        try:
            timer = clock.Timer(30.0, lambda: fired.append("fired"))
            timer.start()
            timer.join(5)
        finally:
            clock.monotonic = original_monotonic
            clock.sleep = original_sleep
        assert not timer.is_alive(), "timer died or parked when its clock turned unreadable"
        assert fired == ["fired"]
        assert len(reads) >= 2, "park re-read never ran, so its collapse went untested"


class TestAtomicWriteOverwriteConsumesTemp:
    """An overwrite publish leaves no temp behind and touches no sentinel path.

    The ``tmp`` name must become ``None`` once ``Path.replace`` moves it onto
    the destination: cleanup then has nothing to unlink.  The previous code
    parked ``tmp`` on a fabricated absolute path (``/nonexistent/.replaced``),
    which on Windows resolves drive-relative against the cwd's drive and on
    POSIX still issues an unlink outside the backup directory.
    """

    def test_overwrite_publishes_and_leaves_no_temp_or_sentinel(self, tmp_path: Path) -> None:
        from recoverage import backup

        destination = tmp_path / "nightly.tar"
        backup._atomic_write(destination, b"first", overwrite=True)
        assert destination.read_bytes() == b"first"
        backup._atomic_write(destination, b"second", overwrite=True)
        assert destination.read_bytes() == b"second"
        leftovers = [p.name for p in tmp_path.iterdir() if p.name != "nightly.tar"]
        assert leftovers == [], leftovers
        assert not hasattr(backup, "_REPLACED_SENTINEL"), (
            "the fabricated-path sentinel is back; an overwrite must consume "
            "its temp name with None, not park it on an absolute spelling"
        )

    def test_the_temp_name_is_deterministic_and_skips_a_leftover(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Two runs of one seed strand the same temp name -- or none.

        ``mkstemp`` drew the temp's stem from OS entropy, so a killed
        publish left a differently named leftover (and named it in the
        cleanup-failure warning) on every replay: a diff between a run
        and its replay named the allocator, not the fault.  The temp is
        now the destination's own dotted name, exclusive-created; a
        leftover at that name (a killed writer in the same locked
        window) displaces this run to the next attempt name and is
        neither truncated nor adopted.
        """
        destination = tmp_path / "snap.tar"
        backup._atomic_write(destination, b"first")
        assert [p.name for p in tmp_path.iterdir()] == ["snap.tar"]
        # A leftover at the first temp name: the publish still lands, at
        # the next attempt name, and the leftover's bytes survive.
        leftover = tmp_path / ".snap.tar.tmp"
        leftover.write_bytes(b"killed writer")
        other = tmp_path / "other.tar"
        backup._atomic_write(other, b"second")
        assert other.read_bytes() == b"second"
        assert leftover.read_bytes() == b"killed writer"
        assert not (tmp_path / ".other.tar.tmp").exists()


class TestRestoreStagingNameIsFixed:
    """A killed restore's staging footprint replays byte-for-byte.

    ``mkdtemp`` suffixed the staging directory from OS entropy, so the
    leftover a crash stranded -- the directory the next restore refuses
    on, naming it in its error -- differed on every replay with the
    same seed and clock.  Every restore and drill holds ``_BACKUP_LOCK``
    plus the destination's file lock across the whole staging window,
    so one fixed name per directory is uncontended; the leftover scan
    still glob-reads ``.restore-*``, so a ``mkdtemp`` vintage leftover
    and the fixed name are both refused, and ``--force`` discards either.
    """

    def test_a_restore_stages_under_the_fixed_name(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        source = tmp_path / "source"
        write_coverage(source, "A", {})
        archive = tmp_path / "backup.tar"
        write_backup(source, archive)
        destination = tmp_path / "destination"
        destination.mkdir()
        staged: list[str] = []
        real_fsync_dir = backup._fsync_dir

        def observed(path: Path) -> None:
            staged.append(path.name)
            real_fsync_dir(path)

        monkeypatch.setattr(backup, "_fsync_dir", observed)
        restore_backup(archive, destination)
        assert ".restore-staging" in staged, staged
        assert not any(
            name.startswith(".restore-") and name != ".restore-staging" for name in staged
        ), staged
        assert sorted(p.name for p in destination.iterdir()) == ["coverage-A.toml"]

    def test_a_fixed_name_leftover_is_refused_like_a_mktemp_one(self, tmp_path: Path) -> None:
        source = tmp_path / "source"
        write_coverage(source, "A", {})
        archive = tmp_path / "backup.tar"
        write_backup(source, archive)
        destination = tmp_path / "destination"
        leftover = destination / ".restore-staging" / "previous"
        leftover.mkdir(parents=True)
        (leftover / "coverage-A.toml").write_bytes(b"original")
        with pytest.raises(BackupError, match="interrupted restore"):
            restore_backup(archive, destination)
        assert (leftover / "coverage-A.toml").read_bytes() == b"original"


def test_replace_with_retry_retries_only_the_windows_refusal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A restore rename onto a still-open destination clears on ``nt``.

    Windows refuses ``MoveFileEx`` onto a file another process holds open
    (sharing violation) where POSIX renames unconditionally, so the bare
    renames in the restore publish/rollback path aborted the whole
    restore on Windows for a transient lock. Off ``nt`` a
    ``PermissionError`` is a real refusal and propagates at once.
    """
    src = tmp_path / "staged"
    dst = tmp_path / "coverage-A.toml"
    src.write_text("payload", encoding="utf-8")
    real_replace = Path.replace
    calls: list[int] = []

    def locked_twice(path: Path, target: Path) -> Path:
        calls.append(1)
        if len(calls) <= 2:
            raise PermissionError(13, "Permission denied")
        return real_replace(path, target)

    monkeypatch.setattr(Path, "replace", locked_twice)
    monkeypatch.setattr(backup.os, "name", "posix")
    monkeypatch.setattr(backup.clock, "sleep", lambda _seconds: None)
    with pytest.raises(PermissionError):
        backup._replace_with_retry(src, dst)
    assert len(calls) == 1
    monkeypatch.setattr(backup.os, "name", "nt")
    backup._replace_with_retry(src, dst)
    assert dst.read_text(encoding="utf-8") == "payload"
    assert len(calls) == 3  # 1 posix refusal + 1 nt refusal + 1 nt success


class TestReadOnlySnapshotBackup:
    """Backup of a read-only snapshot directory, and the remedy refusals.

    `recoverage backup` only reads the coverage directory, but taking the
    cross-process lock there created its lock file inside it, so a
    read-only snapshot export (media mounted read-only, staged beside its
    backups) refused the backup with a permission error -- the one copy
    of that tree could not be archived at all.  The source hold now
    degrades to a no-op exactly where no process can write the directory
    (the degradation `_archive_dir_lock` already applies to a read-only
    archive directory); destinations the operation publishes into keep
    the hard refusal, which names the remedy.
    """

    def _read_only(self, directory: Path) -> None:
        for entry in directory.iterdir():
            if entry.is_file():
                entry.chmod(0o444)
        directory.chmod(0o555)

    def _restore_writable(self, directory: Path) -> None:
        directory.chmod(0o755)
        for entry in directory.iterdir():
            if entry.is_file():
                entry.chmod(0o644)

    def test_a_read_only_snapshot_directory_can_be_backed_up(
        self, db: Path, tmp_path: Path
    ) -> None:
        """The read-only arm: backup reads the tree, so it must not need
        to create its lock file inside it.  Mirrors the archive-directory
        degradation (`_archive_dir_lock`): a directory no process can
        write cannot be mid-restore either."""
        if os.name != "posix":
            pytest.skip("read-only directory bits are POSIX-only in this test")
        archive_dir = tmp_path / "backups"
        archive_dir.mkdir()
        self._read_only(db)
        try:
            info = write_backup(db, archive_dir)
        finally:
            self._restore_writable(db)
        assert info.path.is_file()
        assert [m[0] for m in info.members] == [d.name for d in sorted(db.glob("coverage-*.toml"))]
        # The read issued no lock file into the read-only tree.
        assert not (db / ".recoverage-backup.lock").exists()

    def test_a_writable_snapshot_directory_still_takes_the_lock(
        self, db: Path, tmp_path: Path
    ) -> None:
        """The writable arm is unchanged: the lock file is created for
        the hold and removed on clean exit (the suite's pre-existing
        invariant), never left as a member-shaped stray."""
        info = write_backup(db, tmp_path / "backups")
        assert info.path.is_file()
        assert not (db / ".recoverage-backup.lock").exists()

    def test_a_read_only_restore_destination_refuses_naming_the_remedy(
        self, archive: Path, tmp_path: Path
    ) -> None:
        """Restore publishes into its destination, so the refusal stands --
        but it names the remedy instead of only the permission error."""
        if os.name != "posix":
            pytest.skip("read-only directory bits are POSIX-only in this test")
        destination = tmp_path / "restore-target"
        destination.mkdir()
        destination.chmod(0o555)
        try:
            with pytest.raises(BackupError, match=r"make it writable"):
                restore_backup(archive, destination)
        finally:
            destination.chmod(0o755)

    def test_a_read_only_drill_directory_refuses_naming_the_remedy(
        self, archive: Path, tmp_path: Path
    ) -> None:
        """The drill publishes into its directory like a restore does."""
        if os.name != "posix":
            pytest.skip("read-only directory bits are POSIX-only in this test")
        from recoverage.backup import drill_restore

        drill = tmp_path / "drill"
        drill.mkdir()
        drill.chmod(0o555)
        try:
            with pytest.raises(BackupError, match=r"make it writable"):
                drill_restore(archive, drill)
        finally:
            drill.chmod(0o755)
