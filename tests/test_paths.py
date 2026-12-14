"""Live workspace resolution and explicit portable snapshot selection."""

import os
from pathlib import Path

import pytest
from rebrew.workspace import WorkspaceConfigError, WorkspaceNotFound

from recoverage import _paths, config
from recoverage._paths import coverage_source, project_dir


class TestStatIdentity:
    """The ino-0 fallback is a function of the path alone, in every process.

    ``hash(str)`` is seeded from ``PYTHONHASHSEED`` at startup, so the old
    fallback filed the same file under a different identity in a process
    seeded differently -- a divergence with no input difference behind it,
    which a replay from a seed cannot tell from a real change.  The pinned
    digest answers the same value in every process, two distinct paths
    still answer apart (the ino-0 collision the fallback exists to refuse),
    and a surrogate-spelled (non-UTF-8) name hashes by its own bytes
    instead of raising, the rule every filename digest here holds.
    """

    def test_a_stat_without_an_inode_answers_by_the_path_digest(self, tmp_path: Path) -> None:
        # A real stat with its inode zeroed: the stub below would not type-
        # check against ``os.stat_result``, and a fake would pin the stub.
        real = tmp_path / "game.dll"
        real.write_bytes(b"x")
        st = real.stat()
        # ``stat_result`` fields: mode, ino, dev, nlink, uid, gid, size,
        # atime, mtime, ctime -- the inode is index 1.
        _fields = (st[0], 0, *st[2:])
        zero_ino = type(st)(_fields)
        # ``stat_identity``'s fallback is ``_path_identity`` itself: the
        # signed, domain-tagged digest of the spelling.
        expected_stat = _paths._path_identity("/proj/game.dll")
        assert _paths.stat_identity(zero_ino, "/proj/game.dll") == expected_stat
        assert _paths.stat_identity(zero_ino, "/proj/game.dll") == _paths._path_identity(
            "/proj/game.dll"
        )
        assert _paths.stat_identity(zero_ino, "/proj/a.dll") != _paths.stat_identity(
            zero_ino, "/proj/b.dll"
        )

    def test_the_identity_is_the_path_digest_not_the_process_hash(self) -> None:
        # ``hash()`` differs across seeds by construction; restating it here
        # would pass in this process and fail nowhere else, which is why the
        # pin is the digest: it is the function of the path alone.
        import hashlib
        import struct

        digest = hashlib.sha256(_paths._PATH_IDENTITY_SALT + b"/proj/game.dll").digest()
        expected = struct.unpack(">q", digest[:8])[0]
        assert _paths._path_identity("/proj/game.dll") == expected

    def test_an_undecodable_name_hashes_by_its_bytes(self) -> None:
        spelled = "/proj/coverage-ga\udcff.toml"  # surrogateescape U+DCFF
        identity = _paths._path_identity(spelled)
        assert isinstance(identity, int)
        assert identity != _paths._path_identity("/proj/coverage-ga.toml")


class TestCoverageSource:
    def test_finds_containing_project(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        (tmp_path / "rebrew-project.toml").write_text('[project]\nname = "live"\n')
        nested = tmp_path / "src" / "subsystem"
        nested.mkdir(parents=True)
        monkeypatch.chdir(nested)
        assert coverage_source() == tmp_path.resolve()

    def test_project_dir_root_is_memoized_on_the_config_stat(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # The per-request binary path runs project_dir() to resolve a root
        # the previous request already named; a second call at the root
        # must answer from the memo keyed on the config stat, not re-walk.
        (tmp_path / "rebrew-project.toml").write_text('[project]\nname = "live"\n')
        monkeypatch.chdir(tmp_path)
        walks: list[int] = []
        real_find_root = _paths.find_root

        def counting_find_root() -> Path:
            walks.append(1)
            return real_find_root()

        monkeypatch.setattr(_paths, "find_root", counting_find_root)
        assert project_dir() == tmp_path.resolve()
        assert project_dir() == tmp_path.resolve()
        assert len(walks) == 1

    def test_missing_project_requires_explicit_snapshots(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.chdir(tmp_path)
        with pytest.raises(WorkspaceNotFound):
            coverage_source()
        exported = tmp_path / "offline"
        exported.mkdir()
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(exported))
        assert coverage_source() == exported

    def test_override_does_not_parse_an_unrelated_project(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        (tmp_path / "rebrew-project.toml").write_text("[broken")
        monkeypatch.chdir(tmp_path)
        exported = tmp_path / "offline"
        exported.mkdir()
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(exported))
        assert coverage_source() == exported
        monkeypatch.delenv("RECOVERAGE_SNAPSHOTS")
        with pytest.raises(WorkspaceConfigError):
            coverage_source()

    def test_obsolete_database_override_is_rejected(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("RECOVERAGE_DB", "db")
        with pytest.raises(config.ConfigError, match="unknown configuration"):
            config.check_unknown_vars()


def _live_project(root: Path, *, bad: bool = False) -> None:
    import zlib

    (root / "rebrew-project.toml").write_text(
        '[project]\nname="live"\ndefault_target="good"\nshared_dir=""\n'
        '[compiler]\nprofile="msvc-6.0"\nincludes=""\nlibs=""\n'
        '[targets.good]\nbinary="game.exe"\nreversed_dir="src"\nmodule="GOOD"\n'
        'format="pe"\n' + ('[targets.bad]\nbinary="bad.exe"\narch="invalid-arch"\n' if bad else "")
    )
    (root / "src").mkdir()
    # Minimal one-section PE32 (RET at 0x401000), generated by Rebrew tests/bin_util.make_pe.
    (root / "game.exe").write_bytes(
        zlib.decompress(
            bytes.fromhex(
                "789cf38d62201b3430500e025c19187c181951c41e30303172337230a0880a4031183840d84c0c0c6c501118cda00011070166984601641ac99801047a25a915250c0c103f42fd0273370c28303024d0da1d87696dc1286018cc0000ccff0741"
            )
        )
    )


class TestLiveViewContracts:
    def test_live_configured_file_roots_need_no_exports(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from conftest import wsgi_get

        _live_project(tmp_path)
        (tmp_path / "binaries").mkdir()
        (tmp_path / "reversed").mkdir()
        (tmp_path / "game.exe").rename(tmp_path / "binaries/game.exe")
        (tmp_path / "src").rename(tmp_path / "reversed/game")
        source = tmp_path / "reversed/game/main.c"
        source.write_bytes(b"int helper(void) { return 7; }\n")
        config = tmp_path / "rebrew-project.toml"
        config.write_text(
            config.read_text()
            .replace('binary="game.exe"', 'binary="binaries/game.exe"')
            .replace('reversed_dir="src"', 'reversed_dir="reversed/game"')
        )
        monkeypatch.chdir(tmp_path)
        status, _, body = wsgi_get("/files/good/source/main.c")
        assert status.startswith("200") and body == source.read_bytes()
        status, _, body = wsgi_get("/files/good/binary")
        assert status.startswith("200") and body == (tmp_path / "binaries/game.exe").read_bytes()
        assert not list(tmp_path.rglob("coverage-*.toml"))

    def test_failed_target_cannot_pass_cli_gate_or_return_empty_stats(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import json

        from conftest import wsgi_request
        from typer.testing import CliRunner

        from recoverage.cli import app

        _live_project(tmp_path, bad=True)
        monkeypatch.chdir(tmp_path)
        runner = CliRunner()
        for args in (
            ["check", "--min-coverage", "0"],
            ["stats"],
            ["export"],
            ["check", "--target", "bad", "--min-coverage", "0"],
        ):
            result = runner.invoke(app, [*args, "--json"])
            assert result.exit_code == 2, result.output
            error = json.loads(result.stderr.strip().splitlines()[-1])["error"]
            assert isinstance(error, dict)
            assert "invalid-arch" in error["message"], (args, result.output)
        assert runner.invoke(app, ["stats", "--target", "good", "--json"]).exit_code == 0
        status, _, body = wsgi_request("GET", "/api/targets/bad/stats")
        assert status.startswith("503"), body
        assert wsgi_request("GET", "/api/targets/good/stats")[0].startswith("200")

    def test_live_view_of_old_inputs_is_current(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import json
        import os
        import time

        from conftest import wsgi_request

        from recoverage.regen import run_regen

        _live_project(tmp_path)
        old = time.time() - 10 * 24 * 3600
        for path in tmp_path.rglob("*"):
            os.utime(path, (old, old))
        monkeypatch.chdir(tmp_path)
        run_regen(tmp_path)
        status, _, body = wsgi_request("GET", "/api/health")
        assert status.startswith("200")
        assert json.loads(body)["status"] == "healthy"
        # The freshness stamp is the newest live input, all of them ten days old.
        assert json.loads(body)["db"]["mtime"] == pytest.approx(old, abs=1)
        # A changed input gives a new live view, and the stamp follows it.
        monkeypatch.setattr("rebrew.coverage.project._POLL_INTERVAL", 0.0)
        newer = old + 3600
        os.utime(tmp_path / "rebrew-project.toml", (newer, newer))
        status, _, body = wsgi_request("GET", "/api/health")
        assert status.startswith("200")
        assert json.loads(body)["db"]["mtime"] == pytest.approx(newer, abs=1)

    def test_offline_target_list_ignores_incidental_project(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from coverage_fixture import write_coverage

        from recoverage.server import resolve_targets

        _live_project(tmp_path)
        portable = tmp_path / "portable"
        portable.mkdir()
        write_coverage(portable, "offline", {})
        monkeypatch.chdir(tmp_path)
        monkeypatch.setenv("RECOVERAGE_SNAPSHOTS", str(portable))
        assert resolve_targets() == [{"id": "offline", "name": "offline"}]


class TestTheSuiteLeavesTheWorkingDirectoryAlone:
    """Collecting the suite writes its synthetic documents under the checkout, not the cwd."""

    def test_a_portable_export_in_the_cwd_survives_collection(self, tmp_path: Path) -> None:
        import subprocess
        import sys

        export = tmp_path / "db"
        export.mkdir()
        (export / "coverage-GAME.toml").write_text("operator data\n", encoding="utf-8")
        tests_dir = Path(__file__).resolve().parent
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "pytest",
                "--collect-only",
                "-q",
                "-p",
                "no:cacheprovider",
                str(tests_dir / "test_paths.py"),
            ],
            cwd=tmp_path,
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        assert result.returncode == 0, result.stdout + result.stderr
        assert sorted(p.name for p in export.iterdir()) == ["coverage-GAME.toml"]
        assert (export / "coverage-GAME.toml").read_text(encoding="utf-8") == "operator data\n"


class TestRegenLockReentry:
    """A nested hold on the owner's own thread is not another process."""

    def test_a_failed_unlock_is_logged_and_the_hold_still_closes(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        """An explicit unlock failure must not replace the pipeline's outcome
        (the close below releases the lock anyway) and must not go unrecorded.

        The failure is injected into this platform's lock call: ``flock``'s
        ``LOCK_UN`` on POSIX, ``msvcrt.locking``'s ``LK_UNLCK`` on Windows.
        """
        import logging
        import os

        from recoverage.regen import _project_lock

        if os.name == "posix":
            import fcntl

            real_flock = fcntl.flock

            def failing_flock(fd: int, operation: int) -> None:
                if operation == fcntl.LOCK_UN:
                    raise OSError(9, "Bad file descriptor")
                real_flock(fd, operation)

            monkeypatch.setattr(fcntl, "flock", failing_flock)
        else:
            import msvcrt

            real_locking = msvcrt.locking

            def failing_locking(fd: int, mode: int, nbytes: int) -> None:
                if mode == msvcrt.LK_UNLCK:
                    raise OSError(9, "Bad file descriptor")
                real_locking(fd, mode, nbytes)

            monkeypatch.setattr(msvcrt, "locking", failing_locking)
        with caplog.at_level(logging.WARNING, logger="recoverage"), _project_lock(tmp_path):
            pass
        assert any("unlock" in record.getMessage() for record in caplog.records), [
            record.getMessage() for record in caplog.records
        ]

    def test_same_thread_nests_and_other_thread_still_refuses(self, tmp_path: Path) -> None:
        import threading

        from recoverage.regen import RegenBusyError, _project_lock

        with _project_lock(tmp_path):
            with _project_lock(tmp_path):
                pass
            # Another thread has no depth entry: it must still refuse.
            refused: list[BaseException] = []

            def contend() -> None:
                try:
                    with _project_lock(tmp_path):
                        refused.append(AssertionError("other thread took the lock"))
                except BaseException as exc:  # asserted below, in this thread
                    refused.append(exc)

            thread = threading.Thread(target=contend, daemon=True)
            thread.start()
            thread.join(timeout=10)
            assert not thread.is_alive(), "contending thread never finished"
            assert len(refused) == 1 and isinstance(refused[0], RegenBusyError), refused
        # The outer hold released the flock: a fresh hold succeeds.
        with _project_lock(tmp_path):
            pass


class TestStatIdentityIsSeedIndependent:
    """The ``st_ino == 0`` fallback is a digest, never the builtin ``hash()``.

    ``Path.stat().st_ino`` is 0 on Windows, so every config/binary stamp
    falls back to the path spelling there.  ``hash(str)`` is seeded per
    process from ``PYTHONHASHSEED``, which this tree pins only in its own
    Makefile/CI exports -- an installed wheel run by hand has no pin -- so a
    ``hash()`` arm made two processes fingerprint one unchanged file
    differently (and the same process under two seeds disagree).  The
    fallback must be a function of the spelling alone.
    """

    def test_zero_inode_falls_back_to_a_stable_digest_of_the_spelling(self) -> None:
        spelling = r"C:\project\rebrew-project.toml"
        expected = _paths._path_identity(spelling)
        # Real ``stat_result`` objects with the inode field (index 1) set,
        # so the stub ``stat_identity`` reads is the type it declares.
        zero_ino = os.stat_result((0, 0, 0, 0, 0, 0, 0, 0, 0, 0))
        assert _paths.stat_identity(zero_ino, spelling) == expected
        assert _paths.stat_identity(zero_ino, spelling) == expected
        other = r"C:\project\other.toml"
        assert _paths.stat_identity(zero_ino, other) != expected

    def test_a_reported_inode_passes_through_unchanged(self) -> None:
        real_ino = os.stat_result((0, 424242, 0, 0, 0, 0, 0, 0, 0, 0))
        assert _paths.stat_identity(real_ino, "anything") == 424242
